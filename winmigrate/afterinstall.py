"""The second look, once the programs are installed.

A restore runs files, then settings, then -- later, and only once somebody has
agreed to it -- the software. Whatever depends on a program being there is
asked too early the first time: login programs, PATH entries, the taskbar's
shortcuts, Windhawk's mods, and the registry settings an installer has just
written its own defaults over.

The window has the restore's report at hand; the command line runs in another
process, later, and finds what it needs beside the install files. Both ask the
same questions, here.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Callable

from . import apply as apply_mod
from . import reinstall, relocate
from .apply import Result

log = logging.getLogger(__name__)


def keep(directory: Path, manifest: dict[str, Any], destination: Path, files: list[Path]) -> None:
    """Leave the command line what it needs for its second look.

    PATH only, never the other variables: they are kept out of the plaintext
    listing because one of them may be a token, and this is a plaintext file.
    """
    record = record_of(manifest, "settings:env_vars") or {}
    variables = record.get("variables")
    path = next(
        (value for name, value in variables.items()
         if str(name).lower() == "path" and isinstance(value, str)), "",
    ) if isinstance(variables, dict) else ""
    settings = [
        os.path.relpath(file, destination).replace("\\", "/") for file in files
    ]
    if not path and not settings:
        return
    (directory / reinstall.AFTER_INSTALL_FILE).write_text(
        json.dumps({
            "path": path,
            "old_profile": relocate.old_profile(manifest),
            "program_settings": settings,
        }, indent=2),
        encoding="utf-8",
    )


def record_of(manifest: dict[str, Any] | None, item_id: str) -> dict[str, Any] | None:
    """One item's record out of a manifest, or None."""
    for item in (manifest or {}).get("items", []) or []:
        if isinstance(item, dict) and item.get("id") == item_id:
            record = item.get("record")
            return record if isinstance(record, dict) else None
    return None


def settle(
    directory: Path,
    destination: Path,
    env,
    applied: list[Result],
    on_step: Callable[[str], None] | None = None,
    manifest: dict[str, Any] | None = None,
    windhawk: bool = True,
) -> list[Result]:
    """Ask again, after an install. Returns ``applied`` with the new answers in it.

    Every step stands alone: one that fails is a line in the log, and the ones
    after it still run. Explorer is restarted by the last one, once.

    ``manifest`` is the restored one, for the window, which has it; without it
    the records come from the files beside the install files. ``windhawk`` is
    off for the window as well: putting mods back can take minutes, and it
    shows its last page while that happens.
    """
    current = list(applied)

    def run(title: str, step: Callable[[], list[Result]]) -> None:
        nonlocal current
        if on_step is not None:
            on_step(title)
        try:
            fresh = step()
        except Exception:  # noqa: BLE001 -- the install itself has succeeded
            log.warning("could not settle %s after the install", title, exc_info=True)
            return
        for result in fresh:
            log.info("after the install: %s %s: %s%s", result.kind, result.name,
                     result.outcome.value, f" ({result.detail})" if result.detail else "")
        if fresh:
            current = apply_mod.supersede(current, fresh)

    saved = _read(directory / reinstall.AFTER_INSTALL_FILE)
    startup = record_of(manifest, "settings:startup_run") or _read(
        directory / reinstall.STARTUP_FILE)
    choices = record_of(manifest, "settings:startup_choices") or _read(
        directory / reinstall.STARTUP_CHOICES_FILE)
    stash = directory / apply_mod.TASKBAR_STASH
    archive = apply_mod.windhawk_archive(directory) if windhawk else None

    # Before the login programs: an installer may have been waiting for PATH.
    if isinstance(saved.get("path"), str) and saved["path"]:
        def path_again() -> list[Result]:
            nonlocal current
            fresh = apply_mod.retry_path(saved["path"], current, env)
            if fresh:
                # A line for each folder that was missing; the new answer
                # names the ones that still are.
                current = [r for r in current if (r.kind, r.name.lower()) != ("env", "path entry")]
            return fresh

        run("your PATH", path_again)
    # Installers write their defaults; the old machine's settings go back over
    # them, as they would have had the programs been there from the start.
    files = _settings_files(saved, destination)
    if files:
        moved = (str(saved.get("old_profile") or ""), destination)
        run("program settings", lambda: [
            apply_mod.apply_app_registry(file, env=env, moved=moved) for file in files
        ])
    if startup:
        run("programs that start when you sign in",
            lambda: apply_mod.retry_startup(startup, current, env=env))
    if choices:
        run("startup switches",
            lambda: apply_mod.retry_startup_choices(choices, current, env=env))
    if archive is not None and not any(
        result.name == "Windhawk mods" and result.outcome is apply_mod.Outcome.APPLIED
        for result in current
    ):
        run("your Windhawk mods", lambda: [apply_mod.apply_windhawk(archive, env=env)])
    # The programs have brought their own shortcuts by now, which show where each
    # one is. Before the taskbar, because Explorer reads the pins when it starts.
    old = str(saved.get("old_profile") or "") or relocate.old_profile(manifest)
    run("your shortcuts", lambda: apply_mod.repair_shortcuts(
        env, destination, old, pins=not stash.is_dir()))
    if stash.is_dir():
        run("the taskbar", lambda: apply_mod.repin_taskbar(stash, env, destination, old))
    elif any(result.kind == "layout" for result in current):
        run("the taskbar", lambda: [apply_mod.refresh_shell(env)])
    return current


def _settings_files(saved: dict[str, Any], destination: Path) -> list[Path]:
    """The program settings files, checked: the list is read back off a disk."""
    from .scan import appregistry  # noqa: PLC0415
    from .util import paths as pathutil  # noqa: PLC0415

    names = saved.get("program_settings")
    root = destination / appregistry.FOLDER
    files = []
    for name in names if isinstance(names, list) else []:
        path = destination / str(name)
        if pathutil.is_within(path, root) and path.is_file():
            files.append(path)
    return files


def _read(path: Path) -> dict[str, Any]:
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        log.warning("could not read %s", path, exc_info=True)
        return {}
    return record if isinstance(record, dict) else {}
