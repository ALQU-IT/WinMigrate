"""Windhawk: the mods and their settings, through Windhawk's own backup.

Windhawk keeps its mods in three places -- configuration under
``HKLM\\SOFTWARE\\Windhawk\\Engine\\Mods`` (or INI files in a portable copy),
the source of each mod under ``%ProgramData%\\Windhawk\\ModsSource``, and the
compiled DLLs beside them -- and the compiled half is tied to the engine
version it was built for. Copying those across by hand would carry DLLs built
for another Windhawk into a fresh install.

It does not have to: Windhawk ships ``windhawk-cli``, whose ``data export``
writes one archive of the app settings and every mod's configuration and
settings, and whose ``data import`` reinstalls each mod on the new machine and
applies them. With ``--offline`` the archive also embeds each mod's source, so
the restore does not depend on the mod still being in the catalogue. That is
the whole of WinMigrate's part: run the export here, carry the file, run the
import once Windhawk is installed there.

Windhawk 1.x -- the current stable release -- has no ``windhawk-cli``. For it
WinMigrate does by hand what that export does: Windhawk's own registry tree
(app settings, engine settings, and each mod's configuration and settings)
and the two folders under its data path that hold the mods (``ModsSource``,
the source, and ``Engine\\Mods``, the compiled DLLs), packed into one zip. On
the new machine, once Windhawk is installed, it is stopped, the files and
values are put back, and it is started again (:func:`winmigrate.apply.apply_windhawk`).
The compiled DLLs are only ever loaded by the Windhawk that compiled them or a
later one, which a fresh install is.
"""

from __future__ import annotations

import configparser
import json
import logging
import os
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from ..models import (
    Category,
    Followup,
    Item,
    Kind,
    Note,
    RestoreSpec,
    RestoreStrategy,
    Severity,
)
from ..platform_win import HKCU, HKLM, Environment
from ..util import process, staging

log = logging.getLogger(__name__)

ITEM_ID = "apps:windhawk"
#: Restores beside the install files, where the post-install step finds it.
ARCHIVE_NAME = "windhawk-user-data.json"
ARCHIVE_PATH = f"data/WinMigrate-Reinstall/{ARCHIVE_NAME}"

#: Windhawk 1.x: its registry tree and its mod folders, by hand.
LEGACY_ARCHIVE_NAME = "windhawk-mods.zip"
LEGACY_ARCHIVE_PATH = f"data/WinMigrate-Reinstall/{LEGACY_ARCHIVE_NAME}"
REGISTRY_MEMBER = "registry.json"
FILES_MEMBER = "files"
#: Under Windhawk's registry key: what is the person's, not the machine's.
#: ``Engine\\ModsWritable`` is left: symbol caches and a mod's scratch state.
CARRIED_KEYS = ("Settings", "Engine\\Settings", "Engine\\Mods")
#: Under its data folder: the source and the compiled mods.
CARRIED_FOLDERS = ("ModsSource", "Engine/Mods")
#: A mod is a few hundred KB; this is far beyond any real set of them.
MAX_LEGACY_BYTES = 256 * 1024 * 1024

CLI_NAME = "windhawk-cli.exe"
EXE_NAME = "windhawk.exe"
INI_NAME = "windhawk.ini"
UNINSTALL_KEYS = (
    (HKLM, r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Windhawk"),
    (HKLM, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Windhawk"),
    (HKCU, r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Windhawk"),
)

#: An export reads, it never compiles; a minute is generous.
EXPORT_TIMEOUT = 120


@dataclass
class WindhawkInstall:
    folder: Path
    portable: bool
    cli: Path | None
    #: Where its mods live on disk, and its registry key as (hive, subkey).
    app_data: Path | None = None
    registry: tuple[str, str] = (HKLM, r"SOFTWARE\Windhawk")

    @property
    def has_cli(self) -> bool:
        return self.cli is not None

    @property
    def exe(self) -> Path:
        return self.folder / EXE_NAME


def find_install(env: Environment) -> WindhawkInstall | None:
    """Where Windhawk is installed, from its uninstall entry or the usual folders."""
    candidates: list[Path] = []
    for hive, key in UNINSTALL_KEYS:
        location = env.read_registry_value(hive, key, "InstallLocation")
        if isinstance(location, str) and location.strip():
            candidates.append(env.resolve_path(location.strip().strip('"')))
    for variable in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
        value = env.env_var(variable)
        if value:
            candidates.append(env.resolve_path(value) / "Windhawk")
    candidates.append(env.appdata_local() / "Programs" / "Windhawk")
    seen: set[Path] = set()
    for folder in candidates:
        if folder in seen:
            continue
        seen.add(folder)
        ini = folder / INI_NAME
        if not ini.is_file():
            continue
        cli = folder / CLI_NAME
        storage = _storage(ini)
        raw_data = storage.get("appdatapath", "").strip()
        if raw_data:
            app_data = env.resolve_path(raw_data)
            if not app_data.is_absolute():
                app_data = folder / app_data
        else:
            app_data = None
        return WindhawkInstall(
            folder,
            storage.get("portable", "0").strip() == "1",
            cli if cli.is_file() else None,
            app_data,
            _registry_key(storage.get("registrykey", "")),
        )
    return None


def _storage(ini: Path) -> dict[str, str]:
    """The ``[Storage]`` section of windhawk.ini, keys lower-cased."""
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        # Windhawk writes the INI as UTF-16 (Windows' profile API) or plain.
        raw = ini.read_bytes()
        text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode(
            "utf-8-sig", errors="replace"
        )
        parser.read_string(text)
    except (OSError, UnicodeDecodeError, configparser.Error):
        return {}
    return dict(parser["Storage"]) if parser.has_section("Storage") else {}


def _registry_key(value: str) -> tuple[str, str]:
    hives = {"HKEY_LOCAL_MACHINE": HKLM, "HKLM": HKLM, "HKEY_CURRENT_USER": HKCU, "HKCU": HKCU}
    base, _, sub = value.strip().partition("\\")
    if base.upper() in hives and sub.strip():
        return hives[base.upper()], sub.strip()
    return HKLM, r"SOFTWARE\Windhawk"


def export_command(install: WindhawkInstall, out: Path) -> list[str]:
    return [
        str(install.cli), "--app-root", str(install.folder), "--quiet",
        "data", "export", "--out", str(out), "--force", "--offline",
    ]


def import_command(install: WindhawkInstall, archive: Path) -> list[str]:
    """Windhawk refuses an import without ``--yes`` (exit code 2), since it
    replaces the settings of mods it already has: see :func:`has_mods`."""
    return [
        str(install.cli), "--app-root", str(install.folder), "--quiet",
        "data", "import", str(archive), "--confirm-app-restart", "--yes",
    ]


def scan_windhawk(env: Environment, runner=process.run, out_dir: Path | None = None):
    """Export Windhawk's mods and settings through its own command line."""
    install = find_install(env)
    if install is None:
        return [], []
    if not install.has_cli:
        return _scan_legacy(env, install, out_dir)
    if not env.is_windows and runner is process.run:
        return [], []  # a fixture never runs a real program
    out_dir = out_dir or staging.folder("winmigrate-windhawk-")
    out = out_dir / ARCHIVE_NAME
    result = runner(export_command(install, out), timeout=EXPORT_TIMEOUT)
    if not result.ok or not out.is_file():
        log.warning("windhawk export failed: %s", result.summary())
        return [], [_manual_followup(result.summary())]
    log.info("windhawk export: %d bytes", out.stat().st_size)
    item = Item(
        id=ITEM_ID,
        category=Category.APP_DATA,
        kind=Kind.FILE,
        title="Windhawk — your mods and their settings",
        source_path=str(out),
        archive_path=ARCHIVE_PATH,
        size_bytes=out.stat().st_size,
        file_count=1,
        restore=RestoreSpec(
            target=f"%USERPROFILE%\\WinMigrate-Reinstall\\{ARCHIVE_NAME}",
            strategy=RestoreStrategy.GUIDED,
            notes=["Put back with Windhawk's own import once Windhawk is installed."],
        ),
        notes=[
            Note(
                Severity.INFO,
                "Made by Windhawk's own backup (windhawk-cli data export), with each "
                "mod's source, so the mods are reinstalled and set up the same way.",
            )
        ],
    )
    return [item], []


# --- Windhawk 1.x: its registry tree and mod folders, by hand ---------------
def read_tree(env: Environment, install: WindhawkInstall) -> dict[str, dict[str, list]]:
    """Windhawk's own settings and mods, as ``{relative key: {name: [type, value]}}``.

    Strings and numbers only -- all Windhawk keeps there.
    """
    hive, root = install.registry
    tree: dict[str, dict[str, list]] = {}

    def walk(relative: str, depth: int) -> None:
        values = env.read_registry_key(hive, f"{root}\\{relative}") or {}
        kept: dict[str, list] = {}
        for name, value in values.items():
            if isinstance(value, bool):
                continue
            if isinstance(value, int) and 0 <= value < 2**32:
                kept[str(name)] = ["dword", value]
            elif isinstance(value, str):
                kept[str(name)] = ["sz", value]
        if kept:
            tree[relative] = kept
        if depth < 4:
            for child in env.registry_subkeys(hive, f"{root}\\{relative}"):
                walk(f"{relative}\\{child}", depth + 1)

    for key in CARRIED_KEYS:
        walk(key, 0)
    return tree


def mod_names(tree: dict[str, dict[str, list]]) -> list[str]:
    prefix = "Engine\\Mods\\"
    return sorted({
        key[len(prefix):].split("\\", 1)[0] for key in tree if key.startswith(prefix)
    })


def has_mods(env: Environment, install: WindhawkInstall) -> bool:
    """Whether an import here could replace something. A portable copy keeps its
    mods in files, not the registry, so it is taken to have some."""
    return install.portable or bool(mod_names(read_tree(env, install)))


def _scan_legacy(env: Environment, install: WindhawkInstall, out_dir: Path | None):
    if install.portable or install.app_data is None:
        return [], [_manual_followup("this is a portable Windhawk")]
    tree = read_tree(env, install)
    mods = mod_names(tree)
    if not mods:
        return [], []
    out_dir = out_dir or staging.folder("winmigrate-windhawk-")
    out = out_dir / LEGACY_ARCHIVE_NAME
    total = 0
    count = 0
    try:
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(REGISTRY_MEMBER, json.dumps({"keys": tree}, indent=1))
            for folder in CARRIED_FOLDERS:
                base = install.app_data.joinpath(*folder.split("/"))
                for current, _dirs, files in os.walk(base):
                    for name in files:
                        path = Path(current) / name
                        relative = path.relative_to(install.app_data).as_posix()
                        total += path.stat().st_size
                        if total > MAX_LEGACY_BYTES:
                            raise OSError("more than a Windhawk folder should ever hold")
                        archive.write(path, f"{FILES_MEMBER}/{relative}")
                        count += 1
    except OSError as exc:
        log.warning("windhawk backup failed: %s", exc)
        out.unlink(missing_ok=True)
        return [], [_manual_followup(str(exc))]
    log.info("windhawk 1.x backup: %d mod(s), %d file(s)", len(mods), count)
    item = Item(
        id=ITEM_ID,
        category=Category.APP_DATA,
        kind=Kind.FILE,
        title=f"Windhawk — {len(mods)} mod(s) and their settings",
        source_path=str(out),
        archive_path=LEGACY_ARCHIVE_PATH,
        size_bytes=out.stat().st_size,
        file_count=1,
        record={"mods": mods},
        record_public=True,
        restore=RestoreSpec(
            target=f"%USERPROFILE%\\WinMigrate-Reinstall\\{LEGACY_ARCHIVE_NAME}",
            strategy=RestoreStrategy.GUIDED,
            notes=["Put back into Windhawk once it is installed, then Windhawk restarts."],
        ),
        notes=[
            Note(
                Severity.INFO,
                "Windhawk's settings, each mod's settings, the mods' source and the "
                "compiled mods. Put back once Windhawk is installed on the new PC.",
            )
        ],
    )
    return [item], []


def legacy_members(archive: zipfile.ZipFile) -> list[tuple[zipfile.ZipInfo, PurePosixPath]]:
    """The mod files in a backup, each with where it goes under the data folder.

    Only the carried folders, and nothing that climbs out of them: a backup is
    data, not an instruction to write anywhere it names.
    """
    out = []
    for info in archive.infolist():
        if info.is_dir() or not info.filename.startswith(f"{FILES_MEMBER}/"):
            continue
        relative = PurePosixPath(info.filename[len(FILES_MEMBER) + 1:])
        parts = relative.parts
        if not parts or any(part in ("", ".", "..") or ":" in part or "\\" in part for part in parts):
            continue
        if not any(relative.as_posix().startswith(folder + "/") for folder in CARRIED_FOLDERS):
            continue
        out.append((info, relative))
    return out


def legacy_key_allowed(relative: str) -> bool:
    parts = relative.split("\\")
    if any(part in ("", ".", "..") for part in parts):
        return False
    return any(relative == key or relative.startswith(key + "\\") for key in CARRIED_KEYS)


def _manual_followup(reason: str) -> Followup:
    return Followup(
        id="apps:windhawk:manual",
        title="Windhawk: back up your mods by hand",
        why=f"Windhawk's backup did not run ({reason}).",
        steps=[
            "In Windhawk, open Settings and use its backup / export option.",
            "Copy the file to the new PC and import it there in Windhawk's Settings.",
        ],
        category=Category.APP_DATA,
    )
