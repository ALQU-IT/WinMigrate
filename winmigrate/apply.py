"""Re-applying the settings that do not need a person.

The design of this tool stops at anything the operating system deliberately
puts a human in front of: account sign-ins, licence activation, a password store
that wants Windows Hello. That boundary is about *identity*, and it has been
quietly doing more work than it should -- four things ended up on the follow-up
list that need no identity at all and are one command each.

Re-adding eleven printers by hand is not consent, it is tedium. So Wi-Fi
profiles, network printers, mapped drives and environment variables are applied
here, and the follow-up list shrinks to the things that genuinely need the
person standing there.

Every one of these follows the same rules:

* **It reports what it did.** A setting silently applied is indistinguishable
  from one silently skipped, and the whole premise of the tool is showing its
  work.
* **A failure is a result, not an exception.** One printer whose driver is
  missing must not stop the other ten, and it must not stop the restore.
* **Nothing is overwritten that the new machine may need.** PATH is the sharp
  edge here, and it is left alone deliberately -- see :data:`MACHINE_OWNED_VARS`.
"""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from .util import paths as pathutil, process

log = logging.getLogger(__name__)


class Outcome(str, Enum):
    APPLIED = "applied"
    SKIPPED = "skipped"
    FAILED = "failed"


@dataclass(slots=True)
class Result:
    """What happened to one setting."""

    kind: str          # "wifi" | "printer" | "drive" | "env"
    name: str
    outcome: Outcome
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.outcome is not Outcome.FAILED


# --- Wi-Fi -----------------------------------------------------------------
def apply_wifi(profile_dir: Path, runner=process.run) -> list[Result]:
    """Import the exported Wi-Fi profiles.

    ``user=current`` rather than ``all``: the profiles came out of one user's
    account and belong back in one user's account, and importing them
    machine-wide would hand every account on the new computer the network
    passwords from the old one.
    """
    results: list[Result] = []
    if not profile_dir.is_dir():
        return results
    for path in sorted(profile_dir.glob("*.xml")):
        name = path.stem
        try:
            completed = runner(
                # filename=<path>, not filename="<path>". The quotes are what
                # you type at a prompt, where the shell strips them again. Here
                # the argument list goes to CreateProcess, which escapes the
                # quotes it is given -- netsh then receives filename=\"C:\...\"
                # and looks for a file whose name starts with a quote mark. The
                # export side next door already had this right, so every
                # network went out correctly and none of them came back.
                ["netsh", "wlan", "add", "profile", f"filename={path}", "user=current"],
                timeout=30,
            )
        except Exception as exc:  # noqa: BLE001 -- one network must not stop the rest
            results.append(Result("wifi", name, Outcome.FAILED, str(exc)))
            continue
        if completed.returncode == 0:
            results.append(Result("wifi", name, Outcome.APPLIED))
            # Windows has it now, and the file is the network's password in
            # plain text. Leaving that for somebody to remember is leaving it.
            try:
                path.unlink()
            except OSError:
                log.warning("could not delete %s after adding the network", path, exc_info=True)
                results[-1].detail = f"delete {path} yourself: it contains the network's password"
        else:
            results.append(
                Result("wifi", name, Outcome.FAILED, _first_line(completed.stderr or completed.stdout))
            )
    try:
        profile_dir.rmdir()  # only ever an empty one
    except OSError:
        pass
    return results


# --- printers --------------------------------------------------------------
def apply_printers(record: dict[str, Any], runner=process.run) -> list[Result]:
    """Re-add the network printers, and say so about the ones that cannot be.

    Only UNC connections are re-added. A locally attached printer is a driver
    and a USB cable, neither of which a backup can produce, so it stays on the
    follow-up list where a person can plug it in.
    """
    results: list[Result] = []
    for connection in record.get("connections", []):
        if isinstance(connection, str) and not _safe_argument(connection):
            # The record comes out of a bundle, which may have been written on
            # another machine. printui does its own parsing of what it is
            # handed, so a name carrying quotes or line breaks is refused
            # rather than passed on to be interpreted.
            results.append(
                Result("printer", connection.strip()[:60], Outcome.SKIPPED,
                       "the name in the backup is not one this can pass on safely")
            )
            continue
        if not isinstance(connection, str) or not connection.startswith("\\\\"):
            results.append(
                Result("printer", str(connection), Outcome.SKIPPED,
                       "not a network printer; it needs its driver installing")
            )
            continue
        try:
            completed = runner(
                ["rundll32", "printui.dll,PrintUIEntry", "/in", "/n", connection, "/q"],
                timeout=120,
            )
        except Exception as exc:  # noqa: BLE001
            results.append(Result("printer", connection, Outcome.FAILED, str(exc)))
            continue
        if completed.returncode == 0:
            results.append(Result("printer", connection, Outcome.APPLIED))
        else:
            results.append(
                Result("printer", connection, Outcome.FAILED,
                       _first_line(completed.stderr or completed.stdout)
                       or f"exit code {completed.returncode}")
            )

    default = record.get("default")
    if isinstance(default, str) and default.startswith("\\\\") and _safe_argument(default):
        applied = {r.name for r in results if r.outcome is Outcome.APPLIED}
        if default in applied:
            try:
                completed = runner(
                    ["rundll32", "printui.dll,PrintUIEntry", "/y", "/n", default], timeout=60
                )
                results.append(
                    Result("printer", f"{default} (default)",
                           Outcome.APPLIED if completed.returncode == 0 else Outcome.FAILED)
                )
            except Exception as exc:  # noqa: BLE001
                results.append(Result("printer", f"{default} (default)", Outcome.FAILED, str(exc)))
    return results


def _safe_argument(text: str) -> bool:
    """Can this be handed to a tool that parses its own command line?

    Quotes, control characters and line breaks are the ones that change the
    meaning of an argument rather than being part of it. A real printer share
    or UNC path contains none of them, so refusing is free; and the value comes
    from a bundle, which is a file from another machine.
    """
    return bool(text) and not any(character in text for character in '"\r\n\t\x00')


# --- mapped drives ---------------------------------------------------------
def desktop_runner(env):
    """How to run a command so that its result belongs to the desktop's owner.

    A drive mapped by an elevated process exists in the elevated session only:
    Windows keeps two sets of them for one account, and File Explorer shows
    the other one. The report said "applied" and there was no drive.
    """
    from . import winlaunch  # noqa: PLC0415

    if not touches_machine(env) or not winlaunch.is_elevated():
        return process.run

    def runner(command: list[str], timeout: int = process.DEFAULT_TIMEOUT):
        folder = env.appdata_local() / "Temp"
        result = winlaunch.run_as_shell_user(command, folder, timeout)
        return process.run(command, timeout=timeout) if result is None else result

    return runner


def apply_mapped_drives(record: dict[str, Any], runner=process.run) -> list[Result]:
    """Re-map the network drives, persistently, without credentials.

    No password is supplied and none was captured. A share that needs one
    cannot be mapped from here -- ``net use`` has nobody to ask -- so it fails,
    and the report says how to connect it once in File Explorer, where Windows
    asks for the identity itself. That is exactly the line this tool does not
    cross.
    """
    results: list[Result] = []
    for letter, remote in sorted((record.get("drives") or {}).items()):
        if not isinstance(remote, str) or not remote.startswith("\\\\"):
            continue
        if not _safe_argument(remote):
            continue
        # A drive is one letter. Anything else in that field did not come from
        # a mapped drive, and "net use" takes switches in the same position.
        plain = str(letter).rstrip(":")
        if len(plain) != 1 or not plain.isalpha():
            results.append(
                Result("drive", str(letter)[:20], Outcome.SKIPPED,
                       "not a drive letter")
            )
            continue
        drive = f"{plain.upper()}:"
        try:
            completed = runner(
                ["net", "use", drive, remote, "/persistent:yes"], timeout=60
            )
        except Exception as exc:  # noqa: BLE001
            results.append(Result("drive", f"{drive} {remote}", Outcome.FAILED, str(exc)))
            continue
        if completed.returncode == 0:
            results.append(Result("drive", f"{drive} {remote}", Outcome.APPLIED))
        else:
            results.append(
                Result("drive", f"{drive} {remote}", Outcome.FAILED,
                       drive_problem(completed.stderr or completed.stdout))
            )
    return results


#: What ``net use`` failures mean for somebody who has to do something about
#: them. Keyed by the Windows error number, because the words around it are in
#: the machine's own language ("Systemfehler 1223 aufgetreten.") and the number
#: is the one part that is not.
_SIGN_IN_FIRST = (
    "the share asks for a user name and password, which this tool never has. "
    "Connect it once in File Explorer (This PC > Map network drive, with "
    "'Reconnect at sign-in' ticked) and Windows will remember it"
)
DRIVE_PROBLEMS = {
    5: _SIGN_IN_FIRST,
    86: _SIGN_IN_FIRST,
    1223: _SIGN_IN_FIRST,
    1326: _SIGN_IN_FIRST,
    53: "the server could not be reached from this machine -- is it on this network?",
    67: "the server is there but has no share by that name any more",
    85: "that drive letter is already in use on this machine",
    1219: "this machine is already connected to that server as someone else",
}


def drive_problem(output: str | None) -> str:
    """The reason a drive was not mapped, in words, with the original kept."""
    import re  # noqa: PLC0415

    first = _first_line(output)
    # The first line only -- "System error 1223 has occurred." -- and never a
    # number that is part of an address: \\10.10.0.53 is not error 53.
    for number in re.findall(r"(?<![\d.])(\d{1,5})(?![\d.])", first):
        meaning = DRIVE_PROBLEMS.get(int(number))
        if meaning:
            return f"{meaning} ({first})" if first else meaning
    return first


# --- environment variables -------------------------------------------------
#: Variables that describe the machine rather than the user, and must not be
#: carried across.
#:
#: PATH is the dangerous one, and it is handled above by :data:`MERGED_VARS`
#: before this set is ever consulted. It stays listed here as well: if that
#: merge is ever bypassed, the fallback must be to leave PATH alone rather than
#: to overwrite the new machine's copy with the old machine's.
#: The one machine-owned variable worth merging rather than leaving behind.
#:
#: A user PATH is two things at once: entries that describe where software was
#: installed on the old disk, and entries somebody added on purpose. Copying it
#: wholesale breaks every tool that is not in the same place on the new machine;
#: leaving it out means re-adding the deliberate ones from memory, which is no
#: better if you cannot remember them.
#:
#: So it is merged. This machine's entries stay, in order and first; the old
#: ones are appended where they are not already there and the folder actually
#: exists here -- the restore has already put the files back by this point, so
#: a directory that travelled is a directory that exists. Entries pointing at
#: folders this machine does not have are dropped and named, which is the part
#: that could not be recovered from memory anyway.
MERGED_VARS = frozenset({"path"})

MACHINE_ENVIRONMENT_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"

MACHINE_OWNED_VARS = frozenset(
    {"path", "temp", "tmp", "windir", "systemroot", "systemdrive", "username",
     "userprofile", "userdomain", "computername", "homedrive", "homepath",
     "appdata", "localappdata", "programdata", "public", "onedrive",
     "onedriveconsumer", "onedrivecommercial", "processor_architecture",
     "number_of_processors", "os", "comspec", "pathext", "psmodulepath"}
)


def apply_environment(record: dict[str, Any], env=None) -> list[Result]:
    """Write the user's own environment variables back.

    Per-user only: this writes HKCU and never HKLM, so nothing here can affect
    another account on the machine.
    """
    results: list[Result] = []
    variables = record.get("variables")
    if not isinstance(variables, dict):
        return results

    if env is None:  # pragma: no cover -- the live path
        from .platform_win import Environment  # noqa: PLC0415

        env = Environment.live()

    for name, value in sorted(variables.items()):
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        if name.lower() in MERGED_VARS:
            results.extend(_merge_variable(env, name, value))
            continue
        if name.lower() in MACHINE_OWNED_VARS:
            results.append(
                Result("env", name, Outcome.SKIPPED,
                       "describes the machine rather than you, so the new machine's "
                       "own value was left alone")
            )
            continue
        try:
            written = env.write_registry_value("HKCU", "Environment", name, value)
        except Exception as exc:  # noqa: BLE001
            results.append(Result("env", name, Outcome.FAILED, str(exc)))
            continue
        results.append(
            Result("env", name, Outcome.APPLIED if written else Outcome.FAILED)
        )

    if touches_machine(env) and any(r.outcome is Outcome.APPLIED for r in results):
        _broadcast_environment_change()
    return results


def retry_path(path: str, applied: list[Result], env=None) -> list[Result]:
    """The PATH entries whose folder was not here before the install.

    Asked too early the first time, like :func:`retry_startup`. Returns the
    whole answer again when something changed, since one line names them all,
    and nothing otherwise.
    """
    pending = [
        result.name for result in applied
        if result.kind == "env" and result.outcome is Outcome.SKIPPED
        and result.name.lower() == "path entry"
    ]
    if not pending:
        return []
    fresh = apply_environment({"variables": {pending[0].removesuffix(" entry"): path}}, env)
    return fresh if any(result.outcome is Outcome.APPLIED for result in fresh) else []


# --- the taskbar and the desktop -------------------------------------------
def taskbar_pins_present(env, destination: Path | None = None) -> bool:
    """Are the shortcut files the taskbar pins point at actually in place?

    The taskbar is two halves that live in different places. The pins are an
    opaque blob in the registry, naming shortcuts by path; the shortcuts are
    ``.lnk`` files under the user's roaming profile. Explorer reads the blob,
    goes looking for each file, and if one is not there the user gets a Windows
    error box naming a path they have never seen -- which is what a restore to
    anywhere other than the live profile produced, every time.

    The registry half always lands on the machine running the restore, because
    that is where a registry is. The files land wherever the restore was told
    to put them. When those are not the same place, writing the pins builds a
    taskbar of shortcuts to nothing.

    Checked against the restore's destination, not only the folder. The first
    version of this asked only whether that folder had shortcuts in it -- and
    every Windows ships with File Explorer and Edge pinned there, so on a real
    machine the answer was yes whatever the restore had done, and the check
    never fired. The question is whether *this* restore put its shortcuts where
    Explorer reads them. That also catches a roaming profile redirected to a
    server, which Explorer reads from and a restore into the local profile
    does not write to.
    """
    from .scan.shell import PINNED_FOLDER  # noqa: PLC0415

    folder = env.appdata_roaming().joinpath(*PINNED_FOLDER, "TaskBar")
    if destination is not None:
        restored = destination.joinpath("AppData", "Roaming", *PINNED_FOLDER, "TaskBar")
        if pathutil.normalize_key(restored) != pathutil.normalize_key(folder):
            return False
    try:
        return any(folder.glob("*.lnk"))
    except OSError:
        return False


def apply_shell_layout(
    taskbar: dict[str, Any] | None,
    desktop: dict[str, Any] | None,
    start_menu: dict[str, Any] | None,
    env=None,
    destination: Path | None = None,
    refresh: bool = False,
) -> list[Result]:
    """Put the taskbar and desktop layout back, and let Explorer see it.

    These are opaque blobs Windows never documented, so they are written as
    they were read. Two judgements are made here rather than none.

    The Start menu's format changes between Windows releases, so it is put back
    only onto a machine of the release it came from. A Start menu that has to
    rebuild itself is a nuisance; one half-transplanted from another Windows
    version is worse, and the person it happens to has no way to know why their
    computer looks broken.

    And the taskbar pins are written only when the shortcuts they name are
    where Explorer will look for them. See :func:`taskbar_pins_present`.

    ``refresh`` says that something else was written that Explorer only reads
    when it starts, so that it is restarted once, for all of it.
    """
    if env is None:  # pragma: no cover -- the live path
        from .platform_win import Environment  # noqa: PLC0415

        env = Environment.live()

    from .scan.shell import (  # noqa: PLC0415
        DESKTOP_BAG_KEY,
        TASKBAND_KEY,
        TASKBAND_VALUES,
        windows_build,
    )

    results: list[Result] = []
    if taskbar:
        if taskbar_pins_present(env, destination):
            results.append(
                _write_blobs(env, TASKBAND_KEY, taskbar, "your taskbar", TASKBAND_VALUES)
            )
        else:
            # Better a taskbar that was not restored than one whose every
            # button opens an error box. The shortcuts are still in the
            # restore, wherever it put them.
            results.append(
                Result(
                    "layout", "your taskbar", Outcome.SKIPPED,
                    "the pinned shortcuts are not in this account's profile, so "
                    "the pins would point at nothing; restore into the profile "
                    "you are signed in to, or copy the shortcuts across by hand",
                )
            )
    if desktop:
        results.append(
            _write_blobs(env, DESKTOP_BAG_KEY, desktop, "your desktop icons", None)
        )
    if start_menu is not None:
        results.append(_put_back_start_menu(start_menu, windows_build(env), env))

    if refresh or any(result.outcome is Outcome.APPLIED for result in results):
        results.append(_restart_explorer(env))
    return results


#: The preferences Explorer reads once, when it starts.
EXPLORER_SLOTS = frozenset({"explorer", "desktop_icons", "theme", "accent_colour"})


def explorer_reads(applied: list[Result]) -> bool:
    """Was anything put back that only shows once Explorer has restarted?"""
    from .scan.personalization import SETTINGS  # noqa: PLC0415

    titles = {setting.title for setting in SETTINGS if setting.slot in EXPLORER_SLOTS}
    return any(
        result.kind == "setting" and result.outcome is Outcome.APPLIED and result.name in titles
        for result in applied
    )


def _write_blobs(env, key: str, record: dict[str, Any], what: str, allowed) -> Result:
    """Write a record of registry blobs back under ``key``.

    ``allowed`` names what may be written, or is None for a key whose value
    names are themselves data. Either way the record comes out of a bundle, so
    what it names is checked rather than trusted.
    """
    from .scan.shell import decode  # noqa: PLC0415

    values = record.get("values")
    if not isinstance(values, dict):
        return Result("layout", what, Outcome.SKIPPED, "nothing recorded")

    written = 0
    for name, raw in sorted(values.items()):
        if not isinstance(name, str):
            continue
        if allowed is not None and name not in allowed:
            continue
        if allowed is None and not name.startswith("ItemPos"):
            continue
        value = decode(raw)
        if value is None:
            continue
        try:
            if isinstance(value, bytes):
                ok = env.write_registry_binary("HKCU", key, name, value)
            elif isinstance(value, int):
                ok = env.write_registry_dword("HKCU", key, name, value)
            else:
                ok = env.write_registry_value("HKCU", key, name, str(value))
        except Exception as exc:  # noqa: BLE001
            return Result("layout", what, Outcome.FAILED, str(exc))
        written += int(bool(ok))

    if not written:
        return Result("layout", what, Outcome.SKIPPED, "nothing in it could be written")
    return Result("layout", what, Outcome.APPLIED, f"{written} value(s)")


def _put_back_start_menu(record: dict[str, Any], build: str, env) -> Result:
    """Put the old Start menu's file in place, on the Windows it came from.

    The restore leaves it beside the one that is here, under another name. On a
    different Windows release it stays there. This machine's own is never
    lost: it is kept next to the new one.
    """
    from .scan.shell import START_LAYOUT_STAGED  # noqa: PLC0415

    what = "your Start menu"
    came_from = str(record.get("windows_build") or "").strip()
    if not build or not came_from:
        return Result("layout", what, Outcome.SKIPPED,
                      "cannot tell which Windows release this came from")
    if came_from != build:
        return Result(
            "layout", what, Outcome.SKIPPED,
            f"it came from Windows build {came_from} and this is {build}, which keeps "
            "it in a different form",
        )
    target = Path(str(record.get("restored_path") or ""))
    staged = target.with_name(START_LAYOUT_STAGED) if target.name else target
    if not target.name or not staged.is_file():
        return Result("layout", what, Outcome.SKIPPED, "its file was not restored")
    try:
        if target.is_file():
            os.replace(target, target.with_name(target.name + ".before-winmigrate"))
        os.replace(staged, target)
    except OSError as exc:
        return Result("layout", what, Outcome.FAILED, f"its file could not be replaced: {exc}")
    _start_menu_restart(env)
    return Result("layout", what, Outcome.APPLIED, f"same Windows release ({build})")


#: Where the taskbar waits for the programs on it, inside the install folder.
TASKBAR_STASH = "taskbar-pins"
TASKBAND_FILE = "taskband.json"


def keep_taskbar_for_later(env, taskbar: dict[str, Any] | None, folder: Path) -> Path | None:
    """Put the pinned shortcuts and the pin list aside, to set again after the install.

    The taskbar is put back during the restore, before the programs on it
    exist. Brave's pin, written then, pointed at a Brave that was not there
    yet -- and by the time Brave was installed its shortcut file had gone,
    while the pin list still named it: every click on it was "the specified
    path does not exist". Whatever removes it in between -- Explorer tidying a
    pin it cannot resolve, or an installer replacing its own shortcut -- the
    remedy is the same: the shortcuts and the list are kept here, beside the
    install files, and put back once the programs are installed.

    Nothing here is secret: shortcut files and the pin order, the same things
    the backup's plaintext listing already describes.
    """
    import json  # noqa: PLC0415
    import shutil  # noqa: PLC0415

    from .scan.shell import PINNED_FOLDER  # noqa: PLC0415

    if not isinstance(taskbar, dict) or not isinstance(taskbar.get("values"), dict):
        return None
    pinned = env.appdata_roaming().joinpath(*PINNED_FOLDER, "TaskBar")
    try:
        shortcuts = sorted(path for path in pinned.glob("*.lnk") if path.is_file())
    except OSError:
        return None
    stash = folder / TASKBAR_STASH
    try:
        stash.mkdir(parents=True, exist_ok=True)
        for shortcut in shortcuts:
            shutil.copy2(shortcut, stash / shortcut.name)
        (stash / TASKBAND_FILE).write_text(json.dumps(taskbar), encoding="utf-8")
    except OSError:
        log.warning("could not keep the taskbar for after the install", exc_info=True)
        return None
    log.info("kept %d pinned shortcut(s) to set again after the install", len(shortcuts))
    return stash


def repin_taskbar(
    stash: Path, env=None, destination: Path | None = None, old_profile: str = "",
    runner=process.powershell,
) -> list[Result]:
    """Set the taskbar again from what :func:`keep_taskbar_for_later` kept.

    A shortcut that has gone is put back; one that is there is left alone,
    because an installer may just have written a newer one. Each is pointed at
    its program as it is here, and a pin whose program did not arrive is left
    out: it would be a blank square. Then the pin list is written again and
    Explorer restarted once, so it reads both together.
    """
    import json  # noqa: PLC0415
    import shutil  # noqa: PLC0415

    from . import shortcuts  # noqa: PLC0415
    from .scan.shell import PINNED_FOLDER, TASKBAND_KEY, TASKBAND_VALUES  # noqa: PLC0415

    if env is None:  # pragma: no cover -- the live path
        from .platform_win import Environment  # noqa: PLC0415

        env = Environment.live()
    destination = destination or env.profile_root
    try:
        record = json.loads((stash / TASKBAND_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(record, dict):
        return []
    pinned = env.appdata_roaming().joinpath(*PINNED_FOLDER, "TaskBar")
    returned: list[str] = []
    try:
        pinned.mkdir(parents=True, exist_ok=True)
        for shortcut in sorted(stash.glob("*.lnk")):
            target = pinned / shortcut.name
            if not target.exists():
                shutil.copy2(shortcut, target)
                returned.append(shortcut.stem)
    except OSError as exc:
        return [Result("layout", "your taskbar", Outcome.FAILED,
                       f"could not put the pinned shortcuts back: {exc}")]
    # Those just put back name the program where the old machine had it.
    done = shortcuts.repair(pinned, shortcuts.Programs(env), (old_profile, destination), runner)
    record, left_off = _without_pins(record, done.missing)
    record = _with_app_ids(record, stash, pinned)
    for name in left_off:
        # Kept in the stash, so that a later install brings the pin back.
        (pinned / f"{name}.lnk").unlink(missing_ok=True)
    result = _write_blobs(env, TASKBAND_KEY, record, "your taskbar", TASKBAND_VALUES)
    if returned and result.outcome is Outcome.APPLIED:
        result = Result(
            "layout", "your taskbar", Outcome.APPLIED,
            f"set again after the install; {len(returned)} shortcut(s) that had gone "
            f"were put back ({', '.join(returned[:5])}"
            + (", ..." if len(returned) > 5 else "") + ")",
        )
    log.info("taskbar set again after the install: %s", result.detail or result.outcome.value)
    results = [result]
    if left_off:
        results.append(Result(
            "layout", "left off the taskbar", Outcome.SKIPPED,
            f"{_some(left_off)}: not installed here. Pin it again once it is",
        ))
    return [*results, _restart_explorer(env)]


def _with_app_ids(record: dict[str, Any], stash: Path, pinned: Path) -> dict[str, Any]:
    """The taskbar record with the app IDs its shortcuts have here.

    Only where the program's own shortcut has replaced the old machine's.
    """
    from . import shortcuts, taskband  # noqa: PLC0415
    from .scan.shell import _encode, decode  # noqa: PLC0415

    ids = {}
    for path in stash.glob("*.lnk"):
        old, new = shortcuts.read(path), shortcuts.read(pinned / path.name)
        if old and new and new.app_id and new.app_id != old.app_id:
            ids[path.stem] = new.app_id
    values = record.get("values")
    favorites = decode(values.get("Favorites")) if isinstance(values, dict) else None
    if not ids or not isinstance(favorites, bytes):
        return record
    favorites = taskband.with_app_ids(favorites, ids)
    return {**record, "values": {**values, "Favorites": _encode(favorites)}}


def _without_pins(record: dict[str, Any], names: list[str]) -> tuple[dict[str, Any], list[str]]:
    """The taskbar record without the pins of those shortcuts, and which went."""
    from . import taskband  # noqa: PLC0415
    from .scan.shell import _encode, decode  # noqa: PLC0415

    values = record.get("values")
    if not names or not isinstance(values, dict):
        return record, []
    favorites = decode(values.get("Favorites"))
    resolve = decode(values.get("FavoritesResolve"))
    if not isinstance(favorites, bytes) or not isinstance(resolve, (bytes, type(None))):
        return record, []
    favorites, resolve, removed = taskband.without(favorites, resolve, names)
    values = {**values, "Favorites": _encode(favorites)}
    if resolve is not None:
        values["FavoritesResolve"] = _encode(resolve)
    return {**record, "values": values}, removed


def repair_shortcuts(
    env, destination: Path, old_profile: str = "", runner=process.powershell, pins: bool = True
) -> list[Result]:
    """Point shortcuts at the programs as they are on this machine.

    On the desktop, in the Startup folder, and behind the taskbar's pins. See
    :mod:`winmigrate.shortcuts`. Says something only about what it changed, and
    about pins that still start nothing: a desktop full of old shortcuts is the
    person's own, but a blank square on the taskbar looks like a fault.

    ``pins`` is off when :func:`repin_taskbar` is about to see to those.
    """
    from . import shortcuts  # noqa: PLC0415
    from .scan.shell import PINNED_FOLDER  # noqa: PLC0415
    from .scan.startup import startup_path  # noqa: PLC0415

    programs = shortcuts.Programs(env)
    moved = (old_profile, destination)
    results = []
    folders = [
        (env.known_folder("desktop"), "on the desktop"),
        (startup_path(env), "in the Startup folder"),
    ]
    if pins:
        folders.append(
            (env.appdata_roaming().joinpath(*PINNED_FOLDER, "TaskBar"), "on the taskbar"))
    for folder, where in folders:
        done = shortcuts.repair(folder, programs, moved, runner)
        if done.fixed:
            results.append(Result(
                "shortcuts", where, Outcome.APPLIED,
                f"{len(done.fixed)} pointed at the program's place on this computer "
                f"({_some(done.fixed)})",
            ))
        if done.missing and where == "on the taskbar":
            results.append(Result(
                "shortcuts", "blank on the taskbar", Outcome.SKIPPED,
                f"{_some(done.missing)}: not installed here; install it, or unpin it",
            ))
    return results


def _some(names: list[str]) -> str:
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def refresh_shell(env=None) -> Result:
    """Restart Explorer again, once the software is actually installed.

    The taskbar is put back during the restore, which is before the programs it
    points at exist: a pin is a shortcut, and a shortcut to a program that is
    not there yet resolves to a blank icon that Explorer then remembers. Doing
    this once more after the install is what turns that row of blank squares
    back into the icons somebody recognises -- which is the entire reason the
    taskbar was carried at all.
    """
    if env is None:  # pragma: no cover -- the live path
        from .platform_win import Environment  # noqa: PLC0415

        env = Environment.live()
    return _restart_explorer(env)


#: How long to wait for the desktop to come back before starting it again.
EXPLORER_WAIT_SECONDS = 1.0
EXPLORER_ATTEMPTS = 5


def _start_menu_restart(env, runner=process.run) -> None:
    """End the Start menu's own process, which Windows starts again by itself.

    It reads its layout when it starts and writes it back while it runs, so a
    file replaced underneath it is a file it undoes.
    """
    if touches_machine(env):
        runner(["taskkill", "/f", "/im", "StartMenuExperienceHost.exe"], timeout=30)


def _restart_explorer(env, runner=process.run, pause=None, starter=None) -> Result:
    """Restart Explorer so the taskbar shows what was just written.

    Without this none of it is visible until the next sign-in, and a migration
    that finishes with the old taskbar still on screen reads as one that did
    not work.

    **It does not return until a desktop is back.** Killing Explorer is routine
    -- Windows does it to itself -- but the version of this that fired and
    walked away had a failure mode this tool must not have: the taskbar, the
    Start menu and the desktop gone, at the end of a migration, on a machine
    whose owner has no idea what a shell is and every reason to think the
    program that just finished did it. So the kill is followed by waiting for
    it, starting it, and looking again, and a desktop that will not come back
    is reported as the failure it is rather than as a job done.
    """
    if not touches_machine(env):
        return Result("layout", "Explorer", Outcome.SKIPPED, "not this machine")
    if getattr(env, "other_account", False):
        # Explorer would be stopped for the person at the screen and started
        # again as the account this runs as -- a desktop and taskbar that are
        # the administrator's, on somebody else's screen.
        return Result(
            "layout", "Explorer", Outcome.SKIPPED,
            "WinMigrate is running as a different account, so it does not restart "
            "the desktop; sign out and back in to see the taskbar",
        )
    if pause is None:  # pragma: no cover -- the live path
        import time  # noqa: PLC0415

        pause = time.sleep

    # Which Explorer is the old one, so the new one can be told from it.
    # "Is explorer.exe running?" was the question before, asked straight after
    # taskkill -- which returns before the process it killed has gone. The
    # dying Explorer answered yes, nothing was started, and the desktop then
    # vanished for good: what happened after the install on a real migration.
    before = _explorer_pids(runner)
    # An elevated process that starts Explorer can end up with an elevated
    # Explorer, and then everything opened from the desktop runs as
    # administrator. So it is started as the desktop's owner -- whose token can
    # only be borrowed while there still is a desktop.
    owner = None
    if starter is None:
        from . import winlaunch  # noqa: PLC0415

        owner = winlaunch.ShellUser.borrow() if winlaunch.is_elevated() else None
        explorer = Path(env.environ.get("WINDIR") or r"C:\Windows") / "explorer.exe"

        def starter(command: list[str]) -> None:
            if owner is None or not owner.start(explorer, []):
                process.spawn(command)
    try:
        return _cycle_explorer(before, runner, pause, starter)
    finally:
        if owner is not None:
            owner.close()


def _cycle_explorer(before: set[int], runner, pause, starter) -> Result:
    """End Explorer, and do not return until there is a new one -- or say so."""
    runner(["taskkill", "/f", "/im", "explorer.exe"], timeout=30)
    for _wait in range(EXPLORER_EXIT_POLLS):
        if not (_explorer_pids(runner) & before):
            break
        pause(EXPLORER_EXIT_SECONDS)
    else:
        # It would not stop. The desktop is still there, just not refreshed.
        log.warning("Explorer did not stop when asked to; not restarting it")
        return Result("layout", "Explorer", Outcome.SKIPPED,
                      "it would not stop, so the taskbar shows after signing out and in")
    for attempt in range(EXPLORER_ATTEMPTS):
        if _explorer_pids(runner) - before:
            return Result("layout", "Explorer", Outcome.APPLIED,
                          "restarted, so the taskbar shows")
        # Windows brings it back by itself in most configurations. Starting it
        # covers the ones where it does not, and is harmless when it already
        # has: the second copy exits immediately.
        #
        # Started, not run. Explorer is the desktop -- it outlives this process
        # by design -- so waiting for it to exit is waiting for the user to log
        # out, and capturing its output is handing the shell a pipe nobody will
        # ever stop reading. See process.spawn.
        starter(["explorer.exe"])
        pause(EXPLORER_WAIT_SECONDS)
        if attempt == EXPLORER_ATTEMPTS - 1 and _explorer_pids(runner) - before:
            return Result("layout", "Explorer", Outcome.APPLIED,
                          "restarted, so the taskbar shows")
    log.warning("the desktop did not come back after restarting Explorer")
    return Result(
        "layout", "Explorer", Outcome.FAILED,
        "the desktop did not come back. Press Ctrl+Shift+Esc, then File > Run "
        "new task, and run: explorer.exe",
    )


#: How long to wait for the killed Explorer to be gone: polls, and the gap.
EXPLORER_EXIT_POLLS = 20
EXPLORER_EXIT_SECONDS = 0.25


def _explorer_pids(runner) -> set[int]:
    """The process ids of every Explorer running. Asked of Windows, as CSV.

    CSV because its first two fields are the image name and the id in every
    language; the rest of tasklist's output is translated, and the "nothing
    found" line is a sentence in whatever language Windows speaks.
    """
    import re  # noqa: PLC0415

    result = runner(
        ["tasklist", "/fi", "imagename eq explorer.exe", "/fo", "csv", "/nh"], timeout=30
    )
    return {
        int(pid)
        for pid in re.findall(r'"explorer\.exe","(\d+)"', result.stdout or "", re.IGNORECASE)
    }


# --- what starts when you log in -------------------------------------------
def apply_startup(record: dict[str, Any], env=None, only=None) -> list[Result]:
    """Re-add the login programs whose program is actually on this machine.

    Each entry is named in its own result rather than being written quietly and
    counted. A Run entry is a command Windows executes at every login, which
    makes it the one setting here worth seeing restored one at a time -- the
    user's own list, on screen, in a tool whose premise is showing its work.

    An entry whose program is missing is left out, not restored broken. That is
    both the safer answer and the more useful one: a dead Run entry is an error
    box at every login, for ever, naming a path the user has never seen.

    "Missing" is a question with two different answers depending on when it is
    asked, which is the trap here. A restore applies settings before any
    software has been installed, so at that moment *none* of these programs are
    on the machine and every entry is skipped. :func:`retry_startup` asks again
    once the install has finished, which is when the answer means something.

    ``only`` limits the pass to particular entry names, for that second look.
    """
    if env is None:  # pragma: no cover -- the live path
        from .platform_win import Environment  # noqa: PLC0415

        env = Environment.live()

    from .scan.startup import RUN_KEY, executable_of  # noqa: PLC0415

    entries = record.get("entries")
    if not isinstance(entries, dict):
        return []

    from .shortcuts import Programs  # noqa: PLC0415

    programs = Programs(env)
    results: list[Result] = []
    for name, command in sorted(entries.items()):
        if not isinstance(name, str) or not isinstance(command, str) or not command.strip():
            continue
        if only is not None and name not in only:
            continue
        program = executable_of(command)
        if program and not programs.exists(program):
            # Installed, but not where the old machine had it?
            here = programs.find(program)
            if here is not None:
                rest = command.strip().removeprefix('"').removeprefix(program).removeprefix('"')
                command, program = f'"{here.target}"{rest}', here.target
        if not program or not programs.exists(program):
            results.append(
                Result("startup", name, Outcome.SKIPPED,
                       f"{program or 'its program'} is not on this machine yet; "
                       "it is put back if the install brings it")
            )
            continue
        try:
            written = env.write_registry_value("HKCU", RUN_KEY, name, command)
        except Exception as exc:  # noqa: BLE001
            results.append(Result("startup", name, Outcome.FAILED, str(exc)))
            continue
        results.append(
            Result("startup", name, Outcome.APPLIED if written else Outcome.FAILED, program)
        )
    return results


def retry_startup(record: dict[str, Any], applied: list[Result], env=None) -> list[Result]:
    """Ask again about the login entries whose program was not here yet.

    A restore runs in one order and only one: files, then settings, then -- much
    later, once the user has pressed a button and agreed to it -- the software.
    So when the login entries are written, nothing they name is installed, and
    every one of them is skipped as a program this machine does not have. The
    entries were correct, the question was early.

    This is the second asking, after the install. It looks only at the ones
    that were skipped, and returns only the ones whose answer changed, so the
    report gains a line for each entry that came back rather than a second copy
    of every entry it already listed.
    """
    pending = {
        result.name for result in applied
        if result.kind == "startup" and result.outcome is Outcome.SKIPPED
    }
    if not pending:
        return []
    fresh = apply_startup(record, env, only=pending)
    changed = [result for result in fresh if result.outcome is not Outcome.SKIPPED]
    log.info(
        "startup entries re-checked after the install: %d of %d came back",
        len(changed), len(pending),
    )
    return changed


#: Seconds between 1601-01-01, where a Windows FILETIME counts from, and 1970.
FILETIME_EPOCH_OFFSET = 11_644_473_600


def approval_bytes(on: bool, now: float | None = None) -> bytes:
    """A StartupApproved value as Task Manager writes it.

    Twelve bytes: 02 and zeros for on; 03, three zeros and the FILETIME it was
    switched off for off. Windows only reads whether the first byte is odd, so
    the time is the moment of the restore rather than the original one.
    """
    if on:
        return b"\x02" + b"\x00" * 11
    seconds = time.time() if now is None else now
    stamp = int((seconds + FILETIME_EPOCH_OFFSET) * 10_000_000)
    return b"\x03\x00\x00\x00" + stamp.to_bytes(8, "little")


def apply_startup_choices(record: dict[str, Any], env=None) -> list[Result]:
    """Put back which startup programs are switched on and which are off.

    Written for every program, whether or not it is on this machine yet: a
    switch with no program beside it does nothing, and one that is waiting when
    the installer re-adds its Run entry is exactly what keeps a program the
    user switched off from starting anyway. A switch that already says the same
    thing is left alone, so it keeps its own date.

    The user's own switches are one line in the report, the machine-wide ones
    another (they need administrator rights), and each packaged app its own
    line, because those are not listed anywhere else in the report. A packaged
    app that is not installed yet is skipped and asked about again after the
    install, like the Run entries: its switch lives under its package's key,
    which only exists once the package does.
    """
    if env is None:  # pragma: no cover -- the live path
        from .platform_win import Environment  # noqa: PLC0415

        env = Environment.live()

    from .scan.startup import (  # noqa: PLC0415
        APPROVED_KEY,
        APPROVED_LISTS,
        PACKAGED_KEY,
        PACKAGED_STATES,
        is_switched_on,
        package_title,
    )

    if not isinstance(record, dict):
        return []
    results: list[Result] = []

    for hive, label in (("HKCU", "your startup programs"),
                        ("HKLM", "startup programs for everyone on this PC")):
        lists = record.get("user" if hive == "HKCU" else "machine")
        if not isinstance(lists, dict):
            continue
        on = off = failed = 0
        for list_name, switches in sorted(lists.items()):
            if list_name not in APPROVED_LISTS or not isinstance(switches, dict):
                continue
            key = f"{APPROVED_KEY}\\{list_name}"
            current = env.read_registry_key(hive, key) or {}
            for name, wanted in sorted(switches.items()):
                if not isinstance(name, str) or not name or not isinstance(wanted, bool):
                    continue
                present = current.get(name)
                if isinstance(present, (bytes, bytearray)) and present \
                        and is_switched_on(present) == wanted:
                    written = True
                else:
                    try:
                        written = env.write_registry_binary(hive, key, name, approval_bytes(wanted))
                    except Exception:  # noqa: BLE001
                        log.warning("could not write %s\\%s\\%s", hive, key, name, exc_info=True)
                        written = False
                if not written:
                    failed += 1
                elif wanted:
                    on += 1
                else:
                    off += 1
        if not (on or off or failed):
            continue
        summary = f"{on} on, {off} off"
        if not failed:
            results.append(Result("startup_switch", label, Outcome.APPLIED, summary))
        elif hive == "HKLM" and not (on or off):
            results.append(Result(
                "startup_switch", label, Outcome.SKIPPED,
                "needs administrator rights; switch them in Task Manager > Startup apps",
            ))
        else:
            results.append(Result(
                "startup_switch", label, Outcome.FAILED, f"{summary}, {failed} not written"
            ))

    packaged = record.get("packaged")
    if isinstance(packaged, dict):
        for family, tasks in sorted(packaged.items()):
            if not isinstance(family, str) or not family or "\\" in family \
                    or not isinstance(tasks, dict):
                continue
            title = package_title(family)
            wanted = {
                task: state for task, state in tasks.items()
                if isinstance(task, str) and task and "\\" not in task
                and isinstance(state, int) and not isinstance(state, bool)
                and state in PACKAGED_STATES
            }
            if not wanted:
                continue
            words = "on" if any(state == 2 for state in wanted.values()) else "off"
            if not env.registry_key_exists("HKCU", f"{PACKAGED_KEY}\\{family}"):
                results.append(Result(
                    "startup_app", title, Outcome.SKIPPED,
                    f"not installed yet; switched {words} if the install brings it",
                ))
                continue
            written = True
            for task, state in sorted(wanted.items()):
                try:
                    written &= env.write_registry_dword(
                        "HKCU", f"{PACKAGED_KEY}\\{family}\\{task}", "State", state
                    )
                except Exception:  # noqa: BLE001
                    log.warning("could not switch %s %s", family, task, exc_info=True)
                    written = False
            results.append(Result(
                "startup_app", title,
                Outcome.APPLIED if written else Outcome.FAILED,
                f"starts at login: {words}",
            ))
    return results


def retry_startup_choices(record: dict[str, Any], applied: list[Result], env=None) -> list[Result]:
    """The switches again, after the install.

    Packaged apps skipped as not installed may be here now, and an installer
    may have switched its own program back on. Returns only the lines whose
    answer changed, like :func:`retry_startup`.
    """
    before = {
        (result.kind, result.name): (result.outcome, result.detail) for result in applied
        if result.kind in ("startup_switch", "startup_app")
    }
    if not before:
        return []
    fresh = apply_startup_choices(record, env)
    return [
        result for result in fresh
        if before.get((result.kind, result.name)) != (result.outcome, result.detail)
    ]


def supersede(applied: list[Result], fresh: list[Result]) -> list[Result]:
    """Replace the earlier answer for anything asked a second time.

    Without this the report says both "not on this machine" and "restored" for
    the same program, which is worse than either on its own -- the reader has
    no way to tell which line is the later one.
    """
    superseded = {(result.kind, result.name) for result in fresh}
    kept = [
        result for result in applied
        if (result.kind, result.name) not in superseded
    ]
    return [*kept, *fresh]


# --- which browser profiles exist ------------------------------------------
#: What of a Chromium profile's entry is about how it looks rather than whose
#: it is -- the part safe to carry onto a profile the new machine already has.
PROFILE_LOOKS = frozenset({
    "name", "shortcut_name", "avatar_icon", "is_using_default_name",
    "is_using_default_avatar", "default_avatar_fill_color",
    "default_avatar_stroke_color", "profile_highlight_color",
})


def apply_browser_profiles(record: dict[str, Any], destination: Path) -> list[Result]:
    """Add the restored profiles to the browser's own list of them.

    Chromium keeps that list in ``Local State``, next to the profile folders
    rather than inside them. A folder restored without an entry there is
    complete on disk and invisible in the browser -- which is what "it only
    copied one of my two profiles" is.

    Merged, never overwritten, and this is the whole design. A file that is
    there and cannot be read is left alone for the same reason. The file on the
    new machine belongs to the browser already installed on it: it holds that
    browser's own profiles, its settings, and the wrapped key for its password
    store. Dropping the old machine's copy over it would take all of that away,
    and would hand Chromium a key this machine's DPAPI cannot unwrap. So the
    file is read, the profile entries are added to what is already there, and
    everything else is left exactly as found.
    """
    import json  # noqa: PLC0415

    relative = str(record.get("user_data") or "").strip()
    profiles = record.get("profiles")
    if not relative or not isinstance(profiles, dict) or not profiles:
        return []

    target = destination.joinpath(*relative.split("/")) / "Local State"
    # What the report calls it. "User Data" is the folder's name in every
    # Chromium browser, so on its own it names nothing -- and a report line
    # reading "Settings put back: browser User Data" is one nobody can act on.
    # A bundle written before the name travelled falls back to the folder above
    # it, which is at least "Brave-Browser".
    label = str(record.get("browser") or "").strip() or target.parent.parent.name
    # The report prints kind then name, so this reads on from "browser":
    # "browser profiles for Brave".
    label = f"profiles for {label}"
    try:
        state = json.loads(target.read_bytes().decode("utf-8"))
        if not isinstance(state, dict):
            raise ValueError("it is not what a browser writes")
    except FileNotFoundError:
        # No browser has run here yet. A new file holding only the profile list
        # is correct: Chromium fills in the rest.
        state = {}
    except (OSError, ValueError) as exc:
        # There, and not readable -- open in the browser, or damaged. It holds
        # the key to this browser's saved passwords and cookies, so writing a
        # fresh one over it would lose them for good.
        log.warning("could not read %s", target, exc_info=True)
        return [Result("browser", label, Outcome.FAILED,
                       f"the browser's own list could not be read, so it was left alone "
                       f"({type(exc).__name__}); close the browser and restore again")]

    section = state.setdefault("profile", {})
    if not isinstance(section, dict):
        section = state["profile"] = {}
    cache = section.setdefault("info_cache", {})
    if not isinstance(cache, dict):
        cache = section["info_cache"] = {}

    added: list[str] = []
    renamed: list[str] = []
    for folder, entry in sorted(profiles.items()):
        if not isinstance(folder, str) or not isinstance(entry, dict):
            continue
        if not (target.parent / folder).is_dir():
            # Nothing was restored there, so there is nothing to list. This is
            # what keeps a deselected profile out of the browser's switcher,
            # and what stops a record from a bundle naming folders that do not
            # exist on this machine.
            continue
        known = cache.get(folder)
        if isinstance(known, dict):
            # Almost always the new machine's own "Default", which it made on
            # first run and called "Person 1". The name the user knows it by is
            # the old one -- a migration that leaves it reading "Person 1" has
            # restored the profile and not the profile's identity.
            #
            # Only how it looks, though. The rest of an entry describes the
            # account the profile is signed in to -- user_name, gaia_id -- and
            # on the new machine that may already be a different account.
            # Carrying the old one's over would have the switcher name one
            # account while the profile itself is signed in to another.
            presentation = {k: v for k, v in entry.items() if k in PROFILE_LOOKS}
            merged = {**known, **presentation}
            if merged != known:
                cache[folder] = merged
                renamed.append(folder)
            continue
        cache[folder] = entry
        added.append(folder)

    # Newer Chromium keeps an explicit order beside the cache. A profile missing
    # from it is hidden in the switcher on those builds even with a perfectly
    # good info_cache entry.
    order = section.get("profiles_order")
    if isinstance(order, list):
        section["profiles_order"] = order + [f for f in added if f not in order]

    if not added and not renamed:
        return [Result("browser", label, Outcome.SKIPPED,
                       "the browser's list already matches what was restored")]
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        # Whole or not at all, for the same reason it is not overwritten.
        temporary = target.with_name("Local State.winmigrate-part")
        temporary.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.replace(temporary, target)
    except OSError as exc:
        return [Result("browser", label, Outcome.FAILED, str(exc))]
    parts = []
    if added:
        parts.append(f"{len(added)} added ({', '.join(added)})")
    if renamed:
        parts.append(f"{len(renamed)} renamed to match the old machine "
                     f"({', '.join(renamed)})")
    return [Result("browser", label, Outcome.APPLIED, "; ".join(parts))]


# --- how Windows looks and responds ----------------------------------------
#: Settings that only take effect once Windows is told, rather than at the next
#: sign-in. SystemParametersInfoW takes each as an action code; passing the
#: value it already holds is a no-op, so telling Windows about all of them is
#: cheaper than working out which ones changed.
_SPI_SETDOUBLECLICKTIME = 0x0020
_SPI_SETMOUSEBUTTONSWAP = 0x0021
_SPI_SETKEYBOARDDELAY = 0x0017
_SPI_SETKEYBOARDSPEED = 0x000B


def apply_personalization(record: dict[str, Any], env=None) -> list[Result]:
    """Put back the settings that make a machine feel like the old one.

    Written value by value rather than key by key, and only the values that
    were actually captured. A setting the old machine never had is not written
    as a zero here: absent and "off" are different answers, and a restore that
    turns them into each other is inventing settings nobody chose.

    Type is taken from the value itself. Windows stores these as a mix of
    numbers and strings -- ``AccentColor`` is a DWORD, ``sShortDate`` is text --
    and writing one as the other leaves Windows reading a value it will not act
    on, which looks exactly like the setting not having travelled.
    """
    if env is None:  # pragma: no cover -- the live path
        from .platform_win import Environment  # noqa: PLC0415

        env = Environment.live()

    from .scan.personalization import SETTINGS  # noqa: PLC0415

    by_slot = {setting.slot: setting for setting in SETTINGS}
    captured = record.get("settings")
    if not isinstance(captured, dict):
        return []

    results: list[Result] = []
    for slot, values in sorted(captured.items()):
        setting = by_slot.get(slot)
        if setting is None:
            # A bundle from a newer version knows about a setting this one does
            # not. Saying so beats writing registry values by a name we cannot
            # explain to the person whose machine it is.
            results.append(
                Result("setting", slot, Outcome.SKIPPED,
                       "this version does not know what that setting is")
            )
            continue
        if not isinstance(values, dict):
            continue
        result = _write_setting(env, setting, values)
        if slot == "accent_colour" and result.outcome is Outcome.APPLIED:
            result = _set_accent_colour(env, values.get("AccentColor"), result)
        results.append(result)

    if any(result.outcome is Outcome.APPLIED for result in results):
        _tell_windows_now(env, captured)
    return results


def apply_notifications(record: dict[str, Any], env=None) -> list[Result]:
    """Put back which programs may show notifications, and how.

    Every name and number is checked again here, as on the way out: the record
    comes from a bundle, and only numbers are written, under app ids that could
    be key names and global switches that are Windows' own.
    """
    from .scan.notifications import (  # noqa: PLC0415
        GLOBAL_PREFIX,
        PUSH_KEY,
        PUSH_VALUES,
        SETTINGS_KEY,
        is_number,
        safe_app_id,
    )

    if env is None:  # pragma: no cover -- the live path
        from .platform_win import Environment  # noqa: PLC0415

        env = Environment.live()
    if not isinstance(record, dict):
        return []
    writes: list[tuple[str, str, int]] = []
    for name, value in (record.get("global") or {}).items():
        if isinstance(name, str) and name.startswith(GLOBAL_PREFIX) and is_number(value):
            writes.append((SETTINGS_KEY, name, value))
    apps = record.get("apps") or {}
    for app_id, values in (apps.items() if isinstance(apps, dict) else []):
        if not safe_app_id(app_id) or not isinstance(values, dict):
            continue
        for name, value in values.items():
            if isinstance(name, str) and name and "\\" not in name and is_number(value):
                writes.append((f"{SETTINGS_KEY}\\{app_id}", name, value))
    for name, value in (record.get("push") or {}).items():
        if name in PUSH_VALUES and is_number(value):
            writes.append((PUSH_KEY, name, value))
    if not writes:
        return []
    written = 0
    for key, name, value in writes:
        try:
            written += int(bool(env.write_registry_dword("HKCU", key, name, value)))
        except Exception:  # noqa: BLE001 -- one value must not cost the rest
            log.debug("could not write %s\\%s", key, name, exc_info=True)
    if not written:
        return [Result("setting", "Notifications", Outcome.FAILED,
                       "none of the preferences could be written")]
    count = len({app for app in apps if safe_app_id(app)}) if isinstance(apps, dict) else 0
    detail = f"{written} value(s) for {count} app(s)" if count else f"{written} value(s)"
    if written < len(writes):
        detail += f"; {len(writes) - written} could not be written"
    return [Result("setting", "Notifications", Outcome.APPLIED, detail)]


def _write_setting(env, setting, values: dict[str, Any]) -> Result:
    r"""Write one setting's values, refusing anything the table did not ask for.

    The record comes out of a bundle, and a bundle is a file from another
    machine. Checking each name against the table again here means a record
    naming ``Control Panel\Desktop\Wallpaper``, or something from a key this
    one never listed, is dropped rather than written because the slot it
    arrived under was a real one.
    """
    written = 0
    refused: list[str] = []
    for name, value in sorted(values.items()):
        if not setting.wanted(name):
            refused.append(name)
            continue
        if not _safe_setting_value(setting, name, value):
            refused.append(name)
            continue
        try:
            if isinstance(value, bool) or isinstance(value, int):
                ok = env.write_registry_dword(setting.hive, setting.key, name, int(value))
            elif isinstance(value, str):
                ok = env.write_registry_value(setting.hive, setting.key, name, value)
            else:
                refused.append(name)
                continue
        except Exception as exc:  # noqa: BLE001
            return Result("setting", setting.title, Outcome.FAILED, str(exc))
        written += int(bool(ok))

    if not written:
        return Result("setting", setting.title, Outcome.SKIPPED,
                      "nothing in it could be written")
    detail = f"{written} value(s)"
    if refused:
        detail += f"; {len(refused)} not carried ({', '.join(sorted(refused)[:3])})"
    return Result("setting", setting.title, Outcome.APPLIED, detail)


#: The screen saver is the one personalisation value that names a program, so
#: it is the one that has to be checked rather than trusted.
_SCREENSAVER_VALUE = "SCRNSAVE.EXE"


def _safe_setting_value(setting, name: str, value: Any) -> bool:
    """Is this value safe to write as it stands?

    Almost all of them are numbers, colours and format strings, where the worst
    a wrong one does is look wrong. The exception is the screen saver, which
    names an executable that Windows will later run: a bundle that could put an
    arbitrary path there would have turned a backup into a way of starting a
    program on somebody else's machine. Only a ``.scr`` in a Windows directory
    is accepted, which is what a screen saver is.
    """
    if name != _SCREENSAVER_VALUE:
        return True
    if not isinstance(value, str) or not value.strip():
        return False
    plain = value.strip().strip('"')
    if not plain.lower().endswith(".scr"):
        return False
    # A bare name resolves against the system directory, which is where the
    # ones that ship with Windows live. A path has to be inside Windows itself.
    lowered = plain.replace("/", "\\").lower()
    if "\\" not in lowered:
        return True
    return lowered.startswith("c:\\windows\\") or lowered.startswith("%windir%\\")


#: uxtheme.dll has these without names. Undocumented, so what the second says is
#: checked with the first.
_GET_USER_COLOR_PREFERENCE = 120
_SET_USER_COLOR_PREFERENCE = 122


def _set_accent_colour(env, colour: Any, written: Result) -> Result:
    """Have Windows take on the accent colour, which writing it down does not do.

    The registry value colours window frames. Settings, Start and every app
    take their shades from a palette Windows works out when a colour is
    *chosen*, so with only the value restored they all stayed blue. This is the
    call the Settings app makes; the palette is Windows' own work.
    """
    if not touches_machine(env) or not isinstance(colour, int) or isinstance(colour, bool):
        return written
    if getattr(env, "other_account", False):
        return Result(written.kind, written.name, Outcome.SKIPPED,
                      "it can only be set for the account that is signed in; choose it in "
                      "Settings, Personalisation, Colours")
    try:
        done = _choose_accent_colour(colour & 0xFFFFFFFF)
    except Exception:  # noqa: BLE001 -- undocumented: it may be gone in the next Windows
        log.warning("could not set the accent colour", exc_info=True)
        done = False
    if done:
        return written
    return Result(written.kind, written.name, Outcome.FAILED,
                  "Windows did not take the colour; choose it in Settings, "
                  "Personalisation, Colours")


def _choose_accent_colour(colour: int) -> bool:  # pragma: no cover -- Windows only
    import ctypes  # noqa: PLC0415

    class Preference(ctypes.Structure):
        _fields_ = [("start", ctypes.c_uint32), ("accent", ctypes.c_uint32)]

    uxtheme = ctypes.WinDLL("uxtheme")
    get, choose = uxtheme[_GET_USER_COLOR_PREFERENCE], uxtheme[_SET_USER_COLOR_PREFERENCE]
    for function in (get, choose):
        function.argtypes = [ctypes.POINTER(Preference), ctypes.c_int]
        function.restype = ctypes.c_long
    answer = choose(ctypes.byref(Preference(colour, colour)), 1)
    now = Preference()
    if answer != 0 or get(ctypes.byref(now), 0) != 0:
        log.warning("the accent colour call answered 0x%08X", answer & 0xFFFFFFFF)
        return False
    log.info("accent colour chosen: 0x%08X", now.accent)
    # The top byte is opacity, which Windows may write its own way.
    return (now.accent ^ colour) & 0xFFFFFF == 0


def _tell_windows_now(env, captured: dict) -> None:
    """Ask Windows to act on the settings it does not re-read by itself.

    Best effort, and deliberately quiet: everything written above is in the
    registry and will be read at the next sign-in regardless. This is the
    difference between the mouse behaving correctly now and behaving correctly
    tomorrow.
    """
    if not touches_machine(env):
        return
    mouse = captured.get("mouse") or {}
    keyboard = captured.get("keyboard_speed") or {}
    actions = [
        (_SPI_SETDOUBLECLICKTIME, mouse.get("DoubleClickSpeed")),
        (_SPI_SETMOUSEBUTTONSWAP, mouse.get("SwapMouseButtons")),
        (_SPI_SETKEYBOARDDELAY, keyboard.get("KeyboardDelay")),
        (_SPI_SETKEYBOARDSPEED, keyboard.get("KeyboardSpeed")),
    ]
    try:
        import ctypes  # noqa: PLC0415

        for action, raw in actions:
            if raw is None:
                continue
            try:
                number = int(str(raw))
            except (TypeError, ValueError):
                continue
            ctypes.windll.user32.SystemParametersInfoW(action, number, None, 0)
    except Exception as exc:  # noqa: BLE001 -- a setting is never worth an exception
        log.debug("could not tell Windows about the new settings: %s", exc)


# --- the desktop background ------------------------------------------------
#: Windows keeps these in three places; see :mod:`winmigrate.scan.wallpaper`.
DESKTOP_KEY = r"Control Panel\Desktop"
COLORS_KEY = r"Control Panel\Colors"
WALLPAPERS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Wallpapers"

#: ``BackgroundType``, the value that decides what kind of background is on.
BACKGROUND_TYPE_NUMBERS = {"picture": 0, "solid_colour": 1, "slideshow": 2, "spotlight": 3}

#: SystemParametersInfoW, which is what actually makes the desktop change.
_SPI_SETDESKWALLPAPER = 0x0014
_SPIF_UPDATEINIFILE = 0x01
_SPIF_SENDCHANGE = 0x02


def apply_wallpaper(record: dict[str, Any], image: Path | None, env=None) -> list[Result]:
    """Put the desktop background back: the picture, or the thing instead of one.

    Two cases, and the difference between them is the whole point. A background
    someone *chose* is a file, and it is restored as that file and pointed at.
    Windows Spotlight is not a picture at all -- it is a setting that fetches a
    new photograph every day -- so it is restored as the setting. Copying the
    photograph Spotlight happened to be showing would replace a background that
    changes daily with one frozen image, which is the same mistake as restoring
    a shortcut by copying whatever it pointed at.

    The type is written first and the picture second: Windows reads them in
    that order, and a machine told "picture" with nothing to show is a black
    desktop.
    """
    if env is None:  # pragma: no cover -- the live path
        from .platform_win import Environment  # noqa: PLC0415

        env = Environment.live()

    kind = str(record.get("type") or "")
    if kind not in BACKGROUND_TYPE_NUMBERS:
        return [Result("background", kind or "unknown", Outcome.SKIPPED,
                       "the backup does not say what kind of background this was")]

    results: list[Result] = []
    _write_background_type(env, kind, results)

    if kind == "spotlight":
        results.append(
            Result("background", "Windows Spotlight", Outcome.APPLIED,
                   "a new picture every day, as before; it appears at the next sign-in "
                   "if not straight away")
        )
        return results
    if kind == "solid_colour":
        results.extend(_apply_background_colour(env, record))
        return results
    if kind == "slideshow":
        results.append(
            Result("background", "slideshow", Outcome.SKIPPED,
                   "a slideshow points at a folder of pictures; set it again in "
                   "Settings > Personalisation once they are back")
        )
        return results

    if image is None or not image.is_file():
        results.append(
            Result("background", str(record.get("file_name") or "picture"), Outcome.SKIPPED,
                   "the picture is not in this backup, so the background was left alone")
        )
        return results

    for name, value in (
        ("WallpaperStyle", str(record.get("style") or "")),
        ("TileWallpaper", str(record.get("tile") or "")),
    ):
        if value:
            env.write_registry_value("HKCU", DESKTOP_KEY, name, value)
    results.append(_set_desktop_picture(env, image))
    return results


def _write_background_type(env, kind: str, results: list[Result]) -> None:
    """Say which kind of background this is, which is a number, not a string."""
    try:
        env.write_registry_dword(
            "HKCU", WALLPAPERS_KEY, "BackgroundType", BACKGROUND_TYPE_NUMBERS[kind]
        )
    except Exception as exc:  # noqa: BLE001
        results.append(Result("background", "type", Outcome.FAILED, str(exc)))


def _apply_background_colour(env, record: dict[str, Any]) -> list[Result]:
    """Three numbers, space separated, the way Windows stores a desktop colour."""
    colour = str(record.get("colour") or "").strip()
    parts = colour.split()
    if len(parts) != 3 or not all(part.isdigit() and int(part) < 256 for part in parts):
        return [Result("background", "colour", Outcome.SKIPPED,
                       "the recorded colour is not three numbers")]
    written = env.write_registry_value("HKCU", COLORS_KEY, "Background", " ".join(parts))
    # The registry is where the colour lives; SetSysColors is what makes the
    # desktop change now rather than at the next sign-in, and is allowed to
    # fail without costing the setting.
    _set_system_background_colour(env, parts)
    return [
        Result("background", f"colour {colour}",
               Outcome.APPLIED if written else Outcome.FAILED)
    ]


def _set_desktop_picture(env, image: Path) -> Result:
    """Hand the picture to Windows itself.

    Writing ``Wallpaper`` into the registry sets what the desktop will be at the
    next sign-in. SystemParametersInfoW sets what it is *now*, and writes the
    registry on the way past, which is why it is the one that runs -- a
    background that appears after a reboot reads as a background that did not
    come back.
    """
    if not touches_machine(env):
        env.write_registry_value("HKCU", DESKTOP_KEY, "Wallpaper", str(image))
        return Result("background", image.name, Outcome.APPLIED, "recorded")
    if getattr(env, "other_account", False):
        # SystemParametersInfoW saves into the registry of the account this
        # runs as, which is not the one whose background this is. So the
        # owner's registry is written directly, and the call only asks the
        # screen to change now, saving nothing.
        written = env.write_registry_value("HKCU", DESKTOP_KEY, "Wallpaper", str(image))
        try:
            import ctypes  # noqa: PLC0415

            ctypes.windll.user32.SystemParametersInfoW(
                _SPI_SETDESKWALLPAPER, 0, str(image), _SPIF_SENDCHANGE
            )
        except Exception as exc:  # noqa: BLE001
            log.debug("could not change the background now: %s", exc)
        if not written:
            return Result("background", image.name, Outcome.FAILED,
                          "the profile's own settings could not be written")
        return Result("background", image.name, Outcome.APPLIED,
                      "set for the profile's owner; if it has not changed yet, it "
                      "shows the next time they sign in")
    try:
        import ctypes  # noqa: PLC0415

        ok = ctypes.windll.user32.SystemParametersInfoW(
            _SPI_SETDESKWALLPAPER, 0, str(image),
            _SPIF_UPDATEINIFILE | _SPIF_SENDCHANGE,
        )
    except Exception as exc:  # noqa: BLE001 -- a background is never worth an exception
        return Result("background", image.name, Outcome.FAILED, str(exc))
    if not ok:
        # It still belongs in the registry: the next sign-in reads it from
        # there, so a refusal now is a delay rather than a loss.
        env.write_registry_value("HKCU", DESKTOP_KEY, "Wallpaper", str(image))
        return Result("background", image.name, Outcome.APPLIED,
                      "Windows would not change it now; it appears at the next sign-in")
    return Result("background", image.name, Outcome.APPLIED)


def _set_system_background_colour(env, parts: list[str]) -> None:
    """Repaint the desktop colour now. Best effort, and never on a fixture."""
    if not touches_machine(env):
        return
    try:
        import ctypes  # noqa: PLC0415

        red, green, blue = (int(part) for part in parts)
        index = ctypes.c_int(1)  # COLOR_BACKGROUND
        colour = ctypes.c_ulong(red | (green << 8) | (blue << 16))
        ctypes.windll.user32.SetSysColors(1, ctypes.byref(index), ctypes.byref(colour))
    except Exception as exc:  # noqa: BLE001
        log.debug("could not repaint the desktop colour: %s", exc)


def touches_machine(env) -> bool:
    """May this call change the machine it is running on?

    Asked of the environment, never of the platform. ``Environment.fixture()``
    is a made-up machine -- its registry is a dict, its writes are recorded,
    and its ``is_windows`` is False however real the Windows underneath is. A
    function handed one must not reach past it.

    Gating on ``sys.platform`` instead is how a test run on a Windows build
    machine changed that machine's wallpaper: the registry writes went to the
    fixture, as intended, and the SystemParametersInfoW call beside them went
    to the actual desktop. The test failed because the fixture was missing a
    value the real machine had just been given.

    Two conditions, not one. A fixture's ``is_windows`` is False, which would
    be enough -- except that tests exercising Windows-only paths set it True on
    purpose, and one of those reaching this would be the same accident again
    wearing a different hat. A fixture also answers reads from a dict, so a
    real machine is the one whose registry is the actual registry.
    """
    return bool(getattr(env, "is_windows", False)) and getattr(env, "registry", 1) is None


def _merge_variable(env, name: str, incoming: str) -> list[Result]:
    """Add the old machine's PATH entries that make sense here, and say which did not.

    Directory names travel into the report and the log the way every other path
    in a restore does. Values of *other* variables never do: that is the line,
    and it is why this is a named set of one rather than a general merge.
    """
    spelling, existing = _current_variable(env, name)
    present = {entry.lower() for entry in _split_path(existing)}
    # The process PATH carries the machine half as well, so an entry already
    # provided system-wide is not worth adding to the user's own.
    present |= {entry.lower() for entry in _split_path(env.environ.get("PATH", ""))}
    # Asked of the registry too: this process's own copy was taken when it
    # started, and an installer may have added to it since.
    machine = env.read_registry_value("HKLM", MACHINE_ENVIRONMENT_KEY, "Path")
    present |= {entry.lower() for entry in _split_path(machine if isinstance(machine, str) else "")}

    added: list[str] = []
    dropped: list[str] = []
    for entry in _split_path(incoming):
        expanded = pathutil.expand(entry, env.environ)
        if entry.lower() in present or expanded.lower() in present:
            continue
        if not Path(pathutil.to_posix(expanded)).is_dir():
            dropped.append(entry)
            continue
        added.append(entry)
        present.add(entry.lower())

    results = [
        Result("env", f"{name} entry", Outcome.SKIPPED, f"{entry} is not on this machine")
        for entry in dropped
    ]
    if not added:
        results.append(
            Result("env", name, Outcome.SKIPPED,
                   "nothing from the old one was missing here" if not dropped
                   else f"none of the {len(dropped)} old entr(ies) exist here")
        )
        return results

    merged = ";".join([*_split_path(existing), *added])
    try:
        # Written under the spelling this machine already uses. Windows compares
        # value names without case, so "PATH" would land on "Path" there and
        # nowhere near it in a fixture -- and a test that cannot see the write
        # is a test that cannot see a mistake.
        written = env.write_registry_value("HKCU", "Environment", spelling, merged)
    except Exception as exc:  # noqa: BLE001
        results.append(Result("env", name, Outcome.FAILED, str(exc)))
        return results
    results.append(
        Result(
            "env", name,
            Outcome.APPLIED if written else Outcome.FAILED,
            f"kept this machine's, added {len(added)}: {', '.join(added)}",
        )
    )
    return results


def _current_variable(env, name: str) -> tuple[str, str]:
    """This machine's own spelling and value for ``name``, or the incoming one."""
    values = env.read_registry_key("HKCU", "Environment") or {}
    for key, value in values.items():
        if isinstance(key, str) and key.lower() == name.lower() and isinstance(value, str):
            return key, value
    return name, ""


def _split_path(value: str) -> list[str]:
    """PATH entries, in order, without the empties a trailing ';' leaves."""
    return [entry.strip() for entry in (value or "").split(";") if entry.strip()]


def _broadcast_environment_change() -> None:
    """Tell running programs the environment changed.

    Without this the variables are in the registry and nothing notices until the
    next sign-in, which reads as the restore not having worked.
    """
    import sys  # noqa: PLC0415

    if sys.platform != "win32":
        return
    try:
        import ctypes  # noqa: PLC0415

        HWND_BROADCAST = 0xFFFF
        WM_SETTINGCHANGE = 0x001A
        SMTO_ABORTIFHUNG = 0x0002
        result = ctypes.c_ulong()
        ctypes.windll.user32.SendMessageTimeoutW(
            HWND_BROADCAST, WM_SETTINGCHANGE, 0, "Environment",
            SMTO_ABORTIFHUNG, 5000, ctypes.byref(result),
        )
    except Exception as exc:  # noqa: BLE001 -- cosmetic; the values are written either way
        log.debug("could not broadcast the environment change: %s", exc)


def _first_line(text: str | None) -> str:
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return ""


# --- Windhawk: its own import, once it is installed --------------------------
WINDHAWK_IMPORT_TIMEOUT = 15 * 60
WINDHAWK_DONE = "windhawk-imported"
#: What Windhawk held here before the import, beside the backup.
WINDHAWK_BEFORE = "windhawk-before-restore.json"


def windhawk_archive(directory: Path) -> Path | None:
    """The Windhawk backup a restore put beside the install files, if any."""
    from .scan import windhawk as windhawk_mod  # noqa: PLC0415

    for name in (windhawk_mod.ARCHIVE_NAME, windhawk_mod.LEGACY_ARCHIVE_NAME):
        archive = Path(directory) / name
        if archive.is_file():
            return archive
    return None


def apply_windhawk(archive: Path, env=None, runner=process.run) -> Result:
    """Put the Windhawk backup back into the Windhawk installed here.

    A ``windhawk-cli`` export goes to Windhawk's own ``data import``, which
    reinstalls each mod and applies its settings; a Windhawk 1.x backup (a zip
    of its registry values and mod folders) is put back file by file and
    value by value, with Windhawk stopped meanwhile. Nothing until Windhawk is on
    this machine: the restore asks first, and the install step asks again once
    the programs have arrived. A marker beside the backup stops it being
    imported twice.
    """
    from .platform_win import Environment  # noqa: PLC0415
    from .scan import windhawk as windhawk_mod  # noqa: PLC0415

    env = env or Environment.live()
    done = archive.with_name(WINDHAWK_DONE)
    if done.exists():
        return Result("app", "Windhawk mods", Outcome.APPLIED, "already put back")
    install = windhawk_mod.find_install(env)
    if install is None:
        return Result(
            "app", "Windhawk mods", Outcome.SKIPPED,
            "Windhawk is not installed yet; they are put back once it is",
        )
    if archive.suffix.lower() == ".zip":
        result = _apply_windhawk_files(archive, install, env, runner)
    else:
        result = _apply_windhawk_export(archive, install, env, runner)
    if result.outcome is Outcome.APPLIED:
        try:
            done.write_text("imported\n", encoding="utf-8")
        except OSError:
            pass
    return result


def _apply_windhawk_export(archive: Path, install, env, runner) -> Result:
    """A ``windhawk-cli data export``: Windhawk's own import does the work."""
    from .scan import windhawk as windhawk_mod  # noqa: PLC0415

    if not install.has_cli:
        return Result(
            "app", "Windhawk mods", Outcome.SKIPPED,
            "they were saved by Windhawk 2, and the one installed here is older and cannot "
            "read them; install Windhawk 2 from github.com/ramensoftware/windhawk/releases, "
            "then press Install again",
        )
    if not env.is_windows and runner is process.run:
        return Result("app", "Windhawk mods", Outcome.SKIPPED, "not on Windows")
    # The import replaces the settings of mods that are already here, so those
    # are saved first. A copy from an earlier try is kept: it is the original.
    before = archive.with_name(WINDHAWK_BEFORE)
    saved = before.is_file()
    if not saved and windhawk_mod.has_mods(env, install):
        kept = runner(
            windhawk_mod.export_command(install, before), timeout=windhawk_mod.EXPORT_TIMEOUT
        )
        if not kept.ok or not before.is_file():
            before.unlink(missing_ok=True)
            return Result(
                "app", "Windhawk mods", Outcome.FAILED,
                "Windhawk already has mods here and they could not be saved first, so "
                f"nothing was changed: {kept.summary()}",
            )
        saved = True
    completed = runner(
        windhawk_mod.import_command(install, archive), timeout=WINDHAWK_IMPORT_TIMEOUT
    )
    if not completed.ok:
        return Result("app", "Windhawk mods", Outcome.FAILED, completed.summary())
    detail = "reinstalled with their settings"
    if saved:
        detail += f"; the mods that were here before are saved in {before}"
    return Result("app", "Windhawk mods", Outcome.APPLIED, detail)


def _apply_windhawk_files(archive: Path, install, env, runner) -> Result:
    """Windhawk 1.x: stop it, put its mod folders and registry values back, start it.

    Stopped first so nothing has a mod open while it is replaced, and started
    again so the engine loads what is now there. Only the folders and keys the
    backup is allowed to carry are written, whatever the zip claims.
    """
    import json  # noqa: PLC0415
    import zipfile  # noqa: PLC0415

    from .scan import windhawk as windhawk_mod  # noqa: PLC0415

    if install.portable or install.app_data is None:
        return Result(
            "app", "Windhawk mods", Outcome.SKIPPED,
            "the Windhawk here is portable; copy the mods across in Windhawk itself",
        )
    live = env.is_windows or runner is not process.run
    stopped = False
    try:
        with zipfile.ZipFile(archive) as bundle:
            tree = json.loads(bundle.read(windhawk_mod.REGISTRY_MEMBER)).get("keys", {})
            members = windhawk_mod.legacy_members(bundle)
            if not isinstance(tree, dict):
                raise ValueError("the registry part is not a list of keys")
            if live:
                runner([str(install.exe), "-exit", "-wait", "-timeout", "30000"], timeout=60)
                stopped = True
            written = 0
            for info, relative in members:
                target = install.app_data.joinpath(*relative.parts)
                if not pathutil.is_within(target, install.app_data):
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(bundle.read(info))
                written += 1
    except (OSError, KeyError, ValueError, zipfile.BadZipFile) as exc:
        if stopped:
            # Never leave it stopped: whatever it had before still works.
            runner([str(install.exe), "-restart", "-tray-only", "-timeout", "30000"], timeout=90)
        return Result("app", "Windhawk mods", Outcome.FAILED, f"could not put them back: {exc}")
    hive, root = install.registry
    values = 0
    for relative, entries in sorted(tree.items()):
        if not isinstance(entries, dict) or not windhawk_mod.legacy_key_allowed(str(relative)):
            continue
        for name, typed in entries.items():
            if not isinstance(typed, list) or len(typed) != 2:
                continue
            kind, value = typed
            key = f"{root}\\{relative}"
            if kind == "dword" and isinstance(value, int) and not isinstance(value, bool):
                values += bool(env.write_registry_dword(hive, key, str(name), value))
            elif kind == "sz" and isinstance(value, str):
                values += bool(env.write_registry_value(hive, key, str(name), value))
    if live:
        runner([str(install.exe), "-restart", "-tray-only", "-timeout", "30000"], timeout=90)
    mods = len(windhawk_mod.mod_names(tree))
    log.info("windhawk 1.x: %d file(s), %d value(s), %d mod(s)", written, values, mods)
    if not values:
        return Result("app", "Windhawk mods", Outcome.FAILED, "none of the settings could be written")
    return Result(
        "app", "Windhawk mods", Outcome.APPLIED,
        f"{mods} mod(s) put back with their settings; Windhawk was restarted",
    )


# --- program settings kept in the registry -----------------------------------
def apply_app_registry(path: Path, env=None, moved: "tuple[Any, Any] | None" = None) -> Result:
    """Write one vendor's registry settings back, value by value.

    The file comes out of a bundle, so it is checked as it is read: only under
    ``HKCU\\Software\\<vendor>``, only a vendor the scan could have carried,
    only key and value names that are not secrets, and only the six value
    types. Values already on this machine are overwritten -- the point is the
    old machine's settings -- and nothing is ever deleted.

    ``moved`` is the old machine's profile folder and this one's: a program's
    "last folder used" is of no use naming a user this machine does not have.
    """
    from .scan import appregistry as reg  # noqa: PLC0415

    if env is None:  # pragma: no cover -- the live path
        from .platform_win import Environment  # noqa: PLC0415

        env = Environment.live()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return Result("app", path.stem, Outcome.FAILED, f"could not read it: {exc}")
    vendor = str(payload.get("vendor") or "") if isinstance(payload, dict) else ""
    keys = payload.get("keys") if isinstance(payload, dict) else None
    name = f"{vendor or path.stem} settings (registry)"
    if payload.get("format") != reg.FORMAT or not isinstance(keys, dict):
        return Result("app", name, Outcome.SKIPPED, "not a file this version can read")
    if not reg.vendor_allowed(vendor):
        return Result("app", name, Outcome.SKIPPED, "not a key WinMigrate writes")
    root = f"{reg.SOFTWARE}\\{vendor}"
    written = failed = 0
    for relative, entries in sorted(keys.items()):
        if not isinstance(relative, str) or not reg.key_allowed(relative):
            continue
        if not isinstance(entries, dict):
            continue
        key = f"{root}\\{relative}" if relative else root
        for value_name, typed in entries.items():
            if not isinstance(value_name, str) or reg.SECRET_NAME.search(value_name):
                continue
            if not isinstance(typed, list) or len(typed) != 2:
                continue
            value = reg.decode(str(typed[0]), typed[1])
            if value is None:
                continue
            if moved is not None and moved[0] and isinstance(value, (str, list)):
                value = pathutil.translate(value, moved[0], moved[1])
            try:
                ok = env.write_registry_typed("HKCU", key, value_name, str(typed[0]), value)
            except Exception:  # noqa: BLE001 -- one value must not cost the rest
                log.debug("could not write %s\\%s", key, value_name, exc_info=True)
                ok = False
            if ok:
                written += 1
            else:
                failed += 1
    if not written:
        if failed:
            return Result("app", name, Outcome.FAILED, "none of the values could be written")
        return Result("app", name, Outcome.SKIPPED, "nothing in it to write")
    detail = f"{written} value(s) written"
    if failed:
        detail += f"; {failed} could not be"
    return Result("app", name, Outcome.APPLIED, detail)
