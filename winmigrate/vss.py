"""Volume Shadow Copy support, so locked and in-use files can still be captured.

Without a shadow copy, capturing a live profile means every file a running
program holds open -- browser databases, Outlook stores, anything mid-write --
either fails to open or is copied in a torn state. VSS gives a frozen,
point-in-time view of the volume that reads cleanly while the machine keeps
running.

Creating a snapshot requires administrator rights. When that is not available
(or VSS fails, as it does on some editions), capture falls back to reading files
directly and reports every file it could not open, rather than pretending the
capture was complete.

Removing a snapshot can cost an older one. Seen once on a real PC, seconds after
one of ours was made and while it was being removed: volsnap event 95, "the
oldest shadow copy was deleted to allow shadow copies created afterward and
marked for delete to be deleted". It never happened in 16 tries on a build
machine, half of them with non-persistent snapshots, so nothing shows that kind
would avoid it, and users of other backup programs report the same event. The
window and the README say so instead.

The path translation is pure and unit-tested. The snapshot lifecycle shells out
to PowerShell's WMI interface and can only be exercised on real Windows.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

from .util import paths as pathutil
from .util import process

log = logging.getLogger(__name__)

GLOBALROOT_PREFIX = "\\\\?\\GLOBALROOT"

#: Creating and deleting a snapshot is not instant; do not hang a capture on it.
SNAPSHOT_TIMEOUT_SECONDS = 180


class ShadowCopyError(Exception):
    """A shadow copy could not be created. Callers fall back to direct reads."""


def is_windows() -> bool:
    return sys.platform == "win32"


def is_elevated() -> bool:
    """True when the process can create a shadow copy."""
    if not is_windows():
        return False
    try:
        import ctypes  # noqa: PLC0415

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001 -- any failure here means "assume not"
        return False


def volume_of(path: str | Path) -> str:
    """The volume root a path lives on, e.g. ``C:\\``."""
    # PureWindowsPath, not Path: this is Windows semantics by definition, and on
    # a POSIX host Path would report no drive at all.
    text = pathutil.strip_extended(str(path))
    drive = PureWindowsPath(text).drive
    if not drive:
        raise ShadowCopyError(f"cannot determine the volume for {path}")
    return drive + "\\"


def normalize_device(device: str) -> str:
    r"""Return a device path as a bare ``\Device\...``, prefix removed if present.

    WMI is not consistent about this and neither is the documentation. Win32_
    ShadowCopy's ``DeviceObject`` comes back already prefixed --
    ``\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3``, the same string
    ``vssadmin list shadows`` prints -- while plenty of examples show the bare
    ``\Device\...`` form. Prepending the prefix unconditionally produced
    ``\\?\GLOBALROOT\\?\GLOBALROOT\Device\...``, which every open then
    failed on with "the system cannot find the path specified".

    So the prefix is stripped here and added in exactly one place, and either
    input yields the same output.
    """
    text = device.strip().strip('"')
    lowered = text.lower()
    prefix = GLOBALROOT_PREFIX.lower()
    if lowered.startswith(prefix):
        text = text[len(GLOBALROOT_PREFIX) :]
    return "\\" + text.strip("\\")


def map_into_snapshot(path: str | Path, volume: str, device: str) -> str:
    r"""Rewrite a real path to its equivalent inside a shadow copy.

    ``C:\\Users\\alice\\f.txt`` under device
    ``\\Device\\HarddiskVolumeShadowCopy3`` becomes
    ``\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3\\Users\\alice\\f.txt``.

    ``device`` may arrive with or without the ``\\?\GLOBALROOT`` prefix; see
    :func:`normalize_device`.
    """
    text = pathutil.strip_extended(str(path))
    volume_text = volume.rstrip("\\/") + "\\"
    if not pathutil.is_within(text, volume_text):
        raise ShadowCopyError(f"{path} is not on volume {volume}")
    relative = text[len(volume_text) :].lstrip("\\/")
    return f"{GLOBALROOT_PREFIX}{normalize_device(device)}\\{relative}"


@dataclass(slots=True)
class ShadowCopy:
    """A live shadow copy of one volume. Use as a context manager."""

    volume: str
    shadow_id: str
    device: str

    def map(self, path: str | Path) -> str:
        return map_into_snapshot(path, self.volume, self.device)

    def __enter__(self) -> "ShadowCopy":
        return self

    def __exit__(self, *exc_info) -> None:
        self.remove()

    def remove(self) -> None:
        """Delete the snapshot. Failure is logged, never raised.

        A leaked snapshot consumes disk until Windows recycles it, which is
        worth a warning but must not fail an otherwise successful capture.
        """
        try:
            _run_powershell(
                f'(Get-WmiObject Win32_ShadowCopy | Where-Object {{ $_.ID -eq "{self.shadow_id}" }}).Delete()'
            )
            log.info("shadow copy removed: %s", self.shadow_id)
        except Exception as exc:  # noqa: BLE001
            log.warning("could not remove shadow copy %s: %s", self.shadow_id, exc)


@dataclass(slots=True)
class ShadowSet:
    """Shadow copies of every drive the plan reads from, used as one.

    A snapshot covers one drive. Documents moved to ``D:`` is an ordinary
    setup, and so is a wallpaper kept there, so each drive gets its own. A path
    on a drive without one is handed back as it is and read directly.
    """

    copies: dict[str, ShadowCopy] = field(default_factory=dict)

    def add(self, volume: str, copy: ShadowCopy) -> None:
        self.copies[volume.upper()] = copy

    def map(self, path: str | Path) -> str:
        try:
            copy = self.copies.get(volume_of(path).upper())
        except ShadowCopyError:
            copy = None
        return copy.map(path) if copy is not None else str(path)

    def remove(self) -> None:
        for copy in self.copies.values():
            copy.remove()
        self.copies.clear()


def local_volumes(paths) -> list[str]:
    """The drives ``paths`` are on, each once, in the order first seen.

    Only fixed drives with a letter: a network folder has no shadow copy this
    computer could make, and nor has a memory stick.
    """
    found: list[str] = []
    for path in paths:
        try:
            volume = volume_of(path).upper()
        except ShadowCopyError:
            continue
        if volume[1:2] == ":" and volume not in found and _is_fixed_drive(volume):
            found.append(volume)
    return found


def _is_fixed_drive(volume: str) -> bool:
    """False for a mapped network drive or a stick. True when it cannot be told."""
    try:
        import ctypes  # noqa: PLC0415

        return ctypes.windll.kernel32.GetDriveTypeW(volume) in (0, 1, 3)
    except Exception:  # noqa: BLE001 -- not Windows, or no answer
        return True


def create(volume: str, cancel: threading.Event | None = None) -> ShadowCopy:
    """Create a shadow copy of ``volume``. Raises :class:`ShadowCopyError`."""
    if not is_windows():
        raise ShadowCopyError("shadow copies are a Windows feature")
    if not is_elevated():
        raise ShadowCopyError(
            "creating a shadow copy needs administrator rights; "
            "run the capture from an elevated prompt to include locked files"
        )
    output = _create_snapshot(volume, cancel)
    shadow_id = _parse_shadow_id(output)
    if shadow_id is None:
        raise ShadowCopyError(f"shadow copy creation did not return an id: {output.strip()!r}")
    try:
        device = _device_for(shadow_id)
    except ShadowCopyError:
        ShadowCopy(volume=volume, shadow_id=shadow_id, device="").remove()
        raise
    log.info("shadow copy created for %s: %s", volume, device)
    return ShadowCopy(volume=volume, shadow_id=shadow_id, device=device)


def _create_snapshot(volume: str, cancel: threading.Event | None) -> str:
    """Run the creation, and stop waiting when told to or when it takes too long.

    Windows cannot be interrupted half way through making a snapshot, and
    killing the PowerShell that asked for it leaves one behind with nobody who
    knows its name. So it is left to finish by itself, and a marker file tells
    it that nobody wants the result any more: it then deletes what it made.
    """
    handle, marker = tempfile.mkstemp(prefix="winmigrate-vss-")
    os.close(handle)
    os.unlink(marker)
    quoted = marker.replace("'", "''")
    script = (
        f'$r = (Get-WmiObject -List Win32_ShadowCopy).Create("{volume}", "ClientAccessible"); '
        f"if (Test-Path -LiteralPath '{quoted}') {{ "
        '$id = $r.ShadowID; '
        '(Get-WmiObject Win32_ShadowCopy | Where-Object { $_.ID -eq $id }).Delete(); '
        f"Remove-Item -LiteralPath '{quoted}' }} "
        "else { $r.ReturnValue; $r.ShadowID }"
    )
    try:
        child = subprocess.Popen(  # noqa: S603 -- fixed executable, no shell
            _powershell_command(script),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=process.no_window_flags(),
        )
    except OSError as exc:
        raise ShadowCopyError(f"powershell could not be started: {exc}") from exc

    deadline = time.monotonic() + SNAPSHOT_TIMEOUT_SECONDS
    while True:
        try:
            stdout, stderr = child.communicate(timeout=0.25)
            break
        except subprocess.TimeoutExpired:
            stopped = cancel is not None and cancel.is_set()
            if not stopped and time.monotonic() < deadline:
                continue
            _leave_marker(marker)
            raise ShadowCopyError(
                "the backup was stopped" if stopped else
                f"Windows did not finish within {SNAPSHOT_TIMEOUT_SECONDS} seconds"
            ) from None
    if child.returncode != 0:
        raise ShadowCopyError(f"powershell failed ({child.returncode}): {_text(stderr).strip()}")
    return _text(stdout)


def _leave_marker(marker: str) -> None:
    try:
        with open(marker, "w", encoding="ascii"):
            pass
    except OSError as exc:
        log.warning("could not call off the shadow copy: %s", exc)


def usable_for(shadow: ShadowCopy, probe: str | Path) -> bool:
    """Can ``probe`` actually be read through this snapshot?

    A shadow copy whose paths do not resolve is worse than no shadow copy at
    all: every open fails, the capture writes almost nothing, and it says so one
    warning per file rather than once at the top. That is what a doubled
    GLOBALROOT prefix did -- 233 GiB of "the system cannot find the path
    specified".

    So the mapping is tried once, against a path known to exist, before the
    capture commits to it. One failed stat here is worth more than a hundred
    thousand failed opens later.
    """
    import os  # noqa: PLC0415

    try:
        mapped = shadow.map(probe)
    except ShadowCopyError as exc:
        log.warning("shadow copy cannot map %s: %s", probe, exc)
        return False
    try:
        os.stat(mapped)
    except OSError as exc:
        log.warning("shadow copy is not readable at %s: %s", mapped, exc)
        return False
    return True


def _device_for(shadow_id: str) -> str:
    output = _run_powershell(
        f'(Get-WmiObject Win32_ShadowCopy | Where-Object {{ $_.ID -eq "{shadow_id}" }}).DeviceObject'
    )
    device = output.strip().splitlines()[-1].strip() if output.strip() else ""
    if not device:
        raise ShadowCopyError(f"could not resolve the device for shadow copy {shadow_id}")
    return device


GUID_PATTERN = re.compile(r"\{[0-9A-Fa-f-]{36}\}")


def _parse_shadow_id(output: str) -> str | None:
    """Pull the ``{GUID}`` out of the Create() call's output."""
    match = GUID_PATTERN.search(output)
    return match.group(0) if match else None


def _powershell_command(script: str) -> list[str]:
    return [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]


def _text(data: bytes | None) -> str:
    """What PowerShell printed, whatever code page it printed it in.

    Everything read out of it is plain ASCII -- a number, a GUID, a device
    path. The rest is a message in the user's language, in a code page this
    process does not necessarily share, and one accented letter in it must not
    be what stops a backup.
    """
    return (data or b"").decode("utf-8", errors="replace")


def _run_powershell(script: str) -> str:
    """Run a script. Every way it can fail is a :class:`ShadowCopyError`."""
    try:
        completed = subprocess.run(  # noqa: S603 -- fixed executable, no shell
            _powershell_command(script),
            capture_output=True,
            timeout=SNAPSHOT_TIMEOUT_SECONDS,
            check=False,
            # No console window flashing up over the wizard; see process.no_window_flags.
            creationflags=process.no_window_flags(),
        )
    except subprocess.TimeoutExpired as exc:
        raise ShadowCopyError(
            f"Windows did not answer within {SNAPSHOT_TIMEOUT_SECONDS} seconds"
        ) from exc
    except OSError as exc:
        raise ShadowCopyError(f"powershell could not be run: {exc}") from exc
    if completed.returncode != 0:
        raise ShadowCopyError(
            f"powershell failed ({completed.returncode}): {_text(completed.stderr).strip()}"
        )
    return _text(completed.stdout)
