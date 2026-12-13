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

An older Windhawk without the command line gets a follow-up instead of a
half-copy.
"""

from __future__ import annotations

import configparser
import logging
import tempfile
from dataclasses import dataclass
from pathlib import Path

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
from ..util import process

log = logging.getLogger(__name__)

ITEM_ID = "apps:windhawk"
#: Restores beside the install files, where the post-install step finds it.
ARCHIVE_NAME = "windhawk-user-data.json"
ARCHIVE_PATH = f"data/WinMigrate-Reinstall/{ARCHIVE_NAME}"

CLI_NAME = "windhawk-cli.exe"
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

    @property
    def has_cli(self) -> bool:
        return self.cli is not None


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
        return WindhawkInstall(folder, _portable(ini), cli if cli.is_file() else None)
    return None


def _portable(ini: Path) -> bool:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        # Windhawk writes the INI as UTF-16 (Windows' profile API) or plain.
        raw = ini.read_bytes()
        text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode(
            "utf-8-sig", errors="replace"
        )
        parser.read_string(text)
    except (OSError, UnicodeDecodeError, configparser.Error):
        return False
    return parser.get("Storage", "Portable", fallback="0").strip() == "1"


def export_command(install: WindhawkInstall, out: Path) -> list[str]:
    return [
        str(install.cli), "--app-root", str(install.folder), "--quiet",
        "data", "export", "--out", str(out), "--force", "--offline",
    ]


def import_command(install: WindhawkInstall, archive: Path) -> list[str]:
    return [
        str(install.cli), "--app-root", str(install.folder), "--quiet",
        "data", "import", str(archive), "--confirm-app-restart",
    ]


def scan_windhawk(env: Environment, runner=process.run, out_dir: Path | None = None):
    """Export Windhawk's mods and settings through its own command line."""
    install = find_install(env)
    if install is None:
        return [], []
    if not install.has_cli:
        return [], [_update_followup()]
    if not env.is_windows and runner is process.run:
        return [], []  # a fixture never runs a real program
    out_dir = out_dir or Path(tempfile.mkdtemp(prefix="winmigrate-windhawk-"))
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


def _update_followup() -> Followup:
    return Followup(
        id="apps:windhawk:update",
        title="Windhawk: update it, then back up again",
        why=(
            "This Windhawk is too old to have its own backup command, which is what "
            "WinMigrate uses to carry your mods and their settings."
        ),
        steps=[
            "On the old PC, update Windhawk (it offers updates itself, or: "
            "winget upgrade RamenSoftware.Windhawk).",
            "Run the WinMigrate backup again; the mods will then be included.",
        ],
        category=Category.APP_DATA,
    )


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
