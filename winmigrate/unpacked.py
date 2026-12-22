"""The folder a one-file executable unpacks itself into.

WinMigrate.exe is one file, and every start unpacks it into
``%LOCALAPPDATA%\\WinMigrate\\_MEI<number>``, which is removed again on the way
out. Two things about that folder need looking after.

A program that is killed does not reach the way out, and leaves some fifty
megabytes behind each time. And the folder belongs to the user, so while
WinMigrate runs as administrator, any ordinary program the user has running
could replace a file in it that the administrator copy has yet to load.

Neither is allowed to stop the window opening: everything here fails soft.
"""

from __future__ import annotations

import logging
import shutil
import sys
import time
from pathlib import Path

from .util import process

log = logging.getLogger(__name__)

PREFIX = "_MEI"
#: Long enough that no backup is still running from the folder.
STALE_AFTER_SECONDS = 3 * 24 * 60 * 60


def folder() -> Path | None:
    """Where this copy is unpacked. None when it is not a one-file build."""
    unpacked = getattr(sys, "_MEIPASS", None)
    if not unpacked or not Path(unpacked).name.startswith(PREFIX):
        return None
    return Path(unpacked)


def remove_leftovers(mine: Path | None = None, now: float | None = None) -> list[Path]:
    """Delete what earlier copies that were killed left behind."""
    mine = mine or folder()
    if mine is None:
        return []
    now = time.time() if now is None else now
    removed = []
    try:
        others = [entry for entry in mine.parent.iterdir()
                  if entry.name.startswith(PREFIX) and entry != mine and entry.is_dir()]
    except OSError:
        return []
    for entry in others:
        try:
            if now - entry.stat().st_mtime < STALE_AFTER_SECONDS:
                continue
            # Renamed first. Windows refuses that while any file in the folder
            # is in use, where deleting would take the files that are not and
            # break a copy that is still running.
            doomed = entry.with_name(f"{PREFIX}-old-{entry.name[len(PREFIX):]}")
            entry.rename(doomed)
        except OSError:
            continue
        shutil.rmtree(doomed, ignore_errors=True)
        removed.append(entry)
    if removed:
        log.info("removed %s folder(s) left by copies that did not close", len(removed))
    return removed


def protect(mine: Path | None = None, runner=process.run) -> bool:
    """Close the unpacked files to programs without administrator rights.

    A "high" integrity label: Windows refuses writes to it from anything
    running at the ordinary level, whoever owns the files.
    """
    mine = mine or folder()
    if mine is None:
        return False
    result = runner(
        ["icacls.exe", str(mine), "/setintegritylevel", "(OI)(CI)H", "/T", "/C", "/Q"]
    )
    if not result.ok:
        log.info("could not protect the unpacked files: %s", result.summary())
    return result.ok


def look_after() -> None:
    """Both of the above, for a copy that has just started."""
    from .gui import elevate  # noqa: PLC0415

    if elevate.is_elevated():
        protect()
    remove_leftovers()
