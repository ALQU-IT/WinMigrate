"""Temporary folders for what has to be a file before a backup can take it.

A program's exported settings, and for a moment the Wi-Fi profiles with their
passwords readable. Three things see to it that none of it stays behind:

* whoever asked for a folder removes it when done with it;
* what is left goes when the program ends, also when it is closed in the
  middle of a backup;
* what a crash or a power cut leaves goes at the start of the next scan. Each
  folder holds a file kept open for as long as its program runs, and Windows
  does not let go of an open file: if that file can be deleted, the program
  is gone.
"""

from __future__ import annotations

import atexit
import logging
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import IO

from . import paths as pathutil

log = logging.getLogger(__name__)

IN_USE = ".in-use"

#: Exactly what this program names its folders, and nothing that merely
#: resembles it.
_OURS = re.compile(r"^winmigrate-(wifi|scrub|windhawk|registry)-[a-z0-9_]{8}$")

#: Versions before this one left no file to go by, so theirs have to be old.
OLD_ENOUGH_SECONDS = 24 * 60 * 60

_folders: dict[Path, IO[str]] = {}


def folder(prefix: str) -> Path:
    """A new temporary folder, gone at the latest when the program ends."""
    if not _folders:
        atexit.register(clean_up)
    path = Path(tempfile.mkdtemp(prefix=prefix))
    _folders[path] = open(path / IN_USE, "w", encoding="ascii")
    return path


def remove(path: Path) -> None:
    """Delete one of these folders now."""
    held = _folders.pop(path, None)
    if held is not None:
        held.close()
    shutil.rmtree(path, ignore_errors=True)
    if path.exists():
        log.warning("could not delete the temporary folder %s", path)


def clean_up() -> None:
    for path in list(_folders):
        remove(path)


def sweep() -> int:
    """Delete what a crashed run left in the temp folder. Returns how many.

    Windows only: the test for "is that program still running" is Windows'.
    """
    if not pathutil.is_windows():
        return 0
    removed = 0
    temp = Path(tempfile.gettempdir())
    try:
        entries = list(os.scandir(temp))
    except OSError:
        return 0
    for entry in entries:
        path = temp / entry.name
        try:
            if (
                not _OURS.match(entry.name)
                or path in _folders
                or not entry.is_dir(follow_symlinks=False)
                or not _abandoned(path)
            ):
                continue
        except OSError:
            continue
        shutil.rmtree(path, ignore_errors=True)
        removed += not path.exists()
    if removed:
        log.info("deleted %d temporary folder(s) an earlier run left behind", removed)
    return removed


def _abandoned(path: Path) -> bool:
    try:
        os.unlink(path / IN_USE)
        return True
    except FileNotFoundError:
        return time.time() - path.stat().st_mtime > OLD_ENOUGH_SECONDS
    except OSError:
        return False  # held open: that program is still running
