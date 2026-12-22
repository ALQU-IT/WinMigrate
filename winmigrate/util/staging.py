"""Temporary folders for what the scan writes down before the backup takes it.

A program's exported settings have to be a file before they can be in a
bundle, and they are needed from the scan until the capture -- which may be
an hour later, or never. So each folder lives as long as the program does.
"""

from __future__ import annotations

import atexit
import shutil
import tempfile
from pathlib import Path

_folders: list[Path] = []


def folder(prefix: str) -> Path:
    """A new temporary folder, deleted with everything in it at exit."""
    if not _folders:
        atexit.register(clean_up)
    path = Path(tempfile.mkdtemp(prefix=prefix))
    _folders.append(path)
    return path


def clean_up() -> None:
    while _folders:
        shutil.rmtree(_folders.pop(), ignore_errors=True)
