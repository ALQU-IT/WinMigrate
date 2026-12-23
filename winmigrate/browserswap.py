"""A browser profile goes back whole, or not at all.

The files of a Chromium profile belong together. History, settings and the rest
name each other, and each extension's store is a folder of files with an index.
Put back file by file into a profile the browser has already used here, with
"keep what is here" as the rule, half of it is the old machine's and half is the
new one's -- which is what Edge got on every new Windows, because Edge comes
with Windows and has usually been opened once.

So the profile that is here is moved out of the way as one folder, and the old
one takes its place. The move is a rename: it either happens completely or,
when the browser is running and holds a file open, not at all. In that case the
profile here is left exactly as it was, and the report says so.

Saved passwords and cookies are never in a backup, because they are locked to
the machine they were made on. The ones made here come back from the profile
that was moved.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from .util import paths as pathutil

log = logging.getLogger(__name__)

#: Left in a profile that was put back, naming the backup it came from. Without
#: it, a second restore would take the browser's use since then for a profile
#: that was here first.
MARKER = "WinMigrate-restored.json"
#: Any one of these means the browser has been run with this profile.
FIRST_RUN_FILES = ("Preferences", "History", "Bookmarks", "Web Data")
#: What only this machine can read, relative to the profile.
LOCKED_TO_THIS_MACHINE = tuple(
    f"{name}{suffix}"
    for name in ("Login Data", "Login Data For Account", "Cookies", "Network/Cookies")
    for suffix in ("", "-journal")
)


@dataclass(slots=True)
class Swap:
    """One browser profile of the backup, and what became of the one here."""

    root: str       # in the archive
    target: Path
    #: False: the profile here could not be moved, and nothing is written.
    clear: bool = True
    #: Where the profile that was here is now.
    kept: Path | None = None


@dataclass(slots=True)
class Swaps:
    """The browser profiles met so far in one restore."""

    backup: str
    known: dict[str, Swap] = field(default_factory=dict)

    @property
    def moved(self) -> list[Swap]:
        return [swap for swap in self.known.values() if swap.kept is not None]


def backup_id(bundle: Path) -> str:
    """The same for one backup wherever it is copied: its header has a random salt."""
    with open(bundle, "rb") as handle:
        return hashlib.sha256(handle.read(4096)).hexdigest()


def profile_root(archive_name: str) -> str | None:
    """The browser profile an archive member is part of, or None.

    ``Default`` and ``Profile 1`` only. A profile that *is* the browser's data
    folder, as in old versions of Opera, shares it with files that are not the
    profile's, so that one is still put back file by file.
    """
    from .scan.browsers import CHROMIUM_BROWSERS  # noqa: PLC0415

    parts = archive_name.split("/")
    if parts[0] not in ("data", "secrets"):
        return None
    for browser in CHROMIUM_BROWSERS:
        base = ["AppData", "Roaming" if browser.roaming else "Local", *browser.relative.split("/")]
        end = 1 + len(base)
        if parts[1:end] == base and len(parts) > end + 1:
            folder = parts[end]
            if folder == "Default" or folder.startswith("Profile "):
                return "/".join(parts[:end + 1])
    return None


def in_use(profile: Path) -> bool:
    return any((profile / name).exists() for name in FIRST_RUN_FILES)


def came_from(profile: Path) -> str:
    """Which backup this profile was put back from, or ""."""
    try:
        record = json.loads((profile / MARKER).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    return str(record.get("backup") or "") if isinstance(record, dict) else ""


def make_way(swap: Swap, aside: Path) -> None:
    """Move the profile that is here to ``aside``, all of it or none of it."""
    try:
        os.makedirs(pathutil.extended(aside.parent), exist_ok=True)
        os.rename(pathutil.extended(swap.target), pathutil.extended(aside))
    except OSError as exc:
        log.warning("could not move the browser profile %s: %s", swap.target, exc)
        swap.clear = False
        return
    swap.kept = aside
    log.info("moved the browser profile that was here to %s", aside)


def finish(swaps: Swaps) -> None:
    """Bring this machine's own passwords back, and note where each profile came from."""
    for swap in swaps.known.values():
        if not swap.clear or not swap.target.is_dir():
            continue
        if swap.kept is not None:
            for name in LOCKED_TO_THIS_MACHINE:
                source, target = swap.kept / name, swap.target / name
                if not source.is_file() or target.exists():
                    continue
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, target)
                except OSError as exc:
                    log.warning("could not carry %s over: %s", source, exc)
        try:
            (swap.target / MARKER).write_text(
                json.dumps({"backup": swaps.backup}), encoding="utf-8"
            )
        except OSError as exc:
            log.warning("could not mark %s as restored: %s", swap.target, exc)
