"""Program settings that no table names: found by looking, not by knowing.

:mod:`winmigrate.scan.appdata` carries a list of programs it knows exactly --
which folder is settings and which is cache, which file holds a sign-in that
must stay behind. That list will never name every program somebody has. A game
studio nobody has heard of, a camera vendor's utility, an in-house tool: each
keeps its settings in a folder of its own under ``AppData``, and each would be
missed by a list.

So this looks. Every folder directly under ``AppData\\Roaming``, ``Local`` and
``LocalLow`` (where Unity games keep theirs) is a candidate, unless:

* something else in the plan already carries it, or a part of it -- the
  table, browsers, Notepad, Windhawk;
* it is Windows' own, a driver's, a cache or a package manager's
  (:data:`SKIP_FOLDERS`);
* it is a program installed into AppData rather than its settings: a Squirrel
  installer's ``Update.exe``, or a folder that is mostly ``.exe`` and ``.dll``.

What is left is walked with extra exclusions (:data:`EXCLUDES`): logs, crash
dumps, caches, and the web-storage folders Electron apps keep sign-in tokens in.

Each folder is then matched against the installed-software inventory, by
program name or publisher. A folder that matches and is of a size settings
come to is taken. One that matches nothing -- usually left over from a program
since removed -- or that is unusually large is *offered*: listed, unticked
(skip reason ``optional``), and taken when somebody ticks it or passes
``--all-app-settings``. Folders holding something that looks like a key or a
token travel in the encrypted payload only.

Nothing here parses what it copies.
"""

from __future__ import annotations

import fnmatch
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .. import compression
from ..config import ScanConfig
from ..models import (
    Action,
    Category,
    Item,
    Kind,
    Note,
    RestoreSpec,
    RestoreStrategy,
    Sensitivity,
    Severity,
    SkipReason,
)
from ..platform_win import Environment
from ..util import humanize
from ..util import paths as pathutil
from .userfiles import CaptureFile, walk_tree

log = logging.getLogger(__name__)

#: Folder names never taken whole, whichever AppData root they are under.
#: Lower case. Windows' own, drivers', caches, package managers, browsers
#: (carried by the browser scan), password managers, and programs whose folder
#: is mostly the program and whose settings the table names one by one.
SKIP_FOLDERS: frozenset[str] = frozenset({
    # Windows and its pieces
    "microsoft", "packages", "temp", "tmp", "programs", "crashdumps", "d3dscache",
    "comms", "connecteddevicesplatform", "peerdistrepub", "placeholdertilelogofolder",
    "publishers", "virtualstore", "isolatedstorage", "assembly", "apps",
    "deployment", "elevateddiagnostics", "diagnostics", "history",
    "application data", "microsoft_corporation", "packagemanagement",
    "identitynexusintegration", "squirreltemp", "cache", "fontconfig",
    # drivers and hardware vendors' services
    "nvidia", "nvidia corporation", "amd", "ati", "intel",
    # package managers and toolchains: they rebuild themselves
    "pip", "npm", "npm-cache", "node-gyp", "yarn", "nuget", "package cache",
    "pnpm", "pnpm-cache", "go-build", "cargo", "conda", "pypa", "uv",
    # browsers: the browser scan carries their profiles
    "google", "mozilla", "bravesoftware", "vivaldi", "opera software", "chromium",
    "microsoftedge", "thorium",
    # password managers and sync clients: vaults and account tokens
    "1password", "bitwarden", "dashlane", "lastpass", "nordpass", "proton pass",
    "dropbox",
    # named one setting at a time by the table, or caches by another name
    "adobe", "discord", ".minecraft", "code", "unity", "sun",
    # this program
    "winmigrate",
})

#: Left out of every folder this module carries. Segment patterns: each
#: matches a file or folder name anywhere inside the tree.
EXCLUDES: tuple[str, ...] = (
    # logs and crash reports
    "logs", "log", "*.log", "*.log.*", "*.etl", "crashes", "crashreports",
    "crash reports", "crashdumps", "crashpad", "dumps", "minidumps", "*.dmp",
    # caches and scratch space
    "*cache*", "temp", "tmp", "*.tmp", "updates", "updater", "pending",
    "dawncache", "gpucache", "shaders",
    # Electron and Chromium web storage: where sign-in tokens live
    "local storage", "session storage", "indexeddb", "blob_storage",
    "webstorage", "shared_proto_db", "videodecodestats", "partitions",
    "service worker", "network", "local state", "trust tokens*",
    "sharedstorage*", "transportsecurity",
    # lock files of a running program
    "*.lock", "lockfile", "singletonlock", "singletoncookie", "singletonsocket",
)

#: File names that say a folder holds a key, a token or a password. Any one
#: puts the folder in the encrypted payload only.
SECRET_HINTS: tuple[str, ...] = (
    "*token*", "*credential*", "*password*", "*secret*", "*.pfx", "*.p12",
    "*.pem", "*.key", "*.kdbx", "*.ppk", "id_rsa*", "id_ed25519*", "auth.json",
)

#: Taken without asking up to this size. Settings are kilobytes; a folder of
#: hundreds of megabytes is usually something else, and is offered instead.
TICK_LIMIT = 200 * 1024 * 1024
#: Counting stops here. Past it the folder is plainly not settings.
COUNT_LIMIT_FILES = 20_000
COUNT_LIMIT_BYTES = 5 * 1024 * 1024 * 1024

#: Program files, which settings folders do not consist of.
PROGRAM_EXTENSIONS = (".exe", ".dll", ".node", ".asar", ".pak", ".msi")


@dataclass(frozen=True, slots=True)
class Root:
    slot: str
    label: str
    path: Path


def roots(env: Environment) -> list[Root]:
    local = env.appdata_local()
    return [
        Root("roaming", "AppData\\Roaming", env.appdata_roaming()),
        Root("local", "AppData\\Local", local),
        # LocalLow has no environment variable; it sits beside Local.
        Root("locallow", "AppData\\LocalLow", local.parent / "LocalLow"),
    ]


# --- matching against the installed programs ---------------------------------
_SUFFIXES = re.compile(
    r"\b(inc|ltd|llc|gmbh|corp|corporation|co|company|s\.?r\.?o|ag|sa|bv|plc|limited)\b\.?"
)
_VERSION = re.compile(r"\bv?\d+(\.\d+)*\b")


def compact(text: str) -> str:
    """A name reduced to what two spellings of it share."""
    lowered = text.lower()
    lowered = re.sub(r"\(.*?\)|<.*?>", " ", lowered)
    lowered = _VERSION.sub(" ", lowered)
    lowered = _SUFFIXES.sub(" ", lowered)
    return re.sub(r"[^a-z0-9]+", "", lowered)


@dataclass(frozen=True, slots=True)
class Program:
    display: str
    name: str
    publisher: str


def programs_from(items: Iterable[Item]) -> list[Program]:
    """The installed programs, from the software inventory already in the plan."""
    for item in items:
        if item.id != "software:inventory" or not isinstance(item.record, dict):
            continue
        found: list[Program] = []
        for entry in item.record.get("applications") or []:
            if not isinstance(entry, dict) or entry.get("component"):
                continue
            name = str(entry.get("name") or "")
            publisher = str(entry.get("publisher") or "")
            if name:
                found.append(Program(name, compact(name), compact(publisher)))
        return found
    return []


def match(name: str, programs: list[Program]) -> Program | None:
    """The installed program a folder or registry key belongs to, if any.

    Program folders are named after the program ("GIMP") or its publisher
    ("Blackmagic Design", and for Unity games the studio). Either is enough.
    Prefixes count too -- "JetBrains" for "JetBrains s.r.o." -- but only for
    names long enough that a prefix still means something.
    """
    key = compact(name)
    if len(key) < 3:
        return None
    for program in programs:
        if key in (program.name, program.publisher):
            return program
    if len(key) < 4:
        return None
    for program in programs:
        if program.name.startswith(key) or program.publisher.startswith(key):
            return program
        if len(program.name) >= 5 and key.startswith(program.name):
            return program
    return None


# --- the scan ----------------------------------------------------------------
@dataclass(slots=True)
class Measure:
    size: int = 0
    files: int = 0
    compressible: int = 0
    program_bytes: int = 0
    secret: bool = False
    capped: bool = False


def scan_discovered(
    env: Environment,
    config: ScanConfig,
    claimed: Iterable[str],
    programs: list[Program],
) -> tuple[list[Item], list[Note]]:
    """An item per program-data folder that nothing else in the plan carries."""
    claimed_keys = [pathutil.normalize_key(path) for path in claimed if path]
    items: list[Item] = []
    for root in roots(env):
        try:
            children = sorted(root.path.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        for folder in children:
            item = _consider(env, config, root, folder, claimed_keys, programs)
            if item is not None:
                items.append(item)
    notes: list[Note] = []
    if items:
        taken = sum(1 for item in items if item.action is Action.CAPTURE)
        offered = sum(1 for item in items if item.skip_reason is SkipReason.OPTIONAL)
        notes.append(Note(
            Severity.INFO,
            f"found settings for {len(items)} more program(s) under AppData: "
            f"{taken} taken, {offered} offered unticked",
            "Offered ones matched no installed program or were unusually large; "
            "tick them, or pass --all-app-settings, to take them too.",
        ))
    return items, notes


def _consider(
    env: Environment,
    config: ScanConfig,
    root: Root,
    folder: Path,
    claimed: list[str],
    programs: list[Program],
) -> Item | None:
    name = folder.name
    if name.lower() in SKIP_FOLDERS or name.startswith(("{", "~", "$")):
        return None
    try:
        if not folder.is_dir() or folder.is_symlink():
            return None
    except OSError:
        return None
    key = pathutil.normalize_key(folder)
    if any(c == key or c.startswith(key + "/") or key.startswith(c + "/") for c in claimed):
        return None
    if (folder / "Update.exe").is_file() and any(folder.glob("app-*")):
        log.debug("app discovery: %s is a Squirrel install, not settings", folder)
        return None
    relative = pathutil.relative_within(folder, env.profile_root)
    if relative is None or relative == ".":
        return None

    own_config = config.with_excludes(EXCLUDES)
    measure = _measure(folder, own_config, env)
    if measure.files == 0:
        return None
    if measure.program_bytes * 2 > measure.size and measure.program_bytes > 5 * 1024 * 1024:
        log.debug("app discovery: %s is mostly program files", folder)
        return None

    program = match(name, programs)
    offered_because = ""
    if program is None:
        offered_because = (
            "No installed program matched this folder; it may be left over from "
            "one that was removed."
        )
    elif measure.capped or measure.size > TICK_LIMIT:
        offered_because = (
            f"At {'more than ' if measure.capped else ''}{humanize.bytes_(measure.size)} "
            "this is more than settings usually come to."
        )

    notes: list[Note] = []
    if program is not None:
        notes.append(Note(Severity.INFO, f"Belongs to {program.display}."))
    if offered_because:
        notes.append(Note(Severity.INFO, offered_because + " Offered, not ticked."))
    if measure.secret:
        notes.append(Note(
            Severity.INFO,
            "Something in it looks like a key or a sign-in, so it travels in the "
            "encrypted payload only.",
        ))
    needs = program.display if program is not None else name
    notes.append(Note(
        Severity.INFO,
        f"Install {needs} on the new machine before opening it, so it finds "
        "this rather than writing over it.",
    ))

    archive = f"secrets/{relative}" if measure.secret else f"data/{relative}"
    item = Item(
        id=f"appdata:found:{root.slot}:{_slug(name)}",
        category=Category.APP_DATA,
        kind=Kind.TREE,
        title=f"{name} settings ({root.label.split(chr(92))[-1]})",
        source_path=str(folder),
        archive_path=archive,
        sensitivity=Sensitivity.SECRET if measure.secret else Sensitivity.NORMAL,
        size_bytes=measure.size,
        file_count=measure.files,
        compressible_bytes=measure.compressible,
        restore=RestoreSpec(
            target=str(folder),
            strategy=RestoreStrategy.MERGE,
            notes=["Found by looking under AppData; put back where it was."],
        ),
        notes=notes,
        record={
            "exclude": list(EXCLUDES),
            "found": {"program": program.display if program else None},
        },
    )
    if measure.secret and config.files_only:
        item.action = Action.SKIP
        item.skip_reason = SkipReason.FILES_ONLY_MODE
    elif offered_because and not config.all_app_settings:
        item.action = Action.SKIP
        item.skip_reason = SkipReason.OPTIONAL
    return item


def _measure(folder: Path, config: ScanConfig, env: Environment) -> Measure:
    """Size it by the walk the capture will make, stopping once it is plainly big."""
    from dataclasses import replace  # noqa: PLC0415

    quick = replace(config, measure_skipped=False)
    measure = Measure()
    for event in walk_tree(folder, quick, env, [], relative_base=env.profile_root):
        if not isinstance(event, CaptureFile):
            continue
        measure.size += event.size
        measure.files += 1
        lowered = event.path.name.lower()
        if not compression.is_incompressible(event.path.name):
            measure.compressible += event.size
        if lowered.endswith(PROGRAM_EXTENSIONS):
            measure.program_bytes += event.size
        if not measure.secret and any(fnmatch.fnmatchcase(lowered, p) for p in SECRET_HINTS):
            measure.secret = True
        if measure.files >= COUNT_LIMIT_FILES or measure.size >= COUNT_LIMIT_BYTES:
            measure.capped = True
            break
    return measure


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "x"


__all__ = ["scan_discovered", "programs_from", "match", "compact", "EXCLUDES"]
