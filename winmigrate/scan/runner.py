"""Scan orchestration: turn a machine into a :class:`ScanResult`.

The scan stage never writes to the profile it is inspecting and never opens a
file's contents. Its output is the single input to preview, capture and package,
which keeps "what the preview promised" and "what capture does" the same list.
"""

from __future__ import annotations

import glob
import logging
import os
import stat
import time
from collections.abc import Callable
from pathlib import Path

from ..config import (
    PROFILE_DIRS_NOT_USER_DATA,
    PROFILE_LEGACY_LINKS,
    ScanConfig,
    config_for_item,
    looks_like_cloud_folder,
)
from ..manifest import detect_source_machine
from ..models import (
    Action,
    Category,
    Followup,
    Item,
    Kind,
    Note,
    RestoreSpec,
    RestoreStrategy,
    ScanResult,
    Sensitivity,
    Severity,
    SkipReason,
    SyncRoot,
    utcnow,
)
from ..platform_win import (
    CLOUD_PLACEHOLDER_MASK,
    KNOWN_FOLDERS,
    Environment,
    expose_cloud_placeholders,
    is_link,
)
from .. import compression
from ..util import paths as pathutil
from ..util import staging
from . import syncroots as syncroots_mod
from .userfiles import TreeMeasurement, measure_tree

#: Where a sync folder's not-yet-uploaded files ride in the bundle. Its own
#: prefix, because restore treats them differently: a file already on the new
#: machine under the same name is kept, and this copy goes beside it.
UNSYNCED_ARCHIVE_PREFIX = "data/unsynced"

log = logging.getLogger(__name__)

ProgressCallback = Callable[[str], None]


def run_scan(
    config: ScanConfig | None = None,
    env: Environment | None = None,
    progress: ProgressCallback | None = None,
) -> ScanResult:
    """Inventory the current user's profile. Read-only."""
    config = config or ScanConfig()
    env = env or _environment_for(config)
    started = time.monotonic()

    staging.sweep()
    # Before the first directory is listed, so every walk sees the same thing.
    expose_cloud_placeholders(env)
    source = detect_source_machine(profile_path=str(env.profile_root))
    result = ScanResult(source=source, started_utc=utcnow(), files_only=config.files_only)
    _say_whose_profile(env, result)

    if not env.profile_root.is_dir():
        result.add_note(
            Severity.ERROR,
            f"user profile directory not found: {env.profile_root}",
            "Nothing can be scanned. Check --profile-root.",
        )
        result.finished_utc = utcnow()
        return result

    _emit(progress, "Detecting cloud-sync roots")
    if config.active_presets:
        result.add_note(
            Severity.INFO,
            "Exclusion preset(s) active: " + ", ".join(config.active_presets),
            "the large items these cover are left out of the plan on purpose",
        )
    result.sync_roots = syncroots_mod.detect(env) if config.skip_synced else []
    # The measurement gets the progress callback of its own: on a corporate
    # OneDrive it is the single slowest thing the scan does, and it used to do
    # it without saying a word.
    syncroots_mod.measure(
        result.sync_roots,
        config.measure_skipped,
        progress=(lambda message: _emit(progress, message)) if progress else None,
    )
    for root in result.sync_roots:
        if not root.measured_fully:
            result.add_note(
                Severity.INFO,
                f"{root.label or root.provider} holds at least "
                f"{root.files_skipped:,} files; counting stopped there",
                "Its contents are not being copied either way, so the exact figure "
                "is not worth the wait. Pass --fast to skip this counting entirely.",
            )
    for root in result.sync_roots:
        log.info("sync root: %s -> %s", root.provider, root.root)

    long_paths = _scan_known_folders(config, env, result, progress)
    if config.include_other_profile_dirs:
        long_paths += _scan_other_profile_dirs(config, env, result, progress)
        _scan_loose_files(config, env, result)
    long_paths += _scan_extra_folders(config, env, result, progress)
    _record_sync_roots(result)
    _scan_unsynced(config, env, result, progress)
    _add_sync_followups(result)
    if config.include_software:
        # Office is detected first: its Click-to-Run build version decides which
        # inventory entries the Office item already covers, and that has to be
        # known before the software record and its follow-up are built from it.
        installation = _detect_office(env, progress)
        _scan_software(env, result, progress, installation)
        _record_office(result, installation)
    _scan_dev_config(env, result, config, progress)
    _scan_system_settings(env, result, progress)
    _scan_wifi(env, result, config, progress)
    _scan_browsers(env, result, config, progress)
    _scan_notepad(env, result, config, progress)
    _scan_displays(env, result, progress)
    _scan_wallpaper(env, result, config, progress)
    _scan_personalization(env, result, progress)
    _scan_notifications(env, result, progress)
    _scan_startup(env, result, config, progress)
    _scan_app_data(env, result, config, progress)
    _scan_windhawk(env, result, progress)
    _scan_shell(env, result, config, progress)
    _scan_credentials(env, result, config, progress)
    _scan_associations(env, result, progress)
    _scan_tasks(env, result, progress)
    if config.include_other_profile_dirs:
        _scan_dot_entries(env, result, config, progress)
    # Last: it takes what nothing above already carries.
    _scan_found_app_settings(env, result, config, progress)
    _note_long_paths(result, long_paths)

    result.duration_seconds = time.monotonic() - started
    result.finished_utc = utcnow()
    return result


def _say_whose_profile(env: Environment, result: ScanResult) -> None:
    """Write down whose profile is being read, and object if it is the wrong one.

    Everything that makes a machine somebody's -- their browsers and their
    profiles, the programs they installed for themselves, their editor
    sessions -- lives in one profile folder and one half of the registry, and
    both follow the account this process is running as.

    Elevating through UAC on your own account keeps them. Elevating by typing
    *somebody else's* administrator credentials does not: the scan then reads
    that account's empty profile and finds almost nothing, and the result is a
    backup of the wrong person that looks exactly like a successful one. It is
    the worst failure this tool has, because the person only discovers it on
    the new machine, with the old one already wiped.

    So it is said out loud. The log gets it every time; the report gets a
    warning when the profile being read is not the one whose desktop this is.
    """
    log.info("scanning profile: %s", env.profile_root)
    if not env.is_windows or env.registry is not None:
        return
    from .. import winlaunch  # noqa: PLC0415 -- Windows-only, and optional

    desktop = winlaunch.shell_user_profile()
    if desktop is None:
        return
    log.info("the desktop belongs to: %s", desktop)
    if pathutil.normalize_key(desktop) == pathutil.normalize_key(env.profile_root):
        return
    result.add_note(
        Severity.WARNING,
        f"this is reading {env.profile_root}, but the person at this computer is "
        f"{desktop}",
        "That happens when the program is started as a different administrator: "
        "it then reads that account's profile, so browsers, per-user programs "
        "and settings look missing. Close this, start it again without "
        "administrator rights (or as the account you are signed in with), and "
        "check the list looks like your computer.",
    )
    log.warning(
        "scanning %s while the desktop belongs to %s", env.profile_root, desktop
    )


def _environment_for(config: ScanConfig) -> Environment:
    if config.profile_root is not None:
        return Environment.fixture(config.profile_root)
    return Environment.live()


def _emit(progress: ProgressCallback | None, message: str) -> None:
    if progress is not None:
        progress(message)
    log.debug("%s", message)


# --- known folders ---------------------------------------------------------
def _scan_known_folders(
    config: ScanConfig, env: Environment, result: ScanResult, progress: ProgressCallback | None
) -> int:
    long_paths = 0
    for folder_id in config.known_folders:
        title = env.known_folder_title(folder_id)
        path = env.known_folder(folder_id)

        # A known folder is reached by id rather than by walking the profile
        # root, so the exclusion patterns that filter every other directory
        # never got a chance to see it: "--exclude Downloads" was accepted and
        # then quietly ignored, and the 50 GB it was meant to leave out went
        # into the bundle anyway. Both spellings are honoured -- the folder's
        # real name, which is what the user sees, and the internal id.
        excluded = _excluded_known_folder(config, env, folder_id, path)
        if excluded is not None:
            result.items.append(excluded)
            continue

        _emit(progress, f"Scanning {title}")
        measurement = measure_tree(path, config, env, result.sync_roots)
        item = _item_from_measurement(
            item_id=f"files:{folder_id}",
            title=title,
            path=path,
            measurement=measurement,
            # The archive path carries the folder's real name, not the internal
            # id, so a bundle restores to correctly-named folders on its own.
            # Ids stay stable and lowercase; the two are deliberately separate.
            archive_path=_free_archive_path(
                result, f"data/user_files/{path.name or folder_id}", folder_id
            ),
            restore_target=_restore_target(folder_id, path, env),
        )
        _note_redirection(item, path, env)
        long_paths += measurement.long_path_count
        result.items.append(item)
    return long_paths


def _free_archive_path(result: ScanResult, wanted: str, told_apart_by: str) -> str:
    """``wanted``, or a variation on it when another item already goes there.

    Pictures on ``D:\\Media`` and Videos on ``E:\\Media`` are two folders of
    one name, and in one place in the bundle each would overwrite the other's
    files. Without regard to case, because the disk it is unpacked on has none.
    """
    taken = {item.archive_path.lower() for item in result.items if item.archive_path}
    if wanted.lower() not in taken:
        return wanted
    path = f"{wanted} ({told_apart_by})"
    number = 2
    while path.lower() in taken:
        path = f"{wanted} ({told_apart_by} {number})"
        number += 1
    return path


def _free_id(result: ScanResult, wanted: str) -> str:
    taken = {item.id for item in result.items}
    item_id, number = wanted, 2
    while item_id in taken:
        item_id, number = f"{wanted}-{number}", number + 1
    return item_id


def _excluded_known_folder(
    config: ScanConfig, env: Environment, folder_id: str, path: Path
) -> Item | None:
    """A SKIP item when an exclusion names this known folder, else ``None``.

    Reported rather than silently dropped: seeing "Downloads -- excluded, 51 GB"
    is how the user confirms the flag did what they meant. The size is measured
    only when the scan is measuring skipped things anyway, so ``--fast`` does
    not pay to walk a folder it is leaving out.
    """
    from .userfiles import _measure_raw  # noqa: PLC0415

    relative = pathutil.relative_posix(path, env.profile_root)
    name = path.name or folder_id
    if not (
        config.is_excluded(relative, name, is_dir=True)
        or config.is_excluded(relative, folder_id, is_dir=True)
    ):
        return None

    size, files = _measure_raw(path, config) if path.is_dir() else (0, 0)
    item = Item(
        id=f"files:{folder_id}",
        category=Category.USER_FILES,
        kind=Kind.TREE,
        title=env.known_folder_title(folder_id),
        source_path=str(path),
        action=Action.SKIP,
        skip_reason=SkipReason.EXCLUDED,
        size_bytes=size,
        file_count=files,
    )
    item.notes.append(
        Note(Severity.INFO, "Left out by an exclusion you asked for.")
    )
    log.info("known folder %s excluded by a pattern", name)
    return item


def _restore_target(folder_id: str, path: Path, env: Environment) -> str:
    """Where this folder goes on the target machine.

    Known folders are restored by *name*, not by absolute path: the target
    machine's own known-folder location (which may itself be redirected) is
    resolved at restore time.
    """
    name = path.name or folder_id
    return f"%USERPROFILE%\\{name}"


def _note_redirection(item: Item, path: Path, env: Environment) -> None:
    """Flag a known folder that has been redirected out of the profile.

    OneDrive's Known Folder Move does exactly this, so a redirected Documents
    folder is the normal case rather than an oddity -- but the user should see
    it in the preview, because it explains why the folder is not being copied.
    """
    if pathutil.is_within(path, env.profile_root):
        return
    item.notes.append(
        Note(
            Severity.INFO,
            f"{item.title} is redirected to {path}",
            "Restore will place it in the target machine's own location for this folder.",
        )
    )


def _scan_other_profile_dirs(
    config: ScanConfig, env: Environment, result: ScanResult, progress: ProgressCallback | None
) -> int:
    """Capture user-created top-level folders in the profile root.

    People keep real work in ``C:\\Users\\me\\Projects``; a migration that only
    took the known folders would silently leave it behind.
    """
    # Every known folder, not just the configured subset: a folder deselected
    # from ``known_folders`` must stay out, rather than reappearing here as an
    # "other" directory and defeating the setting.
    known_paths = {
        pathutil.normalize_key(env.known_folder(folder_id)) for folder_id in KNOWN_FOLDERS
    }
    sync_paths = {pathutil.normalize_key(root.root) for root in result.sync_roots}
    try:
        entries = sorted(os.scandir(pathutil.extended(env.profile_root)), key=lambda e: e.name)
    except OSError as exc:
        result.add_note(Severity.WARNING, f"could not list {env.profile_root}", str(exc))
        return 0

    long_paths = 0
    names = {entry.name.lower() for entry in entries}

    for entry in entries:
        try:
            if not entry.is_dir(follow_symlinks=False):
                continue
            linked = _is_link(entry.stat(follow_symlinks=False))
        except OSError:
            continue
        name = entry.name
        # As in the walk: reconstruct from the profile root rather than trusting
        # entry.path, which carries the extended-length prefix on Windows.
        entry_path = env.profile_root / name
        key = pathutil.normalize_key(entry_path)
        if name.lower() in PROFILE_DIRS_NOT_USER_DATA or name.startswith("."):
            continue
        if linked and name.lower() in PROFILE_LEGACY_LINKS:
            continue
        if key in known_paths or key in sync_paths:
            continue
        # Named like a cloud folder, but no sync client claims it. Capturing it
        # is the safe half of the answer -- the alternative is dropping what may
        # be the only copy of something -- but saying nothing would leave the
        # user looking at one OneDrive folder being copied in full and another
        # beside it skipped, with no way to tell why.
        unclaimed_cloud = looks_like_cloud_folder(name)
        if config.is_excluded(
            name, name, is_dir=True, siblings=lambda: names, path=entry_path
        ):
            continue
        _emit(progress, f"Scanning {name}")
        # Documents moved to a folder in here is an item of its own. Taken a
        # second time it would come back twice.
        elsewhere = _patterns_for(
            [path for path in known_paths if pathutil.is_within(path, entry_path)], env
        )
        measurement = measure_tree(
            entry_path, config.with_excludes(elsewhere), env, result.sync_roots
        )
        long_paths += measurement.long_path_count
        item = _item_from_measurement(
            item_id=f"files:other:{name.lower()}",
            title=name,
            path=entry_path,
            measurement=measurement,
            archive_path=f"data/user_files/_other/{name}",
            restore_target=f"%USERPROFILE%\\{name}",
        )
        if elsewhere:
            item.record = {"exclude": elsewhere}
        if unclaimed_cloud and item.action is Action.CAPTURE:
            _note_unclaimed_cloud(item, name, result)
        result.items.append(item)
    return long_paths


def _note_unclaimed_cloud(item: Item, name: str, result: ScanResult) -> None:
    item.notes.append(
        Note(
            Severity.WARNING,
            f"{name} is named like a cloud folder, but no sync client on "
            f"this machine claims it.",
            "It is being copied in full. If it is still syncing, signing in "
            "on the new machine would bring it back and you can leave it "
            "out; if the client is gone, this may be the only copy.",
        )
    )
    result.add_note(
        Severity.WARNING,
        f"{name} looks like a cloud folder, but no signed-in program looks after "
        "it, so all of it is in the backup",
        "Captured in full rather than skipped. See the item's note.",
    )


def _is_link(stat_result: os.stat_result) -> bool:
    return stat.S_ISLNK(stat_result.st_mode) or is_link(
        getattr(stat_result, "st_file_attributes", 0), getattr(stat_result, "st_reparse_tag", 0)
    )


def _patterns_for(paths: list[str], env: Environment) -> list[str]:
    """Exclusion patterns that match exactly these paths and nothing else."""
    return [glob.escape(pathutil.relative_posix(path, env.profile_root)) for path in paths]


def _root_files(env: Environment, *, dotted: bool) -> list[tuple[Path, os.stat_result]]:
    """The ordinary files directly in the profile folder."""
    found = []
    try:
        entries = sorted(os.scandir(pathutil.extended(env.profile_root)), key=lambda e: e.name)
    except OSError:
        return []  # already said, by the pass over the folders
    for entry in entries:
        if entry.name.startswith(".") is not dotted:
            continue
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
            stat_result = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        attributes = getattr(stat_result, "st_file_attributes", 0)
        if _is_link(stat_result) or attributes & CLOUD_PLACEHOLDER_MASK:
            continue
        found.append((env.profile_root / entry.name, stat_result))
    return found


#: Windows' own files in a profile folder, past the ones the exclusions name.
_PROFILE_FILES_OF_WINDOWS = frozenset({"ntuser.ini", "ntuser.pol"})


def _scan_loose_files(config: ScanConfig, env: Environment, result: ScanResult) -> None:
    """Files saved straight into ``C:\\Users\\me``, in no folder at all.

    Not where files are meant to go, and where a terminal, a script or a
    "Save as" that opened there puts them. An item each: together they are not
    a folder that could be put back as one.
    """
    for path, stat_result in _root_files(env, dotted=False):
        name = path.name
        if name.lower() in _PROFILE_FILES_OF_WINDOWS or config.is_excluded(
            name, name, is_dir=False
        ):
            continue
        result.items.append(_file_item(
            _free_id(result, f"files:loose:{name.lower()}"), path, stat_result.st_size,
            _free_archive_path(result, f"data/user_files/_other/{name}", "file"),
            f"%USERPROFILE%\\{name}",
        ))


def _file_item(item_id: str, path: Path, size: int, archive_path: str, target: str) -> Item:
    return Item(
        id=item_id,
        category=Category.USER_FILES,
        kind=Kind.FILE,
        title=path.name,
        source_path=str(path),
        archive_path=archive_path,
        size_bytes=size,
        file_count=1,
        compressible_bytes=0 if compression.is_incompressible(path.name) else size,
        restore=RestoreSpec(target=target, strategy=RestoreStrategy.MERGE),
    )


def _scan_extra_folders(
    config: ScanConfig, env: Environment, result: ScanResult, progress: ProgressCallback | None
) -> int:
    """Folders outside the profile: the ones asked for, and a OneDrive left behind."""
    long_paths = 0
    for folder in config.extra_folders:
        path = env.resolve_path(folder)
        _emit(progress, f"Scanning {path}")
        long_paths += add_extra_folder(result, path, config, env)[1]
    if not config.skip_synced:
        return long_paths
    for path in syncroots_mod.left_behind_onedrive(env):
        if pathutil.is_within(path, env.profile_root):
            continue  # found with the other folders in the profile
        _emit(progress, f"Scanning {path}")
        item, count = add_extra_folder(result, path, config, env)
        long_paths += count
        if item is not None and item.action is Action.CAPTURE:
            _note_unclaimed_cloud(item, path.name, result)
    return long_paths


def add_extra_folder(
    result: ScanResult, path: Path, config: ScanConfig, env: Environment
) -> tuple[Item | None, int]:
    """Put a folder (or file) from anywhere into the plan.

    Returns the item and how many of its paths are very long. No item, and a
    note saying why, when it is not there or is in the plan already.
    """
    if not path.exists():
        result.add_note(Severity.WARNING, f"{path} was asked for and is not there")
        return None, 0
    for item in result.items:
        if (
            item.source_path
            and item.archive_path
            and item.action is Action.CAPTURE
            and pathutil.is_within(path, item.source_path)
            and not (item.record or {}).get("unsynced_from")
        ):
            result.add_note(Severity.INFO, f"{path} is already part of {item.title}")
            return None, 0
    # A whole drive has no name of its own: "D:\\" becomes "D drive".
    name = path.name or f"{str(path)[:1].upper()} drive"
    item_id = _free_id(result, f"files:extra:{name.lower()}")
    archive_path = _free_archive_path(result, f"data/user_files/_other/{name}", "extra")
    target = f"%USERPROFILE%\\{name}"
    if path.is_file():
        item, long_paths = _file_item(item_id, path, path.stat().st_size, archive_path, target), 0
    else:
        measurement = measure_tree(path, config, env, result.sync_roots)
        long_paths = measurement.long_path_count
        item = _item_from_measurement(
            item_id=item_id, title=str(path), path=path, measurement=measurement,
            archive_path=archive_path, restore_target=target,
        )
    item.record = {"original_path": str(path)}
    result.items.append(item)
    return item, long_paths


#: What the folders named with a dot hold that comes back by itself, or is a
#: download. Relative to the profile; ``None`` leaves out the whole folder.
DOT_FOLDERS_REBUILT: dict[str, tuple[str, ...] | None] = {
    ".android": ("avd", "cache"),
    ".bun": ("install",),
    ".cache": None,
    ".cargo": ("registry", "git", "bin"),
    ".conda": ("pkgs", "envs"),
    ".cursor": ("extensions",),
    ".dotnet": None,
    ".gradle": None,
    ".lmstudio": ("models", "extensions"),
    ".m2": ("repository", "wrapper"),
    ".npm": None,
    ".nuget": None,
    ".nvm": ("versions", ".cache"),
    ".ollama": ("models",),
    ".platformio": ("packages", "platforms", ".cache"),
    ".pnpm-store": None,
    ".pyenv": None,
    ".rustup": None,
    ".templateengine": None,
    ".virtualenvs": None,
    ".vscode": ("extensions",),
    ".vscode-insiders": ("extensions",),
    ".vscode-oss": ("extensions",),
}

#: Past this a folder nobody recognised is offered rather than taken.
DOT_FOLDER_LIMIT = 200 * 1024 * 1024


def _scan_dot_entries(
    env: Environment, result: ScanResult, config: ScanConfig, progress: ProgressCallback | None
) -> None:
    """The dot files and folders no table names, such as ``.vimrc``.

    Settings of command-line programs, and many hold a token in plain sight, so
    all of them are treated as secret: encrypted only, and left out by
    ``--files-only``.
    """
    _emit(progress, "Checking other settings folders")
    claimed = [
        item.source_path for item in result.items
        if item.source_path and item.kind in (Kind.TREE, Kind.FILE)
    ]
    found: list[tuple[Path, Kind]] = [
        (path, Kind.FILE) for path, _stat in _root_files(env, dotted=True)
    ]
    try:
        for entry in os.scandir(pathutil.extended(env.profile_root)):
            if (
                entry.name.startswith(".")
                and entry.is_dir(follow_symlinks=False)
                and not _is_link(entry.stat(follow_symlinks=False))
            ):
                found.append((env.profile_root / entry.name, Kind.TREE))
    except OSError:
        log.warning("could not list %s for settings folders", env.profile_root)
    items = []
    for path, kind in sorted(found):
        name = path.name
        rebuilt = DOT_FOLDERS_REBUILT.get(name.lower(), ())
        if rebuilt is None or any(pathutil.is_within(path, other) for other in claimed):
            continue
        if config.is_excluded(name, name, is_dir=kind is Kind.TREE, path=path):
            continue
        exclude = [f"{glob.escape(name)}/{part}" for part in rebuilt] + _patterns_for(
            [other for other in claimed if pathutil.is_within(other, path)], env
        )
        items.append(Item(
            id=_free_id(result, f"dev:other:{name.lower()}"),
            category=Category.DEV_CONFIG,
            kind=kind,
            title=f"{name} (settings)",
            source_path=str(path),
            archive_path=f"secrets/{name}",
            sensitivity=Sensitivity.SECRET,
            record={"exclude": exclude} if exclude else None,
            restore=RestoreSpec(
                target=f"%USERPROFILE%\\{name}", strategy=RestoreStrategy.MERGE
            ),
        ))
    _measure_capture_items(items, config, env)
    for item in items:
        if item.action is not Action.CAPTURE or not item.file_count:
            continue
        if config.files_only:
            item.action, item.skip_reason = Action.SKIP, SkipReason.FILES_ONLY_MODE
        elif item.size_bytes > DOT_FOLDER_LIMIT and not config.all_app_settings:
            item.action, item.skip_reason = Action.SKIP, SkipReason.OPTIONAL
        result.items.append(item)


def _item_from_measurement(
    *,
    item_id: str,
    title: str,
    path: Path,
    measurement: TreeMeasurement,
    archive_path: str,
    restore_target: str,
) -> Item:
    item = Item(
        id=item_id,
        category=Category.USER_FILES,
        kind=Kind.TREE,
        title=title,
        source_path=str(path),
        archive_path=archive_path,
        size_bytes=measurement.size_bytes,
        file_count=measurement.file_count,
        compressible_bytes=measurement.compressible_bytes,
        skipped=list(measurement.skipped),
        notes=list(measurement.notes),
        restore=RestoreSpec(target=restore_target, strategy=RestoreStrategy.MERGE),
    )
    if not measurement.exists:
        item.action = Action.SKIP
        item.skip_reason = SkipReason.NOT_PRESENT
        item.restore = None
    elif measurement.file_count == 0:
        item.action = Action.SKIP
        synced = [group for group in measurement.skipped if group.reason is SkipReason.SYNCED]
        item.skip_reason = SkipReason.SYNCED if synced else SkipReason.EMPTY
    return item


# --- sync roots ------------------------------------------------------------
def _is_dormant(root: SyncRoot) -> bool:
    """True when a detected sync folder holds nothing and names no account.

    A leftover ``C:\\Users\\me\\OneDrive`` from a client that was never used
    looks identical to an active one until you look inside it.
    """
    return root.bytes_skipped == 0 and root.files_skipped == 0 and not root.account_hint


def _record_sync_roots(result: ScanResult) -> None:
    """Record each sync root as a reported (not captured) item.

    They belong in the manifest so the restore report can say *why* a folder is
    missing from the bundle and what the user should do about it.
    """
    for index, root in enumerate(result.sync_roots):
        result.items.append(
            Item(
                id=f"sync:{root.provider}:{index}",
                category=Category.USER_FILES,
                kind=Kind.REPORT,
                title=f"{root.label or root.provider} ({root.provider})",
                source_path=root.root,
                action=Action.SKIP,
                skip_reason=SkipReason.SYNCED,
                size_bytes=root.bytes_skipped,
                file_count=root.files_skipped,
                record={
                    "provider": root.provider,
                    "root": root.root,
                    "account_hint": root.account_hint,
                },
                record_public=True,
                restore=RestoreSpec(
                    target=root.root,
                    strategy=RestoreStrategy.GUIDED,
                    notes=["Content returns by signing in to the provider on the new machine."],
                ),
                notes=[
                    Note(
                        Severity.INFO,
                        (
                            f"Empty, and no {root.provider} account was found: "
                            "nothing to migrate and nothing to sign in to."
                            if _is_dormant(root)
                            else f"Not captured: this folder is synced by {root.provider}."
                        ),
                        f"Account: {root.account_hint}" if root.account_hint else None,
                    )
                ],
            )
        )


def _scan_unsynced(
    config: ScanConfig, env: Environment, result: ScanResult, progress: ProgressCallback | None
) -> None:
    """Back up what a sync folder holds that its client has not uploaded.

    Leaving a OneDrive folder out of the backup is only safe for the files
    OneDrive actually has. See :mod:`winmigrate.scan.unsynced`.
    """
    from . import unsynced as unsynced_mod  # noqa: PLC0415

    for index, root in enumerate(result.sync_roots):
        path = Path(root.root)
        if not path.is_dir() or _is_dormant(root):
            continue
        label = root.label or root.provider
        _emit(progress, f"Checking what {label} has not uploaded yet")
        found = unsynced_mod.count(path, env, config)
        report = next(
            (item for item in result.items if item.id == f"sync:{root.provider}:{index}"), None
        )
        if not found.readable:
            log.info("%s does not report which files it has uploaded", root.root)
            result.add_note(
                Severity.WARNING,
                f"{label} is not in the backup, and {root.provider} does not say whether "
                "everything in it has been uploaded",
                f"Check that it has finished syncing before the old machine goes: {root.root}",
            )
            if report is not None:
                report.notes.append(Note(
                    Severity.INFO,
                    f"{root.provider} does not say which files it has uploaded, so "
                    "none of this folder is in the backup. Make sure it has finished "
                    "syncing before the old machine goes.",
                ))
            continue
        log.info(
            "%s: %s%d file(s), %d bytes not uploaded yet", root.root,
            "" if found.complete else "at least ", found.files, found.bytes,
        )
        if found.complete and not found.files:
            continue
        floor = "" if found.complete else "at least "
        item = Item(
            id=f"files:unsynced:{index}",
            category=Category.USER_FILES,
            kind=Kind.TREE,
            title=f"{label} \u2014 not uploaded yet",
            source_path=str(path),
            archive_path=f"{UNSYNCED_ARCHIVE_PREFIX}/{unsynced_mod.archive_folder(path, env)}",
            size_bytes=found.bytes,
            file_count=found.files,
            compressible_bytes=found.compressible_bytes,
            # Read by the capture, which takes this folder's unsynced files
            # rather than walking it. Nothing here names a file.
            record={"unsynced_from": root.provider},
            restore=RestoreSpec(
                target=root.root,
                strategy=RestoreStrategy.MERGE,
                notes=[
                    f"Put back in the same folder, where {root.provider} uploads them "
                    "once you sign in. Where the new machine already has a different "
                    "file of the same name, this copy is kept beside it.",
                ],
            ),
            notes=[Note(
                Severity.WARNING,
                f"{floor}{found.files:,} file(s) in {label} are not in "
                f"{root.provider} yet, so they are in this backup instead.",
                None if found.complete else
                "Counting stopped early; the backup itself checks every file.",
            )],
        )
        result.items.append(item)
        if report is not None:
            report.notes.append(Note(
                Severity.INFO,
                f"Except {floor}{found.files:,} file(s) {root.provider} has not uploaded "
                "yet, which are backed up.",
            ))


def _add_sync_followups(result: ScanResult) -> None:
    for root in result.sync_roots:
        if _is_dormant(root):
            # An empty folder we cannot tie to an account has nothing to bring
            # back, so telling the user to sign in would be noise in the one
            # list that must stay worth reading.
            continue
        provider = root.provider
        result.followups.append(
            Followup(
                id=f"signin:{provider}:{pathutil.normalize_key(root.root)}",
                title=f"Sign in to {provider} on the new machine",
                why=(
                    f"{root.label or root.root} was not captured because it is already "
                    f"synced. Signing in brings it back without doubling the bundle."
                ),
                steps=[
                    f"Install and open the {provider} client on the new machine.",
                    f"Sign in{f' as {root.account_hint}' if root.account_hint else ''}.",
                    "Wait for the initial sync to finish before decommissioning the old machine.",
                    "Confirm the folder contents match before deleting anything.",
                ],
                category=Category.USER_FILES,
            )
        )


def _note_long_paths(result: ScanResult, long_path_count: int) -> None:
    if long_path_count:
        result.add_note(
            Severity.WARNING,
            f"{long_path_count} path(s) are at or beyond the classic 260-character limit",
            "Capture uses extended-length paths; third-party tools may not.",
        )


# --- software and Office ---------------------------------------------------
def _scan_software(
    env: Environment,
    result: ScanResult,
    progress: ProgressCallback | None,
    installation=None,
) -> None:
    """Inventory installed applications as a manifest record, not as files.

    Nothing is copied: what migrates is the *list*, so the target machine can
    reinstall from its own sources rather than carrying binaries that would be
    the wrong build, unlicensed, or simply out of date by the time they land.
    """
    from . import software as software_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Inventorying installed software")
    inventory = software_mod.scan_software(env)
    if installation is not None and installation.present:
        software_mod.flag_office_entries(inventory, installation.version)
    if not inventory.entries and not inventory.winget_export:
        for note in inventory.notes:
            result.add_note(Severity.WARNING, f"software inventory incomplete: {note}")
        return None

    result.items.append(
        Item(
            id="software:inventory",
            category=Category.SOFTWARE,
            kind=Kind.RECORD,
            title=f"Installed software ({len(inventory.entries)})",
            action=Action.CAPTURE,
            record=inventory.to_json(),
            restore=RestoreSpec(
                target="winget import",
                strategy=RestoreStrategy.GUIDED,
                notes=[
                    "Restore writes a winget import file; 'winmigrate reinstall' replays it.",
                ],
            ),
            notes=[
                Note(
                    Severity.INFO,
                    f"{len(inventory.reinstallable)} of {len(inventory.entries)} "
                    f"can be reinstalled by winget; {len(inventory.components)} are "
                    f"runtimes or drivers that come with whatever needs them",
                )
            ],
        )
    )
    for note in inventory.notes:
        result.add_note(Severity.WARNING, f"software inventory: {note}")

    portal = inventory.company_portal
    if portal is not None and portal.apps:
        named = sorted(app.name or app.matched for app in portal.apps if app.name or app.matched)
        result.followups.append(
            Followup(
                id="software:company_portal",
                title=f"Get your {len(portal.apps)} organisation program(s) from Company Portal",
                why=(
                    "These were installed by your organisation through Company Portal, "
                    "so that is where they come from on the new machine too -- in your "
                    "organisation's own version, with its settings and licence. If the "
                    "new machine is managed by your organisation they are left out of "
                    "the other install lists for that reason: "
                    + ", ".join(named[:12])
                    + (f" and {len(named) - 12} more" if len(named) > 12 else "")
                    + "."
                ),
                steps=[
                    "Sign in to the new machine with your work account, so it is "
                    "managed by your organisation.",
                    "Wait a while: programs your organisation requires install by "
                    "themselves.",
                    "For the rest, open WinMigrate-Reinstall\\company-portal-apps.html "
                    "in the restore folder and click each program you still want.",
                    "If Company Portal does not offer a program any more, ask your "
                    "IT department.",
                ],
                category=Category.SOFTWARE,
            )
        )

    launchers = inventory.launchers()
    if inventory.manual:
        components = len(inventory.components)
        office_covered = sum(1 for entry in inventory.entries if entry.covered_by_office)
        launcher_managed = len(inventory.launcher_managed)
        result.followups.append(
            Followup(
                id="software:manual",
                title=f"Reinstall {len(inventory.manual)} application(s) by hand",
                why=(
                    f"winget can reinstall {len(inventory.reinstallable)} of the "
                    f"{len(inventory.entries)} applications found. These are the rest"
                    + (
                        f", excluding {components} runtimes and drivers that arrive "
                        "with whatever needs them"
                        if components
                        else ""
                    )
                    + (
                        f" and {office_covered} Office entries covered by the Office "
                        "step below"
                        if office_covered
                        else ""
                    )
                    + (
                        f" and {launcher_managed} title(s) that come back through a "
                        "game launcher"
                        if launcher_managed
                        else ""
                    )
                    + ". The full list is written next to the restored files."
                ),
                steps=[
                    "Open WinMigrate-Reinstall\\reinstall-by-hand.md in the restore folder.",
                    "Work down the list, installing what you still want.",
                    "Being listed means it was on the old machine, not that you need it.",
                ],
                category=Category.SOFTWARE,
            )
        )

    for launcher, count in launchers.items():
        result.followups.append(
            Followup(
                id=f"software:launcher:{launcher.lower().replace(' ', '_').replace('.', '')}",
                title=f"Sign in to {launcher} to get {count} game(s) back",
                why=(
                    f"{count} title(s) were installed through {launcher}. They are not "
                    "carried in the bundle -- they re-download from your library once "
                    "you sign in, which is faster than copying them and keeps them "
                    "up to date."
                ),
                steps=[
                    f"Install {launcher} on the new machine (it is in the reinstall list).",
                    "Sign in to your account.",
                    "Re-download the titles you still play from your library.",
                ],
                category=Category.SOFTWARE,
            )
        )


def _measure_capture_items(items: list[Item], config: ScanConfig, env: Environment) -> None:
    """Fill in size and skip accounting for capture items so the preview is honest.

    The browser and dev-config scanners produce items without walking them;
    without this the preview would show every one as 0 bytes, which reads as a
    failed capture rather than an unmeasured one. Same walk capture will use, so
    the numbers match. Skipped items (files-only mode) and non-file kinds are
    left alone.
    """
    from .userfiles import measure_tree  # noqa: PLC0415

    for item in items:
        if item.action is not Action.CAPTURE or not item.source_path:
            continue
        source = Path(item.source_path)
        if item.kind is Kind.TREE:
            measurement = measure_tree(
                source, config_for_item(config, item), env, relative_base=env.profile_root
            )
            item.size_bytes = measurement.size_bytes
            item.file_count = measurement.file_count
            item.compressible_bytes = measurement.compressible_bytes
            item.skipped = list(measurement.skipped)
        elif item.kind is Kind.FILE:
            try:
                item.size_bytes = os.stat(pathutil.extended(source)).st_size
                item.file_count = 1
                if not compression.is_incompressible(source.name):
                    item.compressible_bytes = item.size_bytes
            except OSError:
                item.action = Action.SKIP
                item.skip_reason = SkipReason.UNREADABLE


def _scan_browsers(
    env: Environment, result: ScanResult, config: ScanConfig, progress: ProgressCallback | None
) -> None:
    """Capture browser profiles and report how their passwords come across."""
    from . import browsers as browsers_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Checking browsers")
    items, followups, notes = browsers_mod.scan_browsers(env, files_only=config.files_only)
    _measure_capture_items(items, config, env)
    result.items.extend(items)
    result.followups.extend(followups)
    result.notes.extend(notes)


def _scan_notepad(
    env: Environment, result: ScanResult, config: ScanConfig, progress: ProgressCallback | None
) -> None:
    """Capture Notepad's running session -- the tabs never saved to a file."""
    from . import notepad as notepad_mod  # noqa: PLC0415 -- optional stage

    if not config.include_notepad:
        return
    _emit(progress, "Checking Notepad session")
    items, followups = notepad_mod.scan_notepad(env, files_only=config.files_only)
    _measure_capture_items(items, config, env)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_displays(
    env: Environment, result: ScanResult, progress: ProgressCallback | None
) -> None:
    """Record how the screens are arranged, per set of screens."""
    from . import displays as displays_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Reading monitor arrangements")
    items, followups = displays_mod.scan_displays(env)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_wallpaper(
    env: Environment, result: ScanResult, config: ScanConfig,
    progress: ProgressCallback | None,
) -> None:
    """Carry the desktop background -- the picture, or Spotlight."""
    from . import wallpaper as wallpaper_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Reading the desktop background")
    items, followups = wallpaper_mod.scan_wallpaper(env)
    # It is one image and it is measured by the scanner, but it goes through
    # the same accounting as everything else so the size on the confirm page is
    # the size of the bundle.
    _measure_capture_items(items, config, env)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_personalization(
    env: Environment, result: ScanResult, progress: ProgressCallback | None
) -> None:
    """Carry how Windows looks and responds: Ease of Access, layout, colours."""
    from . import personalization as personalization_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Reading how Windows is set up")
    items, followups = personalization_mod.scan_personalization(env)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_notifications(
    env: Environment, result: ScanResult, progress: ProgressCallback | None
) -> None:
    """Which programs may show notifications, and how."""
    from . import notifications as notifications_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Reading notification preferences")
    items, followups = notifications_mod.scan_notifications(env)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_startup(
    env: Environment, result: ScanResult, config: ScanConfig,
    progress: ProgressCallback | None,
) -> None:
    """Carry what starts at login: the Startup folder and the Run key."""
    from . import startup as startup_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Reading what starts when you log in")
    items, followups = startup_mod.scan_startup(env)
    _measure_capture_items(items, config, env)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_app_data(
    env: Environment, result: ScanResult, config: ScanConfig,
    progress: ProgressCallback | None,
) -> None:
    """Carry the named AppData locations -- mail, templates, pinned folders."""
    from . import appdata as appdata_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Checking program data")
    items, followups = appdata_mod.scan_app_data(env, files_only=config.files_only)
    _measure_capture_items(items, config, env)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_found_app_settings(
    env: Environment, result: ScanResult, config: ScanConfig,
    progress: ProgressCallback | None,
) -> None:
    """Settings of programs no table names: AppData folders and registry keys.

    After everything else, because what it takes is what nothing else in the
    plan carries, and matched against the software inventory taken earlier.
    """
    from . import appdiscovery, appregistry  # noqa: PLC0415 -- optional stage

    programs = appdiscovery.programs_from(result.items)
    _emit(progress, "Looking for other programs' settings")
    claimed = [
        item.source_path for item in result.items
        if item.source_path and item.kind in (Kind.TREE, Kind.FILE)
    ]
    try:
        items, notes = appdiscovery.scan_discovered(env, config, claimed, programs)
    except Exception:  # noqa: BLE001 -- an optional stage must not cost the scan
        log.warning("looking for program settings failed", exc_info=True)
        items, notes = [], []
    result.items.extend(items)
    result.notes.extend(notes)
    _emit(progress, "Reading programs' registry settings")
    try:
        items, notes = appregistry.scan_registry(env, config, programs)
    except Exception:  # noqa: BLE001
        log.warning("reading program registry settings failed", exc_info=True)
        items, notes = [], []
    result.items.extend(items)
    result.notes.extend(notes)
    log.info(
        "program settings found: %d folder(s), %d registry key(s)",
        sum(1 for i in result.items if i.id.startswith("appdata:found:")),
        sum(1 for i in result.items if i.id.startswith(appregistry.ID_PREFIX)),
    )


def _scan_windhawk(
    env: Environment, result: ScanResult, progress: ProgressCallback | None
) -> None:
    """Windhawk's mods and settings, through Windhawk's own backup command."""
    from . import windhawk as windhawk_mod  # noqa: PLC0415 -- optional stage

    try:
        if windhawk_mod.find_install(env) is None:
            return
        _emit(progress, "Backing up Windhawk mods")
        items, followups = windhawk_mod.scan_windhawk(env)
    except Exception:  # noqa: BLE001 -- one program's backup must not stop the scan
        log.exception("could not back up Windhawk")
        return
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_shell(
    env: Environment, result: ScanResult, config: ScanConfig,
    progress: ProgressCallback | None,
) -> None:
    """Carry the taskbar, the desktop layout and the Start menu."""
    from . import shell as shell_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Reading your taskbar and desktop layout")
    items, followups = shell_mod.scan_shell(env)
    _measure_capture_items(items, config, env)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_credentials(
    env: Environment, result: ScanResult, config: ScanConfig,
    progress: ProgressCallback | None,
) -> None:
    """Say what Credential Manager holds. Windows exports it, not us."""
    from .. import credentials as credentials_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Checking saved Windows sign-ins")
    items, followups = credentials_mod.scan_credentials(env, files_only=config.files_only)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_associations(
    env: Environment, result: ScanResult, progress: ProgressCallback | None
) -> None:
    """Write down which program opens which file. Windows will not let us set it."""
    from . import associations as associations_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Reading which program opens which file")
    items, followups = associations_mod.scan_associations(env)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_tasks(
    env: Environment, result: ScanResult, progress: ProgressCallback | None
) -> None:
    """Write down the scheduled tasks somebody made. Nothing is re-created."""
    from . import tasks as tasks_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Reading scheduled tasks")
    items, followups = tasks_mod.scan_tasks(env)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_dev_config(
    env: Environment, result: ScanResult, config: ScanConfig, progress: ProgressCallback | None
) -> None:
    """Capture developer and credential config -- the encrypted-only material."""
    from . import devconfig as devconfig_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Checking developer configuration")
    items, notes = devconfig_mod.scan_dev_config(env, files_only=config.files_only)
    _measure_capture_items(items, config, env)
    result.items.extend(items)
    result.notes.extend(notes)

    captured_secret = [
        item for item in items if item.is_secret and item.action is Action.CAPTURE
    ]
    if captured_secret:
        result.followups.append(
            Followup(
                id="dev:secrets",
                title="Check the developer credentials that were migrated",
                why=(
                    f"{len(captured_secret)} credential location(s) (SSH keys, cloud "
                    "credentials and the like) were captured into the encrypted bundle "
                    "only. They restore to their original paths; some still need a step "
                    "from you."
                ),
                steps=[
                    "SSH keys restore to ~/.ssh -- check their permissions are still "
                    "restrictive on the new machine.",
                    "Cloud CLIs (aws, az, gcloud) may prompt to re-authenticate even "
                    "with the config in place.",
                    "Rotate anything you would rather not have travelled, now that it "
                    "is on a second machine.",
                ],
                category=Category.DEV_CONFIG,
            )
        )


def _scan_system_settings(
    env: Environment, result: ScanResult, progress: ProgressCallback | None
) -> None:
    from . import syssettings as syssettings_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Reading system settings")
    items, followups = syssettings_mod.scan_system_settings(env)
    result.items.extend(items)
    result.followups.extend(followups)


def _scan_wifi(
    env: Environment, result: ScanResult, config: ScanConfig, progress: ProgressCallback | None
) -> None:
    from . import wifi as wifi_mod  # noqa: PLC0415 -- optional stage

    if not config.include_wifi:
        return
    _emit(progress, "Reading Wi-Fi profiles")
    items, followups = wifi_mod.scan_wifi(env, config.include_wifi, config.files_only)
    result.items.extend(items)
    result.followups.extend(followups)


def _detect_office(env: Environment, progress: ProgressCallback | None):
    """Detect Office so it can be reinstalled -- never so its key can be taken."""
    from . import office as office_mod  # noqa: PLC0415 -- optional stage

    _emit(progress, "Detecting Microsoft Office")
    return office_mod.detect(env)


def _record_office(result: ScanResult, installation) -> None:
    """Record the Office installation and how the user reactivates it."""
    from . import office as office_mod  # noqa: PLC0415

    if not installation.present:
        return

    result.items.append(
        Item(
            id="office:installation",
            category=Category.OFFICE,
            kind=Kind.RECORD,
            title=", ".join(installation.titles) or "Microsoft Office",
            action=Action.CAPTURE,
            record=installation.to_json(),
            restore=RestoreSpec(
                target="Office Deployment Tool",
                strategy=RestoreStrategy.GUIDED,
                notes=["Restore writes a matching configuration.xml; you run setup.exe."],
            ),
            notes=[
                Note(
                    Severity.INFO,
                    f"{installation.platform or 'unknown bitness'}, "
                    f"{installation.client_culture or 'unknown language'}, "
                    f"channel {installation.channel or 'unknown'}",
                )
            ],
        )
    )

    steps = list(office_mod.REACTIVATION_STEPS.get(
        installation.activation_type, office_mod.REACTIVATION_STEPS["unknown"]
    ))
    hints = installation.key_hints()
    if hints and installation.activation_type == "retail":
        # Office and Visio install together and carry different keys; one hint
        # would send the user looking for the wrong one.
        listed = "; ".join(f"{product} ends in {hint}" for product, hint in hints)
        steps.append(f"Installed key(s): {listed} -- use these to recognise the right ones.")
    unactivated = [lic.product for lic in installation.licences if not lic.is_activated]
    if unactivated:
        steps.append(
            "Note: "
            + ", ".join(unactivated)
            + " is not currently activated on this machine either "
            "(ospp reports a notification state), so this was already outstanding."
        )
    result.followups.append(
        Followup(
            id="office:reactivate",
            title="Reinstall and reactivate Office",
            why=(
                f"Office ({installation.activation_type} licence) is not carried in the "
                "bundle. WinMigrate records what to install; activation needs you. "
                "No product key is copied or recoverable from this bundle."
            ),
            steps=steps,
            category=Category.OFFICE,
        )
    )
