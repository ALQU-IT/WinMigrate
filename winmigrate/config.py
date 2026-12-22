"""Scan/capture configuration: what to look at, what to leave out.

Exclusion patterns follow one simple rule so a user can predict them:

* a pattern **without** ``/`` matches any single path segment -- ``node_modules``
  excludes every directory with that name, ``*.tmp`` every file so named;
* a pattern **with** ``/`` is matched (fnmatch-style, ``*`` crossing separators)
  against the path relative to the profile root, e.g.
  ``AppData/Local/Temp/*``. Backslashes work too.

Matching is case-insensitive, because the filesystem being scanned is.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import ConfigError

#: Junk, caches and OS artefacts. Excluded unconditionally; the report says how
#: much they came to so the number is never a mystery.
EXCLUDE_ALWAYS: tuple[str, ...] = (
    "Thumbs.db",
    "desktop.ini",
    "ehthumbs.db",
    "~$*",
    "*.tmp",
    "*.temp",
    "hiberfil.sys",
    "pagefile.sys",
    "swapfile.sys",
    "NTUSER.DAT*",
    "ntuser.dat*",
    "$RECYCLE.BIN",
    "System Volume Information",
    "AppData/Local/Temp/*",
    "AppData/Local/Microsoft/Windows/INetCache/*",
    "AppData/Local/Microsoft/Windows/Explorer/*",
    "AppData/Local/Microsoft/Windows/WebCache/*",
    "AppData/Local/CrashDumps/*",
    "AppData/Local/Packages/*/LocalCache/*",
    "AppData/Local/Google/Chrome/User Data/*/Cache/*",
    "AppData/Local/pip/cache/*",
    "AppData/Local/npm-cache/*",
)

#: Browser credential and cookie stores, never carried in a profile copy.
#:
#: For the Chromium family these are bound to the source machine by DPAPI, so
#: they would be useless on the new one anyway. Firefox's are not: ``key4.db``
#: holds the key that unwraps ``logins.json``, wrapped in turn by the primary
#: password -- which is empty for almost everyone. Copied together to another
#: machine they yield every saved password in plaintext, with nothing asked of
#: whoever holds the bundle. That is precisely what WinMigrate refuses to build,
#: so the profile copy must not smuggle it in through the back door: passwords
#: move by the browser's own export, behind the browser's own re-authentication,
#: or they stay where they are.
#:
#: This list is not subject to ``--include``. Every other exclusion is a
#: judgement about size or usefulness that the user may overrule; this one is a
#: promise the tool makes about what a bundle can contain, and a wide pattern
#: like ``--include *.json`` must not quietly cancel it.
EXCLUDE_CREDENTIAL_STORES: tuple[str, ...] = (
    # Chromium family (Chrome, Edge, Brave, Vivaldi, Opera).
    "Login Data",
    "Login Data-journal",
    "Login Data For Account",
    "Login Data For Account-journal",
    "Cookies",
    "Cookies-journal",
    # Firefox family. logins.json is the password store and key4.db the key
    # that opens it; either alone is inert, so both are refused.
    "logins.json",
    "logins-backup.json",
    "signons.sqlite",
    "key3.db",
    "key4.db",
    "cookies.sqlite",
    "cookies.sqlite-wal",
    "cookies.sqlite-shm",
    "cookies.sqlite-journal",
)

#: Regenerable build/dependency output. Excluded by default but reported and
#: re-includable with ``--include-regenerable``; these are the directories that
#: otherwise dominate a developer's bundle.
EXCLUDE_REGENERABLE: tuple[str, ...] = (
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".gradle",
    ".nuget",
    "bin",
    "obj",
    "target",
    "dist",
    "build",
    ".next",
    ".cache",
    # Chromium-family and Firefox cache directories -- regenerable, and the
    # bulk of a browser profile's size.
    "Cache",
    "Cache_Data",
    "cache2",
    "Code Cache",
    "GPUCache",
    "GrShaderCache",
    "ShaderCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "GraphiteDawnCache",
    "Service Worker",
    "component_crx_cache",
    "Crashpad",
    "Media Cache",
)

#: Known folders captured by default, in report order.
DEFAULT_KNOWN_FOLDERS: tuple[str, ...] = (
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "music",
    "videos",
    "favorites",
    "links",
    "saved_games",
    "contacts",
)

#: Profile-root directories that are never treated as "other user data".
PROFILE_DIRS_NOT_USER_DATA: frozenset[str] = frozenset(
    {
        "appdata",
        "application data",
        "local settings",
        "cookies",
        "recent",
        "nethood",
        "printhood",
        "sendto",
        "start menu",
        "templates",
        "my documents",
        "intelgraphicsprofiles",
    }
)

#: Profile-root folders that a cloud client owns. Matched as a prefix, because
#: a work account's folder is "OneDrive - Contoso" and a personal one is plain
#: "OneDrive" -- an exact-match list catches only the second, which is how a
#: work folder ends up captured in full while the SharePoint library beside it
#: is left out.
#:
#: Matching the name is not on its own a reason to skip anything. It decides
#: whether a folder that no sync client claims is worth remarking on: a
#: "OneDrive - Contoso" that OneDrive has never heard of is either a signed-out
#: client or an abandoned folder full of the only copy of something, and the
#: two want opposite handling. So it is captured and said out loud.
CLOUD_FOLDER_PREFIXES: tuple[str, ...] = ("onedrive",)


def looks_like_cloud_folder(name: str) -> bool:
    """True when a profile-root folder is named the way a sync client names one."""
    lowered = name.strip().lower()
    return any(
        lowered == prefix or lowered.startswith(prefix + " ")
        for prefix in CLOUD_FOLDER_PREFIXES
    )


@dataclass(slots=True)
class ScanConfig:
    """Everything that changes what a scan reports."""

    profile_root: Path | None = None
    known_folders: tuple[str, ...] = DEFAULT_KNOWN_FOLDERS
    include_other_profile_dirs: bool = True
    skip_synced: bool = True
    include_regenerable: bool = False
    files_only: bool = False
    follow_reparse_points: bool = False
    extra_excludes: tuple[str, ...] = ()
    extra_includes: tuple[str, ...] = ()  # patterns that override an exclusion
    #: Names of exclusion presets applied, for the report only (not matching).
    active_presets: tuple[str, ...] = ()
    #: Inventory installed software and Office. Costs a winget and a PowerShell
    #: call, so it can be switched off for a quick file-only scan.
    include_software: bool = True

    #: Wi-Fi profiles include the network passwords, so they are opt-in.
    include_wifi: bool = False

    #: Notepad's running session -- the tabs never saved to a file. On by
    #: default because nothing else in a migration carries them and they are
    #: gone with the old machine; opt out with ``--no-notepad`` for the one
    #: case that matters, an unsaved tab holding something you would rather
    #: did not travel at all.
    include_notepad: bool = True

    #: Take every program-data folder and registry key the scan found, not just
    #: the ones it is sure about. Without it, a folder that matches no
    #: installed program, or that is unusually large, is offered unticked
    #: (skip reason ``optional``) rather than captured.
    all_app_settings: bool = False

    #: Walk excluded/synced subtrees to report how many bytes they came to.
    #: Honest numbers cost one extra stat pass; ``--fast`` turns it off.
    measure_skipped: bool = True

    #: Populated by :meth:`compiled_excludes`; cached to keep the walk cheap.
    _exclude_cache: tuple[tuple[str, ...], tuple[str, ...]] | None = field(
        default=None, repr=False, compare=False
    )

    def compiled_excludes(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """Return ``(segment_patterns, path_patterns)``, both lowercased."""
        if self._exclude_cache is None:
            patterns = list(EXCLUDE_ALWAYS) + list(self.extra_excludes)
            if not self.include_regenerable:
                patterns += list(EXCLUDE_REGENERABLE)
            # Slashes first: "Documents\\Big\\*" is how a path is written on
            # Windows, and sorted by its forward slashes it has none -- so it
            # was taken for a file name and silently matched nothing.
            patterns = [p.lower().replace("\\", "/") for p in patterns]
            segments = tuple(p for p in patterns if "/" not in p)
            full = tuple(p for p in patterns if "/" in p)
            self._exclude_cache = (segments, full)
        return self._exclude_cache

    def is_excluded(self, relative_posix: str, name: str) -> bool:
        """True when a path (relative to the profile root) is excluded."""
        lowered_name = name.lower()
        lowered_path = relative_posix.lower()
        # Checked before --include: this exclusion is a guarantee about what a
        # bundle can hold, not a default the user is overruling.
        for pattern in EXCLUDE_CREDENTIAL_STORES:
            if fnmatch.fnmatchcase(lowered_name, pattern.lower()):
                return True
        for pattern in self.extra_includes:
            lowered_pattern = pattern.lower().replace("\\", "/")
            if "/" in lowered_pattern:
                if fnmatch.fnmatchcase(lowered_path, lowered_pattern):
                    return False
            elif fnmatch.fnmatchcase(lowered_name, lowered_pattern):
                return False
        segments, full = self.compiled_excludes()
        for pattern in segments:
            if fnmatch.fnmatchcase(lowered_name, pattern):
                return True
        for pattern in full:
            if fnmatch.fnmatchcase(lowered_path, pattern):
                return True
        return False

    def with_excludes(self, patterns: tuple[str, ...] | list[str]) -> "ScanConfig":
        """A copy that also leaves out ``patterns``, for one item's own walk.

        An item that knows more about its folder than the global rules do -- a
        program's data folder, where ``Logs`` and ``Local Storage`` are noise
        or sign-in tokens rather than somebody's files -- excludes them for its
        own tree without touching anybody else's Documents.
        """
        if not patterns:
            return self
        copy = dataclasses.replace(self, _exclude_cache=None)
        copy.extra_excludes = tuple(self.extra_excludes) + tuple(patterns)
        return copy

    def is_regenerable(self, name: str) -> bool:
        """True when a directory name is regenerable build/dependency output."""
        lowered = name.lower()
        return any(fnmatch.fnmatchcase(lowered, pattern.lower()) for pattern in EXCLUDE_REGENERABLE)


def config_for_item(config: ScanConfig, item: Any) -> ScanConfig:
    """The rules one item's tree is walked by: the global ones plus its own.

    An item names extra exclusions in ``record["exclude"]``. The preview and
    the capture both come through here, so what one counts the other takes.
    """
    record = getattr(item, "record", None)
    patterns = record.get("exclude") if isinstance(record, dict) else None
    if not isinstance(patterns, list):
        return config
    return config.with_excludes([str(p) for p in patterns if isinstance(p, str) and p])


def load_config_file(path: os.PathLike[str] | str) -> dict[str, Any]:
    """Load a JSON config file of ScanConfig overrides."""
    file_path = Path(os.fspath(path))
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {file_path}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"config file is not valid JSON: {file_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"config file must contain a JSON object: {file_path}")
    return data


def config_from_dict(data: dict[str, Any], base: ScanConfig | None = None) -> ScanConfig:
    """Apply a dict of overrides onto a :class:`ScanConfig`."""
    config = base or ScanConfig()
    known = {
        "profile_root",
        "known_folders",
        "include_other_profile_dirs",
        "skip_synced",
        "include_regenerable",
        "files_only",
        "follow_reparse_points",
        "extra_excludes",
        "extra_includes",
        "measure_skipped",
        "include_software",
        "include_wifi",
        "include_notepad",
        "all_app_settings",
        "exclude_presets",  # resolved by the CLI into exclusion patterns
    }
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"unknown config keys: {', '.join(sorted(unknown))}")
    for key, value in data.items():
        if key == "exclude_presets":
            continue  # not a ScanConfig field; handled where presets are resolved
        if key == "profile_root":
            value = Path(value)
        elif key in {"known_folders", "extra_excludes", "extra_includes"}:
            value = tuple(value)
        setattr(config, key, value)
    config._exclude_cache = None
    return config
