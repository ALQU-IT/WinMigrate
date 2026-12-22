"""Where things from the old machine belong on this one.

Two questions a file copy does not ask, and both went wrong quietly:

* **Where is the Desktop here?** ``C:\\Users\\me\\Desktop`` is only where it
  usually is. See :func:`known_folder_targets`.
* **What is the profile called here?** Settings are full of the old one's
  path. See :func:`translate_profile_paths`.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from .platform_win import KNOWN_FOLDERS, Environment
from .util import paths as pathutil

log = logging.getLogger(__name__)

USER_FILES_PREFIX = "data/user_files/"


def known_folder_targets(
    manifest: dict[str, Any], destination: Path, env: Environment
) -> dict[str, Path]:
    """Archive prefix -> this machine's own Desktop, Documents and the rest.

    A new Windows 11 set up with a Microsoft account keeps the Desktop,
    Documents and Pictures in OneDrive, and anybody can have moved their
    Documents to another drive. Files put into the plain profile folder then
    are on the disk and nowhere the person looks. So Windows is asked -- when
    the restore goes into a profile; a restore into any other folder keeps
    everything inside it.

    Only folders that are somewhere else than usual are listed. Which archive
    path is which folder is decided by the item's id, never by its name: the
    old machine's Documents can have been called anything.
    """
    if pathutil.normalize_key(env.profile_root) != pathutil.normalize_key(destination):
        return {}
    prefixes = {
        folder_id: USER_FILES_PREFIX + fallback
        for folder_id, (_value, fallback, _title) in KNOWN_FOLDERS.items()
    }
    for item in manifest.get("items", []):
        if not isinstance(item, dict):
            continue
        kind, _, folder_id = str(item.get("id", "")).partition(":")
        if kind == "files" and folder_id in prefixes and item.get("archive_path"):
            prefixes[folder_id] = str(item["archive_path"])

    found: dict[str, Path] = {}
    for folder_id, prefix in prefixes.items():
        name = prefix[len(USER_FILES_PREFIX):] if prefix.startswith(USER_FILES_PREFIX) else ""
        if not name:
            continue
        try:
            folder = env.known_folder(folder_id)
            # On a drive that is not connected it is not a place to put
            # somebody's only copy.
            reachable = folder.is_dir() or folder.parent.is_dir()
        except Exception:  # noqa: BLE001 -- not knowing means the usual place
            log.warning("could not tell where %s is here", folder_id, exc_info=True)
            continue
        if pathutil.normalize_key(folder) == pathutil.normalize_key(destination / name):
            continue
        if not reachable:
            log.warning("%s is set to %s, which cannot be reached", folder_id, folder)
            continue
        found.setdefault(prefix, folder)
    return found


def translate_profile_paths(manifest: dict[str, Any] | None, destination: Path) -> None:
    """Rewrite the old profile's path in the recorded settings to this one's.

    With a different user name, a setting naming the old profile points at a
    folder that does not exist here: login programs count as not installed,
    PATH entries are dropped, and variables are set to nowhere. Done once, in
    the restored copy of the list, so that everything reading a record later --
    the second look after the install included -- agrees.
    """
    old = old_profile(manifest)
    if not old or pathutil.normalize_key(old) == pathutil.normalize_key(destination):
        return
    for item in manifest.get("items", []):
        if (
            isinstance(item, dict)
            and str(item.get("id", "")).startswith("settings:")
            and item.get("record") is not None
        ):
            item["record"] = pathutil.translate(item["record"], old, destination)


def old_profile(manifest: dict[str, Any] | None) -> str:
    """The profile folder the backup was made from, or ''."""
    source = (manifest or {}).get("source")
    return str(source.get("profile_path") or "") if isinstance(source, dict) else ""


def is_a_profile(destination: Path, env: Environment) -> bool:
    """Is this folder the profile of the account whose settings ``env`` holds?"""
    return pathutil.normalize_key(env.profile_root) == pathutil.normalize_key(destination)
