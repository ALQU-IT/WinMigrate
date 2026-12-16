"""Windows platform access, wrapped so the scan stage stays testable.

Every Windows-specific read (registry, known folders, file attributes) goes
through :class:`Environment`. On Windows the live implementation uses ``winreg``
and ``os.stat``; elsewhere -- development hosts and the test suite -- an
``Environment`` can be built over a fixture profile tree with a supplied
registry dictionary, so the scan logic itself is exercised on any OS.
"""

from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .util import paths as pathutil

# --- Win32 file attribute bits we care about -------------------------------
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000

#: A file with any of these set has no local content: reading it would make a
#: sync client download it. We record such files and skip their bytes.
CLOUD_PLACEHOLDER_MASK = (
    FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)

#: What the Cloud Files API says about a file in a sync folder (OneDrive,
#: and any other client built on it). See :meth:`Environment.sync_state`.
CF_STATE_PLACEHOLDER = 0x01
CF_STATE_SYNC_ROOT = 0x02
CF_STATE_IN_SYNC = 0x08
CF_STATE_INVALID = 0xFFFFFFFF

#: The Cloud Files reparse tags, IO_REPARSE_TAG_CLOUD and _CLOUD_1 to _F: one
#: tag with a nibble that varies. Every file and folder a Cloud Files client
#: manages -- OneDrive, and iCloud, Dropbox and Google Drive too -- carries one
#: for as long as the client knows about it, downloaded or not.
REPARSE_TAG_CLOUD = 0x9000001A
REPARSE_TAG_CLOUD_MASK = 0xFFFF0FFF


def is_link(attributes: int, tag: int) -> bool:
    """Is this entry a junction or symbolic link -- somewhere else, not here?

    A reparse point is not automatically one. A file in a Dropbox or iCloud
    folder is a reparse point too, with a Cloud Files tag, and it is an
    ordinary file with its bytes on this disk. Treating every reparse point as
    a link skipped those folders whole, reported as "a junction", on any
    machine where Windows shows the tags to this program.

    Only the cloud tags are let through. Anything else with the attribute is
    still treated as a link, as it always was: a tag this does not know is
    not one to walk into on a guess.
    """
    if not attributes & FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    return (tag & REPARSE_TAG_CLOUD_MASK) != REPARSE_TAG_CLOUD

log = logging.getLogger(__name__)

HKCU = "HKCU"
HKLM = "HKLM"
#: Every signed-in account's registry, by SID. Read to find out who is signed
#: in, and written through when the profile is not this process's own.
HKU = "HKU"

USER_SHELL_FOLDERS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
SHELL_FOLDERS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"

#: Known folder id -> (registry value name under User Shell Folders,
#: profile-relative fallback, human title).
KNOWN_FOLDERS: dict[str, tuple[str, str, str]] = {
    "desktop": ("Desktop", "Desktop", "Desktop"),
    "documents": ("Personal", "Documents", "Documents"),
    "downloads": ("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads", "Downloads"),
    "pictures": ("My Pictures", "Pictures", "Pictures"),
    "music": ("My Music", "Music", "Music"),
    "videos": ("My Video", "Videos", "Videos"),
    "favorites": ("Favorites", "Favorites", "Favorites"),
    "links": ("{BFB9D5E0-C6A9-404C-B2B2-AE6DB6AF4968}", "Links", "Links"),
    "saved_games": ("{4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4}", "Saved Games", "Saved Games"),
    "searches": ("{7D1D3A04-DEBB-4115-95CF-2F29DA2920DA}", "Searches", "Searches"),
    "contacts": ("{56784854-C6CB-462B-8169-88E350ACB882}", "Contacts", "Contacts"),
}


@dataclass(slots=True)
class Environment:
    """The machine as the scan stage sees it.

    ``registry`` short-circuits live reads. Keys are ``"HKCU\\Some\\Key"`` and
    values are ``{value_name: value}`` dicts; a fixture can therefore describe
    OneDrive accounts, shell folder redirection and so on without a Windows box.
    """

    profile_root: Path
    environ: dict[str, str] = field(default_factory=lambda: dict(os.environ))
    registry: dict[str, dict[str, Any]] | None = None
    is_windows: bool = field(default_factory=lambda: sys.platform == "win32")
    #: The SID of the profile's owner, when that is not the account this
    #: process runs as: "HKCU" then means their registry, under HKEY_USERS.
    #: See :mod:`winmigrate.accounts`.
    user_sid: str | None = None
    #: The profile's owner is somebody else and is not signed in, so their
    #: registry is not open. "HKCU" then reads as empty and refuses writes --
    #: the alternative is the running account's registry, which is the wrong
    #: person's.
    personal_registry_unreachable: bool = False
    #: A fixture's answers to :meth:`sync_state`, by normalized path. Unused on
    #: a live machine, which asks Windows.
    cloud_states: dict[str, int] | None = None

    @property
    def other_account(self) -> bool:
        """Is the profile somebody else's than the account running this?"""
        return bool(self.user_sid) or self.personal_registry_unreachable

    # -- construction -------------------------------------------------------
    @classmethod
    def live(cls) -> "Environment":
        """The real current user's environment."""
        profile = os.environ.get("USERPROFILE") or os.path.expanduser("~")
        return cls(profile_root=Path(profile))

    @classmethod
    def rooted(cls, profile_root: os.PathLike[str] | str) -> "Environment":
        """The real machine, reading a profile other than the signed-in one.

        Live registry, live platform -- only the profile paths are moved. The
        caveat is inherent rather than a choice: HKCU is whichever user is
        signed in, so account-shaped details (a browser's e-mail, OneDrive's
        account) belong to them and not to the profile being read. Everything
        machine-wide -- installed software, Office, where a browser is
        installed -- is the same either way, and a fixture would have none of it.
        """
        root = Path(os.fspath(profile_root))
        environ = dict(os.environ)
        environ["USERPROFILE"] = str(root)
        environ["APPDATA"] = str(root / "AppData" / "Roaming")
        environ["LOCALAPPDATA"] = str(root / "AppData" / "Local")
        return cls(profile_root=root, environ=environ)

    @classmethod
    def fixture(
        cls,
        profile_root: os.PathLike[str] | str,
        registry: dict[str, dict[str, Any]] | None = None,
        environ: dict[str, str] | None = None,
    ) -> "Environment":
        """An environment rooted at a fake profile tree, for tests and dev runs."""
        root = Path(os.fspath(profile_root))
        env = dict(environ or {})
        env.setdefault("USERPROFILE", str(root))
        env.setdefault("APPDATA", str(root / "AppData" / "Roaming"))
        env.setdefault("LOCALAPPDATA", str(root / "AppData" / "Local"))
        return cls(profile_root=root, environ=env, registry=registry or {}, is_windows=False)

    # -- registry -----------------------------------------------------------
    def read_registry_value(self, hive: str, key: str, name: str) -> Any | None:
        """Read a single registry value, or ``None`` if absent/unreadable."""
        values = self.read_registry_key(hive, key)
        if values is None:
            return None
        return values.get(name)

    def read_registry_key(self, hive: str, key: str) -> dict[str, Any] | None:
        """Read every value under a key, or ``None`` if the key is absent."""
        if self.registry is not None:
            return self.registry.get(f"{hive}\\{key}")
        if not self.is_windows or self._unreachable(hive):
            return None
        return self._read_live_registry_key(hive, key)

    def write_registry_value(self, hive: str, key: str, name: str, value: str) -> bool:
        """Write one string value. True when it was written.

        The first of three writes in the whole Environment, and deliberately
        narrow: one value at a time, one type each, and against a fixture each
        records the write rather than performing one. Everything else reads.
        """
        if self.registry is not None:
            self.registry.setdefault(f"{hive}\\{key}", {})[name] = value
            return True
        if not self.is_windows or self._unreachable(hive):
            return False
        import winreg  # noqa: PLC0415 -- Windows-only import

        try:
            with winreg.CreateKeyEx(
                *self._where(hive, key), 0, winreg.KEY_SET_VALUE
            ) as handle:
                # REG_EXPAND_SZ so a value containing %USERPROFILE% keeps
                # meaning what it meant, rather than being frozen to the path it
                # happened to have on the machine it came from.
                kind = winreg.REG_EXPAND_SZ if "%" in value else winreg.REG_SZ
                winreg.SetValueEx(handle, name, 0, kind, value)
            return True
        except OSError as exc:
            log.warning("could not write %s\\%s\\%s: %s", hive, key, name, exc)
            return False

    def write_registry_dword(self, hive: str, key: str, name: str, value: int) -> bool:
        """Write one number. True when it was written.

        The second and last write here, and it exists for one value: the
        desktop's background *type*, which Windows keeps as a number and which
        decides whether the machine shows a picture, a colour, or Spotlight.
        Writing "3" as text into it leaves Windows reading a string where it
        expects a DWORD, which it treats as no answer at all.
        """
        if self.registry is not None:
            self.registry.setdefault(f"{hive}\\{key}", {})[name] = int(value)
            return True
        if not self.is_windows or self._unreachable(hive):
            return False
        import winreg  # noqa: PLC0415 -- Windows-only import

        try:
            with winreg.CreateKeyEx(
                *self._where(hive, key), 0, winreg.KEY_SET_VALUE
            ) as handle:
                winreg.SetValueEx(handle, name, 0, winreg.REG_DWORD, int(value))
            return True
        except OSError as exc:
            log.warning("could not write %s\\%s\\%s: %s", hive, key, name, exc)
            return False

    def write_registry_binary(self, hive: str, key: str, name: str, value: bytes) -> bool:
        """Write one blob. True when it was written.

        The third and last write here. Windows keeps the taskbar's pinned list
        and the desktop's icon positions as opaque binary -- there is no
        documented shape to rebuild them from, and the only honest way to carry
        them is to carry the bytes. Nothing in this file interprets them.
        """
        if self.registry is not None:
            self.registry.setdefault(f"{hive}\\{key}", {})[name] = bytes(value)
            return True
        if not self.is_windows or self._unreachable(hive):
            return False
        import winreg  # noqa: PLC0415 -- Windows-only import

        try:
            with winreg.CreateKeyEx(
                *self._where(hive, key), 0, winreg.KEY_SET_VALUE
            ) as handle:
                winreg.SetValueEx(handle, name, 0, winreg.REG_BINARY, bytes(value))
            return True
        except OSError as exc:
            log.warning("could not write %s\\%s\\%s: %s", hive, key, name, exc)
            return False

    def read_registry_typed(self, hive: str, key: str) -> dict[str, tuple[str, Any]] | None:
        """Every value under a key with its type, or ``None`` if the key is absent.

        Types are ``sz``, ``expand_sz``, ``multi_sz``, ``dword``, ``qword`` and
        ``binary``; anything else (``REG_NONE``, resource lists) is left out.
        For carrying a program's settings whole, where writing a number back
        as text -- or a 64-bit number as 32 -- is a setting that silently stops
        working. A fixture has no types, so they are read off the values.
        """
        if self.registry is not None:
            values = self.registry.get(f"{hive}\\{key}")
            if values is None:
                return None
            typed: dict[str, tuple[str, Any]] = {}
            for name, value in values.items():
                kind = _kind_of(value)
                if kind is not None:
                    typed[name] = (kind, value)
            return typed
        if not self.is_windows or self._unreachable(hive):
            return None
        import winreg  # noqa: PLC0415 -- Windows-only import

        names = {
            winreg.REG_SZ: "sz",
            winreg.REG_EXPAND_SZ: "expand_sz",
            winreg.REG_MULTI_SZ: "multi_sz",
            winreg.REG_DWORD: "dword",
            winreg.REG_QWORD: "qword",
            winreg.REG_BINARY: "binary",
        }
        try:
            with winreg.OpenKey(*self._where(hive, key)) as handle:
                _, value_count, _ = winreg.QueryInfoKey(handle)
                typed = {}
                for index in range(value_count):
                    try:
                        name, value, kind = winreg.EnumValue(handle, index)
                    except OSError:
                        continue
                    if kind in names:
                        typed[name] = (names[kind], value)
                return typed
        except OSError:
            return None

    def write_registry_typed(self, hive: str, key: str, name: str, kind: str, value: Any) -> bool:
        """Write one value of a named type (see :meth:`read_registry_typed`).

        The general form of the narrow writes above, for putting back a
        program's own settings exactly as they were read. True when written.
        """
        if kind not in REGISTRY_KINDS:
            return False
        if self.registry is not None:
            self.registry.setdefault(f"{hive}\\{key}", {})[name] = value
            return True
        if not self.is_windows or self._unreachable(hive):
            return False
        import winreg  # noqa: PLC0415 -- Windows-only import

        types = {
            "sz": winreg.REG_SZ,
            "expand_sz": winreg.REG_EXPAND_SZ,
            "multi_sz": winreg.REG_MULTI_SZ,
            "dword": winreg.REG_DWORD,
            "qword": winreg.REG_QWORD,
            "binary": winreg.REG_BINARY,
        }
        try:
            with winreg.CreateKeyEx(
                *self._where(hive, key), 0, winreg.KEY_SET_VALUE
            ) as handle:
                winreg.SetValueEx(handle, name, 0, types[kind], value)
            return True
        except (OSError, TypeError, ValueError) as exc:
            log.warning("could not write %s\\%s\\%s: %s", hive, key, name, exc)
            return False

    def registry_subkeys(self, hive: str, key: str) -> list[str]:
        """List subkey names, empty when the key does not exist."""
        if self.registry is not None:
            prefix = f"{hive}\\{key}\\" if key else f"{hive}\\"
            names = set()
            for full in self.registry:
                if full.startswith(prefix):
                    names.add(full[len(prefix) :].split("\\", 1)[0])
            return sorted(names)
        if not self.is_windows or self._unreachable(hive):
            return []
        return self._list_live_subkeys(hive, key)

    def registry_key_exists(self, hive: str, key: str) -> bool:
        """Is there a key here at all, values or not?"""
        if self.registry is not None:
            full = f"{hive}\\{key}"
            return any(name == full or name.startswith(full + "\\") for name in self.registry)
        if not self.is_windows or self._unreachable(hive):
            return False
        import winreg  # noqa: PLC0415 -- Windows-only import

        try:
            with winreg.OpenKey(*self._where(hive, key)):
                return True
        except OSError:
            return False

    def _read_live_registry_key(self, hive: str, key: str) -> dict[str, Any] | None:
        import winreg  # noqa: PLC0415 -- Windows-only import

        try:
            with winreg.OpenKey(*self._where(hive, key)) as handle:
                _, value_count, _ = winreg.QueryInfoKey(handle)
                values: dict[str, Any] = {}
                for index in range(value_count):
                    name, value, _kind = winreg.EnumValue(handle, index)
                    values[name] = value
                return values
        except OSError:
            return None

    def _list_live_subkeys(self, hive: str, key: str) -> list[str]:
        import winreg  # noqa: PLC0415 -- Windows-only import

        try:
            with winreg.OpenKey(*self._where(hive, key)) as handle:
                subkey_count, _, _ = winreg.QueryInfoKey(handle)
                return [winreg.EnumKey(handle, index) for index in range(subkey_count)]
        except OSError:
            return []

    def _unreachable(self, hive: str) -> bool:
        return hive == HKCU and self.personal_registry_unreachable

    def _where(self, hive: str, key: str):
        """The open hive and the path under it that ``hive\\key`` means here.

        HKCU is the profile owner's registry, which is this process's own
        unless :attr:`user_sid` says otherwise.
        """
        if hive == HKCU and self.user_sid:
            return self._hive(HKU), f"{self.user_sid}\\{key}" if key else self.user_sid
        return self._hive(hive), key

    @staticmethod
    def _hive(hive: str):
        import winreg  # noqa: PLC0415 -- Windows-only import

        return {
            HKCU: winreg.HKEY_CURRENT_USER,
            HKLM: winreg.HKEY_LOCAL_MACHINE,
            HKU: winreg.HKEY_USERS,
        }[hive]

    # -- environment --------------------------------------------------------
    def env_var(self, name: str) -> str | None:
        """Case-insensitive environment lookup.

        Windows environment variable names are case-insensitive, but
        ``dict(os.environ)`` snapshots them upper-cased, so a literal
        ``environ.get("OneDrive")`` never matches on the very platform the
        variable comes from.
        """
        value = self.environ.get(name)
        if value is not None:
            return value
        lowered = name.lower()
        for key, candidate in self.environ.items():
            if key.lower() == lowered:
                return candidate
        return None

    # -- path resolution ----------------------------------------------------
    def resolve_path(self, raw: str) -> Path:
        """Turn a registry-shaped path string into a usable :class:`Path`.

        Expands ``%VARS%`` against this environment. On a non-Windows host --
        i.e. a fixture run -- backslashes are also translated, so registry data
        copied verbatim from a real machine still addresses the fixture tree.
        """
        expanded = pathutil.expand(raw, self.environ)
        if not self.is_windows:
            expanded = expanded.replace("\\", "/")
        return Path(expanded)

    # -- known folders ------------------------------------------------------
    def known_folder(self, folder_id: str) -> Path:
        """Resolve a known folder, honouring redirection.

        OneDrive's Known Folder Move rewrites these registry values to point
        inside the sync root, which is exactly the case the sync-skip logic
        needs to see, so the registry is consulted before the default.
        """
        value_name, fallback, _title = KNOWN_FOLDERS[folder_id]
        raw = self.read_registry_value(HKCU, USER_SHELL_FOLDERS_KEY, value_name)
        if raw is None:
            raw = self.read_registry_value(HKCU, SHELL_FOLDERS_KEY, value_name)
        if isinstance(raw, str) and raw.strip():
            return self.resolve_path(raw)
        return self.profile_root / fallback

    def known_folder_title(self, folder_id: str) -> str:
        return KNOWN_FOLDERS[folder_id][2]

    # -- filesystem ---------------------------------------------------------
    def appdata_roaming(self) -> Path:
        value = self.env_var("APPDATA")
        return self.resolve_path(value) if value else self.profile_root / "AppData" / "Roaming"

    def appdata_local(self) -> Path:
        value = self.env_var("LOCALAPPDATA")
        return self.resolve_path(value) if value else self.profile_root / "AppData" / "Local"

    def file_attributes(self, entry: os.DirEntry[str] | os.stat_result) -> int:
        """Win32 attribute bits for a directory entry, 0 where unavailable."""
        stat_result = entry.stat(follow_symlinks=False) if hasattr(entry, "stat") else entry
        return getattr(stat_result, "st_file_attributes", 0)

    def sync_state(self, path: Path, stat_result: os.stat_result) -> int | None:
        """The Cloud Files state of one file or folder, or None when unknown.

        Windows keeps, for every file in a sync folder, whether the provider has
        it: a *placeholder* is a file the client knows about, and one that is
        also *in sync* matches what is in the cloud. A file that is neither has
        not been uploaded -- new, or edited since, or one the client refused.

        Worked out from the attributes and reparse tag a directory listing
        already carries, by the documented CfGetPlaceholderStateFromAttributeTag.
        No file is opened, so nothing is downloaded and nothing is locked.
        """
        if self.registry is not None:
            if self.cloud_states is None:
                return None
            return self.cloud_states.get(pathutil.normalize_key(path))
        if not self.is_windows:
            return None
        attributes = getattr(stat_result, "st_file_attributes", 0)
        tag = getattr(stat_result, "st_reparse_tag", 0)
        return _placeholder_state(attributes, tag)

    def is_cloud_placeholder(self, entry: os.DirEntry[str]) -> bool:
        """True when a file's bytes are not on this disk."""
        try:
            return bool(self.file_attributes(entry) & CLOUD_PLACEHOLDER_MASK)
        except OSError:
            return False


_EXPOSED = False


#: The registry value types a program's settings are carried with.
REGISTRY_KINDS = ("sz", "expand_sz", "multi_sz", "dword", "qword", "binary")


def _kind_of(value: Any) -> str | None:
    """A fixture value's registry type, read off its Python type."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return "dword" if 0 <= value < 2**32 else "qword" if 0 <= value < 2**64 else None
    if isinstance(value, str):
        return "sz"
    if isinstance(value, (bytes, bytearray)):
        return "binary"
    if isinstance(value, list) and all(isinstance(entry, str) for entry in value):
        return "multi_sz"
    return None


def expose_cloud_placeholders(env: "Environment") -> None:
    """Ask Windows to show this program which files a sync client manages.

    Windows can *disguise* Cloud Files placeholders: strip the reparse tag and
    the attributes from what a directory listing reports, so that an old
    program sees ordinary files. Whether it does so for a given program is
    Windows' call, and Microsoft's own pages disagree on the default. A
    program shown disguised files cannot tell what OneDrive has uploaded from
    what it has not -- every file looks never-uploaded, or every file looks
    plain -- so the answer is asked for rather than hoped for.

    Once per process, before the first directory is listed. Changes what this
    program is told and nothing about the files.
    """
    global _EXPOSED
    if _EXPOSED or env.registry is not None or not env.is_windows:
        return
    _EXPOSED = True
    try:  # pragma: no cover -- Windows only
        import ctypes  # noqa: PLC0415

        function = ctypes.WinDLL("ntdll.dll").RtlSetProcessPlaceholderCompatibilityMode
        function.argtypes = [ctypes.c_byte]
        function.restype = ctypes.c_byte
        previous = int(function(2))  # PHCM_EXPOSE_PLACEHOLDERS
        log.info("cloud placeholders exposed to this process (mode was %d)", previous)
    except Exception as exc:  # noqa: BLE001 -- Windows before 1803
        log.info("could not ask Windows to expose cloud placeholders: %s", exc)


_CLDAPI: Any = None


def _placeholder_state(attributes: int, tag: int) -> int | None:  # pragma: no cover -- Windows
    """CfGetPlaceholderStateFromAttributeTag, or None where Windows lacks it."""
    global _CLDAPI
    if _CLDAPI is False:
        return None
    try:
        if _CLDAPI is None:
            import ctypes  # noqa: PLC0415
            from ctypes import wintypes  # noqa: PLC0415

            function = ctypes.WinDLL("cldapi.dll").CfGetPlaceholderStateFromAttributeTag
            function.argtypes = [wintypes.DWORD, wintypes.ULONG]
            function.restype = ctypes.c_uint32
            _CLDAPI = function
        state = int(_CLDAPI(attributes & 0xFFFFFFFF, tag & 0xFFFFFFFF))
    except Exception as exc:  # noqa: BLE001 -- Windows before 1709, or no cldapi
        log.debug("cannot ask Windows for sync state: %s", exc)
        _CLDAPI = False
        return None
    return None if state == CF_STATE_INVALID else state


def require_windows(allow_override: bool = True) -> None:
    """Raise unless running on Windows.

    ``WINMIGRATE_ALLOW_NON_WINDOWS=1`` lets the read-only stages run against a
    fixture tree on a development host. It never enables capture or restore.
    """
    from .errors import PlatformError  # noqa: PLC0415 -- avoid import cycle

    if sys.platform == "win32":
        return
    if allow_override and os.environ.get("WINMIGRATE_ALLOW_NON_WINDOWS") == "1":
        return
    raise PlatformError(
        "WinMigrate runs on Windows. Set WINMIGRATE_ALLOW_NON_WINDOWS=1 to run "
        "read-only stages against a fixture profile for development."
    )
