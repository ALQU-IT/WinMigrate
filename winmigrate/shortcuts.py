r"""Shortcuts and startup entries whose program is somewhere else on this machine.

A shortcut names its program by full path, and the same program is often not in
the same place on a new machine: Steam was on ``D:``, Brave installs itself for
one user or for everybody, Epic moved out of ``Program Files (x86)``. The file
comes back, and clicking it does nothing.

The program's installer has put a shortcut of its own in the Start menu, and
that one is right by definition. So the Start menu is what is asked, and nothing
is guessed from the disk. A file name is not enough to go by -- a dozen programs
are started by an ``Update.exe`` -- so a program counts as the same one only when
a folder it lives in has the same name as well. Versions are ignored on both
sides: ``GIMP 2\bin\gimp-2.10.exe`` is ``GIMP 3\bin\gimp-3.exe``.

Only a shortcut whose program is missing is ever touched. When it is a plain
one, the program's own shortcut takes its place, which carries the identity
Windows groups a taskbar button by: with only the path corrected, Brave had a
pin and, beside it, a second icon whenever it ran. A shortcut with arguments of
its own is pointed at the new place and keeps them.
"""

from __future__ import annotations

import logging
import re
import shutil
import struct
from dataclasses import dataclass
from pathlib import Path

from .util import paths as pathutil, process

log = logging.getLogger(__name__)

HEADER = struct.pack("<I", 0x4C) + bytes.fromhex("0114020000000000c000000000000046")
MAX_SIZE = 1024 * 1024
#: Nobody has more on a desktop; a folder tree of them is somebody's archive.
MAX_SHORTCUTS = 2000

START_MENU = ("Microsoft", "Windows", "Start Menu", "Programs")

_HAS_ID_LIST, _HAS_LINK_INFO = 0x01, 0x02
#: Name, relative path, working folder, arguments, icon: in this order.
_STRINGS = (0x04, 0x08, 0x10, 0x20, 0x40)
_ARGUMENTS = 0x20
_UNICODE = 0x80
_ENVIRONMENT_BLOCK = 0xA0000001
#: Where System.AppUserModel.ID is: property 5 of this set.
_PROPERTY_BLOCK = 0xA0000009
_APP_USER_MODEL = bytes.fromhex("55284c9f799f394ba8d0e1d42de1d5f3")

#: Folder names that say nothing about whose program is in them.
COMMON_FOLDERS = frozenset(
    "programfiles programfilesx users public appdata local locallow roaming programs programdata "
    "windows system syswow bin win x app apps application applications launcher portal binaries "
    "support current resources release tools common commonfiles root microsoft google".split()
)
#: What Brave and Chrome add to a taskbar pin. It says where the click came from.
PIN_ARGUMENT = re.compile(r"--source-shortcut-location=\S+")


@dataclass(frozen=True, slots=True)
class Shortcut:
    path: Path
    target: str
    arguments: str = ""
    #: The name Windows groups its windows under on the taskbar, when it has one.
    app_id: str = ""


def read(path: Path) -> Shortcut | None:
    """What a ``.lnk`` starts, or None when it does not name a file.

    Only as much of the format ([MS-SHLLINK]) as holds that. Shortcuts to
    Store apps, control panels and the like have no path, and are left alone.
    """
    try:
        with open(pathutil.extended(path), "rb") as handle:
            data = handle.read(MAX_SIZE)
        if not data.startswith(HEADER):
            return None
        (flags,) = struct.unpack_from("<I", data, 20)
        at = 76
        if flags & _HAS_ID_LIST:
            at += 2 + struct.unpack_from("<H", data, at)[0]
        target = ""
        if flags & _HAS_LINK_INFO:
            size = struct.unpack_from("<I", data, at)[0]
            target = _local_path(data[at:at + size])
            at += size
        arguments = ""
        for flag in _STRINGS:
            if not flags & flag:
                continue
            length = struct.unpack_from("<H", data, at)[0] * (2 if flags & _UNICODE else 1)
            text = data[at + 2:at + 2 + length]
            at += 2 + length
            if flag == _ARGUMENTS:
                arguments = text.decode("utf-16-le" if flags & _UNICODE else "mbcs"
                                        if pathutil.is_windows() else "latin-1", "replace")
        blocks = _extra_blocks(data, at)
        environment = blocks.get(_ENVIRONMENT_BLOCK)
        if not target and environment:
            target = _text(environment, 8 + 260, 2)
        # Some installers write the quotes of a command line into the path.
        target = target.strip().strip('"')
        return Shortcut(path, target, arguments.strip(), _app_id(blocks.get(_PROPERTY_BLOCK)))
    except (OSError, struct.error, IndexError):
        log.debug("could not read the shortcut %s", path, exc_info=True)
        return None


def _local_path(info: bytes) -> str:
    """The path in a LinkInfo structure: the Unicode one when it has one."""
    header, flags = struct.unpack_from("<II", info, 4)
    if not flags & 1:  # on the network
        return ""
    if header >= 0x24:
        base, suffix = struct.unpack_from("<II", info, 28)
        return _text(info, base, 2) + _text(info, suffix, 2)
    base, suffix = struct.unpack_from("<I4xI", info, 16)
    return _text(info, base, 1) + _text(info, suffix, 1)


def _extra_blocks(data: bytes, at: int) -> dict[int, bytes]:
    """What follows the strings: optional blocks, each with its signature."""
    blocks = {}
    while at + 8 <= len(data):
        size, signature = struct.unpack_from("<II", data, at)
        if size < 8:
            break
        blocks[signature] = data[at:at + size]
        at += size
    return blocks


def _app_id(block: bytes | None) -> str:
    """System.AppUserModel.ID out of the shortcut's property store, or ""."""
    store = 8
    while block and store + 24 <= len(block):
        (size,) = struct.unpack_from("<I", block, store)
        if size < 24:
            break
        if block[store + 8:store + 24] == _APP_USER_MODEL:
            value = store + 24
            while value + 17 <= store + size:
                length, number, _zero, kind = struct.unpack_from("<IIBH", block, value)
                if length < 9:
                    break
                if number == 5 and kind == 31:  # VT_LPWSTR
                    return _text(block, value + 17, 2)
                value += length
        store += size
    return ""


def _text(data: bytes, at: int, width: int) -> str:
    end = at
    while data[end:end + width].strip(b"\0"):
        end += width
    encoding = "utf-16-le" if width == 2 else "mbcs" if pathutil.is_windows() else "latin-1"
    return data[at:end].decode(encoding, "replace")


def plain(name: str) -> str:
    """A program or folder name without its version, case and punctuation."""
    name = re.sub(r"[\s._-]*\(?v?\d[\d.]*\)?$", "", name.strip()) or name
    return re.sub(r"[^\w]|_", "", name).casefold()


def _identity(program: str) -> tuple[str, frozenset[str]]:
    """The program's name, and the folders that say whose it is."""
    program = re.sub(r"(?i)([/\\]users[/\\])[^/\\]+", r"\1", program)  # not the person's name
    *folders, file = [part for part in re.split(r"[/\\]", program) if part]
    names = {plain(folder) for folder in folders if not folder.endswith(":")}
    return plain(file.rsplit(".", 1)[0]), frozenset(names - COMMON_FOLDERS - {""})


class Programs:
    """The programs of this machine, as its Start menu knows them."""

    def __init__(self, env):
        self.env = env
        self._found: list[Shortcut] | None = None

    def exists(self, program: str) -> bool:
        return Path(pathutil.to_posix(pathutil.expand(program, self.env.environ))).is_file()

    def _shortcuts(self) -> list[Shortcut]:
        if self._found is None:
            roots = [self.env.appdata_roaming()]
            shared = self.env.env_var("ProgramData")
            if shared:
                roots.append(self.env.resolve_path(shared))
            found = (read(path) for root in roots for path in _files(root.joinpath(*START_MENU)))
            self._found = [
                shortcut for shortcut in found
                if shortcut is not None and shortcut.target and self.exists(shortcut.target)
            ]
        return self._found

    def find(self, program: str) -> Shortcut | None:
        """The Start menu's shortcut to this program, wherever it is now.

        None when there is none, and when two different programs fit equally
        well: the wrong program is worse than no program.
        """
        name, folders = _identity(program)
        ranked: dict[str, tuple[int, Shortcut]] = {}
        for shortcut in self._shortcuts():
            here, around = _identity(shortcut.target)
            shared = len(folders & around)
            if not name or here != name or not shared:
                continue
            key = pathutil.normalize_key(shortcut.target)
            known = ranked.get(key)
            # Of several to one program, the one that simply starts it.
            if known is None or (known[1].arguments and not shortcut.arguments):
                ranked[key] = (shared, shortcut)
        best = sorted(ranked.values(), key=lambda entry: -entry[0])
        if not best or (len(best) > 1 and best[0][0] == best[1][0]):
            return None
        return best[0][1]


@dataclass(slots=True)
class Repair:
    fixed: list[str]
    #: Still pointing at nothing: the program is not on this machine.
    missing: list[str]


def repair(folder: Path, programs: Programs, moved: tuple[str, Path] | None = None,
           runner=process.powershell) -> Repair:
    """Point the shortcuts under ``folder`` at the programs as they are here.

    ``moved`` is the old machine's profile folder and this one's.
    """
    result = Repair([], [])
    for path in _files(folder):
        shortcut = read(path)
        if shortcut is None or not re.match(r"[A-Za-z]:\\|%|/", shortcut.target):
            continue
        if not shortcut.target.lower().endswith((".exe", ".bat", ".cmd", ".com")):
            continue  # a document or a folder: there is no Start menu to ask
        if programs.exists(shortcut.target):
            continue
        try:
            done = _repair_one(shortcut, programs, moved, runner)
        except OSError as exc:
            log.warning("could not repair the shortcut %s: %s", path, exc)
            done = False
        (result.fixed if done else result.missing).append(path.stem)
        if not done:
            log.info("the shortcut %s names %s, which is not here", path, shortcut.target)
    return result


def _repair_one(shortcut: Shortcut, programs: Programs, moved, runner) -> bool:
    target = shortcut.target
    if moved is not None and moved[0]:
        target = pathutil.translate(target, moved[0], moved[1])
    if target == shortcut.target or not programs.exists(target):
        own = programs.find(shortcut.target)
        if own is None:
            return False
        arguments = PIN_ARGUMENT.sub("", shortcut.arguments).strip()
        if not arguments and not own.arguments:
            shutil.copyfile(pathutil.extended(own.path), pathutil.extended(shortcut.path))
            log.info("replaced the shortcut %s with the one to %s", shortcut.path, own.target)
            return True
        target = own.target
    answer = runner(retarget_script(shortcut.path, target))
    if not answer.ok:
        log.warning("could not point %s at %s: %s", shortcut.path, target, answer.summary())
        return False
    log.info("pointed the shortcut %s at %s", shortcut.path, target)
    return True


def retarget_script(path: Path, target: str) -> str:
    """Explorer's own shortcut object: it keeps everything this does not set.

    Not the better known ``WScript.Shell``, which refuses a path with a letter
    from outside the PC's own language. It is only asked for the icon, where an
    answer with such letters lost ("?") leaves the icon alone.
    """
    def quoted(text) -> str:
        # PowerShell takes the typographic quotes for quotes as well.
        return "'" + re.sub("(['\u2018\u2019\u201a\u201b])", r"\1\1", str(text)) + "'"

    return (
        "$ErrorActionPreference = 'Stop'; "
        f"$path = {quoted(path)}; $target = {quoted(target)}; "
        "$icon = ((New-Object -ComObject WScript.Shell).CreateShortcut($path)"
        ".IconLocation -split ',')[0]; "
        "$s = (New-Object -ComObject Shell.Application).NameSpace((Split-Path -Parent $path))"
        ".ParseName((Split-Path -Leaf $path)).GetLink; "
        "$s.Path = $target; "
        "$s.WorkingDirectory = Split-Path -Parent $target; "
        "if ($icon -and -not $icon.Contains('?') -and -not (Test-Path -LiteralPath "
        "([Environment]::ExpandEnvironmentVariables($icon)))) "
        "{ $s.SetIconLocation($target, 0) }; "
        "$s.Save()"
    )


def _files(folder: Path) -> list[Path]:
    try:
        found = sorted(path for path in folder.rglob("*.lnk") if path.is_file())
    except OSError:
        log.debug("could not list %s", folder, exc_info=True)
        return []
    return found[:MAX_SHORTCUTS]
