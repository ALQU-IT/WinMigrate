r"""The list of taskbar pins, as far as it has to be understood.

``Taskband\Favorites`` is undocumented, and WinMigrate carries it as it is. Two
things have to be changed in it once the programs are installed: a pin whose
program did not arrive is taken out, and a pin whose program now goes by another
app ID is told so -- Windows puts a window under the pin with the same ID, and
Brave installed for one user has a different one from Brave installed for all.

What that needs was worked out on a real taskbar, byte for byte:

* The value is a run of entries, each a zero byte, a 32-bit size and that many
  bytes of item ID list, closed by ``FF``. ``FavoritesResolve`` holds a
  serialised shortcut for each, in the same order, each after its size.
* The last item of a pin's list is its shortcut file. Behind the short name come
  extension blocks, each ending in the offset of the first one. ``BEEF0004``
  holds the file's real name, ``BEEF001D`` the app ID.
* The app ID has to be *changed*. With its block removed, Explorer threw away
  the pin and the ones after it.

Anything that does not fit that exactly is given back unchanged: a taskbar with
a blank square on it is better than one Windows cannot read.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

END = b"\xff"
_FILE_NAME = 0xBEEF0004
_APP_ID = 0xBEEF001D
#: Where the name starts in a BEEF0004 block, by the block's version.
_NAME_AT = {7: 38, 8: 42, 9: 46}


def entries(favorites: bytes) -> list[bytes] | None:
    """Each pin's item ID list, or None when this is not the expected shape."""
    found, at = [], 0
    while favorites[at:at + 1] == b"\0":
        if at + 5 > len(favorites):
            return None
        (size,) = struct.unpack_from("<I", favorites, at + 1)
        at += 5
        if at + size > len(favorites):
            return None
        found.append(favorites[at:at + size])
        at += size
    return found if favorites[at:] == END else None


def join(pins: list[bytes]) -> bytes:
    return b"".join(b"\0" + struct.pack("<I", len(pin)) + pin for pin in pins) + END


def resolved(blob: bytes) -> list[bytes] | None:
    """The serialised shortcut of each pin, or None."""
    found, at = [], 0
    while at < len(blob):
        if at + 4 > len(blob):
            return None
        (size,) = struct.unpack_from("<I", blob, at)
        at += 4
        if at + size > len(blob):
            return None
        found.append(blob[at:at + size])
        at += size
    return found


@dataclass(slots=True)
class _Pin:
    """A pin's list, taken apart at its shortcut file."""

    before: bytes             # the folders above it
    head: bytes               # the file's item, up to its extension blocks
    blocks: list[bytes]
    after: bytes              # the end of the list

    @classmethod
    def parse(cls, pin: bytes) -> "_Pin | None":
        try:
            at = last = 0
            while size := struct.unpack_from("<H", pin, at)[0]:
                if size < 4 or at + size > len(pin):
                    return None
                last, at = at, at + size
            item = pin[last:at]
            (first,) = struct.unpack_from("<H", item, len(item) - 2)
            if not 4 <= first < len(item):
                return None
            blocks, place = [], first
            while place < len(item):
                size, _version, signature = struct.unpack_from("<HHI", item, place)
                block = item[place:place + size]
                if (size < 10 or len(block) != size or signature >> 16 != 0xBEEF
                        or block[-2:] != item[-2:]):
                    return None
                blocks.append(block)
                place += size
        except struct.error:
            return None
        return cls(pin[:last], item[:first], blocks, pin[at:])

    def _block(self, signature: int) -> int | None:
        return next((index for index, block in enumerate(self.blocks)
                     if struct.unpack_from("<I", block, 4)[0] == signature), None)

    @property
    def name(self) -> str:
        """The shortcut's file name, or ""."""
        index = self._block(_FILE_NAME)
        if index is None:
            return ""
        block = self.blocks[index]
        start = _NAME_AT.get(struct.unpack_from("<H", block, 2)[0])
        if start is None:
            return ""
        return block[start:-2].decode("utf-16-le", "replace").split("\0", 1)[0]

    def with_app_id(self, app_id: str) -> bytes | None:
        """The same pin under another app ID; None when it has none to change."""
        index = self._block(_APP_ID)
        if index is None:
            return None
        old = self.blocks[index]
        body = old[2:10] + app_id.encode("utf-16-le") + b"\0\0" + old[-2:]
        blocks = [*self.blocks]
        blocks[index] = struct.pack("<H", len(body) + 2) + body
        item = self.head + b"".join(blocks)
        return self.before + struct.pack("<H", len(item)) + item[2:] + self.after


def _is(pin: bytes, name: str) -> bool:
    parsed = _Pin.parse(pin)
    return parsed is not None and parsed.name.casefold() == f"{name}.lnk".casefold()


def without(favorites: bytes, resolve: bytes | None, names: list[str]):
    """Both values without the pins whose shortcut file is one of ``names``.

    Returns ``(favorites, resolve, removed names)``.
    """
    pins = entries(favorites)
    links = resolved(resolve) if resolve is not None else None
    if pins is None or (resolve is not None and (links is None or len(links) != len(pins))):
        return favorites, resolve, []
    keep, removed = [], []
    for index, pin in enumerate(pins):
        name = next((name for name in names if _is(pin, name)), None)
        if name is None:
            keep.append(index)
        else:
            removed.append(name)
    if not removed:
        return favorites, resolve, []
    if links is not None:
        resolve = b"".join(struct.pack("<I", len(links[i])) + links[i] for i in keep)
    return join([pins[i] for i in keep]), resolve, removed


def with_app_ids(favorites: bytes, ids: dict[str, str]) -> bytes:
    """The list with these shortcuts' pins under these app IDs."""
    pins = entries(favorites)
    if pins is None or not ids:
        return favorites
    changed = []
    for pin in pins:
        app_id = next((app_id for name, app_id in ids.items() if _is(pin, name)), None)
        parsed = _Pin.parse(pin) if app_id else None
        changed.append((parsed.with_app_id(app_id) if parsed else None) or pin)
    return join(changed)
