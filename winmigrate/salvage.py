"""Reading past a damaged spot in a backup.

An ordinary read stops at the first chunk that fails authentication, which is
the right answer for a backup that can be copied again and a terrible one for
the only copy of a machine that has been wiped: one bad sector, and everything
behind it is out of reach although it is perfectly intact.

This reads what is left. Nothing is taken on trust to do it: every chunk is
still authenticated, and one that fails is thrown away, never guessed at. What
changes is only what happens next.

* **An uncompressed backup** loses exactly the files the damage touches. The
  chunks are all the same size, so the length of the hole is known and the tar
  behind it stays where it was.
* **A compressed backup** is one gzip stream, and nothing after a hole in it can
  be read -- except from a *full flush* point, where the compressor starts
  afresh. Backups written with those are picked up again at the next one.
  Older ones come back as far as the damage.

After a hole of unknown length the next file is found by its tar header. Only
headers naming a place a WinMigrate backup uses are believed, because a tar
file somebody backed up is full of headers of its own.
"""

from __future__ import annotations

import logging
import os
import struct
import tarfile
import zlib
from collections.abc import Iterator
from pathlib import Path

from . import bundle as bundle_mod
from . import compression as compression_mod
from . import crypto
from .manifest import MANIFEST_ARCHIVE_NAME

log = logging.getLogger(__name__)

BLOCK = tarfile.BLOCKSIZE
#: Where a member of a backup can live. See the module docstring.
KNOWN_ROOTS = ("data/", "secrets/")
#: What a full flush leaves in a deflate stream: an empty stored block.
FLUSH_MARK = b"\x00\x00\xff\xff"
MAX_EXTENDED_HEADER = 1024 * 1024
_READ = 1024 * 1024
#: This many damaged chunks from the very start mean the passphrase is wrong.
HOPELESS_AFTER = 16


class _Hole(Exception):
    """The stream breaks here, and how much is missing is not known."""


def _chunks(handle, key: bytes, prefix: bytes, digest: bytes) -> Iterator[bytes | int]:
    """Each authenticated chunk, or -- where one is damaged -- its length.

    Raises when *nothing* authenticates, which is a wrong passphrase.
    """
    aead = crypto.AESGCM(key)
    standard = crypto.CHUNK_SIZE + crypto.TAG_SIZE
    index = good = 0
    unread: list[int] = []  # damaged ones not reported yet
    while True:
        start = handle.tell()
        raw = handle.read(4)
        if len(raw) < 4:
            break
        (length,) = struct.unpack(">I", raw)
        plaintext, final = None, False
        # The length itself may be what was damaged. Every chunk but the last
        # has the standard one, so that is tried when the recorded one fails.
        for candidate in dict.fromkeys((length, standard)):
            if not crypto.TAG_SIZE <= candidate <= crypto.MAX_CHUNK_BYTES + crypto.TAG_SIZE:
                continue
            handle.seek(start + 4)
            ciphertext = handle.read(candidate)
            if len(ciphertext) != candidate:
                continue
            for final in (False, True):
                try:
                    plaintext = aead.decrypt(
                        crypto._nonce(prefix, index), ciphertext,
                        crypto._aad(digest, index, final),
                    )
                    break
                except crypto.InvalidTag:
                    continue
            if plaintext is not None:
                break
        index += 1
        if plaintext is not None:
            good += 1
            for damaged in unread:
                log.warning("chunk %d of the backup is damaged; stepping over it", damaged)
            unread.clear()
            yield plaintext
            if final:
                return
            continue
        # Said only once something has been read: until then the likelier reason
        # is a mistyped passphrase, and nothing is damaged at all.
        unread.append(index - 1)
        if not good and index >= HOPELESS_AFTER:
            break  # a wrong passphrase must not cost a read of the whole file
        handle.seek(start + 4 + standard)
        yield crypto.CHUNK_SIZE
    if good:
        for damaged in unread:
            log.warning("chunk %d of the backup is damaged; stepping over it", damaged)
    else:
        raise crypto.DecryptionError(
            "nothing in the backup could be read: the passphrase is wrong, or the "
            "whole file is damaged"
        )


def _plain(chunks: Iterator[bytes | int]) -> Iterator[tuple[bytes, bool]]:
    """Uncompressed: a damaged chunk is a hole of known size, filled with zeros."""
    for chunk in chunks:
        yield (bytes(chunk), True) if isinstance(chunk, int) else (chunk, False)


def _inflate(chunks: Iterator[bytes | int]) -> Iterator[tuple[bytes, bool] | None]:
    """Compressed: ``None`` marks a break, and reading resumes at a flush point."""
    engine = zlib.decompressobj(wbits=31)
    pending = b""            # compressed bytes being searched for a flush point
    for chunk in chunks:
        if isinstance(chunk, int):
            if engine is not None:
                engine = None
                yield None
            pending = b""
            continue
        if engine is not None:
            try:
                yield engine.decompress(chunk), False
                if engine.eof:
                    return
                continue
            except zlib.error:
                engine = None
                yield None
                pending = b""
        pending += chunk
        while engine is None:
            at = pending.find(FLUSH_MARK)
            if at < 0:
                pending = pending[-(len(FLUSH_MARK) - 1):]
                break
            pending = pending[at + len(FLUSH_MARK):]
            attempt = zlib.decompressobj(wbits=-15)
            try:
                data = attempt.decompress(pending)
            except zlib.error:
                continue
            engine, pending = attempt, b""
            yield data, False


class _Feed:
    """The tar stream, knowing which of its bytes are really there."""

    def __init__(self, parts) -> None:
        self._parts = parts
        self._buffer = bytearray()
        self._position = 0
        self._damaged: list[tuple[int, int]] = []
        self._ended = False
        self._broken = False

    def _more(self) -> bool:
        """Read another part. False at the end, or at a break."""
        if self._ended or self._broken:
            return False
        part = next(self._parts, False)
        if part is False:
            self._ended = True
            return False
        if part is None:
            self._broken = True
            return False
        data, damaged = part
        if damaged:
            start = self._position + len(self._buffer)
            self._damaged.append((start, start + len(data)))
        self._buffer += data
        return True

    def take(self, size: int) -> tuple[bytes, bool]:
        """Up to ``size`` bytes, and whether they are all sound."""
        while len(self._buffer) < size and self._more():
            pass
        if len(self._buffer) < size and self._broken:
            raise _Hole
        data = bytes(self._buffer[:size])
        del self._buffer[:len(data)]
        start, end = self._position, self._position + len(data)
        self._position = end
        self._damaged = [span for span in self._damaged if span[1] > start]
        return data, not any(a < end and b > start for a, b in self._damaged)

    def next_header(self) -> bytes | None:
        """Skip to the next header that belongs to a backup, or None at the end."""
        while True:
            at = 0
            while True:
                at = self._buffer.find(b"ustar", at)
                if at < 0:
                    break
                start = at - 257
                if start >= 0 and len(self._buffer) >= start + BLOCK:
                    header = bytes(self._buffer[start:start + BLOCK])
                    if _believable(header):
                        del self._buffer[:start + BLOCK]
                        self._position += start + BLOCK
                        return header
                elif start >= 0:
                    break  # the rest of this one has not been read yet
                at += 1
            keep = min(len(self._buffer), BLOCK * 2)
            self._position += len(self._buffer) - keep
            del self._buffer[:len(self._buffer) - keep]
            if self._broken:
                self._buffer.clear()
                self._broken = False
            if not self._more() and not self._broken:
                return None


def _parse(header: bytes) -> tarfile.TarInfo | None:
    try:
        return tarfile.TarInfo.frombuf(header, "utf-8", "surrogateescape")
    except tarfile.TarError:
        return None


def _believable(header: bytes) -> bool:
    info = _parse(header)
    if info is None:
        return False
    if info.type in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME):
        return 0 < info.size <= MAX_EXTENDED_HEADER
    return info.name == MANIFEST_ARCHIVE_NAME or info.name.startswith(KNOWN_ROOTS)


def _pax(data: bytes) -> dict[str, str]:
    """The records of a PAX extended header: ``"<length> key=value\\n"``."""
    found: dict[str, str] = {}
    while data:
        size, _, _rest = data.partition(b" ")
        if not size.isdigit() or not 0 < int(size) <= len(data):
            break
        record = data[len(size) + 1:int(size)].rstrip(b"\n")
        key, _, value = record.partition(b"=")
        found[key.decode("utf-8", "replace")] = value.decode("utf-8", "surrogateescape")
        data = data[int(size):]
    return found


class MemberReader:
    """One file out of the backup. ``damaged`` once a missing part was reached."""

    def __init__(self, feed: _Feed, size: int) -> None:
        self._feed = feed
        self._left = size
        self.damaged = False
        self.broken = False

    def read(self, size: int = -1) -> bytes:
        wanted = self._left if size is None or size < 0 else min(size, self._left)
        if wanted <= 0:
            return b""
        try:
            data, sound = self._feed.take(wanted)
        except _Hole:
            self.damaged = self.broken = True
            self._left = 0
            return b""
        if not sound or len(data) < wanted:
            self.damaged = True
        self._left = self._left - len(data) if data else 0
        return data


class SalvageReader:
    """Stands in for :class:`winmigrate.bundle.BundleReader` on a damaged backup."""

    def __init__(self, path: os.PathLike[str] | str, passphrase: str) -> None:
        self.path = Path(os.fspath(path))
        self.header, digest, self._file = bundle_mod.read_header(self.path)
        try:
            key = crypto.derive_key(
                passphrase, crypto.kdf_params_from_json(self.header["kdf"])
            )
            chunks = _chunks(
                self._file, key, bundle_mod._unb64(self.header["nonce_prefix_b64"]), digest
            )
            plain = self.header.get("compression", compression_mod.GZIP) == compression_mod.NONE
            self._feed = _Feed(_plain(chunks) if plain else _inflate(chunks))
        except Exception:
            self._file.close()
            raise

    def members(self) -> Iterator[tuple[tarfile.TarInfo, MemberReader | None]]:
        header: bytes | None = None
        extended: dict[str, str] = {}
        while True:
            if header is None:
                try:
                    header, sound = self._feed.take(BLOCK)
                except _Hole:
                    header, sound = None, False
                if header is not None and sound and (
                    len(header) < BLOCK or not header.strip(b"\0")
                ):
                    return
                if header is None or not sound or _parse(header) is None:
                    extended = {}
                    header = self._feed.next_header()
                    if header is None:
                        return
            info = _parse(header)
            header = None
            padding = -info.size % BLOCK
            if info.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME):
                reader = MemberReader(self._feed, info.size)
                body = reader.read()
                if not reader.damaged:
                    extended = _pax(body) if info.type != tarfile.GNUTYPE_LONGNAME else {
                        "path": body.rstrip(b"\0").decode("utf-8", "surrogateescape")
                    }
                    if self._skip(padding):
                        continue
                extended = {}
                header = self._feed.next_header()
                if header is None:
                    return
                continue
            info.pax_headers = extended
            info.name = extended.get("path", info.name)
            size = extended.get("size", "")
            if size.isdigit():
                info.size = int(size)
                padding = -info.size % BLOCK
            extended = {}
            reader = MemberReader(self._feed, info.size if info.isfile() else 0)
            yield info, reader if info.isfile() else None
            while reader.read(_READ):
                pass
            if reader.broken or not self._skip(padding):
                header = self._feed.next_header()
                if header is None:
                    return

    def _skip(self, size: int) -> bool:
        try:
            self._feed.take(size)
        except _Hole:
            return False
        return True

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> "SalvageReader":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()
