"""The ``.dat`` container: framing, compression, and streamed tar membership.

Layout::

    magic ("WINMIGRATE\\0") || header_len (uint32 BE) || header_json || chunks...

The header is plaintext because the KDF parameters and salt are needed before a
key exists. Everything after it is the chunked AEAD stream from
:mod:`winmigrate.crypto`, whose plaintext is a gzip-compressed tar.

Everything is streamed. A bundle is never held in memory and never seeked, so
capturing a 200 GiB profile costs the same memory as capturing a small one.

The manifest is the *last* member of the tar. Its per-item digests cannot be
known until the files have been read, and reading them twice would double the
cost of a large capture. Restore therefore hashes each file as it extracts and
compares against the manifest when it arrives at the end. Authenticity of the
bundle as a whole does not depend on that ordering -- the AEAD tags already
guarantee it -- so the per-item digests serve their real purpose, which is
catching corruption that happened on the *source* side, before encryption.
"""

from __future__ import annotations

import gzip
import hashlib
import logging
import io
import json
import os
import struct
import tarfile
import threading
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator

from . import compression as compression_mod
from . import crypto
from .errors import BundleWriteError, CaptureCancelled, IntegrityError, WinMigrateError
from .manifest import BUNDLE_MAGIC
from .util import paths as pathutil

log = logging.getLogger(__name__)

HEADER_LENGTH_SIZE = 4
MAX_HEADER_BYTES = 1024 * 1024

#: A file up to this size is read whole before its tar header is written, so
#: one that cannot be read is simply left out. Past it the header has to go
#: first, and a read that fails part way is padded; see ``add_file``.
READ_AHEAD_BYTES = 8 * 1024 * 1024

#: How much goes into a compressed bundle between full flush points. A reader
#: getting past a damaged spot can start again at the next one. The stream is
#: an ordinary gzip stream either way.
FLUSH_EVERY_BYTES = 4 * 1024 * 1024

#: What the file being written is called until it is finished.
PART_SUFFIX = ".part"

#: PAX header names for what tar itself has no field for. Readers that do not
#: know them ignore them.
PAX_ATTRIBUTES = "WINMIGRATE.attrs"
PAX_CREATED = "WINMIGRATE.btime"

#: The attributes worth carrying: read-only, hidden, system.
CARRIED_ATTRIBUTES = 0x1 | 0x2 | 0x4


class BundleFormatError(WinMigrateError):
    """The file is not a WinMigrate bundle, or its framing is damaged."""


class _HashingWriter:
    """Passes writes through while accumulating a SHA-256 digest."""

    def __init__(self, stream: BinaryIO):
        self._stream = stream
        self._digest = hashlib.sha256()
        self.bytes_written = 0
        #: Set once the bundle is being abandoned: closing the layers above
        #: still flushes them, and that must not touch the file again.
        self.discard = False

    def write(self, data: bytes) -> int:
        if self.discard:
            return len(data)
        self._digest.update(data)
        self.bytes_written += len(data)
        return self._stream.write(data)

    def flush(self) -> None:
        flush = getattr(self._stream, "flush", None)
        if flush:
            flush()

    def hexdigest(self) -> str:
        return self._digest.hexdigest()


class _FlushingGzip:
    """A gzip stream with a full flush point every few megabytes of input."""

    def __init__(self, stream: gzip.GzipFile, every: int = FLUSH_EVERY_BYTES):
        self._stream = stream
        self._every = every
        self._since = 0

    def write(self, data: bytes) -> int:
        written = self._stream.write(data)
        self._since += len(data)
        if self._since >= self._every:
            self._stream.flush(zlib.Z_FULL_FLUSH)
            self._since = 0
        return written


class _ExactSizeReader:
    """Yields exactly ``size`` bytes, hashing them on the way past.

    A tar member declares its length in its header, and ``tarfile`` then copies
    exactly that many bytes. A live profile does not hold still: a log rotates,
    a browser rewrites its database, and the file can shrink between the stat
    that sized the header and the read that fills it. ``tarfile`` raises on the
    short read *after* writing the header, which leaves the stream misaligned --
    and every later member, including the manifest, becomes unreadable.

    So the size in the header is treated as a contract: short reads are padded
    with NULs and a file that grew is truncated, meaning the stream can never
    desynchronise. ``padded`` records whether that happened, so the capture can
    report the file as caught mid-change rather than pretend it is intact.

    A read that *fails* part way -- a locked region, a bad sector -- would
    leave the stream just as misaligned, so the rest of the member is padded
    too and ``error`` keeps the reason. With ``strict`` it is raised instead,
    for the caller that has not written a header yet.
    """

    def __init__(
        self, stream: BinaryIO, size: int, *,
        strict: bool = False, cancel: threading.Event | None = None,
    ):
        self._stream = stream
        self._strict = strict
        self._cancel = cancel
        self.error: OSError | None = None
        self._remaining = size
        self._digest = hashlib.sha256()
        self.padded = 0

    def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            return b""
        wanted = self._remaining if size is None or size < 0 else min(size, self._remaining)
        if self._cancel is not None and self._cancel.is_set():
            raise CaptureCancelled("the backup was stopped")
        data = b""
        if self.error is None:
            try:
                data = self._stream.read(wanted)
            except OSError as exc:
                if self._strict:
                    raise
                self.error = exc
        if len(data) < wanted:
            padding = b"\x00" * (wanted - len(data))
            self.padded += len(padding)
            data += padding
        self._remaining -= len(data)
        self._digest.update(data)
        return data

    def hexdigest(self) -> str:
        return self._digest.hexdigest()


@dataclass(slots=True)
class WriteResult:
    """What a finished bundle turned out to be."""

    path: Path
    ciphertext_sha256: str = ""
    ciphertext_size: int = 0
    payload_sha256: str = ""
    payload_size: int = 0
    chunk_count: int = 0
    file_digests: dict[str, str] = field(default_factory=dict)
    #: Files that shrank while being read; padded to keep the stream valid.
    changed_while_reading: list[str] = field(default_factory=list)
    #: archive name -> why, for files a read error cut short. They are in the
    #: bundle at their declared length, padded, so everything after them reads.
    damaged: dict[str, str] = field(default_factory=dict)


class BundleWriter:
    """Streams files into an encrypted bundle.

    Used as a context manager; the bundle is only valid once the block exits
    normally, because the terminating AEAD chunk is written on close.

    It is written under a temporary name and takes its real one only when it
    is complete and on the disk, so a backup already at that name survives
    until there is a finished one to replace it.
    """

    def __init__(
        self, path: os.PathLike[str] | str, passphrase: str, header: dict,
        cancel: threading.Event | None = None,
    ):
        self.path = Path(os.fspath(path))
        self.part_path = part_path(self.path)
        self._cancel = cancel
        self._passphrase = passphrase
        self._header = header
        self.result = WriteResult(path=self.path)
        self._file: BinaryIO | None = None
        self._tar: tarfile.TarFile | None = None
        self._gzip: gzip.GzipFile | None = None
        self._encryptor: crypto.ChunkedEncryptor | None = None
        self._payload_hasher: _HashingWriter | None = None
        self._outer_hasher: _HashingWriter | None = None

    def __enter__(self) -> "BundleWriter":
        params = crypto.kdf_params_from_json(self._header["kdf"])
        key = crypto.derive_key(self._passphrase, params)
        nonce_prefix = os.urandom(crypto.NONCE_PREFIX_SIZE)
        self._header["nonce_prefix_b64"] = _b64(nonce_prefix)

        header_bytes = json.dumps(self._header, ensure_ascii=False).encode("utf-8")
        header_digest = hashlib.sha256(header_bytes).digest()

        try:
            self._file = open(pathutil.extended(self.part_path), "wb")
        except OSError as exc:
            raise self._write_error(exc) from exc
        try:
            self._start(header_bytes, header_digest, key, nonce_prefix)
        except BaseException as exc:
            self._abandon()
            if isinstance(exc, OSError):
                raise self._write_error(exc) from exc
            raise
        return self

    def _start(self, header_bytes: bytes, header_digest: bytes, key: bytes, nonce_prefix: bytes):
        self._outer_hasher = _HashingWriter(self._file)
        self._outer_hasher.write(BUNDLE_MAGIC)
        self._outer_hasher.write(struct.pack(">I", len(header_bytes)))
        self._outer_hasher.write(header_bytes)

        self._encryptor = crypto.ChunkedEncryptor(
            self._outer_hasher, key, nonce_prefix, header_digest
        )
        self._payload_hasher = _HashingWriter(self._encryptor)
        # The header decides. "none" is not a degraded mode: on a profile that
        # is mostly media, gzip returns its input unchanged at a third of the
        # throughput, so skipping it is the difference between a capture bound
        # by the compressor and one bound by the disk.
        algorithm = self._header.get("compression", compression_mod.GZIP)
        if algorithm == compression_mod.NONE:
            self._gzip = None
            stream = self._payload_hasher
        else:
            level = int(self._header.get("compression_level", compression_mod.FAST_LEVEL))
            self._gzip = gzip.GzipFile(
                fileobj=self._payload_hasher, mode="wb", compresslevel=level, mtime=0
            )
            stream = _FlushingGzip(self._gzip)
        self._tar = tarfile.open(fileobj=stream, mode="w|", format=tarfile.PAX_FORMAT)

    def _write_error(self, exc: OSError) -> BundleWriteError:
        reason = exc.strerror or str(exc)
        return BundleWriteError(
            f"the backup could not be written to {self.path.parent}: {reason}. "
            f"Nothing unfinished was left behind. Check that the drive is still "
            f"connected and has room, or choose another place."
        )

    def add_file(self, source: os.PathLike[str] | str, archive_name: str) -> str:
        """Stream one file in, returning its SHA-256. Long-path safe."""
        source_path = Path(os.fspath(source))
        stat_result = os.stat(pathutil.extended(source_path))
        info = tarfile.TarInfo(name=archive_name)
        info.size = stat_result.st_size
        info.mtime = int(stat_result.st_mtime)
        info.pax_headers = _details(stat_result)
        with open(pathutil.extended(source_path), "rb") as handle:
            # Read before the header is written where that is affordable: an
            # error then costs this file and nothing else, and it is not in
            # the bundle at all rather than there with a hole in it.
            ahead = info.size <= READ_AHEAD_BYTES
            reader = _ExactSizeReader(handle, info.size, strict=ahead, cancel=self._cancel)
            body: BinaryIO = io.BytesIO(reader.read()) if ahead else reader
            try:
                self._tar.addfile(info, body)
            except OSError as exc:
                # The reader never raises one from here, so this is the bundle.
                raise self._write_error(exc) from exc
            if reader.error is not None:
                reason = reader.error.strerror or str(reader.error)
                log.warning("%s could only be read in part: %s", source_path, reason)
                self.result.damaged[archive_name] = reason
                digest = reader.hexdigest()
                self.result.file_digests[archive_name] = digest
                return digest
            # One byte past the declared size: present means the file grew
            # while it was being read, so what is in the bundle is the start of
            # it and not the whole. The shrinking case was already reported and
            # this one was not -- a log that is being appended to is the usual
            # example, and silently keeping its first half is worse than saying
            # so, because the digest matches and nothing looks wrong.
            try:
                grew = bool(handle.read(1))
            except OSError:
                grew = True
        if reader.padded or grew:
            # Either way the contents are not what was on disk when the scan
            # sized it. The member is still the declared length, so the bundle
            # stays readable and the digest describes what was written.
            log.warning(
                "%s changed while being captured (%s)",
                source_path,
                f"{reader.padded} byte(s) padded" if reader.padded else "it grew",
            )
            self.result.changed_while_reading.append(str(source_path))
        digest = reader.hexdigest()
        self.result.file_digests[archive_name] = digest
        return digest

    def add_directory(self, source: os.PathLike[str] | str, archive_name: str) -> None:
        """Record a folder with nothing in it, which no file would bring back."""
        info = tarfile.TarInfo(name=archive_name)
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
        try:
            stat_result = os.stat(pathutil.extended(source))
            info.mtime = int(stat_result.st_mtime)
            info.pax_headers = _details(stat_result)
        except OSError:
            pass
        try:
            self._tar.addfile(info)
        except OSError as exc:
            raise self._write_error(exc) from exc

    def add_bytes(self, archive_name: str, data: bytes) -> str:
        """Add an in-memory member, e.g. the manifest itself."""
        info = tarfile.TarInfo(name=archive_name)
        info.size = len(data)
        info.mtime = 0
        try:
            self._tar.addfile(info, io.BytesIO(data))
        except OSError as exc:
            raise self._write_error(exc) from exc
        digest = hashlib.sha256(data).hexdigest()
        self.result.file_digests[archive_name] = digest
        return digest

    def __exit__(self, exc_type, exc, tb) -> None:
        if exc_type is not None:
            self._abandon()
            return
        try:
            self._finish()
        except BaseException as problem:
            # Closing writes the last of everything, so this is where a disk
            # that filled up at the very end is found out.
            self._abandon()
            if isinstance(problem, OSError):
                raise self._write_error(problem) from problem
            raise

    def _finish(self) -> None:
        self._tar.close()
        if self._gzip is not None:
            self._gzip.close()
        self._encryptor.close()
        self.result.chunk_count = self._encryptor.chunk_count
        self.result.payload_sha256 = self._payload_hasher.hexdigest()
        self.result.payload_size = self._payload_hasher.bytes_written
        self.result.ciphertext_sha256 = self._outer_hasher.hexdigest()
        self.result.ciphertext_size = self._outer_hasher.bytes_written
        # On the drive, not in a buffer on its way there: the next things to
        # happen are the check that reads it back and somebody pulling the
        # stick out.
        self._file.flush()
        os.fsync(self._file.fileno())
        self._file.close()
        os.replace(pathutil.extended(self.part_path), pathutil.extended(self.path))

    def _abandon(self) -> None:
        """Drop the unfinished bundle. Never raises: something already went wrong.

        A half-written bundle is worse than none: it looks restorable.
        """
        if self._outer_hasher is not None:
            self._outer_hasher.discard = True
        for layer in (self._tar, self._gzip, self._encryptor, self._file):
            if layer is None:
                continue
            try:
                layer.close()
            except Exception:  # noqa: BLE001 -- the first error is the one that matters
                log.debug("closing an abandoned bundle", exc_info=True)
        try:
            os.unlink(pathutil.extended(self.part_path))
        except FileNotFoundError:
            pass
        except OSError as exc:
            log.warning("could not remove %s: %s", self.part_path, exc)


def part_path(path: os.PathLike[str] | str) -> Path:
    """Where a bundle is written until it is finished."""
    target = Path(os.fspath(path))
    return target.with_name(target.name + PART_SUFFIX)


def _details(stat_result: os.stat_result) -> dict[str, str]:
    """What tar has no field for: hidden and read-only, and when it was made."""
    details: dict[str, str] = {}
    attributes = getattr(stat_result, "st_file_attributes", 0) & CARRIED_ATTRIBUTES
    if attributes:
        details[PAX_ATTRIBUTES] = str(attributes)
    created = getattr(stat_result, "st_birthtime", None)
    if created is None and os.name == "nt":
        # Windows before Python 3.12 keeps the creation time here.
        created = getattr(stat_result, "st_ctime", None)
    if created is not None and created > 0:
        details[PAX_CREATED] = f"{created:.6f}"
    return details


def read_header(path: os.PathLike[str] | str) -> tuple[dict, bytes, BinaryIO]:
    """Open a bundle and read its plaintext header.

    Returns the header, its digest (the AEAD associated data), and the open
    stream positioned at the first chunk. No passphrase is needed.
    """
    handle = open(pathutil.extended(path), "rb")
    try:
        magic = handle.read(len(BUNDLE_MAGIC))
        if magic != BUNDLE_MAGIC:
            raise BundleFormatError(
                f"{path} is not a WinMigrate bundle (bad magic bytes)"
            )
        raw_length = handle.read(HEADER_LENGTH_SIZE)
        if len(raw_length) != HEADER_LENGTH_SIZE:
            raise BundleFormatError(f"{path} is truncated before its header")
        (length,) = struct.unpack(">I", raw_length)
        if length == 0 or length > MAX_HEADER_BYTES:
            raise BundleFormatError(f"{path} declares an implausible header size: {length}")
        header_bytes = handle.read(length)
        if len(header_bytes) != length:
            raise BundleFormatError(f"{path} is truncated inside its header")
        try:
            header = json.loads(header_bytes)
        except json.JSONDecodeError as exc:
            raise BundleFormatError(f"{path} has an unreadable header: {exc}") from exc
        return header, hashlib.sha256(header_bytes).digest(), handle
    except Exception:
        handle.close()
        raise


class BundleReader:
    """Streams the members of a bundle back out."""

    def __init__(self, path: os.PathLike[str] | str, passphrase: str):
        self.path = Path(os.fspath(path))
        self.header, self._header_digest, self._file = read_header(self.path)
        params = crypto.kdf_params_from_json(self.header["kdf"])
        key = crypto.derive_key(passphrase, params)
        nonce_prefix = _unb64(self.header["nonce_prefix_b64"])
        self._decryptor = crypto.ChunkedDecryptor(
            self._file, key, nonce_prefix, self._header_digest
        )
        # Bundles written before compression was a choice have no such field
        # and are gzip, so that is the default a missing value falls back to.
        if self.header.get("compression", compression_mod.GZIP) == compression_mod.NONE:
            self._gzip = None
            stream = self._decryptor
        else:
            self._gzip = gzip.GzipFile(fileobj=self._decryptor, mode="rb")
            stream = self._gzip
        self._tar = tarfile.open(fileobj=stream, mode="r|")

    def __enter__(self) -> "BundleReader":
        return self

    def members(self) -> Iterator[tuple[tarfile.TarInfo, BinaryIO | None]]:
        """Yield each member in stream order. The manifest comes last."""
        for info in self._tar:
            yield info, (self._tar.extractfile(info) if info.isfile() else None)

    def close(self) -> None:
        for closeable in (self._tar, self._gzip, self._file):
            if closeable is None:
                continue
            try:
                closeable.close()
            except Exception:  # noqa: BLE001 -- closing must not mask a real error
                pass

    def __exit__(self, *exc_info) -> None:
        self.close()


def verify_ciphertext(path: os.PathLike[str] | str, expected_sha256: str) -> None:
    """Check a bundle against the digest recorded in its sidecar manifest.

    This needs no passphrase, so a bundle can be checked for transfer damage
    before anyone is asked for one.
    """
    from .util.hashing import hash_file  # noqa: PLC0415

    actual = hash_file(path)
    if actual != expected_sha256:
        raise IntegrityError(
            f"{path} does not match its recorded digest: the bundle is damaged or "
            f"incomplete (expected {expected_sha256[:16]}…, got {actual[:16]}…)"
        )


def _b64(data: bytes) -> str:
    import base64  # noqa: PLC0415

    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    import base64  # noqa: PLC0415

    return base64.b64decode(text)
