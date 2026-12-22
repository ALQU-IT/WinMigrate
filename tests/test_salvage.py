"""One damaged spot must cost the files it touches, not the whole backup."""

from __future__ import annotations

import io
import os
import tarfile
import zlib
from pathlib import Path

import pytest

from winmigrate import bundle as bundle_mod
from winmigrate import crypto, salvage
from winmigrate import manifest as manifest_mod
from winmigrate.errors import WinMigrateError

PASSPHRASE = "pw"
SIZE = 700_000


def make(path: Path, compression: str, flush: bool = False, extra: dict | None = None) -> dict:
    files = {f"data/user_files/Documents/{n}-{'long' * 30}.bin": os.urandom(SIZE) for n in range(12)}
    files.update(extra or {})
    header = {
        "format": 1, "schema_version": manifest_mod.SCHEMA_VERSION,
        "cipher": manifest_mod.CIPHER, "compression": compression,
        "kdf": crypto.kdf_params_to_json(crypto.default_kdf_params()),
    }
    with bundle_mod.BundleWriter(path, PASSPHRASE, header) as writer:
        for name, data in files.items():
            writer.add_bytes(name, data)
            if flush:
                writer._gzip.flush(zlib.Z_FULL_FLUSH)
        writer.add_bytes(manifest_mod.MANIFEST_ARCHIVE_NAME, b"{}")
    return {**files, manifest_mod.MANIFEST_ARCHIVE_NAME: b"{}"}


def damage(path: Path, where: float, count: int = 1) -> None:
    raw = bytearray(path.read_bytes())
    at = int(len(raw) * where)
    for index in range(at, at + count):
        raw[index] ^= 0xFF
    path.write_bytes(raw)


def read(path: Path) -> tuple[dict, list]:
    sound, damaged = {}, []
    with salvage.SalvageReader(path, PASSPHRASE) as reader:
        for info, stream in reader.members():
            data = stream.read()
            if stream.damaged:
                damaged.append(info.name)
            else:
                sound[info.name] = data
    return sound, damaged


@pytest.mark.parametrize("compression", ["none", "gzip"])
def test_a_sound_backup_reads_the_same(tmp_path: Path, compression):
    path = tmp_path / "b.dat"
    files = make(path, compression)
    assert read(path) == (files, [])


def test_an_uncompressed_backup_loses_only_the_files_the_damage_touches(tmp_path: Path):
    path = tmp_path / "b.dat"
    files = make(path, "none")
    damage(path, 0.5)
    sound, _damaged = read(path)
    assert all(files[name] == data for name, data in sound.items())
    lost = len(files) - len(sound)
    assert 0 < lost <= crypto.CHUNK_SIZE // SIZE + 2
    assert manifest_mod.MANIFEST_ARCHIVE_NAME in sound


def test_a_damaged_length_is_stepped_over(tmp_path: Path):
    path = tmp_path / "b.dat"
    files = make(path, "none")
    header, _digest, handle = bundle_mod.read_header(path)
    second = handle.tell() + 4 + crypto.CHUNK_SIZE + crypto.TAG_SIZE
    handle.close()
    raw = bytearray(path.read_bytes())
    raw[second:second + 4] = b"\xff\xff\xff\xff"
    path.write_bytes(raw)
    sound, _damaged = read(path)
    assert manifest_mod.MANIFEST_ARCHIVE_NAME in sound
    assert len(sound) == len(files) or len(files) - len(sound) <= 8


def test_a_compressed_backup_resumes_at_the_next_flush_point(tmp_path: Path):
    path = tmp_path / "b.dat"
    files = make(path, "gzip", flush=True)
    damage(path, 0.5)
    sound, _damaged = read(path)
    assert all(files[name] == data for name, data in sound.items())
    assert manifest_mod.MANIFEST_ARCHIVE_NAME in sound
    assert len(sound) < len(files)


def test_an_older_compressed_backup_comes_back_as_far_as_the_damage(tmp_path: Path):
    path = tmp_path / "b.dat"
    files = make(path, "gzip")
    damage(path, 0.7)
    sound, _damaged = read(path)
    assert sound and all(files[name] == data for name, data in sound.items())


def test_a_truncated_backup_gives_what_is_there(tmp_path: Path):
    path = tmp_path / "b.dat"
    files = make(path, "none")
    raw = path.read_bytes()
    path.write_bytes(raw[: int(len(raw) * 0.7)])
    sound, _damaged = read(path)
    assert sound and all(files[name] == data for name, data in sound.items())


def test_headers_inside_a_backed_up_tar_are_not_believed(tmp_path: Path):
    inner = io.BytesIO()
    with tarfile.open(fileobj=inner, mode="w") as tar:
        for n in range(3000):
            info = tarfile.TarInfo(f"etc/evil{n}")
            info.size = 1000
            tar.addfile(info, io.BytesIO(b"x" * 1000))
    path = tmp_path / "b.dat"
    files = make(path, "none", extra={"data/user_files/Documents/old.tar": inner.getvalue()})
    damage(path, 0.8)
    sound, damaged = read(path)
    assert set(sound) | set(damaged) <= set(files)


def test_a_wrong_passphrase_is_still_an_error(tmp_path: Path):
    path = tmp_path / "b.dat"
    make(path, "none")
    with pytest.raises(WinMigrateError), salvage.SalvageReader(path, "wrong") as reader:
        list(reader.members())
