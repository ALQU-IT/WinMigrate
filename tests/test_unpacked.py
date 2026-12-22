"""The folder WinMigrate.exe unpacks itself into."""

from __future__ import annotations

import os
from pathlib import Path

from winmigrate import unpacked
from winmigrate.util.process import CommandResult


def _folder(parent: Path, name: str, age: float) -> Path:
    made = parent / name
    made.mkdir()
    (made / "python311.dll").write_bytes(b"MZ")
    os.utime(made, (1_000_000 - age, 1_000_000 - age))
    return made


def test_only_old_folders_of_this_program_are_removed(tmp_path: Path):
    old = _folder(tmp_path, "_MEI111", unpacked.STALE_AFTER_SECONDS + 60)
    recent = _folder(tmp_path, "_MEI222", 60)
    mine = _folder(tmp_path, "_MEI333", unpacked.STALE_AFTER_SECONDS + 60)
    other = _folder(tmp_path, "logs", unpacked.STALE_AFTER_SECONDS + 60)

    assert unpacked.remove_leftovers(mine, now=1_000_000) == [old]
    assert not old.exists()
    assert recent.is_dir() and mine.is_dir() and other.is_dir()


def test_a_folder_in_use_is_left_whole(tmp_path: Path, monkeypatch):
    old = _folder(tmp_path, "_MEI111", unpacked.STALE_AFTER_SECONDS + 60)
    mine = _folder(tmp_path, "_MEI333", 0)

    def refuse(self, target):
        raise PermissionError("in use")

    monkeypatch.setattr(Path, "rename", refuse)
    assert unpacked.remove_leftovers(mine, now=1_000_000) == []
    assert (old / "python311.dll").is_file()


def test_protecting_labels_the_folder_and_survives_a_refusal(tmp_path: Path):
    ran: list[list[str]] = []

    def runner(command):
        ran.append(command)
        return CommandResult(command, 5)

    assert unpacked.protect(tmp_path, runner) is False
    assert str(tmp_path) in ran[0] and "(OI)(CI)H" in ran[0]


def test_a_checkout_has_no_such_folder():
    assert unpacked.folder() is None
    assert unpacked.remove_leftovers() == []
    assert unpacked.protect() is False
