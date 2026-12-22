"""What a backup does when the disk, the drive or the person gets in the way."""

from __future__ import annotations

import builtins
import errno
import os
import tarfile
import threading
from pathlib import Path

import pytest

from winmigrate import bundle as bundle_mod
from winmigrate import capture as capture_mod
from winmigrate import vss
from winmigrate.capture import CaptureCancelled, CaptureError, CaptureOptions
from winmigrate.config import ScanConfig
from winmigrate.errors import BundleWriteError
from winmigrate.platform_win import Environment
from winmigrate.scan import run_scan
from winmigrate.util import staging
from winmigrate.util.hashing import tree_digest
from winmigrate.verify import verify

PASSPHRASE = "correct horse battery staple"
BIG = bundle_mod.READ_AHEAD_BYTES + 3 * 1024 * 1024


@pytest.fixture
def home(tmp_path: Path) -> Path:
    root = tmp_path / "Users" / "alice"
    (root / "Documents").mkdir(parents=True)
    (root / "Documents" / "a.txt").write_bytes(b"first")
    (root / "Documents" / "z.txt").write_bytes(b"last")
    return root


def back_up(home: Path, output: Path, *, cancel=None, progress=None, **options):
    config = ScanConfig(profile_root=home, include_software=False)
    env = Environment.fixture(home)
    scan = run_scan(config, env)
    report = capture_mod.capture(
        scan,
        CaptureOptions(output=output, passphrase=PASSPHRASE, **{"use_vss": False, **options}),
        config, env, progress, cancel,
    )
    return report, scan


def documents(scan):
    return next(item for item in scan.items if item.id == "files:documents")


class _BadSector:
    """A file that reads until ``good`` bytes and then does not."""

    def __init__(self, handle, good: int):
        self._handle, self._good = handle, good

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._handle.close()

    def read(self, size=-1):
        data = self._handle.read(size)
        if self._handle.tell() > self._good:
            raise OSError(errno.EIO, "Input/output error")
        return data


@pytest.fixture
def bad_sector(monkeypatch):
    def install(name: str, good: int):
        def opener(path, *args, **kwargs):
            handle = builtins.open(path, *args, **kwargs)
            return _BadSector(handle, good) if str(path).endswith(name) else handle

        monkeypatch.setattr(bundle_mod, "open", opener, raising=False)

    return install


# --- a file that cannot be read to its end ---------------------------------
def test_a_small_file_with_a_read_error_is_left_out_and_the_rest_is_readable(
    home, tmp_path, bad_sector
):
    (home / "Documents" / "m.txt").write_bytes(b"x" * 5000)
    bad_sector("m.txt", 100)
    report, scan = back_up(home, tmp_path / "b.dat")
    assert [Path(path).name for path, _why in report.failures] == ["m.txt"]
    assert documents(scan).file_count == 2
    assert verify(report.bundle_path, PASSPHRASE).ok


def test_a_large_file_with_a_read_error_is_kept_and_named_as_damaged(home, tmp_path, bad_sector):
    (home / "Documents" / "video.mp4").write_bytes(b"v" * BIG)
    bad_sector("video.mp4", 1024 * 1024)
    report, scan = back_up(home, tmp_path / "b.dat")
    assert documents(scan).damaged_files == ["video.mp4"]
    assert "only part of it" in report.failures[0][1]
    checked = verify(report.bundle_path, PASSPHRASE)
    assert checked.ok and checked.files_checked >= 3


# --- the place the backup is written to ------------------------------------
class _FullDisk:
    def __init__(self, handle, room: int):
        self._handle, self._room = handle, room

    def write(self, data):
        self._room -= len(data)
        if self._room < 0:
            raise OSError(errno.ENOSPC, "No space left on device")
        return self._handle.write(data)

    def __getattr__(self, name):
        return getattr(self._handle, name)


@pytest.fixture
def full_disk(monkeypatch):
    def opener(path, mode="r", *args, **kwargs):
        handle = builtins.open(path, mode, *args, **kwargs)
        return _FullDisk(handle, 1024 * 1024) if str(path).endswith(".part") else handle

    monkeypatch.setattr(bundle_mod, "open", opener, raising=False)


def test_a_full_disk_stops_the_backup_and_leaves_nothing(home, tmp_path, full_disk):
    (home / "Documents" / "noise.bin").write_bytes(os.urandom(3 * 1024 * 1024))
    out = tmp_path / "out"
    with pytest.raises(CaptureError, match="No space left"):
        back_up(home, out / "b.dat")
    assert list(out.iterdir()) == []


def test_a_failed_replacement_leaves_the_old_backup_alone(home, tmp_path, full_disk):
    (home / "Documents" / "noise.bin").write_bytes(os.urandom(3 * 1024 * 1024))
    old = tmp_path / "b.dat"
    old.write_bytes(b"last week")
    with pytest.raises(BundleWriteError):
        back_up(home, old, overwrite=True)
    assert old.read_bytes() == b"last week"
    assert not bundle_mod.part_path(old).exists()


def test_a_backup_too_big_for_the_sticks_file_system_is_refused_up_front(monkeypatch, tmp_path):
    monkeypatch.setattr(capture_mod, "filesystem_of", lambda path: "FAT32")
    assert "4 GB" in capture_mod.destination_problem(tmp_path, 5 * 1024**3)
    assert capture_mod.destination_problem(tmp_path, 1024**3) is None
    monkeypatch.setattr(capture_mod, "filesystem_of", lambda path: "exFAT")
    assert capture_mod.destination_problem(tmp_path, 5 * 1024**3) is None


def test_a_sidecar_that_cannot_be_written_does_not_fail_the_backup(home, tmp_path, monkeypatch):
    output = tmp_path / "b.dat"
    output.write_bytes(b"old")
    stale = tmp_path / "b.manifest.json"
    stale.write_text("{}", encoding="utf-8")
    replace = os.replace

    def refuse(source, target):
        if str(target).endswith(".json"):
            raise OSError(errno.EACCES, "Permission denied")
        return replace(source, target)

    monkeypatch.setattr(capture_mod.os, "replace", refuse)
    report, _scan = back_up(home, output, overwrite=True)
    assert not stale.exists()
    assert any("could not be written" in note.message for note in report.notes)
    assert verify(output, PASSPHRASE).ok


# --- stopping --------------------------------------------------------------
def test_stopping_leaves_nothing_behind(home, tmp_path):
    cancel = threading.Event()
    out = tmp_path / "out"
    with pytest.raises(CaptureCancelled):
        back_up(home, out / "b.dat", cancel=cancel, progress=lambda *_: cancel.set())
    assert list(out.iterdir()) == []


def test_stopping_does_not_wait_for_the_end_of_a_large_file(tmp_path):
    cancel = threading.Event()

    class Endless:
        def read(self, size):
            cancel.set()
            return b"x" * size

    reader = bundle_mod._ExactSizeReader(Endless(), 10**12, cancel=cancel)
    reader.read(1024)
    with pytest.raises(CaptureCancelled):
        reader.read(1024)


@pytest.mark.parametrize("stops", [False, True])
def test_the_wifi_passwords_are_gone_before_the_rest_is_copied(
    home, tmp_path, monkeypatch, stops
):
    staged = staging.folder("winmigrate-wifi-")

    def export(scan, env):
        (staged / "home.xml").write_text("<keyMaterial>x</keyMaterial>", encoding="utf-8")
        capture_mod.stage_wifi_items(scan, [staged / "home.xml"])
        return staged

    seen = []
    cancel = threading.Event()

    def progress(title, _size):
        if "Wi-Fi" in title:
            if stops:
                cancel.set()
        else:
            seen.append(staged.exists())

    monkeypatch.setattr(capture_mod, "_add_wifi_profiles", export)
    config = ScanConfig(profile_root=home, include_software=False, include_wifi=True)
    env = Environment.fixture(home)
    options = CaptureOptions(output=tmp_path / "b.dat", passphrase=PASSPHRASE, use_vss=False)
    if stops:
        with pytest.raises(CaptureCancelled):
            capture_mod.capture(run_scan(config, env), options, config, env, progress, cancel)
    else:
        report = capture_mod.capture(run_scan(config, env), options, config, env, progress)
        assert seen and not any(seen)
        assert not report.failures and verify(report.bundle_path, PASSPHRASE).ok
    assert not staged.exists()


def test_what_a_crash_left_in_the_temp_folder_goes_at_the_next_start(monkeypatch, tmp_path):
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    monkeypatch.setattr(staging.pathutil, "is_windows", lambda: True)
    old, crashed, recent, other = (
        tmp_path / name for name in (
            "winmigrate-wifi-abcdefgh", "winmigrate-wifi-crashed1",
            "winmigrate-wifi-justmade", "winmigrate-wifi-notes-of-mine",
        )
    )
    for path in (old, crashed, recent, other):
        path.mkdir()
        (path / "home.xml").write_text("x", encoding="utf-8")
    (crashed / staging.IN_USE).write_text("", encoding="utf-8")
    os.utime(old, (1, 1))
    os.utime(other, (1, 1))
    running = staging.folder("winmigrate-wifi-")
    assert staging.sweep() == 2
    assert not old.exists() and not crashed.exists()
    assert recent.exists() and other.exists() and running.exists()
    staging.remove(running)
    assert not running.exists()


# --- names and folders -----------------------------------------------------
def test_an_empty_folder_is_in_the_backup_and_not_counted(home, tmp_path):
    (home / "Documents" / "Later" / "Ideas").mkdir(parents=True)
    report, scan = back_up(home, tmp_path / "b.dat")
    with bundle_mod.BundleReader(report.bundle_path, PASSPHRASE) as reader:
        folders = [info.name for info, _ in reader.members() if info.type == tarfile.DIRTYPE]
    assert folders == ["data/user_files/Documents/Later/Ideas"]
    assert documents(scan).file_count == 2
    assert verify(report.bundle_path, PASSPHRASE).ok


@pytest.mark.skipif(os.name == "nt", reason="made with a byte name, which Windows has not")
def test_a_file_name_that_is_not_text_does_not_stop_the_backup(home, tmp_path):
    folder = os.fsencode(home / "Documents")
    for name in (b"bad\xff.txt", b"bad\xfe.txt"):
        with open(os.path.join(folder, name), "wb") as handle:
            handle.write(name)
    report, scan = back_up(home, tmp_path / "b.dat")
    assert documents(scan).file_count == 4
    assert verify(report.bundle_path, PASSPHRASE).ok


def test_an_item_that_turned_out_empty_is_not_reported_missing():
    from winmigrate.verify import VerifyReport, _compare

    report = VerifyReport(bundle=Path("b.dat"))
    item = {"id": "files:unsynced:0", "kind": "tree", "archive_path": "data/unsynced/OneDrive",
            "digest": tree_digest([])}
    _compare(report, {"items": [item]}, {})
    assert report.ok


# --- shadow copies ---------------------------------------------------------
class _Shadow:
    def __init__(self, volume, removed):
        self.volume, self._removed = volume, removed

    def map(self, path):
        return f"snapshot:{path}"

    def remove(self):
        self._removed.append(self.volume)


class _Scan:
    def __init__(self, *paths):
        from winmigrate.models import Category, Item, Kind

        self.source = type("S", (), {"profile_path": r"C:\Users\alice"})()
        self.items = [
            Item(id=str(i), category=Category.USER_FILES, kind=Kind.TREE, title="", source_path=p)
            for i, p in enumerate(paths)
        ]


@pytest.fixture
def windows_vss(monkeypatch):
    removed: list[str] = []
    monkeypatch.setattr(vss, "is_windows", lambda: True)
    monkeypatch.setattr(vss, "_is_fixed_drive", lambda volume: True)
    monkeypatch.setattr(vss, "usable_for", lambda shadow, probe: True)
    monkeypatch.setattr(vss, "create", lambda volume, cancel=None: _Shadow(volume, removed))
    return removed


def _shadows(scan, cancel=None):
    report = capture_mod.CaptureReport(bundle_path=Path("b"), manifest_path=Path("m"))
    options = CaptureOptions(output=Path("b"), passphrase="p")
    return capture_mod._open_shadow_copy(scan, options, report, None, cancel), report


def test_each_drive_gets_its_own_shadow_copy(windows_vss):
    shadows, report = _shadows(_Scan(r"D:\Documents", r"d:\Music", r"\\nas\share\x"))
    assert sorted(shadows.copies) == ["C:\\", "D:\\"]
    assert shadows.map(r"D:\Documents\a.txt").startswith("snapshot:")
    assert shadows.map(r"E:\other.txt") == r"E:\other.txt"
    shadows.remove()
    assert sorted(windows_vss) == ["C:\\", "D:\\"]


def test_one_drive_without_a_shadow_copy_does_not_cost_the_others_theirs(windows_vss, monkeypatch):
    working = vss.create

    def create(volume, cancel=None):
        if volume == "D:\\":
            raise vss.ShadowCopyError("not supported")
        return working(volume)

    monkeypatch.setattr(vss, "create", create)
    shadows, report = _shadows(_Scan(r"D:\Documents"))
    assert list(shadows.copies) == ["C:\\"]
    assert any("D:" in note.message for note in report.notes)


def test_stopping_while_windows_makes_a_shadow_copy_removes_the_ones_made(windows_vss, monkeypatch):
    cancel = threading.Event()
    working = vss.create

    def create(volume, cancel_=None):
        cancel.set()
        return working(volume)

    monkeypatch.setattr(vss, "create", create)
    with pytest.raises(CaptureCancelled):
        _shadows(_Scan(r"D:\Documents"), cancel)
    assert windows_vss == ["C:\\"]


@pytest.mark.parametrize(
    "failure",
    [FileNotFoundError("powershell.exe"), vss.subprocess.TimeoutExpired("powershell", 1)],
)
def test_powershell_failing_is_a_shadow_copy_error(monkeypatch, failure):
    def run(*args, **kwargs):
        raise failure

    monkeypatch.setattr(vss.subprocess, "run", run)
    with pytest.raises(vss.ShadowCopyError):
        vss._run_powershell("anything")


def test_a_message_in_another_code_page_is_still_a_shadow_copy_error(monkeypatch):
    done = vss.subprocess.CompletedProcess([], 1, b"", "Zugriff verweigert für".encode("cp850"))
    monkeypatch.setattr(vss.subprocess, "run", lambda *a, **k: done)
    with pytest.raises(vss.ShadowCopyError, match="Zugriff"):
        vss._run_powershell("anything")


def test_giving_up_on_a_shadow_copy_leaves_a_marker_for_it_to_undo_itself(monkeypatch, tmp_path):
    class StillBusy:
        def __init__(self, *_args, **_kwargs):
            pass

        def communicate(self, timeout=None):
            raise vss.subprocess.TimeoutExpired("powershell", timeout)

    monkeypatch.setattr(vss.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(vss.subprocess, "Popen", StillBusy)
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(vss.ShadowCopyError, match="stopped"):
        vss._create_snapshot("C:\\", cancel)
    assert [path.name[:15] for path in tmp_path.iterdir()] == ["winmigrate-vss-"]
