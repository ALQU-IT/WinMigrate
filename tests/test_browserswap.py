"""A browser already used on the new machine gets the old profile whole."""

from __future__ import annotations

from pathlib import Path

import pytest
from test_browsers import PASSPHRASE, build_browsers

from winmigrate import browserswap
from winmigrate import capture as capture_mod
from winmigrate import restore as restore_mod
from winmigrate.capture import CaptureOptions
from winmigrate.config import ScanConfig
from winmigrate.platform_win import Environment
from winmigrate.restore import RestoreOptions
from winmigrate.scan.runner import run_scan

PROFILE = "AppData/Local/Google/Chrome/User Data/Default"


@pytest.fixture
def backup(tmp_path: Path) -> Path:
    return make_backup(tmp_path, "alice")


def make_backup(tmp_path: Path, name: str) -> Path:
    root = tmp_path / name
    (root / "Documents").mkdir(parents=True)
    build_browsers(root, chrome_sync=False)
    config, env = ScanConfig(profile_root=root, include_software=False), Environment.fixture(root, {})
    bundle = tmp_path / f"{name}.dat"
    capture_mod.capture(
        run_scan(config, env),
        CaptureOptions(output=bundle, passphrase=PASSPHRASE, use_vss=False), config, env,
    )
    return bundle


@pytest.fixture
def new_machine(tmp_path: Path) -> Path:
    """Chrome has been opened here: its own history, extension store and passwords."""
    here = tmp_path / "new" / PROFILE
    for name, data in {
        "History": b"the new machine's", "History-journal": b"half a transaction",
        "Local Storage/leveldb/CURRENT": b"MANIFEST-000009", "Login Data": b"passwords made here",
        "Network/Cookies": b"cookies made here",
    }.items():
        (here / name).parent.mkdir(parents=True, exist_ok=True)
        (here / name).write_bytes(data)
    return tmp_path / "new"


def restore(bundle: Path, destination: Path, **options):
    return restore_mod.restore(RestoreOptions(
        bundle=bundle, passphrase=PASSPHRASE, destination=destination, apply_settings=False,
        **options,
    ))


@pytest.mark.parametrize("overwrite", [False, True])
def test_the_old_profile_replaces_the_new_one_whole(backup, new_machine: Path, overwrite):
    """Edge came back with the new machine's History and the old machine's
    Bookmarks, and was reported as restored."""
    report = restore(backup, new_machine, overwrite=overwrite)

    here = new_machine / PROFILE
    assert report.ok and not report.kept_files and not report.digest_mismatches
    assert (here / "History").read_bytes() == b"history db"
    # Nothing of the other profile is left to be read together with this one.
    assert not (here / "History-journal").exists() and not (here / "Local Storage").exists()
    # What was here is all in one place, not gone.
    kept = report.replaced_dir / PROFILE
    assert (kept / "History").read_bytes() == b"the new machine's"
    assert (kept / "Local Storage/leveldb/CURRENT").is_file()
    assert any("browser profile" in note.message for note in report.notes)


def test_passwords_saved_on_the_new_machine_stay(backup, new_machine: Path):
    """The backup never has any, so there is nothing for them to be replaced by."""
    restore(backup, new_machine)
    assert (new_machine / PROFILE / "Login Data").read_bytes() == b"passwords made here"
    assert (new_machine / PROFILE / "Network/Cookies").read_bytes() == b"cookies made here"


def test_a_second_restore_keeps_what_the_browser_did_since(backup, new_machine: Path):
    restore(backup, new_machine)
    history = new_machine / PROFILE / "History"
    history.write_bytes(b"used for a week since")

    report = restore(backup, new_machine)
    assert history.read_bytes() == b"used for a week since"
    assert not report.replaced_profiles and str(history) in report.kept_files


def test_another_backup_does_replace_it(backup, new_machine: Path, tmp_path: Path, monkeypatch):
    # Even within the same second, when both want the same folder name.
    monkeypatch.setattr(restore_mod.time, "strftime", lambda *_: "20261223-012139")
    restore(backup, new_machine)
    assert restore(make_backup(tmp_path, "bob"), new_machine).replaced_profiles


def test_a_running_browser_keeps_its_profile_untouched(backup, new_machine: Path, monkeypatch):
    """Windows refuses to rename a folder with an open file in it."""
    def refuse(*_args):
        raise PermissionError(13, "in use")

    monkeypatch.setattr(browserswap.os, "rename", refuse)
    report = restore(backup, new_machine)

    here = new_machine / PROFILE
    assert (here / "History").read_bytes() == b"the new machine's"
    assert not (here / "Bookmarks").exists() and not (here / browserswap.MARKER).exists()
    # One line for the browser, not one for each of its files.
    ((where, why),) = report.failures
    assert where == str(here) and "close the browser" in why


def test_a_practice_run_moves_nothing(backup, new_machine: Path):
    restore(backup, new_machine, dry_run=True)
    assert (new_machine / PROFILE / "History").read_bytes() == b"the new machine's"
    assert not (new_machine / restore_mod.REPLACED_DIR).exists()


@pytest.mark.parametrize(("name", "root"), [
    (f"secrets/{PROFILE}/History", f"secrets/{PROFILE}"),
    ("secrets/AppData/Roaming/Opera Software/Opera Stable/Profile 1/a/b",
     "secrets/AppData/Roaming/Opera Software/Opera Stable/Profile 1"),
    # Old Opera's profile is the folder everything else is in, too.
    ("secrets/AppData/Roaming/Opera Software/Opera Stable/History", None),
    ("data/user_files/Documents/Default/History", None),
    ("secrets/AppData/Local/Google/Chrome/User Data/Local State", None),
    ("secrets/AppData/Local/Google/Chrome/User Data/Default", None),
])
def test_which_files_belong_to_a_profile(name, root):
    assert browserswap.profile_root(name) == root
