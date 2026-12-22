"""What the scan puts in the plan: nothing of somebody's left out in silence."""

from __future__ import annotations

from pathlib import Path

import pytest

from conftest import write
from winmigrate import capture as capture_mod
from winmigrate.capture import CaptureOptions
from winmigrate.config import ScanConfig
from winmigrate.gui import selection
from winmigrate.models import Action, SkipReason
from winmigrate.platform_win import USER_SHELL_FOLDERS_KEY, Environment
from winmigrate.scan import run_scan
from winmigrate.verify import verify

PASSPHRASE = "correct horse battery staple"


@pytest.fixture
def home(tmp_path: Path) -> Path:
    root = tmp_path / "Users" / "alice"
    write(root, "Documents/a.txt")
    return root


def scan_of(home: Path, registry: dict | None = None, **options):
    config = ScanConfig(profile_root=home, include_software=False, **options)
    env = Environment.fixture(home, registry or {})
    return run_scan(config, env), config, env


def by_id(scan):
    return {item.id: item for item in scan.items}


def saved_names(scan, config, env, tmp_path):
    from winmigrate.bundle import BundleReader

    output = tmp_path / "b.dat"
    capture_mod.capture(
        scan, CaptureOptions(output=output, passphrase=PASSPHRASE, use_vss=False), config, env
    )
    assert verify(output, PASSPHRASE).ok
    with BundleReader(output, PASSPHRASE) as reader:
        return {info.name for info, _ in reader.members() if info.isfile()}


# --- names that mean one thing in a project and another elsewhere -----------
def test_folders_named_like_build_output_are_kept_when_nothing_built_them(home, tmp_path):
    for name in ("Build", "Bin", "Target", "dist", "Cache", "Cookies", "obj", "venv"):
        write(home, f"Documents/{name}/letter.txt")
    write(home, "Documents/plans/target")
    names = saved_names(*scan_of(home), tmp_path)
    assert len([n for n in names if n.endswith("letter.txt")]) == 8
    assert "data/user_files/Documents/plans/target" in names


@pytest.mark.parametrize(
    ("marker", "output"),
    [("App.csproj", "bin"), ("Cargo.toml", "target"), ("package.json", "dist"),
     ("CMakeLists.txt", "build"), ("venv/pyvenv.cfg", "venv")],
)
def test_build_output_beside_what_built_it_is_still_left_out(home, marker, output):
    write(home, f"Documents/proj/{marker}")
    write(home, f"Documents/proj/{output}/big.o", 9000)
    documents = by_id(scan_of(home)[0])["files:documents"]
    assert documents.size_bytes < 9000
    assert any(group.reason is SkipReason.REGENERABLE for group in documents.skipped)


def test_an_exclusion_somebody_asked_for_needs_no_evidence(home):
    write(home, "Documents/Build/x.txt", 5000)
    documents = by_id(scan_of(home, extra_excludes=("build",))[0])["files:documents"]
    assert documents.size_bytes == 100


def test_password_stores_are_still_refused_everywhere():
    config = ScanConfig(extra_includes=("*",))
    assert config.is_excluded("x/Cookies", "Cookies", is_dir=False)
    assert config.is_excluded("x/Login Data", "Login Data")
    assert not config.is_excluded("x/Cookies", "Cookies", is_dir=True)


def test_changing_a_rule_after_a_scan_takes_effect():
    config = ScanConfig()
    assert not config.is_excluded("a.iso", "a.iso")
    config.extra_excludes = ("*.iso",)
    assert config.is_excluded("a.iso", "a.iso")


# --- the profile folder itself ----------------------------------------------
def test_files_in_no_folder_are_saved(home, tmp_path):
    write(home, "todo.txt")
    write(home, "NTUSER.DAT")
    write(home, "ntuser.ini")
    scan, config, env = scan_of(home)
    assert by_id(scan)["files:loose:todo.txt"].archive_path == "data/user_files/_other/todo.txt"
    assert not [i for i in by_id(scan) if "ntuser" in i]
    assert "data/user_files/_other/todo.txt" in saved_names(scan, config, env, tmp_path)


def test_real_folders_with_old_windows_names_are_saved(home):
    write(home, "Templates/invoice.docx")
    (home / "Recent").symlink_to(home / "Documents", target_is_directory=True)
    items = by_id(scan_of(home)[0])
    assert "files:other:templates" in items
    assert "files:other:recent" not in items


def test_unknown_dot_entries_are_saved_as_secrets(home):
    write(home, ".vimrc")
    write(home, ".codex/auth.json")
    write(home, ".vscode/argv.json")
    write(home, ".vscode/extensions/big.vsix", 5000)
    write(home, ".rustup/toolchain.bin")
    write(home, ".config/git/config")
    write(home, ".config/other/settings.toml", 70)
    items = by_id(scan_of(home)[0])
    assert items["dev:other:.vimrc"].is_secret and items["dev:other:.codex"].is_secret
    assert items["dev:other:.vscode"].size_bytes == 100
    assert items["dev:other:.config"].size_bytes == 70  # .config/git is an item of its own
    assert "dev:other:.rustup" not in items
    files_only = by_id(scan_of(home, files_only=True)[0])
    assert files_only["dev:other:.vimrc"].action is Action.SKIP


def test_a_large_unknown_dot_folder_is_offered_not_taken(home, monkeypatch):
    from winmigrate.scan import runner

    monkeypatch.setattr(runner, "DOT_FOLDER_LIMIT", 50)
    write(home, ".bigtool/data.bin")
    assert by_id(scan_of(home)[0])["dev:other:.bigtool"].skip_reason is SkipReason.OPTIONAL


# --- moved folders and other drives ------------------------------------------
def test_two_moved_folders_with_one_name_do_not_share_a_place(home, tmp_path):
    write(tmp_path, "one/Media/a.jpg")
    write(tmp_path, "two/Media/a.jpg", 200)
    registry = {f"HKCU\\{USER_SHELL_FOLDERS_KEY}": {
        "My Pictures": str(tmp_path / "one" / "Media"),
        "My Video": str(tmp_path / "two" / "Media"),
    }}
    scan, config, env = scan_of(home, registry)
    items = by_id(scan)
    assert items["files:pictures"].archive_path == "data/user_files/Media"
    assert items["files:videos"].archive_path == "data/user_files/Media (videos)"
    assert "data/user_files/Media (videos)/a.jpg" in saved_names(scan, config, env, tmp_path)


def test_a_folder_moved_into_another_one_is_saved_once(home, tmp_path):
    write(home, "Stuff/Docs/b.txt")
    write(home, "Stuff/c.txt")
    registry = {f"HKCU\\{USER_SHELL_FOLDERS_KEY}": {"Personal": str(home / "Stuff" / "Docs")}}
    names = saved_names(*scan_of(home, registry), tmp_path)
    assert [n for n in names if n.endswith("b.txt")] == ["data/user_files/Docs/b.txt"]
    assert "data/user_files/_other/Stuff/c.txt" in names


def test_a_folder_on_another_drive_can_be_added(home, tmp_path):
    write(tmp_path, "drive/Photos/p.jpg")
    photos = str(tmp_path / "drive" / "Photos")
    scan, config, env = scan_of(home, extra_folders=(photos, str(tmp_path / "gone")))
    item = by_id(scan)["files:extra:photos"]
    assert item.record == {"original_path": photos}
    assert any("gone" in note.message for note in scan.notes)
    assert "data/user_files/_other/Photos/p.jpg" in saved_names(scan, config, env, tmp_path)


def test_a_folder_that_is_already_in_the_plan_is_not_added_twice(home):
    scan, _config, _env = scan_of(home, extra_folders=(str(home / "Documents"),))
    assert not [i for i in by_id(scan) if i.startswith("files:extra:")]
    assert any("already part of" in note.message for note in scan.notes)


def test_a_signed_out_onedrive_is_saved_and_said_out_loud(home):
    write(home, "OneDrive/thesis.docx")
    scan, _config, _env = scan_of(home)
    assert by_id(scan)["files:other:onedrive"].action is Action.CAPTURE
    assert any("looks like a cloud folder" in note.message for note in scan.notes)


# --- the choosing page -------------------------------------------------------
def test_ticking_something_again_takes_it_again(home):
    scan, _config, _env = scan_of(home)
    selection.apply(scan, set())
    assert by_id(scan)["files:documents"].skip_reason is SkipReason.DESELECTED
    row = next(r for r in selection.rows_for(scan) if r.item_id == "files:documents")
    assert row.selectable and not row.selected
    selection.apply(scan, {"files:documents"})
    assert by_id(scan)["files:documents"].action is Action.CAPTURE
