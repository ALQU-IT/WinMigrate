"""Restored password files delete themselves; see tools/pc_check.py for the script itself."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ElementTree
from pathlib import Path

import pytest

from winmigrate import passwordcleanup, passwords, restore as restore_mod
from winmigrate.models import Followup
from winmigrate.platform_win import Environment
from winmigrate.util import hashing
from winmigrate.util.process import CommandResult

BRAVE = passwords.ExportTarget("brave", "Brave", "chromium", "brave://password-manager/settings")


class Tasks:
    """schtasks, and what the task does the first time it runs."""

    def __init__(self, env: Environment, runs: bool = True) -> None:
        self.folder = env.appdata_local() / "WinMigrate"
        self.runs, self.ran, self.xml = runs, [], ""

    def __call__(self, command, timeout=None):
        self.ran.append(command[1])
        if command[1] == "/create":
            self.xml = Path(command[command.index("/xml") + 1]).read_text(encoding="utf-16")
        if command[1] == "/run" and self.runs:
            state = self.state()
            state["checked"] = 1
            (self.folder / passwordcleanup.STATE_NAME).write_text(json.dumps(state), encoding="utf-8")
        return CommandResult(command, 0)

    def state(self) -> dict:
        return json.loads((self.folder / passwordcleanup.STATE_NAME).read_text(encoding="utf-8"))


@pytest.fixture
def env(tmp_path: Path) -> Environment:
    return Environment.fixture(tmp_path / "second", {})


def restored(env: Environment, count: int = 30):
    """A restore that has just put Brave's passwords back."""
    source = env.profile_root / passwords.PASSWORDS_RESTORE_DIR / "brave-passwords.csv"
    source.parent.mkdir(parents=True)
    source.write_text("name,url,username,password\n" + "a,https://a.example,me,x\n" * count, encoding="utf-8")
    item = passwords.build_password_item(BRAVE, source)
    report = restore_mod.RestoreReport(bundle=Path("b.dat"), destination=env.profile_root)
    report.manifest = {"items": [{
        "id": item.id, "title": item.title, "archive_path": item.archive_path,
        "digest": hashing.hash_file(source),
    }]}
    report.followups = [passwords.import_followup(BRAVE), Followup("other", "Other", "why")]
    return report, source


def test_the_files_are_handed_to_a_task_that_needs_no_administrator(env: Environment):
    report, source = restored(env)
    store = env.appdata_local() / "BraveSoftware/Brave-Browser/User Data/Default/Login Data"
    store.parent.mkdir(parents=True)
    store.write_bytes(b"x" * 40960)
    tasks = Tasks(env)

    passwordcleanup.after_restore(report, env.profile_root, env, tasks)

    state = tasks.state()
    (file,) = state["files"]
    assert (file["path"], file["rows"], file["label"]) == (str(source), 30, "Brave")
    # The size of the browser's store, never what is in it.
    assert state["sizes"] == [{"path": str(store), "size": 40960}]
    assert tasks.ran == ["/create", "/run"]
    root = ElementTree.fromstring(tasks.xml.split("?>", 1)[1])
    texts = {element.tag.split("}")[1]: element.text for element in root.iter()}
    assert texts["RunLevel"] == "LeastPrivilege" and texts["DisallowStartIfOnBatteries"] == "false"
    assert passwordcleanup.SCRIPT_NAME in texts["Arguments"]
    (result,) = report.applied
    assert result.ok
    # No longer something the person has to remember.
    first, other = report.followups
    assert "delete the file" not in first.title and "by itself soon after" in first.why
    assert not any(step.startswith("Delete ") for step in first.steps)
    assert other.title == "Other"


def test_a_few_passwords_are_only_deleted_when_the_time_is_up(env: Environment):
    """They disappear in the slack of the browser's database, so no promise."""
    report, _ = restored(env, count=5)
    passwordcleanup.after_restore(report, env.profile_root, env, Tasks(env))
    assert "soon after" not in report.followups[0].why


def test_when_the_task_does_not_run_the_person_is_still_told_to_delete(env, monkeypatch):
    monkeypatch.setattr(passwordcleanup, "CONFIRM_SECONDS", 0)
    report, source = restored(env)
    tasks = Tasks(env, runs=False)

    passwordcleanup.after_restore(report, env.profile_root, env, tasks)

    (result,) = report.applied
    assert not result.ok and "delete them yourself" in result.detail
    assert tasks.ran[-1] == "/delete" and source.is_file()
    assert "then delete the file" in report.followups[0].title


def test_a_file_that_is_not_the_backups_is_never_deleted(env: Environment):
    """It is in no backup, so nobody could get it back."""
    report, source = restored(env)
    source.write_text("url,username,password\nmy own\n", encoding="utf-8")
    tasks = Tasks(env)
    passwordcleanup.after_restore(report, env.profile_root, env, tasks)
    assert tasks.ran == [] and report.applied == []


def test_a_restore_on_a_made_up_machine_schedules_nothing(env: Environment):
    report, _ = restored(env)
    passwordcleanup.after_restore(report, env.profile_root, env)
    assert report.applied == [] and not env.appdata_local().exists()


def test_the_script_is_readable_by_windows_powershell_and_never_opens_the_store():
    script = passwordcleanup.SCRIPT
    assert script.isascii()
    assert passwordcleanup.STATE_NAME in script and passwordcleanup.NOTICE_NAME in script
    # The only files it reads are its own state and the restored password files.
    reads = re.findall(r"(?:Get-Content|Get-FileHash|OpenRead|ReadAll\w+)[^\n]*", script)
    assert len(reads) == 2 and "$statePath" in reads[0] and "$file.path" in reads[1]


@pytest.mark.parametrize("own_profile", [True, False])
def test_only_a_restore_into_a_profile_leaves_a_task_behind(tmp_path: Path, monkeypatch, own_profile):
    """Unpacking a backup into a folder must not schedule anything on this PC."""
    from winmigrate import capture as capture_mod
    from winmigrate.config import ScanConfig
    from winmigrate.scan import run_scan

    root = tmp_path / "old"
    (root / "Documents").mkdir(parents=True)
    env = Environment.fixture(root, {})
    config = ScanConfig(profile_root=root, include_software=False)
    bundle = tmp_path / "b.dat"
    capture_mod.capture(
        run_scan(config, env),
        capture_mod.CaptureOptions(output=bundle, passphrase="made up phrase", use_vss=False),
        config, env,
    )
    asked = []
    monkeypatch.setattr(restore_mod, "is_profile", lambda _: own_profile)
    monkeypatch.setattr(passwordcleanup, "after_restore", lambda *_: asked.append(1))
    restore_mod.restore(restore_mod.RestoreOptions(
        bundle=bundle, passphrase="made up phrase", destination=tmp_path / "new",
        apply_settings=False))
    assert bool(asked) is own_profile
