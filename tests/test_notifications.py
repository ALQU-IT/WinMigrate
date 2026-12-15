"""Notification preferences: which programs may notify, and how."""

from __future__ import annotations

from pathlib import Path

from winmigrate import apply as apply_mod
from winmigrate.apply import Outcome
from winmigrate.platform_win import Environment
from winmigrate.scan import notifications

SETTINGS = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings"
PUSH = r"HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications"
DISCORD = "com.squirrel.Discord.Discord"
EXPLORER = "Microsoft.Windows.Explorer"


def old_machine(tmp_path: Path) -> Environment:
    return Environment.fixture(tmp_path / "old", {
        SETTINGS: {
            "NOC_GLOBAL_SETTING_ALLOW_TOASTS_ABOVE_LOCK": 0,
            "NOC_GLOBAL_SETTING_ALLOW_NOTIFICATION_SOUND": 0,
            "SomethingElse": 1,
            "NOC_GLOBAL_SETTING_TEXT": "not a number",
        },
        rf"{SETTINGS}\{DISCORD}": {"Enabled": 0, "Label": "text is not carried"},
        rf"{SETTINGS}\{EXPLORER}": {"ShowInActionCenter": 0, "Rank": 99},
        rf"{SETTINGS}\Empty.App": {},
        PUSH: {"ToastEnabled": 1, "Other": 5},
    })


def test_what_was_set_is_read_as_numbers(tmp_path: Path):
    record = notifications.read(old_machine(tmp_path))

    assert record == {
        "global": {
            "NOC_GLOBAL_SETTING_ALLOW_NOTIFICATION_SOUND": 0,
            "NOC_GLOBAL_SETTING_ALLOW_TOASTS_ABOVE_LOCK": 0,
        },
        "apps": {DISCORD: {"Enabled": 0}, EXPLORER: {"Rank": 99, "ShowInActionCenter": 0}},
        "push": {"ToastEnabled": 1},
    }


def test_the_item_names_installed_programs_so_stays_out_of_the_plaintext_listing(
    tmp_path: Path,
):
    (item,), _ = notifications.scan_notifications(old_machine(tmp_path))
    assert item.id == "settings:notifications"
    assert item.title == "Notification preferences (2 app(s))"
    assert item.record_public is False


def test_nothing_set_means_nothing_carried(tmp_path: Path):
    assert notifications.scan_notifications(Environment.fixture(tmp_path, {})) == ([], [])


def test_they_are_put_back_on_the_new_machine(tmp_path: Path):
    record = notifications.read(old_machine(tmp_path))
    new = Environment.fixture(tmp_path / "new", {})

    (result,) = apply_mod.apply_notifications(record, new)

    assert result.outcome is Outcome.APPLIED
    assert result.detail == "6 value(s) for 2 app(s)"
    assert new.registry[rf"{SETTINGS}\{DISCORD}"] == {"Enabled": 0}
    assert new.registry[SETTINGS]["NOC_GLOBAL_SETTING_ALLOW_TOASTS_ABOVE_LOCK"] == 0
    assert new.registry[PUSH] == {"ToastEnabled": 1}


def test_a_record_from_a_bundle_writes_only_what_it_is_allowed_to(tmp_path: Path):
    """A bundle is a file from another machine. Only numbers, under app ids that
    could be key names and Windows' own global switches."""
    new = Environment.fixture(tmp_path / "new", {})
    record = {
        "global": {"NOC_GLOBAL_SETTING_X": 1, "Run": 1, "NOC_GLOBAL_SETTING_Y": "evil"},
        "apps": {
            r"..\..\Run": {"Enabled": 1},
            "Good.App": {"Enabled": 0, "Path": "C:\\evil.exe", "Big": 2**40, "Bool": True,
                         "a\\b": 1},
            "x" * 300: {"Enabled": 0},
            "Bad.Values": "nonsense",
        },
        "push": {"ToastEnabled": 0, "Evil": 1},
    }

    (result,) = apply_mod.apply_notifications(record, new)

    assert new.registry == {
        SETTINGS: {"NOC_GLOBAL_SETTING_X": 1},
        rf"{SETTINGS}\Good.App": {"Enabled": 0},
        PUSH: {"ToastEnabled": 0},
    }
    assert result.outcome is Outcome.APPLIED
    assert apply_mod.apply_notifications({"apps": "nonsense"}, new) == []
    assert apply_mod.apply_notifications("nonsense", new) == []


def test_they_go_to_the_profiles_owner_on_a_restore(tmp_path: Path, monkeypatch):
    from conftest import write

    from winmigrate import capture as capture_mod
    from winmigrate import restore as restore_mod
    from winmigrate.capture import CaptureOptions
    from winmigrate.config import ScanConfig
    from winmigrate.restore import RestoreOptions
    from winmigrate.scan import run_scan

    env = old_machine(tmp_path)
    write(env.profile_root, "Documents/a.txt", 5)
    config = ScanConfig(profile_root=env.profile_root, include_software=False)
    bundle = tmp_path / "n.dat"
    capture_mod.capture(
        run_scan(config, env), CaptureOptions(output=bundle, passphrase="pw", use_vss=False),
        config, env,
    )
    owner = Environment.fixture(tmp_path / "second", {})
    monkeypatch.setattr(restore_mod, "settings_environment", lambda destination: owner)

    report = restore_mod.restore(
        RestoreOptions(bundle=bundle, passphrase="pw", destination=tmp_path / "second")
    )

    assert owner.registry[rf"{SETTINGS}\{DISCORD}"] == {"Enabled": 0}
    (row,) = [r for r in report.applied if r.name == "Notifications"]
    assert row.outcome is Outcome.APPLIED
