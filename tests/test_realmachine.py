"""The guard that keeps the tests off the computer they run on."""

from __future__ import annotations

import subprocess
import sys

import pytest
import realmachine


def test_programs_that_change_something_are_refused_and_remembered():
    with pytest.raises(realmachine.Refused):
        subprocess.Popen(["winget", "install", "--id", "Mozilla.Firefox"])
    with pytest.raises(realmachine.Refused):
        subprocess.run(["netsh", "wlan", "add", "profile"], check=False)
    assert len(realmachine.attempts) == 2
    assert "Mozilla.Firefox" in realmachine.attempts[0]
    realmachine.attempts.clear()  # or this test fails for having tried


def test_running_python_itself_is_allowed():
    assert subprocess.run([sys.executable, "-c", ""], check=False).returncode == 0
    assert realmachine.attempts == []


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")
def test_an_administrator_prompt_cannot_be_raised():
    from winmigrate.gui import elevate

    assert elevate.start_elevated(sys.executable, ["-c", ""]) is None
    assert elevate.relaunch_as_admin(["--version"]) is False
    assert any("ShellExecute" in attempt for attempt in realmachine.attempts)
    realmachine.attempts.clear()


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")
def test_the_registry_cannot_be_written():
    import winreg

    with pytest.raises(realmachine.Refused):
        winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\WinMigrateTest")
    realmachine.attempts.clear()
