"""The taskbar, the desktop layout and the Start menu."""

from __future__ import annotations

import base64
from pathlib import Path

from winmigrate import apply as apply_mod
from winmigrate.apply import Outcome
from winmigrate.models import Category, Kind
from winmigrate.platform_win import Environment
from winmigrate.scan import shell

BUILD_KEY = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
TASKBAND = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Taskband"
BAG = r"HKCU\Software\Microsoft\Windows\Shell\Bags\1\Desktop"


def env_with(root: Path, registry: dict | None = None, pinned: bool = False) -> Environment:
    """A fixture machine. Bare unless asked otherwise.

    ``pinned=True`` puts the taskbar's shortcut files where Explorer looks for
    them, which is what the pins in the registry name. The two halves live in
    different places and a restore can land them in different places, so which
    of the two a test has is part of what it is testing -- not something for
    this helper to decide on its behalf.
    """
    if pinned:
        folder = root.joinpath(
            "AppData", "Roaming", "Microsoft", "Internet Explorer",
            "Quick Launch", "User Pinned", "TaskBar",
        )
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "Brave.lnk").write_bytes(b"L\x00\x00\x00")
    return Environment.fixture(root, registry or {})


# --- reading it -------------------------------------------------------------
def test_the_taskbar_needs_both_halves_to_mean_anything(tmp_path: Path):
    """Shortcut files under User Pinned say what the pins are; the Taskband blob
    says which of them are pinned and in what order. Carry one without the other
    and the taskbar does not change."""
    pinned = tmp_path / "AppData/Roaming/Microsoft/Internet Explorer/Quick Launch/User Pinned"
    (pinned / "TaskBar").mkdir(parents=True)
    (pinned / "TaskBar" / "Word.lnk").write_bytes(b"L\x00\x00\x00")
    env = env_with(tmp_path, {TASKBAND: {"Favorites": b"\x00\xff binary", "Unrelated": b"x"}})

    items, _ = shell.scan_shell(env)
    by_id = {item.id: item for item in items}

    assert by_id["shell:pinned_shortcuts"].kind is Kind.TREE
    assert by_id["shell:pinned_shortcuts"].category is Category.SHELL
    # The blob goes through JSON, so it travels base64-encoded and marked.
    carried = by_id["shell:taskbar"].record["values"]
    assert carried["Favorites"] == {"base64": base64.b64encode(b"\x00\xff binary").decode()}
    # And only the values the table names: the rest of that key is state
    # Explorer rewrites for itself.
    assert "Unrelated" not in carried


def test_desktop_icon_positions_travel_as_the_bytes_they_are(tmp_path: Path):
    env = env_with(tmp_path, {BAG: {"ItemPos1920x1080(1)": b"positions", "Mode": 1}})

    items, _ = shell.scan_shell(env)
    (item,) = [i for i in items if i.id == "shell:desktop_layout"]

    assert list(item.record["values"]) == ["ItemPos1920x1080(1)"]
    assert any("per screen size" in note.message for note in item.notes)


def test_the_start_menu_travels_with_the_windows_it_came_from(tmp_path: Path):
    """Its format changes between Windows releases, so the build number is the
    thing that makes it safe to put back."""
    layout = tmp_path / "AppData/Local" / Path(*shell.START_LAYOUT)
    layout.parent.mkdir(parents=True)
    layout.write_bytes(b"start layout")
    env = env_with(tmp_path, {BUILD_KEY: {"CurrentBuild": "22631"}})

    items, _ = shell.scan_shell(env)
    (item,) = [i for i in items if i.id == "shell:start_menu"]

    assert item.kind is Kind.FILE
    assert item.record["windows_build"] == "22631"


def test_a_profile_with_none_of_it_offers_nothing(tmp_path: Path):
    items, _ = shell.scan_shell(env_with(tmp_path))
    assert items == []


def test_a_blob_that_is_not_a_blob_does_not_come_back_as_one():
    assert shell.decode({"base64": "bm90aGluZw=="}) == b"nothing"
    assert shell.decode({"base64": "not base64 at all!"}) is None
    assert shell.decode({"nothing": 1}) is None
    assert shell.decode(None) is None
    assert shell.decode(7) == 7


# --- putting it back --------------------------------------------------------
def test_the_taskbar_is_written_back_byte_for_byte(tmp_path: Path):
    env = env_with(tmp_path, pinned=True)
    blob = base64.b64encode(b"\x01\x02pinned").decode()

    results = apply_mod.apply_shell_layout(
        {"values": {"Favorites": {"base64": blob}}}, None, None, env
    )

    assert env.registry[TASKBAND]["Favorites"] == b"\x01\x02pinned"
    assert results[0].outcome is Outcome.APPLIED


def test_a_record_naming_a_value_the_table_never_asked_for_is_refused(tmp_path: Path):
    """The record comes out of a bundle, which is a file from another machine."""
    env = env_with(tmp_path, pinned=True)

    apply_mod.apply_shell_layout(
        {"values": {
            "Favorites": {"base64": base64.b64encode(b"ok").decode()},
            "SomethingElse": {"base64": base64.b64encode(b"no").decode()},
        }},
        {"values": {"NotAPosition": {"base64": base64.b64encode(b"no").decode()}}},
        None,
        env,
    )

    assert list(env.registry[TASKBAND]) == ["Favorites"]
    assert BAG not in env.registry


def start_menu(tmp_path: Path, build: str) -> tuple[Path, list]:
    """This PC's Start menu, and the old one's as a restore leaves it."""
    own = tmp_path / "start2.bin"
    own.write_bytes(b"this machine's")
    own.with_name(shell.START_LAYOUT_STAGED).write_bytes(b"the old machine's")
    env = env_with(tmp_path, {BUILD_KEY: {"CurrentBuild": build}})
    return own, apply_mod.apply_shell_layout(
        None, None, {"windows_build": "22631", "restored_path": str(own)}, env,
    )


def test_a_start_menu_from_another_windows_release_does_not_replace_this_one(tmp_path: Path):
    """A Start menu that has to rebuild itself is a nuisance. One
    half-transplanted from another Windows version is worse, and the person it
    happens to has no way to know why their computer looks broken. It used to be
    this machine's own that was moved away."""
    own, (result,) = start_menu(tmp_path, "26100")

    assert result.outcome is Outcome.SKIPPED
    assert "22631" in result.detail and "26100" in result.detail
    assert own.read_bytes() == b"this machine's"


def test_a_start_menu_from_the_same_release_replaces_this_one_and_keeps_it(tmp_path: Path):
    """The file here was always kept, being different, and reported as put back."""
    own, results = start_menu(tmp_path, "22631")

    (put_back,) = [r for r in results if r.name == "your Start menu"]
    assert put_back.outcome is Outcome.APPLIED
    assert own.read_bytes() == b"the old machine's"
    assert (tmp_path / "start2.bin.before-winmigrate").read_bytes() == b"this machine's"
    # And Explorer is restarted, because a Start menu nobody can see yet is the
    # same as one that did not come back.
    assert "Explorer" in [r.name for r in results]


def test_explorer_is_only_restarted_when_something_was_actually_written(tmp_path: Path):
    """A migration that finishes with the old taskbar still on screen reads as
    one that did not work -- but restarting Explorer for nothing is a flicker
    with no reason behind it."""
    env = env_with(tmp_path, pinned=True)

    nothing = apply_mod.apply_shell_layout({"values": {}}, None, None, env)
    assert [r.name for r in nothing] == ["your taskbar"]

    something = apply_mod.apply_shell_layout(
        {"values": {"Favorites": {"base64": base64.b64encode(b"x").decode()}}},
        None, None, env,
    )
    assert "Explorer" in [r.name for r in something]


def test_explorer_is_not_killed_on_the_machine_running_the_tests(tmp_path: Path):
    """The worst of the reach-past: a test that got this far on a Windows build
    machine would taskkill that machine's desktop."""
    env = env_with(tmp_path, pinned=True)
    env.is_windows = True  # as a test exercising a Windows path would

    results = apply_mod.apply_shell_layout(
        {"values": {"Favorites": {"base64": base64.b64encode(b"x").decode()}}},
        None, None, env,
    )

    (explorer,) = [r for r in results if r.name == "Explorer"]
    assert explorer.outcome is Outcome.SKIPPED
    assert explorer.detail == "not this machine"


# --- never leaving somebody without a desktop -------------------------------
class FakeWindows:
    """A machine where Explorer can be killed, and may or may not come back.

    Starting it goes through ``start`` rather than ``__call__``, because a
    program meant to outlive this one is spawned rather than run -- which is
    the difference between a restore that finishes and one that hangs for ever
    reading a pipe the shell is holding open.

    ``lingers`` is how many times the killed Explorer is still listed after
    taskkill has returned, as on a real machine: taskkill does not wait for the
    process it killed to be gone.
    """

    def __init__(self, comes_back_after: int | None = 1, lingers: int = 0,
                 back_by_itself: bool = False):
        self.comes_back_after = comes_back_after
        self.lingers = lingers
        self.back_by_itself = back_by_itself
        self.calls: list[list[str]] = []
        self.starts = 0
        self.pids = {1234}
        self.dying: set[int] = set()
        self.next_pid = 5000

    @property
    def running(self) -> bool:
        return bool(self.pids)

    def __call__(self, argv, timeout=None):
        from winmigrate.util.process import CommandResult

        self.calls.append(list(argv))
        if argv[0] == "taskkill":
            self.dying, self.pids = set(self.pids), set()
        if argv[0] == "tasklist":
            listed = self.pids | self.dying
            if self.dying:
                if self.lingers > 0:
                    self.lingers -= 1
                else:
                    self.dying = set()
                    if self.back_by_itself:
                        self.pids.add(self._new_pid())
            out = "\r\n".join(
                f'"explorer.exe","{pid}","Console","1","50.000 K"' for pid in sorted(listed)
            ) or "INFO: Es werden keine Aufgaben mit den angegebenen Kriterien ausgeführt."
            return CommandResult(command=list(argv), returncode=0, stdout=out)
        return CommandResult(command=list(argv), returncode=0, stdout="")

    def _new_pid(self) -> int:
        self.next_pid += 1
        return self.next_pid

    def start(self, argv):
        self.calls.append(list(argv))
        self.starts += 1
        if self.comes_back_after is not None and self.starts >= self.comes_back_after:
            self.pids.add(self._new_pid())
        return None


def live_env(tmp_path: Path) -> Environment:
    """An environment that says it is a real Windows machine."""
    return Environment(profile_root=tmp_path, registry=None, is_windows=True)


def test_the_restart_waits_for_the_desktop_rather_than_walking_away(tmp_path: Path):
    """Killing Explorer is routine. Killing it and not looking back is not: the
    taskbar, the Start menu and the desktop gone, at the end of a migration, on
    a machine whose owner has every reason to think the program that just
    finished did it."""
    windows = FakeWindows(comes_back_after=1)

    result = apply_mod._restart_explorer(
        live_env(tmp_path), windows, pause=lambda _s: None, starter=windows.start
    )

    assert result.outcome is Outcome.APPLIED
    assert ["taskkill", "/f", "/im", "explorer.exe"] in windows.calls
    assert any(call[0] == "tasklist" for call in windows.calls)
    # Started, never run: waiting for the desktop to exit is waiting for the
    # user to log out.
    assert ["explorer.exe"] in windows.calls


def test_a_desktop_that_will_not_come_back_is_reported_as_the_failure_it_is(
    tmp_path: Path,
):
    """Not as a job done. The person is looking at a blank screen and needs the
    one instruction that fixes it, not a tick."""
    windows = FakeWindows(comes_back_after=None)

    result = apply_mod._restart_explorer(
        live_env(tmp_path), windows, pause=lambda _s: None, starter=windows.start
    )

    assert result.outcome is Outcome.FAILED
    assert "Ctrl+Shift+Esc" in result.detail and "explorer.exe" in result.detail
    # It kept trying rather than giving up after one go.
    assert windows.starts >= 2


def test_a_desktop_already_back_on_its_own_is_not_started_twice(tmp_path: Path):
    """Windows brings it back by itself in most configurations."""
    windows = FakeWindows(back_by_itself=True)

    result = apply_mod._restart_explorer(
        live_env(tmp_path), windows, pause=lambda _s: None, starter=windows.start
    )

    assert result.outcome is Outcome.APPLIED
    assert windows.starts == 0


def test_the_explorer_still_dying_after_taskkill_is_not_mistaken_for_a_new_one(
    tmp_path: Path,
):
    """taskkill returns before the process it killed is gone. Asked straight
    away, "is Explorer running?" was answered by the dying one; nothing was
    started, and the desktop vanished for good at the end of a migration."""
    windows = FakeWindows(comes_back_after=1, lingers=3)

    result = apply_mod._restart_explorer(
        live_env(tmp_path), windows, pause=lambda _s: None, starter=windows.start
    )

    assert result.outcome is Outcome.APPLIED
    assert windows.starts == 1
    assert windows.pids and 1234 not in windows.pids


def test_an_explorer_that_will_not_stop_is_left_running(tmp_path: Path):
    windows = FakeWindows(lingers=10_000)

    result = apply_mod._restart_explorer(
        live_env(tmp_path), windows, pause=lambda _s: None, starter=windows.start
    )

    assert result.outcome is Outcome.SKIPPED and "sign" in result.detail
    assert windows.starts == 0


def test_the_pins_are_not_written_when_their_shortcuts_are_somewhere_else(tmp_path: Path):
    """The taskbar is two halves in two places, and a restore can land them in
    two different places.

    The pins are a registry blob naming shortcuts by path, and a registry is
    always the one on the machine running the restore. The shortcuts are files
    and go wherever the restore was told to put them. Aim a restore at a folder
    rather than at the profile you are signed in to and Explorer ends up with a
    taskbar of buttons that each open:

        C:\\Users\\second\\...\\User Pinned\\TaskBar\\Brave.lnk
        The specified path does not exist.

    Better a taskbar that was not restored than one whose every button is an
    error box.
    """
    env = env_with(tmp_path, pinned=False)
    blob = base64.b64encode(b"\x01\x02pinned").decode()

    (result,) = apply_mod.apply_shell_layout(
        {"values": {"Favorites": {"base64": blob}}}, None, None, env
    )

    assert result.outcome is Outcome.SKIPPED
    assert TASKBAND not in env.registry, "pins were written with nothing to point at"
    # And it says what to do about it, because the files are not lost -- they
    # are in the restore, wherever it put them.
    assert "profile you are signed in to" in result.detail


def test_explorer_is_not_restarted_for_a_taskbar_that_was_refused(tmp_path: Path):
    """A flicker, and the same taskbar afterwards."""
    env = env_with(tmp_path, pinned=False)
    blob = base64.b64encode(b"x").decode()

    results = apply_mod.apply_shell_layout(
        {"values": {"Favorites": {"base64": blob}}}, None, None, env
    )

    assert "Explorer" not in [r.name for r in results]


def test_the_shortcuts_being_there_is_what_decides_it(tmp_path: Path):
    """Asked of the folder Explorer actually reads, not of the restore's
    destination -- which is a path this function is never given and would have
    to be trusted about."""
    assert apply_mod.taskbar_pins_present(env_with(tmp_path, pinned=False)) is False
    assert apply_mod.taskbar_pins_present(env_with(tmp_path, pinned=True)) is True


def test_an_empty_pinned_folder_counts_as_not_there(tmp_path: Path):
    """The folder exists on every Windows. What matters is whether the
    shortcuts the pins name are in it."""
    tmp_path.joinpath(
        "AppData", "Roaming", "Microsoft", "Internet Explorer",
        "Quick Launch", "User Pinned", "TaskBar",
    ).mkdir(parents=True)

    assert apply_mod.taskbar_pins_present(env_with(tmp_path)) is False


def test_the_shortcuts_windows_ships_with_do_not_fool_the_check(tmp_path: Path):
    """Every Windows has File Explorer and Edge pinned already. The first
    version of the guard only asked whether that folder held any shortcuts, so
    on a real machine it always said yes -- including after a restore aimed at
    some other folder, which is the one case it existed for."""
    profile = tmp_path / "profile"
    env = env_with(profile, pinned=True)  # the machine's own pins, not the backup's
    elsewhere = tmp_path / "restored-into-a-folder"
    blob = base64.b64encode(b"pins").decode()

    (result,) = apply_mod.apply_shell_layout(
        {"values": {"Favorites": {"base64": blob}}}, None, None, env,
        destination=elsewhere,
    )

    assert result.outcome is Outcome.SKIPPED
    assert TASKBAND not in env.registry


def test_a_restore_into_the_profile_itself_writes_the_pins(tmp_path: Path):
    """The ordinary case, and the window's default: the destination is the
    profile, so the shortcuts are where Explorer reads them."""
    profile = tmp_path / "profile"
    env = env_with(profile, pinned=True)
    blob = base64.b64encode(b"pins").decode()

    results = apply_mod.apply_shell_layout(
        {"values": {"Favorites": {"base64": blob}}}, None, None, env,
        destination=profile,
    )

    assert results[0].outcome is Outcome.APPLIED
    assert env.registry[TASKBAND]["Favorites"] == b"pins"


# --- after the install ----------------------------------------------------------
PINS = ("AppData", "Roaming", "Microsoft", "Internet Explorer", "Quick Launch",
        "User Pinned", "TaskBar")
RECORD = {"values": {"Favorites": {"base64": base64.b64encode(b"\x00pins\x00").decode()},
                     "FavoritesVersion": 3}}


def test_the_pins_are_kept_aside_for_after_the_install(tmp_path: Path):
    env = env_with(tmp_path / "me", pinned=True)
    folder = tmp_path / "me" / "WinMigrate-Reinstall"

    stash = apply_mod.keep_taskbar_for_later(env, RECORD, folder)

    assert stash == folder / apply_mod.TASKBAR_STASH
    assert (stash / "Brave.lnk").read_bytes() == b"L\x00\x00\x00"
    assert (stash / apply_mod.TASKBAND_FILE).is_file()
    # No taskbar to put back: nothing kept.
    assert apply_mod.keep_taskbar_for_later(env, None, tmp_path / "other") is None


def test_a_shortcut_that_went_missing_before_its_program_arrived_is_put_back(tmp_path: Path):
    """Brave's pin was set during the restore, before Brave existed; by the time
    it was installed its shortcut file had gone, and the pin opened "the
    specified path does not exist". After the install the pins are set again."""
    env = env_with(tmp_path / "me", pinned=True)
    pinned = (tmp_path / "me").joinpath(*PINS)
    (pinned / "Discord.lnk").write_bytes(b"old discord")
    stash = apply_mod.keep_taskbar_for_later(env, RECORD, tmp_path / "me" / "R")
    (pinned / "Brave.lnk").unlink()                      # gone by the time Brave arrives
    (pinned / "Discord.lnk").write_bytes(b"new discord")  # its installer wrote a fresh one
    env.registry.clear()                                  # and the pin list was rewritten

    taskbar, explorer = apply_mod.repin_taskbar(stash, env)

    assert (pinned / "Brave.lnk").read_bytes() == b"L\x00\x00\x00"
    # One that is there is left alone: an installer may have just made it.
    assert (pinned / "Discord.lnk").read_bytes() == b"new discord"
    assert env.registry[TASKBAND]["Favorites"] == b"\x00pins\x00"
    assert taskbar.outcome is Outcome.APPLIED and "Brave" in taskbar.detail
    assert explorer.kind == "layout" and explorer.name == "Explorer"


def test_nothing_kept_means_nothing_to_do(tmp_path: Path):
    assert apply_mod.repin_taskbar(tmp_path / "nothing", env_with(tmp_path / "me")) == []


def test_a_restore_with_programs_to_install_keeps_the_taskbar_for_afterwards(
    tmp_path: Path, monkeypatch
):
    from winmigrate import reinstall
    from winmigrate import restore as restore_mod

    destination = tmp_path / "second"
    env = env_with(destination, pinned=True)
    monkeypatch.setattr(restore_mod, "settings_environment", lambda d: env)
    report = restore_mod.RestoreReport(bundle=tmp_path / "x.dat", destination=destination)
    report.manifest = {"items": [{"id": "shell:taskbar", "record": RECORD}]}
    folder = destination / reinstall.ARTIFACTS_DIRECTORY
    folder.mkdir(parents=True)
    report.artifacts = reinstall.Artifacts(
        directory=folder, winget_import=folder / reinstall.WINGET_IMPORT_FILE
    )

    restore_mod._apply_settings(report, destination)

    assert (folder / apply_mod.TASKBAR_STASH / "Brave.lnk").is_file()

    # With nothing to install there is nothing to wait for, and nothing is kept.
    other = tmp_path / "third"
    env2 = env_with(other, pinned=True)
    monkeypatch.setattr(restore_mod, "settings_environment", lambda d: env2)
    report2 = restore_mod.RestoreReport(bundle=tmp_path / "x.dat", destination=other)
    report2.manifest = report.manifest
    restore_mod._apply_settings(report2, other)
    assert not (other / reinstall.ARTIFACTS_DIRECTORY).exists()

    # Nor when the only software is a by-hand list: nothing will be installed.
    third = tmp_path / "fourth"
    env3 = env_with(third, pinned=True)
    monkeypatch.setattr(restore_mod, "settings_environment", lambda d: env3)
    report3 = restore_mod.RestoreReport(bundle=tmp_path / "x.dat", destination=third)
    report3.manifest = report.manifest
    by_hand = third / reinstall.ARTIFACTS_DIRECTORY
    by_hand.mkdir(parents=True)
    report3.artifacts = reinstall.Artifacts(directory=by_hand, manual_count=3)
    restore_mod._apply_settings(report3, third)
    assert not (by_hand / apply_mod.TASKBAR_STASH).exists()
