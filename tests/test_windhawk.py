"""Windhawk: carried by its own backup command, put back by its own import."""

from __future__ import annotations

from pathlib import Path

from winmigrate import apply as apply_mod
from winmigrate.models import Category, Kind
from winmigrate.platform_win import Environment
from winmigrate.scan import windhawk
from winmigrate.util.process import CommandResult


def installed(tmp_path: Path, cli: bool = True, portable: bool = False) -> tuple[Environment, Path]:
    folder = tmp_path / "Program Files" / "Windhawk"
    folder.mkdir(parents=True)
    (folder / "windhawk.ini").write_text(
        "[Storage]\nPortable=" + ("1" if portable else "0") + "\n"
        "AppDataPath=%ProgramData%\\Windhawk\n"
        "RegistryKey=HKEY_LOCAL_MACHINE\\SOFTWARE\\Windhawk\n",
        encoding="utf-8",
    )
    if cli:
        (folder / "windhawk-cli.exe").write_bytes(b"MZ")
    env = Environment.fixture(
        tmp_path / "profile", {}, environ={
            "ProgramFiles": str(tmp_path / "Program Files"),
            "ProgramData": str(tmp_path / "ProgramData"),
        },
    )
    return env, folder


class Runner:
    def __init__(self, ok: bool = True, write: bool = True):
        self.ran: list[list[str]] = []
        self.ok, self.write = ok, write

    def __call__(self, command, timeout=None):
        self.ran.append(command)
        if self.ok and self.write and "export" in command:
            Path(command[command.index("--out") + 1]).write_text(
                '{"format":"windhawk-user-data-v1","mods":[]}', encoding="utf-8"
            )
        return CommandResult(command, 0 if self.ok else 1, stderr="" if self.ok else "boom")


# --- finding it --------------------------------------------------------------
def test_an_installed_windhawk_is_found_with_its_command_line(tmp_path: Path):
    env, folder = installed(tmp_path)

    found = windhawk.find_install(env)

    assert found is not None and found.folder == folder
    assert found.cli == folder / "windhawk-cli.exe" and not found.portable


def test_the_uninstall_entry_finds_it_anywhere(tmp_path: Path):
    folder = tmp_path / "Tools" / "Windhawk"
    folder.mkdir(parents=True)
    (folder / "windhawk.ini").write_bytes("[Storage]\r\nPortable=1\r\n".encode("utf-16"))
    env = Environment.fixture(tmp_path / "profile", {
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Windhawk": {
            "InstallLocation": f'"{folder}"',
        },
    })

    found = windhawk.find_install(env)

    assert found is not None and found.folder == folder
    assert found.portable and found.cli is None


def test_no_windhawk_means_nothing_at_all(tmp_path: Path):
    env = Environment.fixture(tmp_path, {}, environ={"ProgramFiles": str(tmp_path / "PF")})
    assert windhawk.find_install(env) is None
    assert windhawk.scan_windhawk(env, runner=Runner()) == ([], [])


# --- backing it up -------------------------------------------------------------
def test_the_backup_is_windhawks_own_export_with_the_mods_source(tmp_path: Path):
    env, folder = installed(tmp_path)
    runner = Runner()

    (item,), followups = windhawk.scan_windhawk(env, runner=runner, out_dir=tmp_path)

    (command,) = runner.ran
    assert command[0] == str(folder / "windhawk-cli.exe")
    assert command[command.index("--app-root") + 1] == str(folder)
    assert command[command.index("data"):command.index("data") + 2] == ["data", "export"]
    # The source travels too, so a mod no longer in the catalogue still comes back.
    assert "--offline" in command and "--force" in command
    assert item.id == "apps:windhawk" and item.kind is Kind.FILE
    assert item.category is Category.APP_DATA
    assert item.archive_path == "data/WinMigrate-Reinstall/windhawk-user-data.json"
    assert Path(item.source_path).read_text(encoding="utf-8").startswith('{"format"')
    assert item.size_bytes > 0 and followups == []


def test_windhawk_1x_without_mods_carries_nothing(tmp_path: Path):
    env, _ = installed(tmp_path, cli=False)
    runner = Runner()

    assert windhawk.scan_windhawk(env, runner=runner) == ([], [])
    assert runner.ran == []


def test_a_failed_export_says_so_and_carries_nothing(tmp_path: Path):
    env, _ = installed(tmp_path)

    items, (followup,) = windhawk.scan_windhawk(env, runner=Runner(ok=False), out_dir=tmp_path)

    assert items == [] and followup.id == "apps:windhawk:manual"
    assert "boom" in followup.why


def test_a_fixture_never_runs_the_real_program(tmp_path: Path):
    env, _ = installed(tmp_path)
    assert windhawk.scan_windhawk(env) == ([], [])


# --- putting it back -----------------------------------------------------------
def archive_in(tmp_path: Path) -> Path:
    directory = tmp_path / "WinMigrate-Reinstall"
    directory.mkdir()
    archive = directory / windhawk.ARCHIVE_NAME
    archive.write_text("{}", encoding="utf-8")
    return archive


def test_it_waits_for_windhawk_to_be_installed(tmp_path: Path):
    archive = archive_in(tmp_path)
    env = Environment.fixture(tmp_path / "p", {}, environ={"ProgramFiles": str(tmp_path / "PF")})
    runner = Runner()

    result = apply_mod.apply_windhawk(archive, env=env, runner=runner)

    assert result.outcome is apply_mod.Outcome.SKIPPED and "not installed yet" in result.detail
    assert runner.ran == []


def test_once_installed_windhawk_imports_it_itself_and_only_once(tmp_path: Path):
    env, folder = installed(tmp_path)
    archive = archive_in(tmp_path)
    runner = Runner()

    first = apply_mod.apply_windhawk(archive, env=env, runner=runner)
    second = apply_mod.apply_windhawk(archive, env=env, runner=runner)

    assert first.outcome is apply_mod.Outcome.APPLIED
    assert second.outcome is apply_mod.Outcome.APPLIED and second.detail == "already put back"
    (command,) = runner.ran
    assert command[:1] == [str(folder / "windhawk-cli.exe")]
    assert command[command.index("data"):command.index("data") + 3] == [
        "data", "import", str(archive),
    ]
    assert "--confirm-app-restart" in command
    assert "--yes" in command  # without it Windhawk 2 refuses, exit code 2


def test_mods_already_here_are_saved_before_the_import_replaces_them(tmp_path: Path):
    env, _ = installed(tmp_path)
    env.registry[r"HKLM\SOFTWARE\Windhawk\Engine\Mods\mine"] = {"Disabled": 0}
    archive = archive_in(tmp_path)
    ran = []

    def windhawk_cli(command, timeout=None):
        ran.append(command[command.index("data") + 1])
        if "--out" in command:
            Path(command[command.index("--out") + 1]).write_text("mine", encoding="utf-8")
        return CommandResult(command, 0)

    result = apply_mod.apply_windhawk(archive, env=env, runner=windhawk_cli)

    before = archive.with_name(apply_mod.WINDHAWK_BEFORE)
    assert ran == ["export", "import"]
    assert before.read_text(encoding="utf-8") == "mine" and str(before) in result.detail


def test_mods_that_cannot_be_saved_first_are_not_replaced(tmp_path: Path):
    env, _ = installed(tmp_path)
    env.registry[r"HKLM\SOFTWARE\Windhawk\Engine\Mods\mine"] = {"Disabled": 0}
    runner = Runner(ok=False)

    result = apply_mod.apply_windhawk(archive_in(tmp_path), env=env, runner=runner)

    assert result.outcome is apply_mod.Outcome.FAILED and "nothing was changed" in result.detail
    assert len(runner.ran) == 1 and "export" in runner.ran[0]


def test_a_failed_import_is_reported_and_tried_again_next_time(tmp_path: Path):
    env, _ = installed(tmp_path)
    archive = archive_in(tmp_path)

    failed = apply_mod.apply_windhawk(archive, env=env, runner=Runner(ok=False))
    again = Runner()
    retried = apply_mod.apply_windhawk(archive, env=env, runner=again)

    assert failed.outcome is apply_mod.Outcome.FAILED and "boom" in failed.detail
    assert retried.outcome is apply_mod.Outcome.APPLIED and len(again.ran) == 1


def test_a_cli_backup_waits_for_a_windhawk_that_can_read_it(tmp_path: Path):
    env, _ = installed(tmp_path, cli=False)
    archive = archive_in(tmp_path)
    runner = Runner()

    result = apply_mod.apply_windhawk(archive, env=env, runner=runner)

    assert result.outcome is apply_mod.Outcome.SKIPPED and "install Windhawk 2" in result.detail
    assert runner.ran == []
    assert not (archive.parent / apply_mod.WINDHAWK_DONE).exists()


def test_the_archive_is_found_beside_the_install_files(tmp_path: Path):
    assert apply_mod.windhawk_archive(tmp_path) is None
    archive = archive_in(tmp_path)
    assert apply_mod.windhawk_archive(archive.parent) == archive


def test_the_backup_restores_beside_the_install_files(tmp_path: Path):
    from winmigrate import reinstall, restore

    target = restore._target_for(windhawk.ARCHIVE_PATH, tmp_path)

    assert target == tmp_path / reinstall.ARTIFACTS_DIRECTORY / windhawk.ARCHIVE_NAME


def test_a_half_written_export_from_a_failed_run_is_not_carried(tmp_path: Path):
    """Windhawk said it failed: whatever it left behind is not a backup."""
    env, _ = installed(tmp_path)

    def failing_after_writing(command, timeout=None):
        Path(command[command.index("--out") + 1]).write_text('{"form', encoding="utf-8")
        return CommandResult(command, 3, stderr="mod source unreadable")

    items, (followup,) = windhawk.scan_windhawk(env, runner=failing_after_writing, out_dir=tmp_path)

    assert items == [] and "mod source unreadable" in followup.why


# --- Windhawk 1.x: no command line, so its registry and folders by hand --------
MODS = r"HKLM\SOFTWARE\Windhawk\Engine\Mods"


def old_pc_with_mods(tmp_path: Path) -> tuple[Environment, Path]:
    env, folder = installed(tmp_path / "old", cli=False)
    env.registry.update({
        r"HKLM\SOFTWARE\Windhawk\Settings": {"Language": "de-DE", "CheckForUpdates": 1},
        r"HKLM\SOFTWARE\Windhawk\Engine\Settings": {"LoggingVerbosity": 0},
        f"{MODS}\\taskbar-labels": {
            "LibraryFileName": "taskbar-labels_1.3.2_123.dll", "Version": "1.3.2",
            "Disabled": 0, "Blob": b"\x00\x01",
        },
        f"{MODS}\\taskbar-labels\\Settings": {"fontSize": 12, "mode": "labels"},
        f"{MODS}\\start-menu-styler": {"LibraryFileName": "sms_1.0_9.dll", "Disabled": 1},
        r"HKLM\SOFTWARE\Windhawk\Engine\ModsWritable\taskbar-labels\SymbolCache": {"x": "y"},
    })
    data = tmp_path / "old" / "ProgramData" / "Windhawk"
    (data / "ModsSource").mkdir(parents=True)
    (data / "ModsSource" / "taskbar-labels.wh.cpp").write_text("// labels", encoding="utf-8")
    (data / "Engine" / "Mods" / "64").mkdir(parents=True)
    (data / "Engine" / "Mods" / "64" / "taskbar-labels_1.3.2_123.dll").write_bytes(b"MZdll")
    (data / "Engine" / "ModsWritable").mkdir(parents=True)
    (data / "Engine" / "ModsWritable" / "cache.bin").write_bytes(b"junk")
    (data / "UIData").mkdir()
    (data / "UIData" / "big.bin").write_bytes(b"ui")
    return env, data


def test_windhawk_1x_mods_settings_and_files_go_into_one_backup(tmp_path: Path):
    import json
    import zipfile

    env, _ = old_pc_with_mods(tmp_path)

    (item,), followups = windhawk.scan_windhawk(env, runner=Runner(), out_dir=tmp_path)

    assert followups == [] and item.archive_path == windhawk.LEGACY_ARCHIVE_PATH
    assert item.record == {"mods": ["start-menu-styler", "taskbar-labels"]}
    assert "2 mod(s)" in item.title
    with zipfile.ZipFile(item.source_path) as archive:
        names = set(archive.namelist())
        keys = json.loads(archive.read("registry.json"))["keys"]
    assert names == {
        "registry.json",
        "files/ModsSource/taskbar-labels.wh.cpp",
        "files/Engine/Mods/64/taskbar-labels_1.3.2_123.dll",
    }
    assert keys["Settings"] == {"Language": ["sz", "de-DE"], "CheckForUpdates": ["dword", 1]}
    assert keys["Engine\\Mods\\taskbar-labels\\Settings"]["fontSize"] == ["dword", 12]
    # Only strings and numbers; and the machine's caches stay behind.
    assert "Blob" not in keys["Engine\\Mods\\taskbar-labels"]
    assert not any("ModsWritable" in key for key in keys)


def test_windhawk_1x_is_put_back_with_windhawk_stopped_then_restarted(tmp_path: Path):
    env_old, _ = old_pc_with_mods(tmp_path)
    (item,), _ = windhawk.scan_windhawk(env_old, runner=Runner(), out_dir=tmp_path)
    reinstall = tmp_path / "new-profile" / "WinMigrate-Reinstall"
    reinstall.mkdir(parents=True)
    archive = reinstall / windhawk.LEGACY_ARCHIVE_NAME
    archive.write_bytes(Path(item.source_path).read_bytes())
    env_new, folder = installed(tmp_path / "new", cli=False)
    runner = Runner()

    assert apply_mod.windhawk_archive(reinstall) == archive
    result = apply_mod.apply_windhawk(archive, env=env_new, runner=runner)

    assert result.outcome is apply_mod.Outcome.APPLIED and "2 mod(s)" in result.detail
    stop, start = runner.ran
    assert stop[:2] == [str(folder / "windhawk.exe"), "-exit"]
    assert start[:3] == [str(folder / "windhawk.exe"), "-restart", "-tray-only"]
    data = tmp_path / "new" / "ProgramData" / "Windhawk"
    assert (data / "ModsSource" / "taskbar-labels.wh.cpp").read_text(encoding="utf-8") == "// labels"
    assert (data / "Engine" / "Mods" / "64" / "taskbar-labels_1.3.2_123.dll").read_bytes() == b"MZdll"
    registry = env_new.registry
    assert registry[f"{MODS}\\taskbar-labels\\Settings"] == {"fontSize": 12, "mode": "labels"}
    assert registry[f"{MODS}\\start-menu-styler"]["Disabled"] == 1
    assert registry[r"HKLM\SOFTWARE\Windhawk\Settings"]["Language"] == "de-DE"
    # And not twice.
    again = apply_mod.apply_windhawk(archive, env=env_new, runner=runner)
    assert again.detail == "already put back" and len(runner.ran) == 2


def test_a_windhawk_1x_backup_writes_only_where_it_is_allowed(tmp_path: Path):
    """A backup is data, not an instruction to write anywhere it names."""
    import json
    import zipfile

    archive = archive_in(tmp_path).with_name(windhawk.LEGACY_ARCHIVE_NAME)
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("registry.json", json.dumps({"keys": {
            "Engine\\Mods\\ok": {"Disabled": ["dword", 0]},
            "..\\..\\Microsoft\\Windows\\Run": {"evil": ["sz", "x.exe"]},
            "Policies": {"evil": ["sz", "x"]},
        }}))
        bundle.writestr("files/ModsSource/ok.wh.cpp", "// ok")
        bundle.writestr("files/../../evil.exe", "MZ")
        bundle.writestr("files/Engine/../../evil2.exe", "MZ")
        bundle.writestr("files/UIData/x.bin", "x")
    env, _ = installed(tmp_path / "new", cli=False)

    result = apply_mod.apply_windhawk(archive, env=env, runner=Runner())

    assert result.outcome is apply_mod.Outcome.APPLIED
    data = tmp_path / "new" / "ProgramData" / "Windhawk"
    written = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()
                     and "evil" in p.name or p.name in ("ok.wh.cpp", "x.bin"))
    assert written == ["new/ProgramData/Windhawk/ModsSource/ok.wh.cpp"]
    assert (data / "ModsSource" / "ok.wh.cpp").is_file()
    assert set(env.registry) == {f"{MODS}\\ok"}


def test_a_damaged_windhawk_1x_backup_never_leaves_windhawk_stopped(tmp_path: Path):
    import zipfile

    archive = archive_in(tmp_path).with_name(windhawk.LEGACY_ARCHIVE_NAME)
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("registry.json", '{"keys": {}}')
        bundle.writestr("files/ModsSource/a.wh.cpp", "// a")
    env, folder = installed(tmp_path / "new", cli=False)
    blocker = tmp_path / "new" / "ProgramData" / "Windhawk" / "ModsSource"
    blocker.parent.mkdir(parents=True)
    blocker.write_text("a file where the folder should be", encoding="utf-8")
    runner = Runner()

    result = apply_mod.apply_windhawk(archive, env=env, runner=runner)

    assert result.outcome is apply_mod.Outcome.FAILED
    assert [command[1] for command in runner.ran] == ["-exit", "-restart"]


def test_a_portable_windhawk_is_left_to_itself(tmp_path: Path):
    env, _ = installed(tmp_path, cli=False, portable=True)
    items, (followup,) = windhawk.scan_windhawk(env, runner=Runner())
    assert items == [] and "portable" in followup.why


def test_each_guard_holds_on_its_own(tmp_path: Path):
    """Two layers, each tested alone: the member filter, then the path check."""
    import zipfile

    path = tmp_path / "x.zip"
    with zipfile.ZipFile(path, "w") as bundle:
        for name in ("files/ModsSource/ok.wh.cpp", "files/ModsSource/../../evil",
                     "files/Engine/Mods/C:/evil", "files/Engine/Mods/a\\..\\evil"):
            bundle.writestr(name, "x")
    with zipfile.ZipFile(path) as bundle:
        kept = [relative.as_posix() for _info, relative in windhawk.legacy_members(bundle)]
    assert kept == ["ModsSource/ok.wh.cpp"]

    assert windhawk.legacy_key_allowed("Engine\\Mods\\taskbar-labels\\Settings")
    assert not windhawk.legacy_key_allowed("Engine\\Mods\\..\\..\\Microsoft")
    assert not windhawk.legacy_key_allowed("Engine\\Mods\\\\x")
    assert not windhawk.legacy_key_allowed("Engine\\ModsWritable\\x")
