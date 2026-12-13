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
        tmp_path / "profile", {}, environ={"ProgramFiles": str(tmp_path / "Program Files")}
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


def test_an_old_windhawk_gets_told_to_update_rather_than_a_half_copy(tmp_path: Path):
    env, _ = installed(tmp_path, cli=False)
    runner = Runner()

    items, (followup,) = windhawk.scan_windhawk(env, runner=runner)

    assert items == [] and runner.ran == []
    assert followup.id == "apps:windhawk:update"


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


def test_a_failed_import_is_reported_and_tried_again_next_time(tmp_path: Path):
    env, _ = installed(tmp_path)
    archive = archive_in(tmp_path)

    failed = apply_mod.apply_windhawk(archive, env=env, runner=Runner(ok=False))
    again = Runner()
    retried = apply_mod.apply_windhawk(archive, env=env, runner=again)

    assert failed.outcome is apply_mod.Outcome.FAILED and "boom" in failed.detail
    assert retried.outcome is apply_mod.Outcome.APPLIED and len(again.ran) == 1


def test_an_old_windhawk_on_the_new_pc_is_not_handed_a_backup(tmp_path: Path):
    env, _ = installed(tmp_path, cli=False)
    archive = archive_in(tmp_path)
    runner = Runner()

    result = apply_mod.apply_windhawk(archive, env=env, runner=runner)

    assert result.outcome is apply_mod.Outcome.SKIPPED and "too old" in result.detail
    assert runner.ran == []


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
