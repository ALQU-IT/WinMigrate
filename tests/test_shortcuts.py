"""Shortcuts and login programs whose program is in another place on this machine."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from winmigrate import afterinstall, shortcuts
from winmigrate import apply as apply_mod
from winmigrate.apply import Outcome
from winmigrate.platform_win import Environment
from winmigrate.scan.shell import PINNED_FOLDER
from winmigrate.util.process import CommandResult


def lnk(path: Path, target: str, arguments: str = "", extra: str = "", old_style: bool = False,
        app_id: str = "") -> Path:
    """A shortcut as Windows writes one: ID list, link info, strings, extra blocks."""
    flags = 0x01 | 0x04 | 0x80 | (0x02 if target else 0) | (0x20 if arguments else 0)
    data = shortcuts.HEADER + struct.pack("<I", flags) + bytes(76 - 24)
    data += struct.pack("<H", 6) + b"\x04\x00ab\x00\x00"
    if target:
        volume = struct.pack("<IIII", 17, 3, 0, 16) + b"\0"
        ansi = target.encode("latin-1", "replace") + b"\0"
        header = 0x1C if old_style else 0x24
        base = header + len(volume)
        suffix = base + len(ansi)
        wide = suffix + 1
        end = wide if old_style else wide + 2 * len(target) + 4
        data += struct.pack("<IIIIIII", end, header, 1, header, base, 0, suffix)
        if not old_style:
            data += struct.pack("<II", wide, wide + 2 * len(target) + 2)
        data += volume + ansi + b"\0"
        if not old_style:
            data += target.encode("utf-16-le") + b"\0\0" + b"\0\0"
    for text in ("a program", *([arguments] if arguments else [])):
        data += struct.pack("<H", len(text)) + text.encode("utf-16-le")
    if extra:
        data += struct.pack("<II", 0x314, 0xA0000001) + bytes(260)
        data += extra.encode("utf-16-le").ljust(520, b"\0")
    if app_id:
        text = f"{app_id}\0".encode("utf-16-le")
        value = struct.pack("<IBHHI", 5, 0, 31, 0, len(app_id) + 1) + text
        value = struct.pack("<I", len(value) + 4) + value + bytes(4)
        other = struct.pack("<I", 28) + b"1SPS" + bytes(20)
        store = b"1SPS" + shortcuts._APP_USER_MODEL + value
        store = other + struct.pack("<I", len(store) + 4) + store + bytes(4)
        data += struct.pack("<II", len(store) + 8, 0xA0000009) + store
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data + bytes(4))
    return path


class Machine:
    def __init__(self, root: Path):
        self.root, self.profile = root, root / "Users" / "second"
        self.profile.mkdir(parents=True)
        self.env = Environment.fixture(self.profile, {}, environ={
            "ProgramData": str(root / "ProgramData")})
        self.programs = root / "ProgramData" / Path(*shortcuts.START_MENU)
        self.pins = self.env.appdata_roaming().joinpath(*PINNED_FOLDER, "TaskBar")

    def install(self, where: str, link: str = "", arguments: str = "", app_id: str = "") -> str:
        program = self.root / where
        program.parent.mkdir(parents=True, exist_ok=True)
        program.write_bytes(b"MZ")
        lnk(self.programs / f"{link or program.stem}.lnk", str(program), arguments, app_id=app_id)
        return str(program)


@pytest.fixture
def machine(tmp_path: Path) -> Machine:
    return Machine(tmp_path)


@pytest.mark.parametrize("old_style", [False, True])
def test_a_shortcut_is_read(tmp_path: Path, old_style):
    found = shortcuts.read(lnk(tmp_path / "a.lnk", r"D:\Steam\steam.exe", "-silent", old_style=old_style))
    assert (found.target, found.arguments) == (r"D:\Steam\steam.exe", "-silent")


def test_names_outside_the_code_page_and_variables_are_read(tmp_path: Path):
    assert shortcuts.read(lnk(tmp_path / "a.lnk", "D:\\\u6e38\u620f\\a.exe")).target == "D:\\\u6e38\u620f\\a.exe"
    assert shortcuts.read(lnk(tmp_path / "b.lnk", "", extra=r"%windir%\a.exe")).target == r"%windir%\a.exe"


def test_the_name_it_goes_by_on_the_taskbar_is_read(tmp_path: Path):
    assert shortcuts.read(lnk(tmp_path / "a.lnk", "C:\\a.exe", "-x", app_id="Brave.X")).app_id == "Brave.X"


@pytest.mark.parametrize("data", [
    b"", b"not a shortcut", shortcuts.HEADER, shortcuts.HEADER + b"\xff" * 60, shortcuts.HEADER + b"\xff" * 900,
])
def test_a_file_that_is_no_shortcut_is_nothing(tmp_path: Path, data):
    (tmp_path / "a.lnk").write_bytes(data)
    found = shortcuts.read(tmp_path / "a.lnk")
    assert found is None or not found.target


# Old place, and where the installer put it on a real new machine.
MOVED = [
    (r"D:\Program Files (x86)\Battle.net\Battle.net\Battle.net Launcher.exe",
     "Program Files/BattleNet/Battle.net Launcher.exe"),
    (r"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win32\EpicGamesLauncher.exe",
     "Program Files/Epic Games/Launcher/Portal/Binaries/Win64/EpicGamesLauncher.exe"),
    (r"D:\Program Files (x86)\Steam\steam.exe", "Program Files (x86)/Steam/Steam.exe"),
    (r"D:\Oculus\Support\oculus-client\Client.exe",
     "Program Files/Meta Horizon/Support/oculus-client/Client.exe"),
    (r"C:\Program Files\r2modman\r2modman.exe",
     "Users/second/AppData/Local/Programs/r2modman/r2modman.exe"),
    (r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
     "Users/second/AppData/Local/BraveSoftware/Brave-Browser/Application/brave.exe"),
    (r"C:\Program Files\Audacity\Audacity.exe", "Program Files/Audacity 4/bin/Audacity4.exe"),
    (r"C:\Program Files\GIMP 2\bin\gimp-2.10.exe",
     "Users/second/AppData/Local/Programs/GIMP 3/bin/gimp-3.exe"),
]


@pytest.mark.parametrize(("old", "new"), MOVED)
def test_a_program_that_moved_is_found(machine: Machine, old, new):
    for _old, other in MOVED:
        machine.install(other)
    assert shortcuts.Programs(machine.env).find(old).target == str(machine.root / new)


@pytest.mark.parametrize("old", [
    r"C:\Users\second\AppData\Local\FACEIT\update.exe",
    r"C:\Program Files\RealVNC\VNC Viewer\vncviewer.exe",
    r"D:\Riot Games\Riot Client\RiotClientServices.exe",
])
def test_another_program_of_the_same_file_name_is_not_it(machine: Machine, old):
    """Discord, Element and Claude are all started by an Update.exe."""
    for name in ("Discord", "Element", "Claude"):
        machine.install(f"Users/second/AppData/Local/{name}/Update.exe", name)
    machine.install("Program Files/TigerVNC/vncviewer.exe")
    assert shortcuts.Programs(machine.env).find(old) is None


def test_two_that_fit_equally_well_are_none(machine: Machine):
    machine.install("Program Files/Tool 1/tool.exe", "one")
    machine.install("Program Files/Tool 2/tool.exe", "two")
    assert shortcuts.Programs(machine.env).find(r"D:\Tool\tool.exe") is None


OLD_BRAVE = r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
NEW_BRAVE = "Users/second/AppData/Local/BraveSoftware/Brave-Browser/Application/brave.exe"


def test_a_pin_becomes_the_programs_own_shortcut(machine: Machine):
    """Its own, because that has the name Windows groups the window under. With
    the path alone corrected, a running Brave had a second icon."""
    machine.install(NEW_BRAVE, "Brave")
    pin = lnk(machine.pins / "Brave.lnk", OLD_BRAVE, "--source-shortcut-location=taskbar")
    lnk(machine.pins / "RealVNC Viewer.lnk", r"C:\Program Files\RealVNC\VNC Viewer\vncviewer.exe")

    fixed, blank = apply_mod.repair_shortcuts(machine.env, machine.profile)

    assert pin.read_bytes() == (machine.programs / "Brave.lnk").read_bytes()
    assert fixed.outcome is Outcome.APPLIED and "Brave" in fixed.detail
    assert blank.outcome is Outcome.SKIPPED and "RealVNC Viewer" in blank.detail


def test_a_shortcut_with_arguments_keeps_them(machine: Machine):
    here = machine.install(NEW_BRAVE, "Brave")
    link = lnk(machine.profile / "Desktop/Work.lnk", OLD_BRAVE, '--profile-directory="Profile 1"')
    before, scripts = link.read_bytes(), []

    (result,) = apply_mod.repair_shortcuts(
        machine.env, machine.profile,
        runner=lambda script: scripts.append(script) or CommandResult([], 0))

    assert result.outcome is Outcome.APPLIED and link.read_bytes() == before
    assert len(scripts) == 1 and here in scripts[0] and "Arguments" not in scripts[0]


def test_a_shortcut_into_the_old_user_folder_follows_the_name(machine: Machine):
    program = machine.profile / "Tools" / "mine.exe"
    program.parent.mkdir()
    program.write_bytes(b"MZ")
    lnk(machine.profile / "Desktop/Mine.lnk", r"C:\Users\alessio\Tools\mine.exe")
    scripts: list[str] = []
    (result,) = apply_mod.repair_shortcuts(
        machine.env, machine.profile, r"C:\Users\alessio",
        runner=lambda script: scripts.append(script) or CommandResult([], 0))
    assert result.outcome is Outcome.APPLIED and str(machine.profile) in scripts[0]


def test_what_works_or_is_no_program_is_left_alone(machine: Machine):
    here = machine.install("Program Files/Steam/steam.exe")
    good = lnk(machine.profile / "Desktop/Steam.lnk", here, "-applaunch 5")
    paper = lnk(machine.profile / "Desktop/thesis.lnk", r"D:\Steam\steam.docx")
    before = good.read_bytes(), paper.read_bytes()
    assert apply_mod.repair_shortcuts(machine.env, machine.profile) == []
    assert (good.read_bytes(), paper.read_bytes()) == before


def test_quotes_around_the_program_are_not_part_of_its_name(tmp_path: Path):
    """As in Miniconda's own shortcuts."""
    found = shortcuts.read(lnk(tmp_path / "a.lnk", r'"C:\Windows\powershell.exe"'))
    assert found is not None and found.target == r"C:\Windows\powershell.exe"


def test_quotes_in_a_name_stay_inside_the_script():
    script = shortcuts.retarget_script(Path("Bob's.lnk"), "C:\\a\u2019; calc\\b.exe")
    assert "'Bob''s.lnk'" in script and "'C:\\a\u2019\u2019; calc\\b.exe'" in script


def test_a_login_program_that_moved_starts_from_its_new_place(machine: Machine):
    """3 of 16 came back: Steam, Epic and GOG were installed, and not where the
    old machine had them."""
    here = machine.install("Program Files (x86)/Steam/steam.exe")
    record = {"entries": {
        "Steam": r'"D:\Program Files (x86)\Steam\steam.exe" -silent',
        "Bare": r"D:\Program Files (x86)\Steam\steam.exe -silent",
        "FACEIT": r"C:\Users\second\AppData\Local\FACEIT\update.exe",
    }}
    results = {r.name: r.outcome for r in apply_mod.apply_startup(record, machine.env)}
    assert results == {
        "Steam": Outcome.APPLIED, "Bare": Outcome.APPLIED, "FACEIT": Outcome.SKIPPED}
    from winmigrate.scan.startup import RUN_KEY

    run = machine.env.read_registry_key("HKCU", RUN_KEY)
    assert run["Steam"] == run["Bare"] == f'"{here}" -silent'


def test_the_second_look_repairs_shortcuts(machine: Machine, tmp_path: Path):
    machine.install(NEW_BRAVE, "Brave")
    lnk(machine.pins / "Brave.lnk", OLD_BRAVE)
    steps: list[str] = []
    results = afterinstall.settle(tmp_path / "x", machine.profile, machine.env, [], steps.append)
    assert "your shortcuts" in steps
    assert any(r.kind == "shortcuts" and r.outcome is Outcome.APPLIED for r in results)
