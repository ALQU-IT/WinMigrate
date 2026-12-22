"""Program settings nobody listed: AppData folders found by looking, and
registry keys carried vendor by vendor."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from winmigrate import apply as apply_mod
from winmigrate import capture as capture_mod
from winmigrate import restore as restore_mod
from winmigrate.capture import CaptureOptions
from winmigrate.config import ScanConfig
from winmigrate.gui import selection
from winmigrate.models import Action, Category, Item, Kind, Sensitivity, SkipReason
from winmigrate.platform_win import Environment
from winmigrate.restore import RestoreOptions
from winmigrate.scan import appdiscovery, appregistry, run_scan
from winmigrate.scan.appdiscovery import Program, compact, match

PASSPHRASE = "correct horse battery staple"
ROAMING = "AppData/Roaming"
LOCAL = "AppData/Local"
LOCALLOW = "AppData/LocalLow"


def write(root: Path, relative: str, data: bytes = b"x" * 10) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def programs(*pairs: tuple[str, str]) -> list[Program]:
    return [Program(name, compact(name), compact(publisher)) for name, publisher in pairs]


INSTALLED = programs(
    ("DaVinci Resolve", "Blackmagic Design"),
    ("Broforce", "Free Lives"),
    ("GIMP 3.2.4", "The GIMP Team"),
    ("IntelliJ IDEA 2025.2", "JetBrains s.r.o."),
    ("FL Studio 2025", "Image-Line"),
    ("7-Zip 24.08 (x64 edition)", "Igor Pavlov"),
)


def discover(root: Path, config: ScanConfig | None = None, claimed=()) -> dict[str, Item]:
    env = Environment.fixture(root)
    items, _ = appdiscovery.scan_discovered(env, config or ScanConfig(), claimed, INSTALLED)
    return {item.id: item for item in items}


# --- matching -----------------------------------------------------------------
@pytest.mark.parametrize(
    ("folder", "program"),
    [
        ("Blackmagic Design", "DaVinci Resolve"),   # the publisher
        ("Free Lives", "Broforce"),                 # a Unity studio, under LocalLow
        ("GIMP", "GIMP 3.2.4"),                     # the name, without its version
        ("JetBrains", "IntelliJ IDEA 2025.2"),      # a prefix of "JetBrains s.r.o."
        ("Image-Line", "FL Studio 2025"),
        ("7-Zip", "7-Zip 24.08 (x64 edition)"),
    ],
)
def test_a_folder_is_matched_by_program_or_publisher(folder: str, program: str):
    found = match(folder, INSTALLED)
    assert found is not None and found.display == program


def test_a_short_or_unrelated_name_matches_nothing():
    assert match("Go", INSTALLED) is None
    assert match("SomeoneElse", INSTALLED) is None


# --- folders under AppData ----------------------------------------------------
def test_a_matched_folder_is_taken_and_an_unmatched_one_only_offered(tmp_path: Path):
    """Known as well as unknown programs: one that belongs to something
    installed comes along; one left over from a removed program is shown,
    unticked, for somebody to decide."""
    write(tmp_path, f"{ROAMING}/Blackmagic Design/DaVinci Resolve/Preferences/config.dat")
    write(tmp_path, f"{ROAMING}/LeftoverTool/settings.ini")

    found = discover(tmp_path)

    resolve = found["appdata:found:roaming:blackmagic-design"]
    assert resolve.action is Action.CAPTURE
    assert resolve.category is Category.APP_DATA
    assert resolve.kind is Kind.TREE
    assert resolve.archive_path == "data/AppData/Roaming/Blackmagic Design"
    assert any("DaVinci Resolve" in note.message for note in resolve.notes)

    leftover = found["appdata:found:roaming:leftovertool"]
    assert leftover.action is Action.SKIP
    assert leftover.skip_reason is SkipReason.OPTIONAL
    assert leftover.size_bytes == 10  # measured, so the window can show it


def test_unity_games_are_found_under_locallow(tmp_path: Path):
    write(tmp_path, f"{LOCALLOW}/Free Lives/Broforce/save.dat")

    found = discover(tmp_path)

    assert found["appdata:found:locallow:free-lives"].action is Action.CAPTURE


def test_logs_caches_and_web_storage_are_left_out(tmp_path: Path):
    """Electron apps keep their sign-in tokens in Local Storage; none of
    these are settings."""
    write(tmp_path, f"{ROAMING}/GIMP/3.0/gimprc", b"a" * 100)
    for junk in ("logs/today.log", "Cache/data_0", "Local Storage/leveldb/000003.log",
                 "GPUCache/index", "Crashpad/reports/x.dmp", "error.log"):
        write(tmp_path, f"{ROAMING}/GIMP/{junk}", b"j" * 1000)

    gimp = discover(tmp_path)["appdata:found:roaming:gimp"]

    assert gimp.size_bytes == 100 and gimp.file_count == 1


def test_what_the_plan_already_carries_is_not_found_twice(tmp_path: Path):
    write(tmp_path, f"{ROAMING}/Image-Line/FL Studio/Settings/a.dat")
    claimed = [str(tmp_path / ROAMING / "Image-Line" / "FL Studio")]

    assert discover(tmp_path, claimed=claimed) == {}


def test_windows_browsers_and_installed_programs_are_not_settings(tmp_path: Path):
    write(tmp_path, f"{LOCAL}/Microsoft/Windows/x.dat")
    write(tmp_path, f"{LOCAL}/Google/Chrome/User Data/Default/Preferences")
    write(tmp_path, f"{LOCAL}/Temp/junk.dat")
    # A Squirrel install: the program itself, not its settings.
    write(tmp_path, f"{LOCAL}/SomeChat/Update.exe")
    write(tmp_path, f"{LOCAL}/SomeChat/app-1.2.3/SomeChat.exe")
    # Mostly program files.
    write(tmp_path, f"{LOCAL}/PortableThing/thing.exe", b"\0" * (6 * 1024 * 1024))
    write(tmp_path, f"{LOCAL}/PortableThing/config.ini")

    assert discover(tmp_path) == {}


def test_a_folder_with_a_key_in_it_travels_encrypted_only(tmp_path: Path):
    write(tmp_path, f"{ROAMING}/JetBrains/IntelliJIdea2025.2/options/ide.general.xml")
    write(tmp_path, f"{ROAMING}/JetBrains/IntelliJIdea2025.2/github.token")

    jetbrains = discover(tmp_path)["appdata:found:roaming:jetbrains"]

    assert jetbrains.sensitivity is Sensitivity.SECRET
    assert jetbrains.archive_path == "secrets/AppData/Roaming/JetBrains"
    files_only = discover(tmp_path, ScanConfig(files_only=True))
    assert files_only["appdata:found:roaming:jetbrains"].skip_reason is SkipReason.FILES_ONLY_MODE


def test_a_large_folder_is_offered_rather_than_taken(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(appdiscovery, "TICK_LIMIT", 50)
    write(tmp_path, f"{ROAMING}/GIMP/brushes/big.gbr", b"b" * 100)

    gimp = discover(tmp_path)["appdata:found:roaming:gimp"]

    assert gimp.skip_reason is SkipReason.OPTIONAL
    assert any("more than settings usually come to" in n.message for n in gimp.notes)


def test_all_app_settings_takes_the_offered_ones_too(tmp_path: Path):
    write(tmp_path, f"{ROAMING}/LeftoverTool/settings.ini")

    found = discover(tmp_path, ScanConfig(all_app_settings=True))

    assert found["appdata:found:roaming:leftovertool"].action is Action.CAPTURE


# --- the window -----------------------------------------------------------------
def test_an_offered_item_can_be_ticked_and_is_then_captured(tmp_path: Path):
    write(tmp_path, f"{ROAMING}/LeftoverTool/settings.ini")
    write(tmp_path, f"{ROAMING}/GIMP/gimprc")
    env = Environment.fixture(tmp_path)
    scan = run_scan(ScanConfig(profile_root=tmp_path, include_software=False), env)
    rows = {row.item_id: row for row in selection.rows_for(scan)}

    offered = rows["appdata:found:roaming:leftovertool"]
    assert offered.selectable and not offered.selected
    assert offered.reason == "found; tick to take it"

    chosen = {row.item_id for row in rows.values() if row.selected}
    chosen.add("appdata:found:roaming:leftovertool")
    selection.apply(scan, chosen)
    by_id = {item.id: item for item in scan.items}
    assert by_id["appdata:found:roaming:leftovertool"].action is Action.CAPTURE
    assert by_id["appdata:found:roaming:leftovertool"].skip_reason is None


def test_an_offered_item_left_unticked_keeps_its_reason(tmp_path: Path):
    write(tmp_path, f"{ROAMING}/LeftoverTool/settings.ini")
    env = Environment.fixture(tmp_path)
    scan = run_scan(ScanConfig(profile_root=tmp_path, include_software=False), env)

    selection.apply(scan, set())

    item = next(i for i in scan.items if i.id == "appdata:found:roaming:leftovertool")
    assert item.skip_reason is SkipReason.OPTIONAL


# --- the registry ---------------------------------------------------------------
def registry() -> dict:
    return {
        "HKCU\\Software\\Igor Pavlov\\7-Zip": {"Lang": "de", "CascadedMenu": 1},
        "HKCU\\Software\\Igor Pavlov\\7-Zip\\FM": {
            "Panels": b"\x01\x02\x03", "FolderHistory": ["C:\\a", "D:\\b"],
        },
        "HKCU\\Software\\Image-Line\\FL Studio": {
            "LicenseKey": "XXXX-YYYY", "UserPassword": "hunter2", "Theme": "Dark",
        },
        "HKCU\\Software\\Image-Line\\Registration": {"Name": "me"},
        # A Unity game: the studio's key, the game one level down.
        "HKCU\\Software\\Free Lives\\Broforce": {"Screenmanager Resolution Width_h182942802": 2560},
        "HKCU\\Software\\Old Studio\\Old Game": {"volume": 7},
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion": {"x": 1},
        "HKCU\\Software\\Classes\\.txt": {"": "txtfile"},
        "HKCU\\Software\\EmptyVendor": {},
    }


def scan_registry(tmp_path: Path, config: ScanConfig | None = None) -> dict[str, Item]:
    env = Environment.fixture(tmp_path, registry())
    out = tmp_path / "staged"
    out.mkdir()
    items, _ = appregistry.scan_registry(env, config or ScanConfig(), INSTALLED, out)
    return {item.id: item for item in items}


def staged(item: Item) -> dict:
    return json.loads(Path(item.source_path).read_text(encoding="utf-8"))


def test_each_vendor_key_becomes_one_file_with_its_types(tmp_path: Path):
    found = scan_registry(tmp_path)

    assert set(found) == {
        "appreg:igor-pavlov", "appreg:image-line", "appreg:free-lives", "appreg:old-studio",
    }
    seven = found["appreg:igor-pavlov"]
    assert seven.kind is Kind.FILE and seven.action is Action.CAPTURE
    assert seven.archive_path == "data/WinMigrate-Reinstall/app-registry/igor-pavlov.json"
    keys = staged(seven)["keys"]
    assert keys["7-Zip"] == {"Lang": ["sz", "de"], "CascadedMenu": ["dword", 1]}
    assert keys["7-Zip\\FM"]["Panels"] == ["binary", "AQID"]
    assert keys["7-Zip\\FM"]["FolderHistory"] == ["multi_sz", ["C:\\a", "D:\\b"]]


def test_passwords_licences_and_registrations_stay_behind(tmp_path: Path):
    flstudio = scan_registry(tmp_path)["appreg:image-line"]

    keys = staged(flstudio)["keys"]
    assert keys == {"FL Studio": {"Theme": ["sz", "Dark"]}}
    assert "Registration" not in json.dumps(keys)
    assert any("left out" in note.message for note in flstudio.notes)


def test_a_unity_game_is_matched_by_its_studio_and_a_leftover_only_offered(tmp_path: Path):
    found = scan_registry(tmp_path)

    assert found["appreg:free-lives"].action is Action.CAPTURE
    assert found["appreg:old-studio"].skip_reason is SkipReason.OPTIONAL
    (tmp_path / "all").mkdir()
    every = scan_registry(tmp_path / "all", ScanConfig(all_app_settings=True))
    assert every["appreg:old-studio"].action is Action.CAPTURE


def test_a_vendor_key_too_large_to_be_settings_is_left_out(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(appregistry, "MAX_KEYS", 1)
    found = scan_registry(tmp_path)
    assert "appreg:igor-pavlov" not in found  # 7-Zip has three keys


def test_registry_settings_are_written_back_with_their_types(tmp_path: Path):
    seven = scan_registry(tmp_path)["appreg:igor-pavlov"]
    target = Environment.fixture(tmp_path / "new", {})

    result = apply_mod.apply_app_registry(Path(seven.source_path), env=target)

    assert result.outcome is apply_mod.Outcome.APPLIED
    assert target.registry["HKCU\\Software\\Igor Pavlov\\7-Zip"] == {"Lang": "de", "CascadedMenu": 1}
    fm = target.registry["HKCU\\Software\\Igor Pavlov\\7-Zip\\FM"]
    assert fm == {"Panels": b"\x01\x02\x03", "FolderHistory": ["C:\\a", "D:\\b"]}


def test_a_file_from_a_bundle_cannot_write_outside_a_vendor_key(tmp_path: Path):
    """The file is data from a bundle: it names its vendor, and the vendor
    must be one the scan could have carried, under HKCU\\Software."""
    target = Environment.fixture(tmp_path, {})
    for vendor in ("Microsoft", "..", "A\\B", ""):
        path = tmp_path / "evil.json"
        path.write_text(json.dumps({
            "format": 1, "hive": "HKCU", "vendor": vendor,
            "keys": {"": {"x": ["sz", "y"]}},
        }), encoding="utf-8")
        result = apply_mod.apply_app_registry(path, env=target)
        assert result.outcome is apply_mod.Outcome.SKIPPED, vendor
    path.write_text(json.dumps({
        "format": 1, "hive": "HKCU", "vendor": "Fine",
        "keys": {
            "..\\..\\Microsoft": {"x": ["sz", "y"]},
            "": {"Password": ["sz", "p"], "big": ["dword", 2**40], "ok": ["dword", 3]},
        },
    }), encoding="utf-8")
    apply_mod.apply_app_registry(path, env=target)
    assert target.registry == {"HKCU\\Software\\Fine": {"ok": 3}}


# --- end to end -------------------------------------------------------------------
def test_found_settings_go_into_the_bundle_and_come_back(tmp_path: Path, monkeypatch):
    profile = tmp_path / "alice"
    write(profile, "Documents/a.txt")
    write(profile, f"{ROAMING}/LeftoverTool/settings.ini", b"theme=dark")
    write(profile, f"{ROAMING}/LeftoverTool/logs/today.log", b"noise")
    env = Environment.fixture(profile, registry())
    config = ScanConfig(profile_root=profile, include_software=False, all_app_settings=True)
    scan = run_scan(config, env)
    bundle = tmp_path / "out.dat"
    capture_mod.capture(
        scan, CaptureOptions(output=bundle, passphrase=PASSPHRASE, use_vss=False), config, env
    )

    destination = tmp_path / "restored"
    target = Environment.fixture(destination, {})
    monkeypatch.setattr(restore_mod, "settings_environment", lambda _dest: target)
    report = restore_mod.restore(
        RestoreOptions(bundle=bundle, passphrase=PASSPHRASE, destination=destination)
    )

    assert report.ok
    settings = destination / "AppData/Roaming/LeftoverTool/settings.ini"
    assert settings.read_bytes() == b"theme=dark"
    assert not (destination / "AppData/Roaming/LeftoverTool/logs").exists()
    assert target.registry["HKCU\\Software\\Igor Pavlov\\7-Zip"]["Lang"] == "de"
    assert target.registry["HKCU\\Software\\Old Studio\\Old Game"] == {"volume": 7}
    assert any(
        r.name == "Igor Pavlov settings (registry)" and r.outcome is apply_mod.Outcome.APPLIED
        for r in report.applied
    )
