"""Faults found by reading the restore side from end to end, one test each.

What they share is that the restore said it had worked.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from collections import namedtuple
from pathlib import Path

import pytest

from winmigrate import afterinstall, relocate, winlaunch
from winmigrate import apply as apply_mod
from winmigrate import bundle as bundle_mod
from winmigrate import crypto
from winmigrate import manifest as manifest_mod
from winmigrate import reinstall
from winmigrate import restore as restore_mod
from winmigrate.apply import Outcome, Result
from winmigrate.errors import IntegrityError, ManifestError, WinMigrateError
from winmigrate.platform_win import USER_SHELL_FOLDERS_KEY, Environment
from winmigrate.restore import RestoreCancelled, RestoreError, RestoreOptions
from winmigrate.util import paths as pathutil
from winmigrate.util.hashing import tree_digest
from winmigrate.util.process import CommandResult

PASSPHRASE = "correct horse battery staple"
DOCUMENTS = "data/user_files/Documents"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree(archive_path: str, files: dict[str, bytes], item_id: str = "", **extra) -> dict:
    return {
        "id": item_id or f"files:{archive_path.rsplit('/', 1)[-1].lower()}",
        "category": "user_files", "kind": "tree", "title": archive_path, "action": "capture",
        "sensitivity": "normal", "archive_path": archive_path,
        "size_bytes": sum(map(len, files.values())), "file_count": len(files),
        "digest": tree_digest([(name, sha(data)) for name, data in files.items()]), **extra,
    }


CATEGORIES = {
    "settings:startup_run": "startup", "settings:env_vars": "env_vars",
    "settings:printers": "printers", "settings:wallpaper": "wallpaper",
}


def record(item_id: str, data: dict) -> dict:
    return {
        "id": item_id, "category": CATEGORIES.get(item_id, "personalization"), "kind": "record", "title": item_id,
        "action": "capture", "sensitivity": "normal", "record": data,
    }


def make(
    path: Path, items: list[dict], members: dict[str, bytes], source: dict | None = None,
    mtime: float | None = None, last: bytes | None = None, compression: str = "gzip",
) -> Path:
    """A backup and the listing beside it."""
    manifest = {
        "schema_version": manifest_mod.SCHEMA_VERSION, "tool": "winmigrate",
        "tool_version": "0", "created_utc": "2026-01-01T00:00:00Z",
        "source": source or {}, "items": items, "followups": [],
    }
    header = {
        "format": 1, "schema_version": manifest_mod.SCHEMA_VERSION,
        "cipher": manifest_mod.CIPHER, "compression": compression,
        "kdf": crypto.kdf_params_to_json(crypto.default_kdf_params()),
    }
    with bundle_mod.BundleWriter(path, PASSPHRASE, header) as writer:
        for name, data in members.items():
            if mtime is None:
                writer.add_bytes(name, data)
                continue
            file = path.parent / "source-file"
            file.write_bytes(data)
            os.utime(file, (mtime, mtime))
            writer.add_file(file, name)
        writer.add_bytes(
            manifest_mod.MANIFEST_ARCHIVE_NAME,
            last if last is not None else json.dumps(manifest).encode(),
        )
    return path


@pytest.fixture
def go(tmp_path: Path, monkeypatch):
    """Restore into a made-up profile whose settings are a dict."""
    destination = tmp_path / "new" / "me"
    env = Environment.fixture(destination, {})
    monkeypatch.setattr(restore_mod, "settings_environment", lambda _destination: env)

    def run(bundle: Path, progress=None, cancel=None, **options):
        return restore_mod.restore(
            RestoreOptions(bundle=bundle, passphrase=PASSPHRASE, destination=destination,
                           **options),
            progress, cancel,
        )

    run.destination, run.env = destination, env
    return run


def documents(tmp_path: Path, files: dict[str, bytes], **options) -> Path:
    return make(tmp_path / "b.dat", [tree(DOCUMENTS, files)],
                {f"{DOCUMENTS}/{name}": data for name, data in files.items()}, **options)


# --- where things go --------------------------------------------------------
def test_the_desktop_goes_where_windows_keeps_it_here(tmp_path: Path, go):
    r"""With OneDrive's folder backup on, C:\Users\me\Desktop is a folder nobody
    ever sees: complete on disk, and gone as far as its owner can tell."""
    go.env.registry[f"HKCU\\{USER_SHELL_FOLDERS_KEY}"] = {
        "Desktop": r"%USERPROFILE%\OneDrive\Desktop"
    }
    (go.destination / "OneDrive").mkdir(parents=True)
    # The old machine's was called something else: the id decides, not the name.
    prefix = "data/user_files/Schreibtisch"
    bundle = make(tmp_path / "b.dat", [tree(prefix, {"a.txt": b"one"}, "files:desktop")],
                  {f"{prefix}/a.txt": b"one"})

    report = go(bundle)

    assert (go.destination / "OneDrive" / "Desktop" / "a.txt").read_bytes() == b"one"
    assert not (go.destination / "Schreibtisch").exists()
    assert report.ok and list(report.relocated) == ["Schreibtisch"]


def test_a_restore_into_another_folder_stays_inside_it(tmp_path: Path, go):
    go.env.registry[f"HKCU\\{USER_SHELL_FOLDERS_KEY}"] = {
        "Personal": r"%USERPROFILE%\OneDrive\Documents"
    }
    manifest = {"items": [tree(DOCUMENTS, {})]}
    assert relocate.known_folder_targets(manifest, tmp_path / "elsewhere", go.env) == {}


def test_a_path_cannot_climb_out_of_a_moved_folder(tmp_path: Path):
    folders = {DOCUMENTS: tmp_path / "D"}
    target = restore_mod._target_for(f"{DOCUMENTS}/x/a.txt", tmp_path / "me", folders)
    assert target == tmp_path / "D" / "x" / "a.txt"
    assert restore_mod._target_for(f"{DOCUMENTS}/../../a.txt", tmp_path / "me", folders) is None


def test_the_old_user_name_is_replaced_in_the_settings(tmp_path: Path, go):
    r"""C:\Users\alessio\...\Discord.exe does not exist for a user called ale, so
    the login entry was left out as a program this machine does not have."""
    old = r"C:\Users\alessio"
    program = go.destination / "AppData" / "Local" / "Discord" / "Discord.exe"
    program.parent.mkdir(parents=True)
    program.write_text("x", encoding="utf-8")
    (go.destination / "npm").mkdir()
    items = [
        record("settings:startup_run",
               {"entries": {"Discord": f'"{old}\\AppData\\Local\\Discord\\Discord.exe" --quiet'}}),
        record("settings:env_vars", {"variables": {
            "PNPM_HOME": f"{old}\\pnpm", "OTHER": f"{old}ndro\\keep", "Path": f"{old}\\npm",
        }}),
    ]
    go(make(tmp_path / "b.dat", items, {}, source={"profile_path": old}))

    written = go.env.registry["HKCU\\Environment"]
    assert written["PNPM_HOME"] == f"{go.destination}\\pnpm"
    assert written["OTHER"] == f"{old}ndro\\keep", "somebody else's folder is not this one"
    assert written["Path"] == f"{go.destination}\\npm"
    (run_key,) = [values for key, values in go.env.registry.items() if key.endswith("\\Run")]
    assert run_key["Discord"].startswith(f'"{go.destination}')


@pytest.mark.parametrize(("value", "expected"), [
    (r"c:\users\AL\x", r"D:\me\x"),
    ("C:/Users/al/x", "D:\\me/x"),
    (r'"C:\Users\al" --go', r'"D:\me" --go'),
    (r"C:\Users\al", r"D:\me"),
    (r"C:\Users\al;C:\Users\alex", r"D:\me;C:\Users\alex"),
    (r"C:\Users\al.old\x", r"C:\Users\al.old\x"),
    (["C:\\Users\\al\\1", 7], ["D:\\me\\1", 7]),
])
def test_only_whole_folder_names_are_translated(value, expected):
    assert pathutil.translate(value, r"C:\Users\al", r"D:\me") == expected


# --- what happens to each file ----------------------------------------------
def test_files_keep_their_dates(tmp_path: Path, go):
    """Years of photographs, all dated the day of the restore."""
    go(documents(tmp_path, {"a.txt": b"hi"}, mtime=1_000_000_000))
    file = go.destination / "Documents" / "a.txt"
    assert file.stat().st_mtime == 1_000_000_000


def test_running_it_again_repairs_the_dates_an_older_version_lost(tmp_path: Path, go):
    bundle = documents(tmp_path, {"a.txt": b"hi", "b.txt": b"ho"}, mtime=1_000_000_000)
    go(bundle)
    lost, own = (go.destination / "Documents" / name for name in ("a.txt", "b.txt"))
    os.utime(lost, (1_700_000_000, 1_700_000_000))
    os.utime(own, (900_000_000, 900_000_000))

    assert go(bundle).skipped_existing == 2

    assert lost.stat().st_mtime == 1_000_000_000
    assert own.stat().st_mtime == 900_000_000, "never made newer"


def test_replaced_files_are_kept(tmp_path: Path, go):
    bundle = documents(tmp_path, {"sub/a.txt": b"theirs", "same.txt": b"same"})
    mine = go.destination / "Documents" / "sub" / "a.txt"
    mine.parent.mkdir(parents=True)
    mine.write_bytes(b"mine, and longer")
    (go.destination / "Documents" / "same.txt").write_bytes(b"same")

    report = go(bundle, overwrite=True)

    assert mine.read_bytes() == b"theirs"
    assert report.ok and report.replaced == 1
    assert (report.replaced_dir / "Documents" / "sub" / "a.txt").read_bytes() == b"mine, and longer"
    assert not (report.replaced_dir / "Documents" / "same.txt").exists()


def test_a_file_that_differs_late_is_replaced_whole(tmp_path: Path, go, monkeypatch):
    """The part that matched is taken from the file that is here."""
    monkeypatch.setattr(restore_mod, "COPY_CHUNK", 1000)
    new = os.urandom(4500)
    mine = go.destination / "Documents" / "a.bin"
    mine.parent.mkdir(parents=True)
    for theirs_here in (new[:3500] + b"x" + new[3501:], new[:2000], new + b"more"):
        mine.write_bytes(theirs_here)
        report = go(documents(tmp_path, {"a.bin": new}), overwrite=True)
        assert mine.read_bytes() == new and report.ok


def test_a_file_that_is_already_here_is_not_written_a_second_time(
    tmp_path: Path, go, monkeypatch
):
    bundle = documents(tmp_path, {"a.txt": b"one"})
    go(bundle)
    monkeypatch.setattr(restore_mod.os, "replace", lambda *_: pytest.fail("wrote something"))
    assert go(bundle).skipped_existing == 1


def test_a_practice_run_counts_what_a_real_one_would_do(tmp_path: Path, go):
    bundle = documents(tmp_path, {"new.txt": b"1", "same.txt": b"2", "differs.txt": b"3"})
    folder = go.destination / "Documents"
    folder.mkdir(parents=True)
    (folder / "same.txt").write_bytes(b"2")
    (folder / "differs.txt").write_bytes(b"mine")

    def counts(report):
        return report.restored_files, report.skipped_existing, report.kept_existing

    assert counts(go(bundle, dry_run=True)) == (1, 1, 1)
    assert not (folder / "new.txt").exists()
    assert counts(go(bundle)) == (1, 1, 1)


def test_three_hundred_kept_files_are_one_line(tmp_path: Path, go):
    files = {f"{n}.txt": b"new" for n in range(300)}
    folder = go.destination / "Documents"
    folder.mkdir(parents=True)
    for name in files:
        (folder / name).write_text("mine!", encoding="utf-8")

    report = go(documents(tmp_path, files))

    (note,) = report.notes[-1:]
    assert "300 files" in note.message and "295 more" in note.detail
    assert sum("kept the existing" in n.message for n in report.notes) == 1


def test_a_name_at_the_limit_is_restored(tmp_path: Path, go):
    """The temporary name was longer than the real one, and too long."""
    name = "n" * 245 + ".txt"
    report = go(documents(tmp_path, {name: b"1"}))
    file = pathutil.extended(go.destination / "Documents" / name)
    assert report.failures == [] and os.path.isfile(file)


def test_folders_are_created_by_their_long_path(tmp_path: Path, go, monkeypatch):
    made: list[str] = []
    real = os.makedirs
    monkeypatch.setattr(restore_mod.pathutil, "extended", lambda path: f"{path}")
    monkeypatch.setattr(
        restore_mod.os, "makedirs", lambda path, **k: made.append(path) or real(path, **k)
    )
    go(documents(tmp_path, {"deep/er/a.txt": b"1"}))
    assert str(go.destination / "Documents" / "deep" / "er") in made


def test_stopping_leaves_whole_files_only(tmp_path: Path, go):
    bundle = documents(tmp_path, {"a.txt": b"one", "b.txt": b"two", "c.txt": b"three"})
    stop = threading.Event()

    with pytest.raises(RestoreCancelled):
        go(bundle, progress=lambda _name, _size: stop.set(), cancel=stop)

    assert [p.name for p in (go.destination / "Documents").iterdir()] == ["a.txt"]
    assert go(bundle).restored_files == 2


def test_stopping_in_the_middle_of_a_file_removes_the_part(tmp_path: Path, go, monkeypatch):
    monkeypatch.setattr(restore_mod, "COPY_CHUNK", 10)

    class AfterAWhile:
        asked = 0

        def is_set(self) -> bool:
            self.asked += 1
            return self.asked > 5

    with pytest.raises(RestoreCancelled):
        go(documents(tmp_path, {"a.bin": b"x" * 1000}), cancel=AfterAWhile())
    assert list((go.destination / "Documents").iterdir()) == []


def test_a_name_windows_refuses_is_reported(tmp_path: Path, go):
    report = go(make(tmp_path / "b.dat", [], {"data/x/../../evil.txt": b"1"}))
    assert not report.ok and "evil.txt" in report.failures[0][0]


# --- damaged backups --------------------------------------------------------
@pytest.mark.parametrize("compression", ["none", "gzip"])
def test_what_is_left_of_a_damaged_backup_can_be_restored(tmp_path: Path, go, compression):
    data = os.urandom(20 * 1024 * 1024)
    size = 2 * 1024 * 1024
    files = {f"{n}.bin": data[n * size:(n + 1) * size] for n in range(10)}
    bundle = documents(tmp_path, files, compression=compression)
    raw = bytearray(bundle.read_bytes())
    raw[len(raw) // 2] ^= 1
    bundle.write_bytes(raw)

    with pytest.raises(WinMigrateError):
        go(bundle)
    listing = {"items": [tree(DOCUMENTS, files)]}
    report = go(bundle, salvage=True, manifest=listing)

    folder = go.destination / "Documents"
    back = {p.name: p.read_bytes() for p in folder.iterdir()}
    # Every file is accounted for: back, damaged, or gone without its name.
    # Compressed the way older versions did it, everything after the damage is.
    assert not report.ok and report.damaged and len(back) >= 3
    assert len(back) + len(report.damaged) + report.lost_files == 10
    if compression == "none":
        assert len(back) >= 6
    assert all(files[name] == content for name, content in back.items())
    assert report.digest_mismatches == []


def test_a_backup_that_lost_its_own_list_never_counts_as_complete(tmp_path: Path, go):
    bundle = documents(tmp_path, {f"{n}.bin": os.urandom(10 ** 6) for n in range(9)},
                       compression="none")
    raw = bytearray(bundle.read_bytes())
    raw[-3000] ^= 1
    bundle.write_bytes(raw)
    report = go(bundle, salvage=True)
    assert not report.ok and any("own list" in note.message for note in report.notes)
    assert (go.destination / "Documents" / "0.bin").is_file()


def test_damage_is_told_from_a_wrong_passphrase(tmp_path: Path):
    bundle = documents(tmp_path, {"a.bin": os.urandom(9 * 1024 * 1024)})
    raw = bytearray(bundle.read_bytes())
    raw[-3_000_000] ^= 1
    bundle.write_bytes(raw)
    assert restore_mod.can_be_salvaged(bundle, PASSPHRASE)
    assert not restore_mod.can_be_salvaged(bundle, "wrong")


def test_a_file_the_backup_only_has_in_part_goes_beside_the_good_one(tmp_path: Path, go):
    files = {"film.mp4": b"half\0\0\0\0", "ok.txt": b"ok"}
    item = tree(DOCUMENTS, files, damaged_files=["film.mp4"])
    bundle = make(tmp_path / "b.dat", [item],
                  {f"{DOCUMENTS}/{name}": data for name, data in files.items()})
    folder = go.destination / "Documents"
    folder.mkdir(parents=True)
    (folder / "film.mp4").write_bytes(b"the whole film")

    report = go(bundle, overwrite=True, manifest={"items": [item]})

    assert (folder / "film.mp4").read_bytes() == b"the whole film"
    assert (folder / "film (damaged).mp4").read_bytes() == b"half\0\0\0\0"
    assert not report.ok and report.digest_mismatches == []
    # And a second run finds it, rather than adding another.
    go(bundle, overwrite=True, manifest={"items": [item]})
    assert sorted(p.name for p in folder.iterdir()) == [
        "film (damaged).mp4", "film.mp4", "ok.txt"]


# --- before and after the files ---------------------------------------------
def test_a_finished_restore_can_run_again_on_a_full_disk(tmp_path: Path, go, monkeypatch):
    bundle = documents(tmp_path, {"a.bin": b"x" * 1000})
    listing = {"items": [tree(DOCUMENTS, {"a.bin": b"x" * 1000})]}
    monkeypatch.setattr(
        restore_mod.shutil, "disk_usage",
        lambda _path: namedtuple("Usage", "free")(restore_mod.FREE_SPACE_MARGIN + 500),
    )
    with pytest.raises(RestoreError, match="not enough free space"):
        go(bundle, manifest=listing)
    folder = go.destination / "Documents"
    folder.mkdir(parents=True)
    (folder / "a.bin").write_bytes(b"x" * 1000)
    assert go(bundle, manifest=listing).skipped_existing == 1


def test_one_bad_entry_does_not_cost_the_report(tmp_path: Path, go):
    items = [tree(DOCUMENTS, {"a.txt": b"1"}), {"id": "broken"},
             record("settings:env_vars", {"variables": {"EDITOR": "vim"}})]
    report = go(make(tmp_path / "b.dat", items, {f"{DOCUMENTS}/a.txt": b"1"}))
    assert go.env.registry["HKCU\\Environment"]["EDITOR"] == "vim"
    assert any("could not be used" in note.message for note in report.notes)


def test_a_newer_format_is_refused_before_a_file_is_written(tmp_path: Path, go, monkeypatch):
    bundle = documents(tmp_path, {"a.txt": b"1"})
    monkeypatch.setattr(restore_mod, "inspect", lambda _path: {"schema_version": "9.0"})
    with pytest.raises(ManifestError):
        go(bundle)
    assert not go.destination.exists()


def test_everything_ticked_is_read_once(tmp_path: Path, go, monkeypatch):
    """The window names every item and every record. An item with no files in
    it made that look like a selection, and the backup was decrypted twice."""
    items = [tree(DOCUMENTS, {"a.txt": b"1"}),
             {**tree("", {}, "files:videos"), "action": "skip", "archive_path": None},
             record("settings:printers", {"connections": []})]
    bundle = make(tmp_path / "b.dat", items, {f"{DOCUMENTS}/a.txt": b"1"})
    monkeypatch.setattr(restore_mod, "read_manifest", lambda *a, **k: pytest.fail("read twice"))
    monkeypatch.setattr(restore_mod, "verify_sidecar", lambda *a: pytest.fail("checked twice"))
    report = go(bundle, items=("files:documents", "settings:printers"),
                manifest={"items": items}, integrity=(True, None))
    assert report.restored_files == 1 and report.verified


def test_only_the_settings_can_be_restored(tmp_path: Path, go):
    items = [tree(DOCUMENTS, {"a.txt": b"1"}),
             record("settings:env_vars", {"variables": {"EDITOR": "vim"}})]
    bundle = make(tmp_path / "b.dat", items, {f"{DOCUMENTS}/a.txt": b"1"})
    report = go(bundle, items=("settings:env_vars",), manifest={"items": items})
    assert report.restored_files == 0
    assert go.env.registry["HKCU\\Environment"]["EDITOR"] == "vim"


def test_the_window_and_the_command_line_ask_whether_it_is_a_profile(tmp_path: Path, go):
    assert restore_mod.is_profile(go.destination)
    assert not restore_mod.is_profile(tmp_path / "unpacked")


def test_a_list_that_is_not_json_is_an_answer_not_a_crash(tmp_path: Path, go):
    with pytest.raises(IntegrityError):
        go(documents(tmp_path, {"a.txt": b"1"}, last=b"\xff not json"))


# --- the settings -----------------------------------------------------------
def test_wifi_passwords_do_not_stay_on_the_disk(tmp_path: Path):
    folder = tmp_path / "WinMigrate-WiFi"
    folder.mkdir()
    for name in ("home.xml", "office.xml"):
        (folder / name).write_text("<keyMaterial>secret</keyMaterial>", encoding="utf-8")

    def netsh(command, timeout=0):
        return CommandResult(command, 1 if "office" in " ".join(command) else 0, "no")

    apply_mod.apply_wifi(folder, runner=netsh)
    assert [p.name for p in folder.iterdir()] == ["office.xml"], "only what Windows took"
    apply_mod.apply_wifi(folder, runner=lambda command, timeout=0: CommandResult(command, 0))
    assert not folder.exists()


def test_the_wifi_chore_goes_once_it_is_done(tmp_path: Path, go, monkeypatch):
    from winmigrate.models import Followup

    report = restore_mod.RestoreReport(bundle=tmp_path / "b")
    chore = Followup(id="wifi:restore", title="Re-add your 2 Wi-Fi network(s)", why="", steps=[])
    report.followups, report.applied = [chore], [Result("wifi", "home", Outcome.APPLIED)]
    restore_mod._settle_followups(report)
    assert report.followups == []
    report.followups = [chore]
    report.applied.append(Result("wifi", "office", Outcome.FAILED, "no"))
    restore_mod._settle_followups(report)
    assert "1 of 2" in report.followups[0].title


def test_one_step_that_trips_does_not_cost_the_others(tmp_path: Path, go, monkeypatch):
    monkeypatch.setattr(apply_mod, "apply_printers", lambda *_: 1 / 0)
    items = [record("settings:printers", {"connections": []}),
             record("settings:env_vars", {"variables": {"EDITOR": "vim"}})]
    report = go(make(tmp_path / "b.dat", items, {}))
    assert go.env.registry["HKCU\\Environment"]["EDITOR"] == "vim"
    assert any("printers" in (note.detail or "") for note in report.notes)


def test_explorer_restarts_after_everything_it_reads(tmp_path: Path, go, monkeypatch):
    calls: list[str] = []
    for name in ("_restart_explorer", "apply_personalization", "apply_notifications",
                 "apply_wallpaper"):
        real = getattr(apply_mod, name)
        monkeypatch.setattr(
            apply_mod, name,
            lambda *a, _n=name, _r=real, **k: calls.append(_n) or _r(*a, **k),
        )
    items = [
        record("settings:personalization", {"settings": {"explorer": {"HideFileExt": 0}}}),
        record("settings:notifications", {"global": {}}),
        record("settings:wallpaper", {"type": "spotlight"}),
    ]
    go(make(tmp_path / "b.dat", items, {}))
    # No taskbar in this backup: Explorer's own settings are reason enough.
    assert calls[-1] == "_restart_explorer" and calls.count("_restart_explorer") == 1
    assert len(calls) == 4


def test_program_settings_name_this_profile(tmp_path: Path, go):
    from winmigrate.scan import appregistry

    file = tmp_path / "vendor.json"
    file.write_text(json.dumps({
        "format": appregistry.FORMAT, "vendor": "Notepad++",
        "keys": {"": {"Last": ["sz", r"C:\Users\old\notes"]}},
    }), encoding="utf-8")
    result = apply_mod.apply_app_registry(file, go.env, moved=(r"C:\Users\old", r"C:\Users\new"))
    assert result.outcome is Outcome.APPLIED
    assert go.env.registry["HKCU\\Software\\Notepad++"]["Last"] == r"C:\Users\new\notes"


# --- after the install ------------------------------------------------------
def test_path_entries_come_back_once_their_program_is_installed(tmp_path: Path, go):
    folder = go.destination / "bin"
    path = str(folder)
    first = apply_mod.apply_environment({"variables": {"Path": path}}, go.env)
    assert apply_mod.retry_path(path, first, go.env) == [], "still not here"
    folder.mkdir(parents=True)
    fresh = apply_mod.retry_path(path, first, go.env)
    assert [r.outcome for r in fresh] == [Outcome.APPLIED]


def test_the_machines_own_path_is_asked_of_the_registry(go):
    folder = go.destination / "bin"
    folder.mkdir(parents=True)
    go.env.registry[f"HKLM\\{apply_mod.MACHINE_ENVIRONMENT_KEY}"] = {"Path": str(folder)}
    (result,) = apply_mod.apply_environment({"variables": {"Path": str(folder)}}, go.env)
    assert result.outcome is Outcome.SKIPPED


def test_the_command_line_has_what_it_needs_after_an_install(tmp_path: Path, go):
    from winmigrate.scan import appregistry

    directory = tmp_path / "me" / reinstall.ARTIFACTS_DIRECTORY
    settings = tmp_path / "me" / appregistry.FOLDER / "npp.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(json.dumps({
        "format": appregistry.FORMAT, "vendor": "Notepad++", "keys": {"": {"A": ["dword", 1]}},
    }), encoding="utf-8")
    tools = tmp_path / "tools"
    tools.mkdir()
    manifest = {"source": {"profile_path": r"C:\Users\old"}, "items": [
        record("settings:env_vars", {"variables": {"Path": str(tools), "TOKEN": "s3cret"}})]}
    afterinstall.keep(directory, manifest, tmp_path / "me", [settings])
    assert "s3cret" not in (directory / reinstall.AFTER_INSTALL_FILE).read_text(encoding="utf-8")

    results = afterinstall.settle(
        directory, tmp_path / "me", go.env, [Result("env", "Path entry", Outcome.SKIPPED)]
    )

    assert go.env.registry["HKCU\\Environment"]["Path"] == str(tools)
    assert go.env.registry["HKCU\\Software\\Notepad++"]["A"] == 1
    assert {r.outcome for r in results} == {Outcome.APPLIED}


def test_a_settings_file_outside_the_folder_is_not_read(tmp_path: Path):
    (tmp_path / "elsewhere.json").write_text("{}", encoding="utf-8")
    saved = {"program_settings": ["elsewhere.json", "../x.json", 3]}
    assert afterinstall._settings_files(saved, tmp_path) == []


# --- installing -------------------------------------------------------------
def package(name: str = "A.B"):
    return reinstall.Package(name)


def test_a_busy_windows_is_waited_for():
    codes = iter([reinstall.INSTALLER_BUSY, reinstall.INSTALLER_BUSY, 0])
    waited: list[int] = []
    (result,) = reinstall.install_packages(
        [package()], lambda command, timeout=0: CommandResult(command, next(codes)),
        flags=(), pause=waited.append,
    )
    assert result.outcome == "installed"
    assert len(waited) == 2 * reinstall.BUSY_WAIT_SECONDS


def test_stop_works_while_waiting():
    asked = iter([False] * 3 + [True] * 9)
    results = reinstall.install_packages(
        [package(), package("C.D")],
        lambda command, timeout=0: CommandResult(command, reinstall.INSTALLER_BUSY),
        flags=(), pause=lambda _s: None, cancelled=lambda: next(asked),
    )
    assert [r.outcome for r in results] == ["stopped"]


@pytest.mark.parametrize("code", [reinstall.PROHIBITS_ELEVATION, 0x8A15007D])
def test_a_package_that_refuses_administrators_is_installed_as_the_user(code):
    """The second is winget's own, for portable programs: FFmpeg and Roblox."""
    def winget(command, timeout=0):
        return CommandResult(command, code)

    asked: list[list[str]] = []
    (result,) = reinstall.install_packages(
        [package("Spotify.Spotify")], winget, flags=(),
        as_user=lambda command, timeout, cancelled: asked.append(command)
        or CommandResult(command, 0),
    )
    assert result.outcome == "installed" and "Spotify.Spotify" in asked[0]
    (alone,) = reinstall.install_packages([package()], winget, flags=())
    assert alone.outcome == "failed" and "administrator" in alone.detail


@pytest.mark.parametrize("code", [0x80190194, 0x8A150008, 0x8A150010, 0x8A150011])
def test_common_failures_are_explained(code):
    answer = reinstall.classify(package(), CommandResult([], code))
    assert "0x" not in answer.detail


def test_the_folder_of_a_package_says_which_program_it_is():
    where = reinstall.default_location(
        package("TeamSpeakSystems.TeamSpeakClient.Beta.6"), {"ProgramFiles": "P"})
    assert where == "P\\TeamSpeakClient.Beta.6"


OFFICE = {"id": "office", "category": "office", "kind": "record", "record": {
    "product_ids": ["ProPlus2021Retail"], "platform": "x64", "channel": "Current"}}


def test_office_is_one_of_the_programs(tmp_path: Path):
    artifacts = reinstall.write_artifacts({"items": [OFFICE]}, tmp_path)
    assert reinstall.packages(artifacts.winget_import) == [
        reinstall.Package(reinstall.OFFICE_ID, reinstall.OFFICE_SOURCE)]
    managed = reinstall.write_artifacts({"items": [OFFICE]}, tmp_path / "work", True)
    assert managed.winget_import is None and managed.office_configuration.is_file()


def test_office_is_installed_with_microsofts_own_tool(tmp_path: Path):
    artifacts = reinstall.write_artifacts({"items": [OFFICE]}, tmp_path)
    environ = {"ProgramFiles": str(tmp_path / "pf")}
    commands: list[list[str]] = []

    def runner(command, timeout=0):
        commands.append(command)
        if command[0] == "winget":
            setup = tmp_path / "pf" / "OfficeDeploymentTool" / "setup.exe"
            setup.parent.mkdir(parents=True)
            setup.write_text("x", encoding="utf-8")
        return CommandResult(command, 0)

    env = Environment.fixture(tmp_path, {})
    folder = artifacts.directory
    result = reinstall.install_office(folder, runner, environ=environ, env=env)
    assert result.outcome == "installed"
    assert reinstall.OFFICE_TOOL in commands[0]
    assert commands[1][1:] == ["/configure", str(artifacts.office_configuration)]

    from winmigrate.scan.office import CLICK_TO_RUN_CONFIG

    env.registry[f"HKLM\\{CLICK_TO_RUN_CONFIG}"] = {"ProductReleaseIds": "O365HomePremRetail"}
    commands.clear()
    assert reinstall.install_office(folder, runner, environ=environ, env=env).outcome == "already"
    assert commands == []


# --- running something as the person at the screen --------------------------
def test_the_batch_file_passes_arguments_as_they_are():
    script = winlaunch.command_script(
        ["net", "use", "X:", r"\\nas\R&D 100%", "/persistent:yes"], Path(r"C:\T\out.txt"))
    assert 'net use X: "\\\\nas\\R&D 100%%" /persistent:yes >"' in script
    assert script.rstrip().endswith("exit /b %errorlevel%")
    for bad in ('a"b', "a\nb"):
        with pytest.raises(ValueError):
            winlaunch.command_script(["net", bad], Path("out.txt"))


def test_drives_are_mapped_by_this_process_when_it_is_not_elevated(go):
    from winmigrate.util import process

    assert apply_mod.desktop_runner(go.env) is process.run


VISUAL_STUDIO = "Microsoft.VisualStudio.2022.Community"


def studio_folder(tmp_path: Path, entry: dict) -> Path:
    software = {
        "winget_export": {"Sources": [{"Packages": [{"PackageIdentifier": VISUAL_STUDIO}],
                                       "SourceDetails": {"Name": "winget"}}]},
        "applications": [], "visual_studio": [entry, "junk", {"winget_id": None}],
    }
    manifest = {"items": [{"id": "software:inventory", "category": "software", "kind": "record",
                           "record": software}]}
    return reinstall.write_artifacts(manifest, tmp_path).directory


def test_visual_studio_comes_back_with_its_workloads(tmp_path: Path):
    folder = studio_folder(tmp_path, {
        "winget_id": VISUAL_STUDIO,
        "components": ["Microsoft.VisualStudio.Workload.NativeDesktop", '" & calc', 5],
    })
    configuration = folder / f"{VISUAL_STUDIO}.vsconfig"
    assert json.loads(configuration.read_text(encoding="utf-8")) == {
        "version": "1.0", "components": ["Microsoft.VisualStudio.Workload.NativeDesktop"]}

    commands: list[list[str]] = []
    (result,) = reinstall.install_packages(
        [package(VISUAL_STUDIO)], lambda command, timeout=0: commands.append(command)
        or CommandResult(command, 0), flags=(), folder=folder)
    (command,) = commands
    override = command[command.index("--override") + 1]
    assert str(configuration) in override and "--quiet --wait" in override
    assert result.outcome == "installed" and not result.detail


def test_a_workload_that_is_gone_does_not_cost_visual_studio(tmp_path: Path):
    folder = studio_folder(tmp_path, {"winget_id": VISUAL_STUDIO, "components": ["Old.Part"]})
    (result,) = reinstall.install_packages(
        [package(VISUAL_STUDIO)], lambda command, timeout=0: CommandResult(
            command, 0x8A150006 if "--override" in command else 0), flags=(), folder=folder)
    assert result.outcome == "installed" and "Visual Studio Installer" in result.detail


def test_an_older_backup_says_that_the_workloads_are_missing(tmp_path: Path):
    """It was installed as a bare editor, and reported as simply installed."""
    (result,) = reinstall.install_packages(
        [package(VISUAL_STUDIO)], lambda command, timeout=0: CommandResult(command, 0),
        flags=(), folder=tmp_path)
    assert "workloads" in result.detail


def test_visual_studio_2026_has_no_year_in_its_name(tmp_path: Path):
    studio_folder(tmp_path, {"winget_id": "Microsoft.VisualStudio.Community", "components": ["A.B"]})
    assert list(tmp_path.rglob("Microsoft.VisualStudio.Community.vsconfig"))


@pytest.mark.parametrize("name", ["Microsoft.VisualStudio.Locator", "../../evil", "Microsoft.VisualStudio.2022.Community/x", "Git.Git"])
def test_only_visual_studio_names_a_configuration(tmp_path: Path, name):
    folder = studio_folder(tmp_path, {"winget_id": name, "components": ["A.B"]})
    assert not list(tmp_path.rglob("*.vsconfig")) and folder.is_dir()
