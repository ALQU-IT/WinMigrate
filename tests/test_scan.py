from pathlib import Path

from conftest import snapshot

from winmigrate.config import ScanConfig
from winmigrate.models import Action, Category, Kind, ScanResult, Severity, SkipReason
from winmigrate.platform_win import USER_SHELL_FOLDERS_KEY, Environment
from winmigrate.scan import run_scan


def scan(profile: Path, env: Environment, **overrides) -> object:
    config = ScanConfig(profile_root=profile, **overrides)
    return run_scan(config, env)


def item(result, item_id):
    return next(entry for entry in result.items if entry.id == item_id)


def test_documents_capture_excludes_junk_and_regenerable_output(profile: Path, env: Environment):
    result = scan(profile, env)
    documents = item(result, "files:documents")
    assert documents.action is Action.CAPTURE
    # report.docx + notes.txt + proj/src/main.py; ~$report.docx and Thumbs.db excluded
    assert documents.size_bytes == 5500
    assert documents.file_count == 3
    reasons = {group.reason for group in documents.skipped}
    assert reasons == {SkipReason.REGENERABLE, SkipReason.EXCLUDED}
    regenerable = next(g for g in documents.skipped if g.reason is SkipReason.REGENERABLE)
    assert regenerable.bytes == 90_000


def test_include_regenerable_keeps_node_modules(profile: Path, env: Environment):
    result = scan(profile, env, include_regenerable=True)
    documents = item(result, "files:documents")
    assert documents.size_bytes == 95_500
    assert documents.file_count == 4


def test_user_created_profile_folders_are_captured(profile: Path, env: Environment):
    result = scan(profile, env)
    projects = item(result, "files:other:projects")
    assert projects.action is Action.CAPTURE
    assert projects.size_bytes == 400
    assert projects.restore.target == "%USERPROFILE%\\Projects"


def test_appdata_is_not_treated_as_a_plain_profile_folder(profile: Path, env: Environment):
    result = scan(profile, env)
    assert not any(entry.id == "files:other:appdata" for entry in result.items)


def test_absent_and_empty_known_folders_are_marked_not_captured(profile: Path, env: Environment):
    result = scan(profile, env)
    assert item(result, "files:music").skip_reason is SkipReason.NOT_PRESENT
    assert item(result, "files:pictures").skip_reason is SkipReason.EMPTY


def test_synced_folder_is_reported_once_and_not_double_counted(profile: Path, env: Environment):
    result = scan(profile, env)
    onedrive = item(result, "sync:onedrive:0")
    assert onedrive.kind is Kind.REPORT
    assert onedrive.action is Action.SKIP
    assert onedrive.size_bytes == 10_000  # both files under OneDrive/, counted once
    totals = result.totals()
    # 90,000 regenerable + 10 junk + 7 junk + 10,000 synced, + 42 in an
    # AppData folder no installed program claims, offered rather than taken
    assert totals.skipped_bytes == 100_059
    assert totals.capture_bytes == 5500 + 50 + 120_000 + 400


def test_known_folder_redirected_into_onedrive_is_skipped_as_synced(profile: Path, registry: dict):
    """OneDrive Known Folder Move: Documents lives inside the sync root."""
    registry[f"HKCU\\{USER_SHELL_FOLDERS_KEY}"]["Personal"] = "%USERPROFILE%\\OneDrive\\Documents"
    env = Environment.fixture(profile, registry)
    result = run_scan(ScanConfig(profile_root=profile), env)
    documents = item(result, "files:documents")
    assert documents.action is Action.SKIP
    assert documents.skip_reason is SkipReason.SYNCED
    assert documents.size_bytes == 0
    # the bytes are attributed to the sync root, and only there
    assert item(result, "sync:onedrive:0").size_bytes == 10_000


def test_no_skip_synced_captures_the_sync_root_contents(profile: Path, registry: dict):
    registry[f"HKCU\\{USER_SHELL_FOLDERS_KEY}"]["Personal"] = "%USERPROFILE%\\OneDrive\\Documents"
    env = Environment.fixture(profile, registry)
    result = run_scan(ScanConfig(profile_root=profile, skip_synced=False), env)
    documents = item(result, "files:documents")
    assert documents.action is Action.CAPTURE
    assert documents.size_bytes == 7000
    assert result.sync_roots == []


def test_every_sync_root_produces_a_sign_in_followup(profile: Path, env: Environment):
    result = scan(profile, env)
    followups = [f for f in result.followups if f.id.startswith("signin:onedrive")]
    assert len(followups) == 1
    assert "alice@example.com" in followups[0].steps[1]


def test_item_ids_are_unique(profile: Path, env: Environment):
    result = scan(profile, env)
    ids = [entry.id for entry in result.items]
    assert len(ids) == len(set(ids))


def test_every_captured_item_has_a_restore_target(profile: Path, env: Environment):
    result = scan(profile, env)
    for entry in result.items:
        if entry.action is Action.CAPTURE:
            assert entry.restore is not None and entry.restore.target
            assert entry.archive_path


def test_scan_is_read_only(profile: Path, env: Environment):
    before = snapshot(profile)
    scan(profile, env)
    assert snapshot(profile) == before


def test_fast_scan_skips_measuring_what_it_will_not_capture(profile: Path, env: Environment):
    """--fast drops the extra walks into skipped subtrees, not the capture plan.

    Files the walk already stat'd (junk it rejected in passing) still carry
    their size; only the subtrees it never descends into -- node_modules, the
    sync root -- go uncounted.
    """
    result = scan(profile, env, measure_skipped=False)
    assert result.totals().capture_bytes == 5500 + 50 + 120_000 + 400
    documents = item(result, "files:documents")
    regenerable = next(g for g in documents.skipped if g.reason is SkipReason.REGENERABLE)
    assert regenerable.bytes == 0
    assert item(result, "sync:onedrive:0").size_bytes == 0
    # the two junk files were stat'd during the walk, so they cost nothing to
    # count; the 42 are the AppData folder offered rather than taken
    assert result.totals().skipped_bytes == 17 + 42


def test_missing_profile_root_is_an_error_note_not_a_crash(tmp_path: Path):
    absent = tmp_path / "nobody"
    result = run_scan(ScanConfig(profile_root=absent), Environment.fixture(absent, {}))
    assert result.items == []
    assert any("not found" in note.message for note in result.notes)


def test_all_items_are_user_files_in_phase_one(profile: Path, env: Environment):
    result = scan(profile, env)
    # Besides user files, only the AppData folder no installed program
    # claims -- offered, not taken.
    others = [entry for entry in result.items if entry.category is not Category.USER_FILES]
    assert [(entry.id, entry.skip_reason) for entry in others] == [
        ("appdata:found:roaming:app", SkipReason.OPTIONAL)
    ]


def test_an_empty_unattributed_sync_folder_produces_no_sign_in_followup(tmp_path: Path):
    """A leftover OneDrive folder that was never used must not create a chore.

    Seen on a real profile: an empty C:\\Users\\<name>\\OneDrive with no registry
    account still told the user to go and sign in to OneDrive.
    """
    root = tmp_path / "alice"
    (root / "OneDrive").mkdir(parents=True)
    (root / "Documents").mkdir()
    (root / "Documents" / "a.txt").write_bytes(b"x" * 10)
    env = Environment.fixture(root, {})
    result = run_scan(ScanConfig(profile_root=root), env)

    assert [r.provider for r in result.sync_roots] == ["onedrive"]
    assert result.followups == []
    note = item(result, "sync:onedrive:0").notes[0]
    assert "nothing to sign in to" in note.message


def test_a_sync_folder_with_content_still_produces_a_followup(profile: Path, env: Environment):
    result = scan(profile, env)
    assert [f.id.split(":")[1] for f in result.followups] == ["onedrive"]


def test_known_folders_config_is_not_defeated_by_the_other_dirs_scan(profile: Path, env: Environment):
    """Deselecting a known folder must keep it out, not relabel it as 'other'.

    Both passes look at the profile root, so a folder dropped from
    ``known_folders`` would otherwise be picked straight back up by the
    second one.
    """
    result = scan(profile, env, known_folders=("desktop",))
    ids = {entry.id for entry in result.items}
    assert "files:desktop" in ids
    assert not any(entry.id.startswith("files:documents") for entry in result.items)
    assert "files:other:documents" not in ids
    assert "files:other:projects" in ids  # genuinely user-created, still captured


def test_office_entries_are_excluded_before_the_software_counts_are_taken(
    profile: Path, registry: dict, monkeypatch
):
    """The record and the follow-up are built from the inventory, so Office's
    Click-to-Run entries have to be flagged before that happens.

    They were being flagged afterwards, so the counts never reflected it: a real
    machine reported three Office entries as applications to reinstall by hand,
    directly above the follow-up explaining how to reinstall Office.
    """
    from winmigrate.scan import office as office_mod
    from winmigrate.scan import software as software_mod
    from winmigrate.scan.office import CLICK_TO_RUN_CONFIG

    version = "16.0.20326.20132"
    registry[f"HKLM\\{CLICK_TO_RUN_CONFIG}"] = {
        "ProductReleaseIds": "ProPlus2024Retail",
        "Platform": "x64",
        "ClientCulture": "de-de",
        "VersionToReport": version,
    }

    def fake_software(env):
        inventory = software_mod.SoftwareInventory()
        inventory.entries = [
            software_mod.SoftwareEntry(
                name="Microsoft Office Professional Plus 2024 - de-de", version=version
            ),
            software_mod.SoftwareEntry(name="Microsoft Visio - de-de", version=version),
            software_mod.SoftwareEntry(name="ACME Bespoke Suite", version="3.2"),
        ]
        return inventory

    monkeypatch.setattr(software_mod, "scan_software", fake_software)
    monkeypatch.setattr(office_mod, "read_licences", lambda env, runner=None: ([], None))

    result = run_scan(ScanConfig(profile_root=profile), Environment.fixture(profile, registry))
    record = item(result, "software:inventory").record
    assert record["counts"]["covered_by_office"] == 2
    assert record["counts"]["manual"] == 1

    followup = next(f for f in result.followups if f.id == "software:manual")
    assert "1 application(s)" in followup.title
    assert "Office entries covered by the Office step" in followup.why


def test_launcher_games_produce_a_sign_in_followup_per_launcher(
    profile: Path, registry: dict, monkeypatch
):
    from winmigrate.scan import office as office_mod
    from winmigrate.scan import software as software_mod

    def fake_software(env):
        inventory = software_mod.SoftwareInventory()
        inventory.entries = [
            software_mod.SoftwareEntry(name="Counter-Strike 2", managed_by="Steam"),
            software_mod.SoftwareEntry(name="Portal 2", managed_by="Steam"),
            software_mod.SoftwareEntry(name="Fortnite", managed_by="Epic Games"),
            software_mod.SoftwareEntry(name="ACME Bespoke Suite"),
        ]
        return inventory

    monkeypatch.setattr(software_mod, "scan_software", fake_software)
    monkeypatch.setattr(office_mod, "detect", lambda env: office_mod.OfficeInstallation())

    result = run_scan(ScanConfig(profile_root=profile), Environment.fixture(profile, registry))
    launcher_followups = {f.id: f for f in result.followups if ":launcher:" in f.id}
    assert set(launcher_followups) == {"software:launcher:steam", "software:launcher:epic_games"}
    assert "2 game(s)" in launcher_followups["software:launcher:steam"].title
    manual = next(f for f in result.followups if f.id == "software:manual")
    assert "come back through a game launcher" in manual.why


def test_excluding_a_known_folder_by_name_actually_excludes_it(tmp_path: Path):
    """A known folder is reached by id, not by walking the profile root, so the
    exclusion patterns that filter every other directory never saw it.

    "--exclude Downloads" was accepted without complaint and then ignored: the
    scan reported the folder as captured and the bytes it was meant to leave out
    went into the bundle. Silently doing nothing is the worst answer available
    -- the user has no reason to check, and finds out when the capture takes an
    extra hour.
    """
    profile = tmp_path / "alice"
    for folder in ("Documents", "Downloads", "Pictures"):
        (profile / folder).mkdir(parents=True)
        (profile / folder / "f.bin").write_bytes(b"x" * 1000)
    (profile / "Downloads" / "big.iso").write_bytes(b"y" * 50_000)
    env = Environment.fixture(profile, {})

    def downloads(**kwargs):
        result = run_scan(
            ScanConfig(profile_root=profile, include_software=False, **kwargs), env
        )
        item = next(i for i in result.items if i.id == "files:downloads")
        return item, result.totals().capture_bytes

    item, captured = downloads()
    assert item.action is Action.CAPTURE and captured == 53_000

    # Both spellings the user might reasonably reach for: the folder's real
    # name, and the internal lowercase id.
    for pattern in ("Downloads", "downloads"):
        item, captured = downloads(extra_excludes=(pattern,))
        assert item.action is Action.SKIP, pattern
        assert item.skip_reason is SkipReason.EXCLUDED, pattern
        assert captured == 2_000, pattern
        # Reported, not vanished: seeing the size is how the user confirms the
        # flag did what they meant.
        assert item.size_bytes == 51_000


def test_an_excluded_known_folder_is_not_walked_under_fast(tmp_path: Path):
    """--fast means "do not pay to measure what is being left out", and that
    has to include a folder excluded outright."""
    profile = tmp_path / "alice"
    (profile / "Downloads").mkdir(parents=True)
    (profile / "Downloads" / "big.iso").write_bytes(b"y" * 50_000)
    (profile / "Documents").mkdir()

    result = run_scan(
        ScanConfig(
            profile_root=profile,
            include_software=False,
            extra_excludes=("Downloads",),
            measure_skipped=False,
        ),
        Environment.fixture(profile, {}),
    )
    item = next(i for i in result.items if i.id == "files:downloads")
    assert item.action is Action.SKIP and item.skip_reason is SkipReason.EXCLUDED
    assert item.size_bytes == 0  # not measured, because it was not walked


def test_an_exclusion_that_matches_nothing_leaves_the_folders_alone(tmp_path: Path):
    profile = tmp_path / "alice"
    (profile / "Downloads").mkdir(parents=True)
    (profile / "Downloads" / "f.bin").write_bytes(b"x" * 1000)
    (profile / "Documents").mkdir()

    result = run_scan(
        ScanConfig(
            profile_root=profile, include_software=False, extra_excludes=("Downloadz",)
        ),
        Environment.fixture(profile, {}),
    )
    item = next(i for i in result.items if i.id == "files:downloads")
    assert item.action is Action.CAPTURE


def test_a_work_onedrive_folder_is_recognised_the_same_as_a_personal_one(tmp_path: Path):
    """A personal folder is "OneDrive"; a work one is "OneDrive - Contoso".

    The list that marks these as the sync client's business matched exactly, so
    it caught only the first. The registry is the real detector and usually
    covers both — but when it does not, the result was one OneDrive folder being
    copied in full while another beside it was skipped, with nothing on screen
    explaining the difference.
    """
    from winmigrate.config import looks_like_cloud_folder

    assert looks_like_cloud_folder("OneDrive")
    assert looks_like_cloud_folder("OneDrive - Contoso")
    assert looks_like_cloud_folder("onedrive - contoso ltd")
    # Not a cloud folder just because the word appears somewhere in the name.
    assert not looks_like_cloud_folder("OneDriveBackups")
    assert not looks_like_cloud_folder("My OneDrive Notes")
    assert not looks_like_cloud_folder("Projects")


def test_a_registered_work_onedrive_folder_is_skipped(tmp_path: Path):
    profile = tmp_path / "alice"
    (profile / "Documents").mkdir(parents=True)
    work = profile / "OneDrive - Contoso"
    work.mkdir()
    (work / "report.docx").write_bytes(b"x" * 5000)

    registry = {
        r"HKCU\Software\Microsoft\OneDrive\Accounts\Business1": {
            "UserFolder": str(work),
            "UserEmail": "alice@contoso.com",
        }
    }
    result = run_scan(
        ScanConfig(profile_root=profile, include_software=False),
        Environment.fixture(profile, registry),
    )
    assert not any(i.id == "files:other:onedrive - contoso" for i in result.items)
    # It is reported rather than vanishing, with the account to sign into.
    synced = [i for i in result.items if i.skip_reason is SkipReason.SYNCED]
    assert any("contoso" in (i.record or {}).get("account_hint", "").lower() for i in synced)


def test_an_unclaimed_cloud_folder_is_captured_and_said_out_loud(tmp_path: Path):
    """No sync client claims it. Capturing is the safe half — the alternative is
    dropping what may be the only copy — but silence would leave the user
    looking at an inconsistency with no way to understand it."""
    profile = tmp_path / "alice"
    (profile / "Documents").mkdir(parents=True)
    orphan = profile / "OneDrive - Contoso"
    orphan.mkdir()
    (orphan / "report.docx").write_bytes(b"x" * 5000)

    result = run_scan(
        ScanConfig(profile_root=profile, include_software=False),
        Environment.fixture(profile, {}),
    )
    item = next(i for i in result.items if i.id == "files:other:onedrive - contoso")
    assert item.action is Action.CAPTURE
    assert item.size_bytes == 5000  # nothing dropped
    warnings = [n for n in item.notes if n.severity is Severity.WARNING]
    assert warnings and "no sync client" in warnings[0].message
    assert any("looks like a cloud folder" in n.message for n in result.notes)


def test_an_ordinary_folder_gets_no_cloud_warning(tmp_path: Path):
    profile = tmp_path / "alice"
    (profile / "Documents").mkdir(parents=True)
    projects = profile / "Projects"
    projects.mkdir()
    (projects / "main.py").write_bytes(b"x" * 100)

    result = run_scan(
        ScanConfig(profile_root=profile, include_software=False),
        Environment.fixture(profile, {}),
    )
    item = next(i for i in result.items if i.id == "files:other:projects")
    assert not [n for n in item.notes if n.severity is Severity.WARNING]


# --- whose profile is this? -------------------------------------------------
def test_the_scan_objects_when_it_is_reading_the_wrong_persons_profile(
    tmp_path: Path, monkeypatch, caplog
):
    """Elevating through UAC on your own account keeps your profile. Elevating
    by typing somebody else's administrator credentials does not: the scan then
    reads that account's empty profile, finds almost nothing, and produces a
    backup of the wrong person that looks exactly like a successful one. The
    person finds out on the new machine, with the old one already wiped."""
    import logging

    from winmigrate import winlaunch
    from winmigrate.models import Severity
    from winmigrate.scan import runner

    (tmp_path / "Documents").mkdir()
    env = Environment(profile_root=tmp_path, registry=None, is_windows=True)
    monkeypatch.setattr(
        winlaunch, "shell_user_profile", lambda: Path("/home/somebody-else")
    )
    result = ScanResult(source=None)

    with caplog.at_level(logging.INFO, logger="winmigrate.scan.runner"):
        runner._say_whose_profile(env, result)

    (warning,) = [note for note in result.notes if note.severity is Severity.WARNING]
    assert str(tmp_path) in warning.message
    assert "somebody-else" in warning.message
    # And it says the thing that makes it fixable rather than only alarming.
    assert "without administrator rights" in warning.detail
    assert "somebody-else" in "\n".join(caplog.messages)


def test_the_ordinary_case_says_nothing_but_still_writes_it_down(
    tmp_path: Path, monkeypatch, caplog
):
    """Same account, elevated or not: the profile is the profile."""
    import logging

    from winmigrate import winlaunch
    from winmigrate.scan import runner

    env = Environment(profile_root=tmp_path, registry=None, is_windows=True)
    monkeypatch.setattr(winlaunch, "shell_user_profile", lambda: tmp_path)
    result = ScanResult(source=None)

    with caplog.at_level(logging.INFO, logger="winmigrate.scan.runner"):
        runner._say_whose_profile(env, result)

    assert result.notes == []
    assert str(tmp_path) in "\n".join(caplog.messages)


def test_a_machine_that_cannot_say_whose_desktop_it_is_does_not_guess(
    tmp_path: Path, monkeypatch
):
    """No shell, a service session, a locked-down machine: silence beats a
    warning nobody can act on."""
    from winmigrate import winlaunch
    from winmigrate.scan import runner

    env = Environment(profile_root=tmp_path, registry=None, is_windows=True)
    monkeypatch.setattr(winlaunch, "shell_user_profile", lambda: None)
    result = ScanResult(source=None)

    runner._say_whose_profile(env, result)

    assert result.notes == []


def test_a_fixture_is_never_accused_of_being_the_wrong_profile(tmp_path: Path):
    """Development and the tests run against made-up profiles on purpose."""
    from winmigrate.scan import runner

    result = ScanResult(source=None)
    runner._say_whose_profile(Environment.fixture(tmp_path, {}), result)

    assert result.notes == []
