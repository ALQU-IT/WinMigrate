"""The GUI's logic, which is deliberately not in the GUI.

Every decision about what a bundle contains stays in the scan and capture
modules; the window only shows them and collects clicks. That split is what
makes this testable at all -- tkinter needs a display, so anything that mattered
and lived in a widget callback would be untested by construction.
"""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path

import pytest

from winmigrate.gui import defaults, selection
from winmigrate.models import Action, Category, Item, Kind, ScanResult, Sensitivity, SkipReason


def item(item_id, *, action=Action.CAPTURE, kind=Kind.TREE, size=1000, files=10,
         secret=False, reason=None) -> Item:
    return Item(
        id=item_id,
        category=Category.USER_FILES,
        kind=kind,
        title=item_id.title(),
        action=action,
        size_bytes=size,
        file_count=files,
        sensitivity=Sensitivity.SECRET if secret else Sensitivity.NORMAL,
        skip_reason=reason,
    )


def scan_with(*items) -> ScanResult:
    result = ScanResult(source=None)
    result.items = list(items)
    return result


def test_rows_offer_a_choice_only_where_there_is_one():
    """A folder the scan already rejected is shown, greyed, with why.

    Hiding it would leave the user wondering where Downloads went; offering a
    tick box that does nothing would be worse.
    """
    scan = scan_with(
        item("files:documents"),
        item("files:downloads", action=Action.SKIP, reason=SkipReason.EXCLUDED),
        item("files:empty", action=Action.SKIP, reason=SkipReason.EMPTY),
        item("browser:chrome:default", secret=True),
    )
    rows = {row.item_id: row for row in selection.rows_for(scan)}

    assert rows["files:documents"].selectable and rows["files:documents"].selected
    assert not rows["files:downloads"].selectable
    assert rows["files:downloads"].reason == "excluded by a pattern"
    assert rows["files:empty"].reason == "empty"
    assert rows["browser:chrome:default"].secret is True


def test_records_and_reports_are_not_offered_as_tick_boxes():
    """Printers, the software inventory and the sync-root explanations are what
    make a restore legible. They are not something to untick by accident."""
    scan = scan_with(
        item("files:documents"),
        item("settings:printers", kind=Kind.RECORD),
        item("sync:onedrive:0", kind=Kind.REPORT, action=Action.SKIP, reason=SkipReason.SYNCED),
    )
    assert [row.item_id for row in selection.rows_for(scan)] == ["files:documents"]


def test_unticking_marks_the_item_deselected_and_leaves_the_rest_alone():
    scan = scan_with(item("files:documents"), item("files:pictures"), item("files:music"))
    selection.apply(scan, {"files:documents", "files:music"})

    by_id = {i.id: i for i in scan.items}
    assert by_id["files:documents"].action is Action.CAPTURE
    assert by_id["files:music"].action is Action.CAPTURE
    assert by_id["files:pictures"].action is Action.SKIP
    assert by_id["files:pictures"].skip_reason is SkipReason.DESELECTED


def test_deselecting_never_overwrites_why_the_scan_skipped_something():
    """"Excluded" and "empty" are the tool's findings; "deselected" is the
    user's decision. Six months later the manifest is the only record of which
    of the two left a folder out of a backup, so the reasons must not be
    collapsed into one."""
    scan = scan_with(
        item("files:downloads", action=Action.SKIP, reason=SkipReason.EXCLUDED),
        item("files:onedrive", action=Action.SKIP, reason=SkipReason.SYNCED),
    )
    selection.apply(scan, set())  # nothing ticked at all

    by_id = {i.id: i for i in scan.items}
    assert by_id["files:downloads"].skip_reason is SkipReason.EXCLUDED
    assert by_id["files:onedrive"].skip_reason is SkipReason.SYNCED


def test_the_running_total_counts_only_what_is_ticked_and_selectable():
    scan = scan_with(
        item("a", size=1000, files=10),
        item("b", size=2000, files=20),
        item("c", size=9999, files=99, action=Action.SKIP, reason=SkipReason.EMPTY),
    )
    rows = selection.rows_for(scan)
    assert selection.selected_totals(rows, {"a", "b"}) == (3000, 30)
    assert selection.selected_totals(rows, {"a"}) == (1000, 10)
    # A blocked row cannot contribute even if its id is somehow in the set.
    assert selection.selected_totals(rows, {"a", "c"}) == (1000, 10)
    assert selection.selected_totals(rows, set()) == (0, 0)


def test_a_selection_applied_to_a_scan_is_what_capture_already_understands(tmp_path: Path):
    """The GUI does not get its own capture path. It hands the same ScanResult
    to the same capture(), or there would be two implementations of what goes in
    a bundle and the untested one would be wrong."""
    from winmigrate import capture as capture_mod
    from winmigrate import restore as restore_mod
    from winmigrate.capture import CaptureOptions
    from winmigrate.config import ScanConfig
    from winmigrate.platform_win import Environment
    from winmigrate.restore import RestoreOptions
    from winmigrate.scan import run_scan

    profile = tmp_path / "alice"
    for folder in ("Documents", "Pictures", "Music"):
        (profile / folder).mkdir(parents=True)
        (profile / folder / "f.bin").write_bytes(folder.encode() * 100)

    env = Environment.fixture(profile, {})
    config = ScanConfig(profile_root=profile, include_software=False)
    scan = run_scan(config, env)

    rows = selection.rows_for(scan)
    keep = {r.item_id for r in rows if r.selectable and "music" not in r.item_id}
    selection.apply(scan, keep)

    bundle = tmp_path / "b.dat"
    capture_mod.capture(
        scan, CaptureOptions(output=bundle, passphrase="pw", use_vss=False), config, env
    )
    destination = tmp_path / "out"
    destination.mkdir()
    result = restore_mod.restore(
        RestoreOptions(bundle=bundle, passphrase="pw", destination=destination)
    )
    assert result.ok
    restored = {p.parent.name for p in destination.rglob("*.bin")}
    assert restored == {"Documents", "Pictures"}  # Music was unticked


# --- where the bundle is proposed ------------------------------------------
def test_the_bundle_is_proposed_on_the_drive_the_program_runs_from(monkeypatch, tmp_path: Path):
    """Run from a USB stick, the backup should default to the USB stick. That is
    the common case and it should cost the user no thought."""
    exe = tmp_path / "E_drive" / "WinMigrate.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"MZ")
    monkeypatch.setattr(defaults.sys, "frozen", True, raising=False)
    monkeypatch.setattr(defaults.sys, "executable", str(exe))

    assert defaults.program_directory() == exe.parent


def test_the_proposed_name_carries_host_user_and_a_timestamp():
    """Bundles from several machines end up in one folder more often than not,
    and a second capture must not silently land on the first."""
    path = defaults.default_bundle_path("DESKTOP-PC", "Alessio", datetime(2026, 9, 10, 14, 30, 5))
    assert path.name == "desktop-pc-alessio-20260910-143005.dat"

    # Missing pieces must not leave stray separators.
    assert defaults.default_bundle_path("", "", datetime(2026, 1, 2, 3, 4, 5)).name == (
        "20260102-030405.dat"
    )


def test_same_drive_detects_writing_the_bundle_onto_what_it_is_reading():
    """Needs the profile's size again in free space -- worth asking about before
    the capture rather than discovering at 90%."""
    assert defaults.same_drive(r"C:\Users\a\backup.dat", r"C:\Users\a") is True
    assert defaults.same_drive(r"c:\backup.dat", r"C:\Users\a") is True  # case
    assert defaults.same_drive(r"E:\backup.dat", r"C:\Users\a") is False
    assert defaults.same_drive("backup.dat", r"C:\Users\a") is False  # no drive at all


def test_importing_the_gui_package_does_not_need_tkinter():
    """The frozen build, the tests and every other command import this package.
    Only opening the window should reach for tkinter."""
    import importlib
    import sys

    # Put them back afterwards. Clearing them permanently re-imports the package
    # for every later test, and a re-imported enum is a *different class*: the
    # Step another module already holds stops being identical to the fresh one,
    # and comparisons quietly start failing several files away.
    saved = {n: m for n, m in sys.modules.items() if n.startswith("winmigrate.gui")}
    try:
        for name in saved:
            del sys.modules[name]
        importlib.import_module("winmigrate.gui")
        assert "tkinter" not in sys.modules
    finally:
        sys.modules.update(saved)


# --- the window itself -----------------------------------------------------
def _module_source(name: str) -> str:
    import importlib.util
    from pathlib import Path as _Path

    spec = importlib.util.find_spec(name)
    assert spec and spec.origin
    return _Path(spec.origin).read_text(encoding="utf-8")


def _app_source() -> str:
    """The window's source, read the only way that works on both platforms.

    ``read_text()`` with no encoding uses the locale's -- cp1252 on a Windows
    runner -- and app.py contains the box-drawing characters the tick column is
    made of. Located through the module rather than the working directory,
    because pytest does not promise to run from the repository root.
    """
    import importlib.util
    from pathlib import Path as _Path

    spec = importlib.util.find_spec("winmigrate.gui.app")
    assert spec and spec.origin
    return _Path(spec.origin).read_text(encoding="utf-8")


def stub_tkinter(monkeypatch):
    """Enough of tkinter to import the window without a display.

    The widgets cannot be exercised headlessly, but the module can be imported
    and inspected -- which catches the failures that actually happen to a GUI
    nobody can run in CI: a renamed attribute on a report, an event a worker
    emits that nothing handles, a method that quietly stopped existing.
    """
    import sys
    import types

    for name in ("tkinter", "tkinter.ttk", "tkinter.filedialog", "tkinter.messagebox"):
        module = types.ModuleType(name)
        module.TkVersion = 8.6
        monkeypatch.setitem(sys.modules, name, module)
    sys.modules["tkinter"].ttk = sys.modules["tkinter.ttk"]


def test_the_window_module_imports_and_keeps_its_methods(monkeypatch):
    import importlib
    import inspect

    stub_tkinter(monkeypatch)
    app = importlib.import_module("winmigrate.gui.app")
    methods = {name for name, _ in inspect.getmembers(app.WinMigrateWizard, inspect.isfunction)}
    assert {
        "_build_chrome",
        "_build_pages",
        "_show",
        "_go_next",
        "_go_back",
        "_maybe_elevate",
        "_start_scan",
        "_scan_worker",
        "_start_capture",
        "_capture_worker",
        "_drain_events",
        "_handle",
        "_render_rows",
    } <= methods


def test_every_page_of_the_wizard_has_a_builder():
    """A Step with no page is a window that goes blank when it gets there --
    no error, nothing drawn, and the buttons still work."""
    import re
    from winmigrate.gui.wizard import Step

    registered = set(re.findall(r"\(Step\.(\w+), self\._page_", _app_source()))
    assert registered == {step.name for step in Step}


def test_every_ttk_style_the_window_uses_is_configured():
    """An unknown style name is not an error in ttk -- the widget silently falls
    back to the default and the page looks wrong in a way no test would catch
    and no traceback would mention."""
    import re

    from winmigrate.gui import theme

    used = set(re.findall(r'style="([\w.]+)"', _app_source()))

    # apply() is run rather than read. It used to be scanned for
    # style.configure("...") calls, which stopped seeing a name the moment two
    # styles shared a loop -- the regex passed while a real widget fell back to
    # the default. Running it records whatever it actually configures, however
    # the call is written.
    class Recorder:
        def __init__(self):
            self.configured: set[str] = set()

        def theme_use(self, name):
            pass

        def configure(self, name, **kwargs):
            self.configured.add(name)

        def map(self, *a, **k):
            pass

        def layout(self, *a, **k):
            pass

    recorder = Recorder()
    theme.apply(recorder, "Segoe UI", theme.LIGHT)
    named = {theme.RAIL_ON, theme.RAIL_DONE, theme.RAIL_OFF}
    assert used - recorder.configured - named == set()

    # And the two palettes configure the same set, or one of them has a widget
    # falling back to ttk's default in a window that is otherwise themed.
    other = Recorder()
    theme.apply(other, "Segoe UI", theme.DARK)
    assert recorder.configured == other.configured


def test_fields_and_bars_created_without_a_style_still_get_the_palette():
    """Every field and progress bar in the window is made without naming a
    style, so a palette given only to "Wizard.TEntry" and its bar never reached
    them: white fields on the dark page and beige bars that, full, read as
    greyed out. The plain names have to carry the palette too."""
    from winmigrate.gui import theme

    class Recorder:
        def __init__(self):
            self.styles: dict[str, dict] = {}

        def theme_use(self, name):
            pass

        def configure(self, name, **kwargs):
            self.styles.setdefault(name, {}).update(kwargs)

        def map(self, *a, **k):
            pass

        def layout(self, *a, **k):
            pass

    for palette in (theme.LIGHT, theme.DARK):
        recorder = Recorder()
        theme.apply(recorder, "Segoe UI", palette)
        assert recorder.styles["Horizontal.TProgressbar"]["background"] == palette.accent
        assert recorder.styles["TEntry"]["foreground"] == palette.ink
        assert recorder.styles["TEntry"] == recorder.styles["Wizard.TEntry"]


def test_hints_are_indented_by_packing_not_by_spaces():
    """Spaces at the front of a wrapped hint indent its first line only; the
    rest run back out to the margin, under the tick box instead of its words."""
    import re

    assert not re.search(r'text=f?"\s{3,}', _app_source())


def test_the_passphrase_is_dropped_when_the_job_ends_not_when_it_starts():
    """It used to be cleared the moment the worker had it, which looked careful
    and set a trap: a capture that fails at ninety per cent sends the user back
    to try again, and they find the field empty, the button still live, and the
    retry failing with a message about the passphrase being wrong.

    So it is held for the length of the job and dropped on the page that says
    the job is over -- both jobs, and the field for the other one too, since
    only one of them was ever in use.
    """
    source = _app_source()

    start = source.index("def _start_capture")
    starting = source[start : source.index("def _capture_worker")]
    assert "delete(0" not in starting, "the passphrase is cleared before the work is done"

    forgetting = source[source.index("def _forget_passphrases") :]
    forgetting = forgetting[: forgetting.index("def _collect")]
    for field in ("self.passphrase", "self.passphrase2", "self.bundle_passphrase"):
        assert field in forgetting, field

    # And it is called from the two pages that mean "finished".
    assert source.count("self._forget_passphrases()") == 2


def test_every_event_a_worker_emits_is_handled(monkeypatch):
    """The scan and the capture run on their own threads and report back
    through a queue. An event kind nothing handles is a silent hang: the window
    sits at "Scanning…" forever with no error, which is the worst way for this
    to fail."""
    import ast

    tree = ast.parse(_app_source())

    emitted = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "put"
            and node.args
            and isinstance(node.args[0], ast.Tuple)
            and isinstance(node.args[0].elts[0], ast.Constant)
        ):
            emitted.add(node.args[0].elts[0].value)

    handler = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "_handle"
    )
    handled = {
        node.value
        for node in ast.walk(handler)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    assert emitted, "no events found -- the check itself has drifted"
    assert emitted <= handled, f"unhandled: {emitted - handled}"


def test_the_final_page_reads_only_fields_the_capture_report_has(monkeypatch):
    """The summary reads a CaptureReport by attribute. A renamed field would
    raise inside a callback, where the traceback goes to a console the user
    launched from Explorer and never sees."""
    import importlib
    from pathlib import Path as _Path

    from winmigrate.capture import CaptureReport

    stub_tkinter(monkeypatch)
    app = importlib.import_module("winmigrate.gui.app")

    wizard = object.__new__(app.WinMigrateWizard)
    wizard.capture_report = CaptureReport(
        bundle_path=_Path("b.dat"), manifest_path=_Path("b.manifest.json")
    )
    wizard.scan_result = None
    wizard.log_path = None
    wizard.verify_report = None
    wizard.verify_failure = ""
    wizard.data = app.WizardData()
    summary = app.WinMigrateWizard._done_summary(wizard)
    assert "b.dat" in summary and "b.manifest.json" in summary


# --- surviving being frozen ------------------------------------------------
def test_an_inherited_tcl_library_is_ignored_but_the_bundled_one_is_kept(
    monkeypatch, tmp_path: Path
):
    """Another Python on the machine can leave TCL_LIBRARY set system-wide, and
    Tcl believes it over anything the frozen build says. A perfectly good build
    then hunts for init.tcl in some other installation and reports that "Tcl
    wasn't installed properly" -- with the real files sitting right there.

    Only inherited values are dropped. PyInstaller's own point inside the
    application and are the reason it works at all.
    """
    import sys

    from winmigrate.gui import app

    monkeypatch.setenv("TCL_LIBRARY", "/some/other/python/lib/tcl8.6")

    # Not frozen: not our business, and removing it could break a dev machine.
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    app.scrub_tcl_environment()
    assert os.environ["TCL_LIBRARY"] == "/some/other/python/lib/tcl8.6"

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "WinMigrate.exe"))
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)

    app.scrub_tcl_environment()
    assert "TCL_LIBRARY" not in os.environ

    monkeypatch.setenv("TCL_LIBRARY", str(tmp_path / "_tcl_data"))
    app.scrub_tcl_environment()
    assert os.environ["TCL_LIBRARY"] == str(tmp_path / "_tcl_data")


def test_a_tcl_failure_is_explained_rather_than_crashing(monkeypatch):
    """--windowed has no console, so a raw TclError is either silence or
    PyInstaller's crash dialog quoting search paths. Neither tells someone that
    the fix is to extract the folder."""
    import importlib
    import sys
    import types

    said: list[str] = []

    stub = types.ModuleType("tkinter")

    class TclError(Exception):
        pass

    def explode():
        raise TclError("Can't find a usable init.tcl")

    stub.TclError = TclError
    stub.Tk = explode
    stub.TkVersion = 8.6
    monkeypatch.setitem(sys.modules, "tkinter", stub)
    for name in ("tkinter.ttk", "tkinter.filedialog", "tkinter.messagebox"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    stub.ttk = sys.modules["tkinter.ttk"]

    app = importlib.import_module("winmigrate.gui.app")
    monkeypatch.setattr(app, "fatal", said.append)

    assert app.run({}) == 2
    assert len(said) == 1
    message = said[0]
    assert "extract" in message.lower() and ".zip" in message.lower()
    assert "winmigrate-cli" in message.lower()  # the way out that still works
    assert "init.tcl" in message  # the actual error, not swallowed


def test_the_frozen_entry_point_reports_anything_that_escapes():
    """A windowed build that dies silently is indistinguishable from one that
    was never launched."""
    root = Path(__file__).resolve().parent.parent
    source = (root / "gui_entry.py").read_text(encoding="utf-8")
    assert "freeze_support()" in source
    assert "MessageBoxW" in source
    assert "except BaseException" in source
    assert "extract" in source.lower()


# --- putting a backup back -------------------------------------------------
def test_the_restore_list_comes_from_the_manifest_not_the_sidecar(tmp_path: Path):
    """The sidecar redacts every secret item to a stub, and browser profiles,
    SSH keys and the Notepad session are exactly what someone might want to
    leave off a shared machine. Choosing between them means seeing them, which
    means the passphrase — which is why the backup is opened before the choosing
    page is reached.
    """
    from winmigrate import capture as capture_mod
    from winmigrate import restore as restore_mod
    from winmigrate.capture import CaptureOptions
    from winmigrate.config import ScanConfig
    from winmigrate.gui import selection as sel
    from winmigrate.platform_win import Environment
    from winmigrate.scan import run_scan

    profile = tmp_path / "alice"
    (profile / "Documents").mkdir(parents=True)
    (profile / "Documents" / "a.txt").write_text("doc", encoding="utf-8")
    ssh = profile / ".ssh"
    ssh.mkdir()
    (ssh / "id_rsa").write_text("PRIVATE KEY", encoding="utf-8")

    env = Environment.fixture(profile, {})
    config = ScanConfig(profile_root=profile, include_software=False)
    bundle = tmp_path / "b.dat"
    capture_mod.capture(
        run_scan(config, env),
        CaptureOptions(output=bundle, passphrase="pw", use_vss=False),
        config,
        env,
    )

    sidecar = restore_mod.load_sidecar(bundle)
    secret_in_sidecar = [
        i for i in sidecar["items"] if i.get("id") == "dev:ssh" and not i.get("redacted")
    ]
    assert not secret_in_sidecar  # the sidecar cannot answer this

    manifest = restore_mod.read_manifest(bundle, "pw")
    rows = {row.item_id: row for row in sel.rows_from_manifest(manifest)}
    assert "files:documents" in rows
    assert rows["dev:ssh"].secret is True  # named, so it can be unticked


def test_records_and_followups_are_not_offered_as_restore_choices():
    """Printers, the software inventory and the follow-up list are how a restore
    explains itself. They are not files, and they always come."""
    from winmigrate.gui import selection as sel

    manifest = {
        "items": [
            {"id": "files:documents", "kind": "tree", "action": "capture",
             "title": "Documents", "category": "user_files"},
            {"id": "settings:printers", "kind": "record", "action": "capture",
             "title": "Printers", "category": "printers"},
            {"id": "sync:onedrive:0", "kind": "report", "action": "skip",
             "title": "OneDrive", "category": "user_files"},
            {"id": "files:music", "kind": "tree", "action": "skip", "title": "Music",
             "category": "user_files"},
        ]
    }
    assert [r.item_id for r in sel.rows_from_manifest(manifest)] == ["files:documents"]


def test_a_restore_selection_reaches_the_real_restore_unchanged(tmp_path: Path):
    """The window builds RestoreOptions.items from the ticked rows and hands them
    to the same restore() the command line calls. If the ids did not line up the
    window would restore everything, or nothing, and look like it worked."""
    from winmigrate import capture as capture_mod
    from winmigrate import restore as restore_mod
    from winmigrate.capture import CaptureOptions
    from winmigrate.config import ScanConfig
    from winmigrate.gui import selection as sel
    from winmigrate.platform_win import Environment
    from winmigrate.restore import RestoreOptions
    from winmigrate.scan import run_scan

    profile = tmp_path / "alice"
    for folder in ("Documents", "Pictures", "Music"):
        (profile / folder).mkdir(parents=True)
        (profile / folder / "f.bin").write_bytes(folder.encode() * 50)

    env = Environment.fixture(profile, {})
    config = ScanConfig(profile_root=profile, include_software=False)
    bundle = tmp_path / "b.dat"
    capture_mod.capture(
        run_scan(config, env),
        CaptureOptions(output=bundle, passphrase="pw", use_vss=False),
        config,
        env,
    )

    manifest = restore_mod.read_manifest(bundle, "pw")
    rows = sel.rows_from_manifest(manifest)
    chosen = {r.item_id for r in rows if "music" not in r.item_id}

    destination = tmp_path / "restored"
    destination.mkdir()
    report = restore_mod.restore(
        RestoreOptions(
            bundle=bundle, passphrase="pw", destination=destination,
            items=tuple(sorted(chosen)),
        )
    )
    assert report.ok
    assert {p.parent.name for p in destination.rglob("*.bin")} == {"Documents", "Pictures"}


def test_a_dry_run_from_the_window_writes_nothing(tmp_path: Path):
    """The practice run is the one thing standing between someone and an
    irreversible write onto a machine they have not backed up."""
    from winmigrate import capture as capture_mod
    from winmigrate import restore as restore_mod
    from winmigrate.capture import CaptureOptions
    from winmigrate.config import ScanConfig
    from winmigrate.platform_win import Environment
    from winmigrate.restore import RestoreOptions
    from winmigrate.scan import run_scan

    profile = tmp_path / "alice"
    (profile / "Documents").mkdir(parents=True)
    (profile / "Documents" / "a.txt").write_text("doc", encoding="utf-8")
    env = Environment.fixture(profile, {})
    config = ScanConfig(profile_root=profile, include_software=False)
    bundle = tmp_path / "b.dat"
    capture_mod.capture(
        run_scan(config, env),
        CaptureOptions(output=bundle, passphrase="pw", use_vss=False),
        config,
        env,
    )

    destination = tmp_path / "nowhere"
    report = restore_mod.restore(
        RestoreOptions(
            bundle=bundle, passphrase="pw", destination=destination, dry_run=True
        )
    )
    assert report.dry_run and report.restored_files > 0
    assert not destination.exists()


def test_the_window_recovers_onto_a_page_that_belongs_to_the_current_job(monkeypatch):
    """After an error the window has to land somewhere the user can act. A page
    from the other branch, or one whose data was never gathered, turns one
    failure into a second."""
    import importlib

    from winmigrate.gui.wizard import BACKUP_ORDER, Mode, RESTORE_ORDER, Step, WizardData

    stub_tkinter(monkeypatch)
    app = importlib.import_module("winmigrate.gui.app")
    wizard = object.__new__(app.WinMigrateWizard)

    wizard.data = WizardData(mode=Mode.RESTORE)
    assert app.WinMigrateWizard._recovery_step(wizard) is Step.SOURCE
    wizard.data.bundle_open = True
    assert app.WinMigrateWizard._recovery_step(wizard) in RESTORE_ORDER

    wizard.data = WizardData(mode=Mode.BACKUP)
    assert app.WinMigrateWizard._recovery_step(wizard) is Step.WELCOME
    wizard.data.scan_done = True
    assert app.WinMigrateWizard._recovery_step(wizard) in BACKUP_ORDER


# --- where a backup is proposed ---------------------------------------------
def test_running_from_a_stick_still_proposes_that_stick(monkeypatch):
    """The common case, and the one the default was written for."""
    from winmigrate.gui import defaults

    monkeypatch.setattr(defaults, "program_drive", lambda: Path("E:\\"))
    monkeypatch.setattr(defaults, "_is_system_drive", lambda path: False)

    assert defaults.proposed_drive(lister=lambda: []) == Path("E:\\")


def test_a_stick_is_proposed_when_the_program_is_on_the_system_disk(monkeypatch):
    """Somebody downloads the program to Downloads and plugs a stick in, which
    is what most people do. Proposing they write the backup onto the disk they
    are backing up is proposing the one place that cannot work as a backup."""
    from winmigrate.gui import defaults

    monkeypatch.setattr(defaults, "program_drive", lambda: Path("C:\\"))
    monkeypatch.setattr(defaults, "_is_system_drive", lambda path: str(path) == "C:\\")
    monkeypatch.setattr(defaults, "_free_space", lambda drive: 64 * 1024**3)

    assert defaults.proposed_drive(lister=lambda: ["F:\\"]) == Path("F:\\")


def test_a_stick_too_small_for_what_is_planned_is_not_proposed(monkeypatch):
    """An empty 2 GB stick is not somewhere to put forty gigabytes of
    photographs, and finding that out at ninety per cent is the whole failure
    this avoids."""
    from winmigrate.gui import defaults

    sizes = {"F:\\": 2 * 1024**3, "G:\\": 128 * 1024**3}
    monkeypatch.setattr(defaults, "program_drive", lambda: Path("C:\\"))
    monkeypatch.setattr(defaults, "_is_system_drive", lambda path: str(path) == "C:\\")
    monkeypatch.setattr(defaults, "_free_space", lambda drive: sizes[str(drive)])

    chosen = defaults.proposed_drive(40 * 1024**3, lister=lambda: ["F:\\", "G:\\"])
    assert chosen == Path("G:\\")

    # And with nothing big enough plugged in, the old answer stands rather than
    # a stick being proposed that will run out.
    assert defaults.proposed_drive(
        400 * 1024**3, lister=lambda: ["F:\\", "G:\\"]
    ) == Path("C:\\")


def test_the_proposed_name_still_carries_host_user_and_a_timestamp(monkeypatch):
    from datetime import datetime

    from winmigrate.gui import defaults

    monkeypatch.setattr(defaults, "proposed_drive", lambda *a, **k: Path("F:\\"))
    path = defaults.default_bundle_path("OMA-PC", "oma", datetime(2026, 9, 16, 8, 30, 0))

    # Compared by name and parent: on the Linux this is developed on, a Windows
    # drive root is not a root, so joining it is not the same string.
    assert path.name == "oma-pc-oma-20260916-083000.dat"
    assert str(path.parent).startswith("F:")


def test_the_window_never_tells_anyone_to_type_the_bare_program_name():
    """The window is WinMigrate.exe, a windowed binary that cannot run commands.
    "Run 'winmigrate restore' there" and "Run 'winmigrate verify'" were both on
    screen; typed at the window, either one opens a backup wizard.

    Anything the window asks somebody to type goes through _program_name(),
    which names the console build beside it. A literal 'winmigrate <command>'
    in the window's text is the mistake, wherever it turns up next.
    """
    import ast
    import re

    # String literals only -- comments explaining why this rule exists quote
    # the very sentence it forbids, and are not on screen.
    pattern = re.compile(r"\bwinmigrate (?:restore|verify|reinstall|capture|scan)\b")
    found = [
        (node.lineno, node.value)
        for node in ast.walk(ast.parse(_app_source()))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        and pattern.search(node.value)
        # Docstrings describe the window; they are not in it.
        and not node.value.lstrip().startswith(("The ", "A ", "Not "))
        and "\n\n" not in node.value
    ]
    assert found == [], found


def test_the_window_calls_it_a_password_everywhere():
    """The page asks for a "Password for this backup" and the hint beneath it
    said a "passphrase" was required. Two words for one thing on one screen
    makes somebody wonder whether there are two things.

    Internally it stays a passphrase -- the CLI, the crypto and the manifest
    all say so, and that is fine. What is on screen says password.
    """
    import ast

    for module in ("winmigrate.gui.app", "winmigrate.gui.wizard"):
        tree = ast.parse(_module_source(module))
        docstrings = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module))
            and ast.get_docstring(node, clean=False)
        }
        on_screen = [
            (node.lineno, node.value)
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
            and id(node) not in docstrings
            and " " in node.value and "passphrase" in node.value.lower()
        ]
        assert on_screen == [], (module, on_screen)


def test_console_dashes_become_real_ones_in_the_window():
    """The source writes "--" because a console on an old code page cannot
    encode an em dash. The window can, and shows what the two hyphens mean."""
    from winmigrate.gui.app import typeset

    assert typeset("Delete the CSV afterwards -- it is plaintext.") == (
        "Delete the CSV afterwards \u2014 it is plaintext."
    )


@pytest.mark.parametrize(
    "command",
    [
        'winmigrate-cli.exe reinstall "C:\\\\x\\\\WinMigrate-Reinstall" --apps',
        "winget import --ignore-versions --silent",
        "--profile-root C:\\\\Users\\\\a",
    ],
)
def test_a_command_the_window_prints_keeps_its_flags(command):
    """The restore page prints commands with real options in them. A dash
    substitution that reached "--apps" would print a command that fails, on the
    page that exists to hand the user a command that works."""
    from winmigrate.gui.app import typeset

    assert typeset(command) == command
