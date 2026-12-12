"""Default apps on the new machine: compare, group by program, open its page.

Windows will not let a program set these -- the UserChoice hash -- so the
deliverable is the shortest path to the person setting them: one Settings page
per program, and only for the choices that actually differ.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from winmigrate import defaults
from winmigrate.platform_win import Environment
from winmigrate.scan import associations

FILE_EXTS = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts"
URLS = r"HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations"


def file_choice(suffix: str, prog_id: str) -> dict:
    return {f"{FILE_EXTS}\\{suffix}\\UserChoice": {"ProgId": prog_id}}


def url_choice(protocol: str, prog_id: str) -> dict:
    return {f"{URLS}\\{protocol}\\UserChoice": {"ProgId": prog_id}}


def registered(hive: str, name: str, capabilities: str, files=None, urls=None) -> dict:
    registry: dict = {f"{hive}\\Software\\RegisteredApplications": {name: capabilities}}
    if files:
        registry[f"{hive}\\{capabilities}\\FileAssociations"] = files
    if urls:
        registry[f"{hive}\\{capabilities}\\URLAssociations"] = urls
    return registry


def merge(*parts: dict) -> dict:
    """Registry dicts, merging the values of a key that appears twice."""
    out: dict = {}
    for part in parts:
        for key, values in part.items():
            out.setdefault(key, {}).update(values)
    return out


BRAVE = registered(
    "HKLM", "Brave", r"Software\Clients\StartMenuInternet\Brave\Capabilities",
    files={".pdf": "BraveFile", ".html": "BraveHTML"},
    urls={"http": "BraveHTML", "https": "BraveHTML"},
)
IRFAN = registered(
    "HKCU", "IrfanView", r"Software\IrfanView\Capabilities",
    files={".png": "IrfanView.png", ".webp": "IrfanView.webp"},
)
EDGE = registered(
    "HKLM", "Microsoft Edge", r"Software\Clients\StartMenuInternet\Microsoft Edge\Capabilities",
    files={".pdf": "MSEdgePDF", ".html": "MSEdgeHTM"},
    urls={"http": "MSEdgeHTM", "https": "MSEdgeHTM"},
)


def old_record(tmp_path: Path) -> dict:
    """What the scan records on a machine where Brave and IrfanView were set."""
    old = Environment.fixture(tmp_path / "old", merge(
        BRAVE, IRFAN,
        url_choice("http", "BraveHTML"), url_choice("https", "BraveHTML"),
        file_choice(".pdf", "BraveFile"), file_choice(".png", "IrfanView.png"),
        file_choice(".webp", "IrfanView.webp"),
    ))
    (item,), _ = associations.scan_associations(old)
    return item.record


def test_the_scan_records_the_browser_and_whose_each_choice_is(tmp_path: Path):
    record = old_record(tmp_path)

    assert record["protocols"] == {"http": "BraveHTML", "https": "BraveHTML"}
    assert record["browser"] == {"prog_id": "BraveHTML", "app": "Brave"}
    assert record["programs"]["IrfanView.webp"] == "IrfanView"
    assert record["programs"]["BraveFile"] == "Brave"


def test_what_differs_is_grouped_by_program_with_the_browser_first(tmp_path: Path):
    """The new machine fell back to Edge for everything -- exactly the complaint."""
    record = old_record(tmp_path)
    new = Environment.fixture(tmp_path / "new", merge(
        BRAVE, IRFAN, EDGE,
        url_choice("http", "MSEdgeHTM"), url_choice("https", "MSEdgeHTM"),
        file_choice(".pdf", "MSEdgePDF"),
    ))

    result = defaults.plan(record, new)

    assert [p.name for p in result.programs] == ["Brave", "IrfanView"]
    brave, irfan = result.programs
    assert brave.types == ["http", "https", ".pdf"]
    assert brave.summary() == "web links, .pdf"
    assert irfan.types == [".png", ".webp"]
    assert result.pending == 5 and not result.missing


def test_each_program_gets_its_own_page_in_the_right_hive(tmp_path: Path):
    """Settings reads registeredAppUser from HKCU, registeredAppMachine from HKLM,
    and wants the name escaped."""
    record = old_record(tmp_path)
    new = Environment.fixture(tmp_path / "new", merge(BRAVE, IRFAN))

    links = {p.name: p.link for p in defaults.plan(record, new).programs}

    assert links["Brave"] == "ms-settings:defaultapps?registeredAppMachine=Brave"
    assert links["IrfanView"] == "ms-settings:defaultapps?registeredAppUser=IrfanView"
    assert defaults.settings_link("Microsoft Edge", "HKLM").endswith("=Microsoft%20Edge")


def test_choices_already_the_same_are_left_alone(tmp_path: Path):
    record = old_record(tmp_path)
    new = Environment.fixture(tmp_path / "new", merge(
        BRAVE, IRFAN,
        url_choice("http", "BraveHTML"), url_choice("https", "BraveHTML"),
        file_choice(".pdf", "BraveFile"), file_choice(".png", "IrfanView.png"),
        file_choice(".webp", "IrfanView.webp"),
    ))

    result = defaults.plan(record, new)

    assert result.pending == 0 and result.already == 5
    assert defaults.describe(result) == []


def test_the_same_program_under_another_progid_counts_as_set(tmp_path: Path):
    """A per-user Brave registers BraveHTML.<suffix>: same browser, other name."""
    record = old_record(tmp_path)
    per_user = registered(
        "HKCU", "Brave.ABC123", r"Software\Clients\StartMenuInternet\Brave.ABC123\Capabilities",
        urls={"http": "BraveHTML.ABC123", "https": "BraveHTML.ABC123"},
    )
    new = Environment.fixture(tmp_path / "new", merge(
        per_user, url_choice("http", "BraveHTML.ABC123"), url_choice("https", "BraveHTML.ABC123"),
    ))

    result = defaults.plan(record, new)

    # The links are already Brave: nothing to do, and Brave is not "missing".
    assert "http" not in result.missing and "https" not in result.missing
    assert not any("http" in p.types for p in result.programs)
    assert result.already == 2


def test_a_program_found_by_its_old_name_when_the_progid_changed(tmp_path: Path):
    record = old_record(tmp_path)
    renamed = registered(
        "HKLM", "Brave", r"Software\Clients\StartMenuInternet\Brave\Capabilities",
        urls={"http": "BraveHTML.NEW", "https": "BraveHTML.NEW"},
    )
    new = Environment.fixture(tmp_path / "new", renamed)

    result = defaults.plan(record, new)

    brave = next(p for p in result.programs if p.name == "Brave")
    assert "http" in brave.types


def test_programs_not_installed_here_are_named_not_linked(tmp_path: Path):
    record = old_record(tmp_path)
    new = Environment.fixture(tmp_path / "new", merge(BRAVE))

    result = defaults.plan(record, new)

    assert result.missing == {".png": "IrfanView", ".webp": "IrfanView"}
    assert [p.name for p in result.programs] == ["Brave"]
    assert any("Not installed here (yet): IrfanView" in line for line in defaults.describe(result))


def test_nothing_recorded_means_nothing_to_do(tmp_path: Path):
    env = Environment.fixture(tmp_path, {})
    assert defaults.plan(None, env).pending == 0
    assert defaults.plan({"associations": {}}, env).pending == 0


def test_a_practice_run_compares_nothing(tmp_path: Path):
    report = SimpleNamespace(dry_run=True, settings_env=None, manifest={})
    assert defaults.plan_for_report(report) is None


def test_only_default_apps_pages_are_ever_opened(tmp_path: Path, monkeypatch):
    from winmigrate import winlaunch

    launched = []
    monkeypatch.setattr(winlaunch, "is_windows", lambda: True)
    monkeypatch.setattr(winlaunch, "launch", lambda exe, args: launched.append(args) or True)
    env = Environment.fixture(tmp_path, {})
    env.is_windows = True

    assert defaults.open_settings("ms-settings:defaultapps?registeredAppUser=X", env)
    assert not defaults.open_settings("https://example.com", env)
    assert launched == [["ms-settings:defaultapps?registeredAppUser=X"]]


def test_a_fixture_never_opens_settings_on_the_test_machine(tmp_path: Path):
    env = Environment.fixture(tmp_path, {})
    assert not defaults.open_settings(defaults.SETTINGS_PAGE, env)


def test_nothing_writes_a_user_choice():
    """The hash is the protection. Writing UserChoice -- with or without a forged
    hash -- is what unwanted software does to become your default browser."""
    source = Path("winmigrate/defaults.py").read_text(encoding="utf-8")
    assert "write_registry" not in source and "SetValue" not in source


def test_a_choice_already_made_counts_even_when_its_program_is_not_registered(tmp_path: Path):
    """Plenty of programs never register with Default apps. Same ProgId, same choice."""
    record = {"associations": {".pdf": "AcroExch.Document.DC"}}
    new = Environment.fixture(tmp_path, file_choice(".pdf", "AcroExch.Document.DC"))

    result = defaults.plan(record, new)

    assert result.already == 1 and result.pending == 0 and not result.missing


def test_the_browser_comes_first_even_when_another_program_fixes_more(tmp_path: Path):
    """The default browser is the one people notice; it heads the list."""
    viewer = registered(
        "HKLM", "AViewer", r"Software\AViewer\Capabilities",
        files={".png": "AV.png", ".jpg": "AV.jpg", ".gif": "AV.gif"},
    )
    record = {
        "protocols": {"http": "BraveHTML"},
        "associations": {".png": "AV.png", ".jpg": "AV.jpg", ".gif": "AV.gif"},
    }
    new = Environment.fixture(tmp_path, merge(BRAVE, viewer))

    assert [p.name for p in defaults.plan(record, new).programs] == ["Brave", "AViewer"]


def test_the_command_line_names_each_page_to_open(tmp_path: Path):
    from rich.console import Console

    from winmigrate import cli

    record = old_record(tmp_path)
    report = SimpleNamespace(
        dry_run=False,
        settings_env=Environment.fixture(tmp_path / "new", merge(BRAVE, IRFAN)),
        manifest={"items": [{"id": "settings:file_associations", "record": record}]},
    )
    console = Console(record=True, width=200)

    cli._say_default_apps(report, console)

    text = console.export_text()
    assert "Default apps" in text
    assert "start ms-settings:defaultapps?registeredAppMachine=Brave" in text
    assert "registeredAppUser=IrfanView" in text


# --- all at once, when asked: Windows' own default-apps policy ---------------
from winmigrate.util.process import CommandResult  # noqa: E402


class Commands:
    def __init__(self, fail: str | None = None):
        self.ran: list[list[str]] = []
        self.fail = fail

    def __call__(self, command, timeout=None):
        self.ran.append(command)
        failing = (
            (self.fail == "schtasks" and command[:2] == ["schtasks", "/create"])
            or (self.fail == "reg" and command[:2] == ["reg", "add"])
        )
        code = 1 if failing else 0
        return CommandResult(command, code, stderr="Access is denied." if code else "")


def edge_machine(tmp_path: Path, extra: dict | None = None) -> Environment:
    return Environment.fixture(tmp_path / "new", merge(
        BRAVE, IRFAN, EDGE,
        url_choice("http", "MSEdgeHTM"), url_choice("https", "MSEdgeHTM"),
        file_choice(".pdf", "MSEdgePDF"), extra or {},
    ))


def test_the_policy_list_names_each_programs_own_progid_on_this_machine(tmp_path: Path):
    result = defaults.plan(old_record(tmp_path), edge_machine(tmp_path))

    xml = defaults.policy_xml(result)

    assert '<Association Identifier="http" ProgId="BraveHTML" ApplicationName="Brave" />' in xml
    assert '<Association Identifier=".pdf" ProgId="BraveFile" ApplicationName="Brave" />' in xml
    assert '<Association Identifier=".webp" ProgId="IrfanView.webp" ApplicationName="IrfanView" />' in xml
    assert defaults.settable(result) == 5
    import xml.etree.ElementTree as ET
    assert len(ET.fromstring(xml)) == 5


def test_a_type_the_program_never_registered_is_left_to_its_settings_page(tmp_path: Path):
    """Found by the old program's name, but this install claims no .png: Windows
    would ignore a list entry it cannot honour, so there is none."""
    record = {"associations": {".png": "Old.png"}, "programs": {"Old.png": "IrfanView"}}
    new = Environment.fixture(tmp_path, registered(
        "HKCU", "IrfanView", r"Software\IrfanView\Capabilities", files={".jpg": "IrfanView.jpg"},
    ))

    result = defaults.plan(record, new)

    assert [p.name for p in result.programs] == ["IrfanView"]
    assert defaults.settable(result) == 0
    outcome = defaults.take_over(result, new, runner=Commands())
    assert not outcome.ok


def test_taking_over_writes_the_list_arranges_the_cleanup_then_sets_the_policy(tmp_path: Path):
    result = defaults.plan(old_record(tmp_path), edge_machine(tmp_path))
    commands = Commands()
    environ = {"ProgramData": str(tmp_path / "ProgramData")}

    outcome = defaults.take_over(result, edge_machine(tmp_path), runner=commands, environ=environ)

    assert outcome.ok and outcome.count == 5
    target = tmp_path / "ProgramData" / "WinMigrate" / "default-apps.xml"
    assert "BraveHTML" in target.read_text(encoding="utf-8")
    task, policy = commands.ran
    # The clean-up first: without it the policy would stay and undo every later change.
    assert task[:2] == ["schtasks", "/create"] and "onlogon" in task and "SYSTEM" in task
    cleanup = task[task.index("/tr") + 1]
    assert f"reg delete HKLM\\{defaults.POLICY_KEY} /v {defaults.POLICY_VALUE} /f" in cleanup
    assert f"schtasks /delete /tn {defaults.CLEANUP_TASK} /f" in cleanup
    assert task[task.index("/delay") + 1] == defaults.CLEANUP_DELAY
    assert policy == [
        "reg", "add", f"HKLM\\{defaults.POLICY_KEY}", "/v", defaults.POLICY_VALUE,
        "/t", "REG_SZ", "/d", str(target), "/f",
    ]
    assert "sign out" in outcome.message.lower()


def test_no_cleanup_means_no_policy(tmp_path: Path):
    result = defaults.plan(old_record(tmp_path), edge_machine(tmp_path))
    commands = Commands(fail="schtasks")

    outcome = defaults.take_over(
        result, edge_machine(tmp_path), runner=commands,
        environ={"ProgramData": str(tmp_path / "pd")},
    )

    assert not outcome.ok and "nothing was changed" in outcome.message
    assert all(command[0] != "reg" for command in commands.ran)


def test_a_failed_policy_takes_the_cleanup_task_away_again(tmp_path: Path):
    result = defaults.plan(old_record(tmp_path), edge_machine(tmp_path))
    commands = Commands(fail="reg")

    outcome = defaults.take_over(
        result, edge_machine(tmp_path), runner=commands,
        environ={"ProgramData": str(tmp_path / "pd")},
    )

    assert not outcome.ok
    assert commands.ran[-1] == ["schtasks", "/delete", "/tn", defaults.CLEANUP_TASK, "/f"]


def test_an_organisations_own_list_is_left_alone(tmp_path: Path):
    """On a managed PC the policy is the organisation's; replacing it is not ours."""
    theirs = {f"HKLM\\{defaults.POLICY_KEY}": {defaults.POLICY_VALUE: r"\\corp\gpo\apps.xml"}}
    env = edge_machine(tmp_path, theirs)
    result = defaults.plan(old_record(tmp_path), env)
    commands = Commands()

    outcome = defaults.take_over(result, env, runner=commands, environ={"ProgramData": str(tmp_path / "pd")})

    assert not outcome.ok and "organisation" in outcome.message
    assert commands.ran == []
    assert not (tmp_path / "pd").exists()


def test_a_list_this_tool_set_before_may_be_replaced(tmp_path: Path):
    target = tmp_path / "pd" / "WinMigrate" / "default-apps.xml"
    ours = {f"HKLM\\{defaults.POLICY_KEY}": {defaults.POLICY_VALUE: str(target)}}
    env = edge_machine(tmp_path, ours)
    result = defaults.plan(old_record(tmp_path), env)

    outcome = defaults.take_over(result, env, runner=Commands(), environ={"ProgramData": str(tmp_path / "pd")})

    assert outcome.ok
