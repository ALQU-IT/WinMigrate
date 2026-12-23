"""Reinstalling software on the target machine, with the user in the loop.

Restore writes everything needed to reinstall -- winget's own export, an ODT
configuration, and a list of what neither can handle -- into one directory. It
does not install anything by itself.

That split is deliberate. Putting files back where they were is what the user
asked for; installing software changes the machine in ways that are slow to
undo, can require elevation, and may pull different versions than were on the
source. So it is a separate, explicit step (``winmigrate reinstall``), which
still shows what it will do and asks first.
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .odt import generate_configuration, run_setup
from .scan.office import (
    CLICK_TO_RUN_CONFIG,
    REACTIVATION_STEPS,
    OfficeInstallation,
    read_configuration,
)
from .util import process

log = logging.getLogger(__name__)

ARTIFACTS_DIRECTORY = "WinMigrate-Reinstall"
WINGET_IMPORT_FILE = "winget-import.json"
OFFICE_CONFIG_FILE = "office-configuration.xml"
MANUAL_LIST_FILE = "reinstall-by-hand.md"
#: The programs the organisation installed, each with a link to its page in
#: Company Portal. A web page rather than a text file because the links are
#: the point of it: one click each, in whatever browser opens.
COMPANY_APPS_FILE = "company-portal-apps.html"
#: The login programs, kept beside the install files so the command-line
#: install can put them back once there are programs for them to start. Not a
#: secret: the same record is in the plaintext listing beside every bundle.
STARTUP_FILE = "startup-entries.json"
#: Which startup programs are on or off, for the same second look.
STARTUP_CHOICES_FILE = "startup-switches.json"

#: Present when Office is to be offered with the other programs. A file of its
#: own because the configuration is written either way, for doing it by hand.
OFFICE_OFFER_FILE = "office-offered"
#: What the look again after an install needs when there is no backup open: the
#: old PATH, the old profile's folder, and which files hold program settings.
AFTER_INSTALL_FILE = "after-install.json"


@dataclass(slots=True)
class Artifacts:
    """The files restore wrote for the reinstall step."""

    directory: Path
    winget_import: Path | None = None
    office_configuration: Path | None = None
    manual_list: Path | None = None
    reinstallable_count: int = 0
    manual_count: int = 0
    component_count: int = 0
    launcher_count: int = 0
    office: OfficeInstallation | None = None
    notes: list[str] = field(default_factory=list)
    #: The list of programs the organisation installed, and how many.
    company_apps: Path | None = None
    company_count: int = 0
    #: Is the machine being restored onto managed by an organisation? When it
    #: is, those programs are left to Company Portal; when it is not, they are
    #: reinstalled like any other, because Company Portal will not have them.
    company_managed: bool = False

    @property
    def anything_to_do(self) -> bool:
        return bool(
            self.winget_import or self.office_configuration or self.manual_count
            or self.company_count
        )


def write_artifacts(
    manifest: dict[str, Any], destination: Path, company_managed: bool = False
) -> Artifacts:
    """Write the reinstall inputs from a restored manifest. Installs nothing.

    ``company_managed`` says whether *this* machine is managed by an
    organisation (see :func:`winmigrate.scan.intune.is_enrolled`). It decides
    what happens to the programs the old machine got from Company Portal.
    """
    directory = destination / ARTIFACTS_DIRECTORY
    artifacts = Artifacts(directory=directory, company_managed=company_managed)

    software = _record_for(manifest, "software")
    office_record = _record_for(manifest, "office")
    if software is None and office_record is None:
        return artifacts

    directory.mkdir(parents=True, exist_ok=True)

    # A restore writes the login programs before any of them are installed, so
    # every one is skipped then. The window asks again after its own install;
    # the command-line install runs in another process, later, with no manifest
    # to ask from -- so the entries wait here for it.
    startup = _startup_record(manifest)
    if startup:
        (directory / STARTUP_FILE).write_text(json.dumps(startup, indent=2), encoding="utf-8")
    choices = _record_by_id(manifest, "settings:startup_choices")
    if choices:
        (directory / STARTUP_CHOICES_FILE).write_text(
            json.dumps(choices, indent=2), encoding="utf-8"
        )

    if software:
        export = software.get("winget_export")
        # A manifest is data. It has been authenticated, so it is not arbitrary,
        # but it may come from a different version of this tool -- or from
        # someone who wrote their own -- and one odd field here must not cost
        # the user the restore report, which is where the follow-up list lives.
        applications = [
            app
            for app in _as_list(software.get("applications"))
            if isinstance(app, dict) and not app.get("shipped_with_windows")
        ]
        company = company_apps(software)
        artifacts.company_count = len(company)
        left_to_portal: set[str] = set()
        if company:
            path = directory / COMPANY_APPS_FILE
            path.write_text(company_apps_page(company, company_managed), encoding="utf-8")
            artifacts.company_apps = path
        if company and company_managed:
            # Company Portal has them here, in the organisation's own build.
            # Fetching the public one as well leaves Intune looking at a
            # program it did not install. So they come off both other lists.
            left_to_portal = {
                str(app.get("winget_id")).lower()
                for app in applications
                if app.get("company_portal") and app.get("winget_id")
            }
            applications = [app for app in applications if not app.get("company_portal")]
            export = _without_packages(export, left_to_portal)
            if isinstance(export, dict) and not any(
                _as_list(source.get("Packages"))
                for source in _as_list(export.get("Sources")) if isinstance(source, dict)
            ):
                # Everything winget could have installed is the organisation's.
                # A file listing nothing would still offer an Install button.
                export = None
        # Dropped here, once, rather than filtered out of each list below:
        # what came with Windows is on the new machine already, so it is
        # neither something to reinstall nor a chore to write down. The scan
        # has already taken these out of the winget import.
        artifacts.reinstallable_count = sum(1 for app in applications if app.get("winget_id"))
        # Runtimes and drivers arrive with whatever needs them; listing them as
        # chores would bury the handful that genuinely need a person.
        manual = [
            app
            for app in applications
            if not app.get("winget_id")
            and not app.get("component")
            and not app.get("covered_by_office")
            and not app.get("managed_by")
        ]
        components = [
            app
            for app in applications
            if not app.get("winget_id") and app.get("component") and not app.get("managed_by")
        ]
        # Exclude anything winget can reinstall: a launcher app carries its own
        # package and belongs in the import, not the "returns with the launcher"
        # list, even if a heuristic also tagged it managed_by.
        launcher_games = [
            app for app in applications if app.get("managed_by") and not app.get("winget_id")
        ]
        artifacts.manual_count = len(manual)
        artifacts.component_count = len(components)
        artifacts.launcher_count = len(launcher_games)
        if export:
            path = directory / WINGET_IMPORT_FILE
            path.write_text(
                json.dumps(without_versions(export), indent=2), encoding="utf-8"
            )
            artifacts.winget_import = path
            _write_vsconfigs(directory, software.get("visual_studio"))
        if manual or launcher_games:
            path = directory / MANUAL_LIST_FILE
            path.write_text(
                _manual_markdown(
                    manual, artifacts.reinstallable_count, components, launcher_games
                ),
                encoding="utf-8",
            )
            artifacts.manual_list = path

    if office_record and office_record.get("product_ids"):
        installation = _installation_from_record(office_record)
        artifacts.office = installation
        try:
            path = directory / OFFICE_CONFIG_FILE
            path.write_text(generate_configuration(installation), encoding="utf-8")
            artifacts.office_configuration = path
            _offer_office(artifacts)
        except ValueError as exc:  # pragma: no cover -- guarded by product_ids above
            artifacts.notes.append(f"could not generate an Office configuration: {exc}")

    return artifacts


def _offer_office(artifacts: Artifacts) -> None:
    """Put Office on the list of programs to install, unless the company brings it.

    On its own list it needed a download, a file dragged beside another and a
    command; most people's old machine had Office and most people's new one did
    not get it back.
    """
    offer = artifacts.directory / OFFICE_OFFER_FILE
    if artifacts.company_managed:
        offer.unlink(missing_ok=True)
        return
    offer.write_text("Office is installed with the other programs.\n", encoding="utf-8")
    if artifacts.winget_import is None:
        # Office alone. The list of programs is read from this file.
        path = artifacts.directory / WINGET_IMPORT_FILE
        path.write_text(json.dumps({"Sources": []}, indent=2), encoding="utf-8")
        artifacts.winget_import = path


#: The console build's name in the shipped package. The window is
#: WinMigrate.exe and cannot run commands: it is a windowed binary with no
#: console, so anything it printed would go nowhere.
CONSOLE_BUILD = "winmigrate-cli.exe"


def console_command() -> str:
    """How to name this program in an instruction somebody has to type.

    Getting this wrong is not a cosmetic matter. The restore report prints a
    command for reinstalling the software, and it printed the name of the
    running executable -- which, in the window, is WinMigrate.exe. Typing that
    with "reinstall" after it opened the wizard on its first page, offering to
    back the machine up. Somebody who came to install their programs was handed
    a backup wizard, and it looked like a working program the whole time.

    The package ships two binaries: the window, and the console build beside
    it. Only the second can run a command, so that is the one to name -- by
    full path, because the person reading this is not necessarily sitting in
    that folder.
    """
    import sys  # noqa: PLC0415

    if not getattr(sys, "frozen", False):
        return "winmigrate"
    beside = Path(sys.executable).with_name(CONSOLE_BUILD)
    if beside.is_file():
        if " " not in str(beside):
            return str(beside)
        # A path with a space has to be quoted, and a quoted path is not a
        # command in PowerShell -- "C:\Users\Bob Smith\...exe" reinstall is a
        # string followed by a syntax error. The call operator makes it one.
        # PowerShell is what Windows 11 opens by default and what a right-click
        # in a folder offers; cmd.exe, which would reject the "&", is the one
        # that has to be gone looking for.
        return f'& "{beside}"'

    # No console build next to us. Naming a file that is not there is worse
    # than naming the window, which now explains itself when asked to run a
    # command it cannot.
    return Path(sys.executable).name


def helper_command(
    import_file: Path, results_file: Path, log_file: Path | None = None,
    only: Path | None = None,
) -> tuple[str, list[str]]:
    """What the window elevates to install the programs: this tool, not winget.

    Elevating winget itself means one Windows prompt per package, or one
    ``winget import`` that a single awkward package stops dead. Elevating the
    console build once, and letting it run :func:`install_packages`, costs one
    prompt and keeps every package's answer separate. It writes them to
    ``results_file`` as it goes, and the window reads them from there.

    The console build when it is there, because it has a console: the elevated
    helper shows, in its own window, which program it is installing -- nothing
    this tool does happens out of sight. When only WinMigrate.exe was
    downloaded, WinMigrate.exe is the helper: started with these arguments it
    opens a console of its own (see ``gui_entry.run_as_helper``).

    A copy on a network share is copied next to the install files first. The
    elevated session is a different logon -- often a different account, the
    one whose password was just typed -- and a share that needed this user's
    credentials is not open to it. The install files are on a local disk, in
    this user's profile, which an administrator can always read.
    """
    import shutil  # noqa: PLC0415
    import sys  # noqa: PLC0415

    arguments = [
        "reinstall", str(import_file.parent), "--apps", "--yes",
        "--results", str(results_file),
    ]
    if log_file is not None:
        arguments += ["--log-file", str(log_file)]
    if only is not None:
        # The programs that were ticked, when that is not all of them.
        arguments += ["--only", str(only)]
    if not getattr(sys, "frozen", False):
        return sys.executable, ["-m", "winmigrate", *arguments]
    console_build = Path(sys.executable).with_name(CONSOLE_BUILD)
    if not console_build.is_file():
        console_build = Path(sys.executable)
    try:
        resolved = str(console_build.resolve())
    except (OSError, RuntimeError):
        resolved = str(console_build)
    if resolved.startswith("\\\\"):
        local = import_file.parent / console_build.name
        try:
            shutil.copy2(console_build, local)
            log.info("copied %s to %s so the elevated helper can reach it",
                     console_build, local)
            return str(local), arguments
        except OSError:
            log.warning("could not copy %s next to the install files", console_build,
                        exc_info=True)
    return resolved, arguments


def without_versions(export: Any) -> Any:
    """The export with each package's pinned version taken out.

    ``winget import`` is also given ``--ignore-versions``, and this is the same
    fix said twice on purpose, because the failure it prevents is total:
    nothing installs, and the reason is reported per package in a way that
    reads as the packages being gone rather than as a version being stale.

    A version is only worth keeping in this file if the point is to reproduce a
    machine exactly, and it is not -- somebody moving house wants Notepad++
    back, not last year's build of it. Which version they had is still recorded
    beside every application in the manifest; it is simply no longer an
    instruction.

    Two reasons for doing it here rather than trusting the flag alone. An older
    winget may not take the flag, and would then be handed a file it cannot
    satisfy. And this file is something the user can run themselves -- the
    restore report prints the command next to it -- so it has to work on its
    own, not only when this program builds the command line around it.

    Copied, never edited in place: the manifest this came from is read again
    for the report, and quietly emptying its fields is the sort of thing that
    surfaces three screens later as an unrelated blank.
    """
    if not isinstance(export, dict):
        return export
    copy = dict(export)
    if not isinstance(copy.get("Sources"), list):
        return copy
    sources = []
    for source in copy["Sources"]:
        if not isinstance(source, dict):
            sources.append(source)
            continue
        entry = dict(source)
        packages = entry.get("Packages")
        if isinstance(packages, list):
            entry["Packages"] = [
                {key: value for key, value in package.items() if key != "Version"}
                if isinstance(package, dict)
                else package
                for package in packages
            ]
        sources.append(entry)
    copy["Sources"] = sources
    return copy


def company_apps(software: dict[str, Any]) -> list[dict[str, Any]]:
    """The programs the organisation installed, as the backup recorded them.

    Checked field by field: this comes out of a bundle, and ends up in a web
    page. An id that is not an id is dropped, so nothing from a bundle can
    become part of a link.
    """
    import re  # noqa: PLC0415

    record = software.get("company_portal")
    if not isinstance(record, dict):
        return []
    guid = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
    found: list[dict[str, Any]] = []
    for app in _as_list(record.get("apps")):
        if not isinstance(app, dict):
            continue
        name = " ".join(str(app.get("name") or "").split())[:200]
        identifier = str(app.get("id") or "").lower()
        if not guid.match(identifier):
            identifier = ""
        if not name and not identifier:
            continue
        found.append({"name": name, "id": identifier})
    return sorted(found, key=lambda app: (not app["name"], app["name"].lower(), app["id"]))


#: The web Company Portal. Microsoft documents "/apps/[appID]" as opening the
#: page of that app.
PORTAL_URL = "https://portal.manage.microsoft.com/apps"


def company_apps_page(apps: list[dict[str, Any]], company_managed: bool) -> str:
    """The list of the organisation's programs, as a page of links."""
    from html import escape  # noqa: PLC0415

    if company_managed:
        advice = (
            "This PC is managed by your organisation, so these were <b>not</b> "
            "reinstalled from anywhere else. Programs your organisation requires "
            "install by themselves, usually within a few hours of signing in. "
            "For the rest, click the name, sign in with your work account, and "
            "press <b>Install</b>."
        )
    else:
        advice = (
            "This PC is <b>not</b> managed by your organisation, so Company Portal "
            "cannot install these here. The ones with a public version were "
            "reinstalled with your other programs; any that are still missing are "
            "your organisation's own, and your IT department is the place to ask."
        )
    rows = []
    for app in apps:
        name = escape(app["name"] or "A program without a name in the old PC's records")
        if app["id"]:
            link = f"{PORTAL_URL}/{app['id']}"
            rows.append(f'<li><a href="{escape(link, quote=True)}">{name}</a></li>')
        else:
            rows.append(f"<li>{name} <small>(find it in Company Portal by name)</small></li>")
    return (
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n"
        "<title>Programs from your organisation</title>\n"
        "<style>body{font:16px/1.5 'Segoe UI',sans-serif;max-width:44em;margin:2em auto;"
        "padding:0 1em}li{margin:.35em 0}small{color:#666}</style></head><body>\n"
        "<h1>Programs from your organisation</h1>\n"
        f"<p>Your old PC had {len(apps)} program(s) installed by your organisation "
        "through Company Portal.</p>\n"
        f"<p>{advice}</p>\n"
        f"<ul>\n{chr(10).join(rows)}\n</ul>\n"
        f'<p>You can also open <a href="{PORTAL_URL}">Company Portal</a> itself, or the '
        "Company Portal app from the Start menu, and install from there.</p>\n"
        "<p><small>Written by WinMigrate from the old PC's own records. If Company "
        "Portal says a program is not available, it is no longer offered to you: ask "
        "your IT department.</small></p>\n</body></html>\n"
    )


def _without_packages(export: Any, identifiers: set[str]) -> Any:
    """A copy of a winget export without the named packages."""
    if not identifiers or not isinstance(export, dict):
        return export
    copy = dict(export)
    sources = []
    for source in _as_list(copy.get("Sources")):
        if not isinstance(source, dict):
            sources.append(source)
            continue
        entry = dict(source)
        entry["Packages"] = [
            package for package in _as_list(entry.get("Packages"))
            if not (isinstance(package, dict)
                    and str(package.get("PackageIdentifier", "")).lower() in identifiers)
        ]
        sources.append(entry)
    copy["Sources"] = sources
    return copy


def _as_list(value: Any) -> list[Any]:
    """``value`` if it is a list, else nothing. A string is not a list of apps."""
    return value if isinstance(value, list) else []


def _startup_record(manifest: dict[str, Any]) -> dict[str, Any] | None:
    """The Run entries record, if the bundle has one with anything in it."""
    for item in _as_list(manifest.get("items")):
        if isinstance(item, dict) and item.get("id") == "settings:startup_run":
            record = item.get("record")
            if isinstance(record, dict) and isinstance(record.get("entries"), dict) \
                    and record["entries"]:
                return record
    return None


def _record_by_id(manifest: dict[str, Any], item_id: str) -> dict[str, Any] | None:
    """One item's record, if the bundle has that item with a record."""
    for item in _as_list(manifest.get("items")):
        if isinstance(item, dict) and item.get("id") == item_id:
            record = item.get("record")
            return record if isinstance(record, dict) and record else None
    return None


def _record_for(manifest: dict[str, Any], category: str) -> dict[str, Any] | None:
    for item in _as_list(manifest.get("items")):
        if not isinstance(item, dict):
            continue
        if item.get("category") == category and isinstance(item.get("record"), dict):
            return item["record"]
    return None


def _installation_from_record(record: dict[str, Any]) -> OfficeInstallation:
    installation = read_configuration(
        {
            "ProductReleaseIds": ",".join(
                str(pid) for pid in _as_list(record.get("product_ids"))
            ),
            "Platform": record.get("platform", ""),
            "ClientCulture": record.get("client_culture", ""),
        }
    )
    installation.channel = record.get("channel", "")
    installation.version = record.get("version", "")
    return installation


def _manual_markdown(
    applications: list[dict[str, Any]],
    reinstallable: int,
    components: list[dict[str, Any]] | None = None,
    launcher_games: list[dict[str, Any]] | None = None,
) -> str:
    components = components or []
    launcher_games = launcher_games or []
    lines = [
        "# Reinstall by hand",
        "",
        f"winget can reinstall {reinstallable} application(s) on its own "
        "(`winmigrate reinstall --apps`).",
        f"These {len(applications)} it has no package for.",
        "",
        "Their presence here means they were found on the old machine -- not that",
        "you still need them. This is a good moment to decide.",
        "",
        "| Application | Version | Publisher |",
        "| --- | --- | --- |",
    ]
    lines.extend(_table_rows(applications))
    if components:
        lines += [
            "",
            "## Runtimes and drivers",
            "",
            f"{len(components)} further entries are redistributables, runtimes or driver",
            "packages. They are listed for completeness only: whatever needs them",
            "installs them, so there is normally nothing to do here.",
            "",
            "| Component | Version | Publisher |",
            "| --- | --- | --- |",
        ]
        lines.extend(_table_rows(components))
    if launcher_games:
        by_launcher: dict[str, list[dict[str, Any]]] = {}
        for app in launcher_games:
            by_launcher.setdefault(str(app.get("managed_by")), []).append(app)
        lines += [
            "",
            "## Games (return through their launcher)",
            "",
            "These re-download once you sign in to the launcher -- there is nothing",
            "to install by hand. Listed so you know where they went.",
        ]
        for launcher in sorted(by_launcher):
            games = by_launcher[launcher]
            lines += ["", f"### {launcher} ({len(games)})", ""]
            for app in sorted(games, key=lambda item: str(item.get("name", "")).lower()):
                lines.append(f"- {str(app.get('name', '')).strip()}")
    return "\n".join(lines) + "\n"


def _cell(value: Any) -> str:
    r"""One table cell: ``|`` escaped, and no newline left to break the row.

    A registry DisplayName is whatever the installer wrote there, newlines
    included, and one of those turns the rest of the table into loose text.
    """
    text = str(value if value is not None else "")
    return " ".join(text.split()).replace("|", r"\|")


def _table_rows(applications: list[dict[str, Any]]) -> list[str]:
    rows = []
    for app in sorted(applications, key=lambda item: str(item.get("name", "")).lower()):
        rows.append(
            f"| {_cell(app.get('name'))} | {_cell(app.get('version'))} "
            f"| {_cell(app.get('publisher'))} |"
        )
    return rows


def office_reactivation_steps(installation: OfficeInstallation | None) -> list[str]:
    if installation is None:
        return []
    return list(REACTIVATION_STEPS.get(installation.activation_type, REACTIVATION_STEPS["unknown"]))


#: Removes the installers' own progress windows. Worth having and not worth
#: worrying about: what keeps an install unattended is
#: ``--disable-interactivity``, which is passed unconditionally. A winget
#: without this flag installs the same packages without asking the same
#: questions; the difference is whether progress windows appear meanwhile.
SILENT_FLAG = "--silent"

#: What to say about a package once it is installed, when installing it has a
#: side effect somebody would otherwise take for a fault.
AFTER_INSTALL_NOTES: dict[str, str] = {
    # Current Windows 11 protects its sign-in service (LSA protection) and will
    # not load Bonjour's name-lookup add-on, mdnsNSP.dll, into it. It says so
    # in a dialog -- "Das Laden dieses Moduls in die lokale
    # Sicherheitsautoritaet ist blockiert" -- which reads like a broken install.
    # It is not: the Bonjour service and everything using it carry on. What the
    # dialog asks for is dismissing, not turning the protection off.
    "apple.bonjour": "Windows may warn that mdnsNSP.dll was blocked from the "
    "Local Security Authority. Bonjour still works; tick 'Don't show this "
    "message again' and close it. Leave LSA protection on",
}


#: Visual Studio installs as a bare editor unless it is told which parts to
#: bring. The restore writes the old machine's list under the package's name.
VSCONFIG_SUFFIX = ".vsconfig"
#: Since the 2026 edition the package's name no longer has the year in it.
VISUAL_STUDIO = re.compile(
    r"Microsoft\.VisualStudio\.(\d{4}\.\w+|(Community|Professional|Enterprise|BuildTools)(\.\w+)?)",
    re.IGNORECASE,
)
VISUAL_STUDIO_TIMEOUT = 3 * 60 * 60
VISUAL_STUDIO_BARE = (
    "with its basic editor only; open Visual Studio Installer and pick the workloads you use"
)


def _write_vsconfigs(directory: Path, found: Any) -> None:
    """The parts of each Visual Studio, in the form its own installer reads.

    The names come out of a backup and end up in a file name and an installer,
    so anything that is not shaped like one is left out.
    """
    for entry in _as_list(found):
        if not isinstance(entry, dict):
            continue
        package = entry.get("winget_id")
        components = [
            name for name in _as_list(entry.get("components"))
            if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][\w.-]*", name, re.ASCII)
        ]
        if components and isinstance(package, str) and VISUAL_STUDIO.fullmatch(package):
            (directory / f"{package}{VSCONFIG_SUFFIX}").write_text(
                json.dumps({"version": "1.0", "components": components}, indent=2),
                encoding="utf-8",
            )


def _install_visual_studio(package: "Package", folder: Path | None, runner, flags,
                           cancelled, pause) -> "PackageResult":
    """Visual Studio, with the parts the old machine had when they are known."""
    configuration = folder / f"{package.identifier}{VSCONFIG_SUFFIX}" if folder else None
    if configuration is not None and configuration.is_file():
        # Replaces the arguments winget would have used, the quiet ones too.
        override = f'--quiet --wait --norestart --config "{configuration}"'
        answer = _install_one(
            package, lambda command, timeout: runner(command, timeout=VISUAL_STUDIO_TIMEOUT),
            (*flags, "--override", override), cancelled, pause,
        )
        if answer.outcome != "failed":
            return answer
        # A part this version no longer has must not cost the whole program.
        log.warning("Visual Studio did not install with its workloads (%s); trying without",
                    answer.detail)
    answer = _install_one(package, runner, flags, cancelled, pause)
    if answer.outcome == "installed":
        answer.detail = f"{answer.detail}. {VISUAL_STUDIO_BARE}" if answer.detail else (
            VISUAL_STUDIO_BARE)
    return answer


#: Office, among the packages. Not a winget id: it is installed from the
#: configuration the restore wrote, with Microsoft's own deployment tool.
OFFICE_ID = "Microsoft Office"
OFFICE_SOURCE = "office"
OFFICE_TOOL = "Microsoft.OfficeDeploymentTool"
OFFICE_TIMEOUT = 2 * 60 * 60


@dataclass(slots=True, frozen=True)
class Package:
    """One entry of a winget export: what it is, and which catalogue it is in."""

    identifier: str
    source: str = "winget"


def packages(import_file: Path) -> list[Package]:
    """The packages a winget export asks for, each with the source it came from.

    The export is a file this tool wrote, but it is read back off a disk that
    a restore has just written to; a malformed one means an empty list and a
    page that says so, never an exception on the way to the finish line.
    """
    try:
        export = json.loads(import_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        log.warning("could not read %s", import_file, exc_info=True)
        return []
    if not isinstance(export, dict):
        return []
    found: list[Package] = []
    seen: set[str] = set()
    for source in _as_list(export.get("Sources")):
        if not isinstance(source, dict):
            continue
        details = source.get("SourceDetails")
        name = details.get("Name") if isinstance(details, dict) else None
        name = name if isinstance(name, str) and name else "winget"
        for package in _as_list(source.get("Packages")):
            identifier = package.get("PackageIdentifier") if isinstance(package, dict) else None
            if isinstance(identifier, str) and identifier and identifier not in seen:
                seen.add(identifier)
                found.append(Package(identifier, name))
    folder = import_file.parent
    if (folder / OFFICE_OFFER_FILE).is_file() and (folder / OFFICE_CONFIG_FILE).is_file():
        # winget's own Office package is whatever edition Microsoft offers
        # today; the configuration is the one that was on the old machine.
        found = [entry for entry in found if entry.identifier.lower() != "microsoft.office"]
        found.append(Package(OFFICE_ID, OFFICE_SOURCE))
    return found


#: The programs somebody ticked, for the window's elevated helper: a JSON list
#: of package ids beside the install files. Only written when the choice is
#: not "all of them".
SELECTION_FILE = "install-selection.json"


def display_names(manifest: dict[str, Any] | None) -> dict[str, str]:
    """Package id (lower-cased) -> the name Windows showed for that program.

    "Mozilla.Firefox" is winget's name for it. The person choosing what to
    install knows it as "Mozilla Firefox", which is what the old machine's
    list of installed programs called it and what the backup recorded.
    """
    software = _record_for(manifest or {}, "software") or {}
    names: dict[str, str] = {}
    for app in _as_list(software.get("applications")):
        if not isinstance(app, dict):
            continue
        identifier, name = app.get("winget_id"), app.get("name")
        if isinstance(identifier, str) and isinstance(name, str) and name.strip():
            names.setdefault(identifier.lower(), " ".join(name.split()))
    return names


def chosen(wanted: list[Package], only: "set[str] | frozenset[str] | None") -> list[Package]:
    """``wanted`` narrowed to the ticked ones, in the order they were listed.

    ``only`` is None for "everything". Compared without regard to case, as
    winget does.
    """
    if only is None:
        return list(wanted)
    keep = {identifier.lower() for identifier in only}
    return [package for package in wanted if package.identifier.lower() in keep]


def write_selection(directory: Path, identifiers: list[str]) -> Path:
    path = directory / SELECTION_FILE
    path.write_text(json.dumps(sorted(identifiers), indent=2), encoding="utf-8")
    return path


def read_selection(path: Path) -> set[str]:
    """The ids in a selection file. Raises ValueError when it is not one.

    Not "everything" on a file that cannot be read: somebody who ticked three
    programs and got ninety-seven would have every reason to be angry.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"could not read {path.name}: {exc}") from exc
    if not isinstance(data, list) or not all(isinstance(entry, str) for entry in data):
        raise ValueError(f"{path.name} is not a list of programs")
    return set(data)


def package_identifiers(import_file: Path) -> list[str]:
    """The packages a winget export asks for, so a window can show the list."""
    return [package.identifier for package in packages(import_file)]


# --- installing one package at a time -------------------------------------
#
# ``winget import`` looked like the natural way to replay an export, and it
# fails as a unit. It resolves every package before installing any, and a
# single one it cannot install unattended stops the lot: on a real migration of
# ninety-odd applications, one package whose manifest insists on being told
# where to go (0x8A15005F) ended the import fourteen seconds in, with nothing
# installed and no window left open to say why. The same goes for a package
# the catalogue has since dropped, or one Windows already has.
#
# So each package is its own ``winget install``, and each answer is its own
# line in the report. One that fails costs that one program, which is the most
# any single package should be able to cost.

#: How long one package may take. Generous -- an IDE or a game launcher can
#: download gigabytes -- but finite, so one installer waiting on a dialog nobody
#: can see does not hold up the other ninety.
PACKAGE_TIMEOUT = 1800

#: Where the window's elevated helper writes its answers, one JSON line per
#: package, as it goes -- the window reads them while the helper runs.
RESULTS_FILE = "install-results.jsonl"

#: winget's documented return codes -- the ones this step answers differently.
INSTALL_LOCATION_REQUIRED = 0x8A15005F
NO_PACKAGE_FOUND = 0x8A150014
#: The package is per user and refuses to be installed as administrator.
PROHIBITS_ELEVATION = 0x8A150056
#: The same refusal from winget itself, for a portable program (FFmpeg, Roblox)
#: that goes into the user's own folders.
ADMIN_PROHIBITED = 0x8A15007D
NOT_AS_ADMINISTRATOR = frozenset({PROHIBITS_ELEVATION, ADMIN_PROHIBITED})
#: Windows installs one thing at a time, and something else is being installed
#: -- on a new machine, very often its own first round of updates.
INSTALLER_BUSY = 0x8A150102
BUSY_ATTEMPTS = 3
BUSY_WAIT_SECONDS = 60
#: "Already here" in its several spellings: the same package, a newer one, or
#: one winget found and had nothing to upgrade it with. Not a failure: the
#: program is on the machine, which is the whole of what was asked.
ALREADY_HERE = frozenset({0x8A150061, 0x8A15002B, 0x8A15010D, 0x8A15010E})
#: Installed, but Windows has to restart before it is finished.
RESTART_TO_FINISH = frozenset({0x8A150109, 0x8A15010B})

#: What the installer-level failures mean, in words somebody can act on.
REASONS = {
    NO_PACKAGE_FOUND: "winget no longer has this package -- it is on the by-hand list",
    INSTALL_LOCATION_REQUIRED: "this package has to be told where to install",
    **dict.fromkeys(
        NOT_AS_ADMINISTRATOR,
        "it does not install as administrator; install it yourself, from "
        "its website or with winget in an ordinary Terminal window",
    ),
    0x8A150008: "its download failed; try again later",
    0x8A150010: "it has no installer for this kind of PC",
    0x8A150011: "its download does not match what winget expects, usually because the "
    "publisher has just updated it; try again in a day or two",
    0x80190194: "its download link no longer works; get it from the publisher's website",
    0x8A150101: "the program is running; close it and try again",
    INSTALLER_BUSY: "Windows was busy with another installation; try again in a while",
    0x8A150103: "a file it needs was in use",
    0x8A150104: "it needs something this machine does not have",
    0x8A150105: "the disk is full",
    0x8A150106: "there was not enough memory",
    0x8A150107: "it needs an internet connection",
    0x8A150108: "its installer failed; the publisher's support is the next step",
    0x8A15010A: "Windows has to restart before it can install",
    0x8A15010C: "its installer was cancelled",
    0x8A15010F: "a policy on this machine blocks it",
    0x8A150110: "a program it depends on did not install",
    0x8A150111: "the program is in use",
    0x8A150113: "it does not support this version of Windows",
}

#: Asked about for ``winget install``, as for the import. Every winget that has
#: ``install`` has taken this for years, but asking costs one call and a wrong
#: guess costs every package.
INSTALL_OPTIONAL_FLAGS: tuple[str, ...] = (SILENT_FLAG,)


@dataclass(slots=True)
class PackageResult:
    """What happened to one package.

    ``outcome`` is one of ``installed``, ``already``, ``not_found``,
    ``failed``, ``stopped`` or ``no_winget``.
    """

    identifier: str
    outcome: str
    detail: str = ""
    code: int | None = None

    @property
    def present(self) -> bool:
        """Is the program on this machine now?"""
        return self.outcome in {"installed", "already"}

    def to_json(self) -> str:
        return json.dumps(
            {"id": self.identifier, "outcome": self.outcome, "detail": self.detail,
             "code": self.code},
            ensure_ascii=False,
        )

    @classmethod
    def from_json(cls, line: str) -> "PackageResult | None":
        try:
            data = json.loads(line)
        except ValueError:
            return None
        if not isinstance(data, dict) or not isinstance(data.get("id"), str):
            return None
        code = data.get("code")
        return cls(
            data["id"], str(data.get("outcome") or "failed"), str(data.get("detail") or ""),
            code if isinstance(code, int) else None,
        )


def install_flags(runner=process.run) -> tuple[str, ...]:
    """Which of :data:`INSTALL_OPTIONAL_FLAGS` this machine's ``winget install`` takes."""
    result = runner(["winget", "install", "-?"], timeout=60)
    help_text = result.stdout or ""
    return tuple(flag for flag in INSTALL_OPTIONAL_FLAGS if flag in help_text)


def install_command(
    package: Package, extra: "tuple[str, ...] | list[str]" = (), location: str | None = None
) -> list[str]:
    """The command that installs one package, unattended, at today's version.

    ``--exact`` so that "Git.Git" is Git and not the first thing whose name
    contains it; ``--source`` so that a Store app is fetched from the Store.
    No ``--version``: somebody moving to a new machine wants the program back,
    not last year's build of it.
    """
    command = [
        "winget", "install",
        "--id", package.identifier,
        "--exact",
        "--source", package.source,
        "--accept-source-agreements",
        "--accept-package-agreements",
        "--disable-interactivity",
    ]
    if location:
        command += ["--location", location]
    command.extend(extra)
    return command


def default_location(package: Package, environ=None) -> str:
    """Where a package that insists on being told gets installed.

    Program Files, in a folder named after the package, which is where its own
    installer would have put it had it been willing to choose. The old
    machine's choice is not known -- winget's export does not record it -- and
    asking somebody in the middle of ninety installs is exactly the
    interruption this step exists to avoid. The report says where it went.
    """
    import os  # noqa: PLC0415

    environ = os.environ if environ is None else environ
    base = environ.get("ProgramFiles") or "C:\\Program Files"
    # Without the publisher, and with everything after it: the last part alone
    # put "TeamSpeakSystems.TeamSpeakClient.Beta.6" into a folder named "6".
    name = package.identifier.split(".", 1)[-1] or package.identifier
    return f"{base}\\{name}"


def classify(package: Package, result: process.CommandResult) -> PackageResult:
    """Turn one ``winget install`` into an answer a person can read."""
    if result.error == "stopped":
        return PackageResult(package.identifier, "stopped", "stopped before it finished")
    if result.unavailable:
        return PackageResult(package.identifier, "no_winget", "winget is not on this machine")
    if result.error:
        return PackageResult(package.identifier, "failed", result.error)
    code = (result.returncode or 0) & 0xFFFFFFFF
    note = AFTER_INSTALL_NOTES.get(package.identifier.lower(), "")
    if code == 0:
        return PackageResult(package.identifier, "installed", note, 0)
    if code in RESTART_TO_FINISH:
        detail = "restart the PC to finish installing it"
        return PackageResult(
            package.identifier, "installed", f"{detail}. {note}" if note else detail, code
        )
    if code in ALREADY_HERE:
        return PackageResult(package.identifier, "already", "already on this machine", code)
    if code == NO_PACKAGE_FOUND:
        return PackageResult(package.identifier, "not_found", REASONS[code], code)
    reason = REASONS.get(code) or f"winget stopped with 0x{code:08X}"
    return PackageResult(package.identifier, "failed", reason, code)


def install_packages(
    wanted: list[Package],
    runner=None,
    flags: "tuple[str, ...] | None" = None,
    on_start=None,
    on_result=None,
    cancelled=None,
    environ=None,
    folder: Path | None = None,
    as_user=None,
    pause=time.sleep,
) -> list[PackageResult]:
    """Install each package on its own, so that one failure costs one program.

    ``runner`` runs one command and returns a :class:`process.CommandResult`;
    the window hands in one that streams winget's output to the page.
    ``on_start(index, package)`` and ``on_result(result)`` report progress,
    and ``cancelled`` is asked between packages.

    A package that insists on an install location is tried once more with one
    (see :func:`default_location`) rather than written off: the migration's
    whole point is that nobody has to sit there answering installers. One that
    finds Windows busy with another installation waits for it, and one that
    refuses to run as administrator is run as the person at the screen, with
    ``as_user`` (see :func:`user_runner`).

    ``folder`` is where the install files are; Office is installed from the
    configuration there.
    """
    runner = runner or process.run
    if flags is None:
        flags = install_flags(runner)
    results: list[PackageResult] = []
    for index, package in enumerate(wanted):
        if cancelled is not None and cancelled():
            break
        if on_start is not None:
            on_start(index, package)
        if package.source == OFFICE_SOURCE:
            answer = install_office(folder, runner, flags, environ)
        elif VISUAL_STUDIO.fullmatch(package.identifier):
            answer = _install_visual_studio(package, folder, runner, flags, cancelled, pause)
        else:
            answer = _install_one(package, runner, flags, cancelled, pause)
        if answer.code == INSTALL_LOCATION_REQUIRED:
            location = default_location(package, environ)
            log.info("%s needs an install location; trying %s", package.identifier, location)
            retry = classify(
                package,
                runner(install_command(package, flags, location), timeout=PACKAGE_TIMEOUT),
            )
            if retry.present:
                retry.detail = f"installed into {location}"
            answer = retry
        if answer.code in NOT_AS_ADMINISTRATOR and as_user is not None:
            log.info("%s will not install as administrator; trying as the user",
                     package.identifier)
            result = as_user(install_command(package, flags), PACKAGE_TIMEOUT, cancelled)
            if result is not None:
                answer = classify(package, result)
        log.info("install %s: %s%s", package.identifier, answer.outcome,
                 f" ({answer.detail})" if answer.detail else "")
        results.append(answer)
        if on_result is not None:
            on_result(answer)
        if answer.outcome in {"no_winget", "stopped"}:
            # Asking a missing winget ninety more times tells nobody anything.
            break
    return results


def _install_one(package: Package, runner, flags, cancelled, pause) -> PackageResult:
    """One package, asked for again while Windows is busy with something else."""
    for attempt in range(1, BUSY_ATTEMPTS + 1):
        answer = classify(package, runner(install_command(package, flags), timeout=PACKAGE_TIMEOUT))
        if answer.code != INSTALLER_BUSY or attempt == BUSY_ATTEMPTS:
            return answer
        log.info("another installation is running; asking again for %s", package.identifier)
        for _second in range(BUSY_WAIT_SECONDS):
            if cancelled is not None and cancelled():
                return PackageResult(package.identifier, "stopped", "stopped before it finished")
            pause(1)
    return answer  # pragma: no cover -- the loop always returns


def user_runner(folder: Path):
    """How to run a package's installer as the person at the screen, or None.

    None when this process is not elevated, and there is nothing to step down
    from. ``folder`` is one both identities can use.
    """
    from . import winlaunch  # noqa: PLC0415

    if not winlaunch.is_windows() or not winlaunch.is_elevated():
        return None
    return lambda command, timeout, cancelled=None: winlaunch.run_as_shell_user(
        command, folder, timeout, cancelled
    )


def install_office(folder: Path | None, runner, flags=(), environ=None, env=None) -> PackageResult:
    """Office, from the configuration of the old machine's.

    Microsoft's own Office Deployment Tool does it, fetched with winget like
    any other package. A machine that already has an Office keeps it: two
    editions side by side is a state Microsoft does not support.
    """
    configuration = folder / OFFICE_CONFIG_FILE if folder is not None else None
    if configuration is None or not configuration.is_file():
        return PackageResult(OFFICE_ID, "failed", "its configuration file is missing")
    if env is None:
        from .platform_win import Environment  # noqa: PLC0415

        env = Environment.live()
    here = read_configuration(env.read_registry_key("HKLM", CLICK_TO_RUN_CONFIG) or {})
    if here.present:
        return PackageResult(OFFICE_ID, "already", "already on this machine")
    setup = find_office_setup(environ)
    if setup is None:
        tool = classify(
            Package(OFFICE_TOOL),
            runner(install_command(Package(OFFICE_TOOL), flags), timeout=PACKAGE_TIMEOUT),
        )
        if tool.outcome in {"no_winget", "stopped"}:
            return PackageResult(OFFICE_ID, tool.outcome, tool.detail, tool.code)
        setup = find_office_setup(environ)
        if setup is None:
            detail = tool.detail if not tool.present else "its setup.exe was not found"
            return PackageResult(
                OFFICE_ID, "failed",
                f"Microsoft's Office Deployment Tool could not be used ({detail}); sign in at "
                "office.com and choose Install", tool.code,
            )
    result = runner([str(setup), "/configure", str(configuration)], timeout=OFFICE_TIMEOUT)
    if result.error == "stopped":
        return PackageResult(OFFICE_ID, "stopped", "stopped before it finished")
    if not result.ok:
        return PackageResult(
            OFFICE_ID, "failed",
            f"its setup did not finish ({result.error or f'exit code {result.returncode}'}); "
            "sign in at office.com and choose Install", result.returncode,
        )
    return PackageResult(OFFICE_ID, "installed", "open Word or Excel and sign in to activate it", 0)


def find_office_setup(environ=None) -> Path | None:
    """The deployment tool's ``setup.exe``, where its installer puts it."""
    import os  # noqa: PLC0415

    environ = os.environ if environ is None else environ
    for variable in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
        base = environ.get(variable)
        if not base:
            continue
        for name in ("OfficeDeploymentTool", "Office Deployment Tool"):
            setup = Path(base) / name / "setup.exe"
            if setup.is_file():
                return setup
    return None


@dataclass(slots=True)
class InstallRun:
    """One press of Install: every package's answer, or why there were none.

    ``error`` is None when the packages were tried, else ``declined`` (Windows
    was not given permission), ``stopped``, or a sentence.
    """

    total: int
    results: list[PackageResult] = field(default_factory=list)
    error: str | None = None

    @property
    def unavailable(self) -> bool:
        return any(result.outcome == "no_winget" for result in self.results)

    @property
    def installed_any(self) -> bool:
        """Did this bring any program that was not here before?"""
        return any(result.outcome == "installed" for result in self.results)

    @property
    def counts(self) -> dict[str, int]:
        return tally(self.results)


def read_results(path: Path) -> list[PackageResult]:
    """The answers an install has written so far. A half-written line is skipped."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    results = []
    for line in text.splitlines():
        result = PackageResult.from_json(line) if line.strip() else None
        if result is not None:
            results.append(result)
    return results


def append_result(path: Path, result: PackageResult) -> None:
    """Add one answer to the results file, straight away, for whoever is watching."""
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(result.to_json() + "\n")
            handle.flush()
    except OSError:
        log.warning("could not write %s", path, exc_info=True)


def tally(results: list[PackageResult]) -> dict[str, int]:
    """How many packages ended each way."""
    counts: dict[str, int] = {}
    for result in results:
        counts[result.outcome] = counts.get(result.outcome, 0) + 1
    return counts


def run_office_install(
    setup_executable: Path, configuration: Path, runner=process.run
) -> process.CommandResult:
    return run_setup(setup_executable, configuration, runner=runner)
