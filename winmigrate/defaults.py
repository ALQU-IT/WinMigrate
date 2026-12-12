"""Default apps on the new machine: what differs, and the page to fix each.

Windows keeps "which program opens .pdf" (and http, which is the default
browser) under ``UserChoice`` keys protected by a hash over the type, the
user's SID and a timestamp. A choice written without the hash is ignored and
Windows falls back to its own default -- Edge, Photos. Computing the hash
yourself is exactly what the protection exists to stop: it is how unwanted
software makes itself your default browser. So WinMigrate never writes these.

What it does instead is narrow the job down to the button presses Windows
insists on. The capture recorded every choice and which program it belonged
to (:mod:`winmigrate.scan.associations`); here, on the new machine, each one is
compared with what is set now, the ones that differ are grouped by program,
and each program gets a link to *its own* page in Settings > Default apps::

    ms-settings:defaultapps?registeredAppUser=Brave

which is a documented entry point (Windows 11 21H2/22H2 with the April 2023
update, and 23H2 on). On that page the person presses "Set default" or picks
each type. Older builds ignore the parameter and open Default apps itself.

Or, when the person asks for it, all at once
--------------------------------------------
Windows has one supported way to set defaults without the clicks: the
"default associations configuration file" policy that organisations use. An
administrator points it at a list, and *Windows itself* applies the list when
somebody signs in -- it writes the choices and their hash, so nothing is
forged and the protection driver (UCPD) lets it through. :func:`take_over`
does that, only after the person has said yes to exactly that, and arranges
for the policy to remove itself a few minutes after the next sign-in: left in
place, a policy re-applies at every sign-in and would undo any default the
person changes later.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote
from xml.sax.saxutils import quoteattr

from .platform_win import HKCU, HKLM, Environment
from .scan import associations
from .util import process

log = logging.getLogger(__name__)

SETTINGS_PAGE = "ms-settings:defaultapps"

#: Windows' own policy for default apps, and the list it points at. In
#: ProgramData because the sign-in that applies it reads it as the user.
POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\System"
POLICY_VALUE = "DefaultAssociationsConfiguration"
POLICY_FILE = Path("WinMigrate") / "default-apps.xml"

#: The one-off task that takes the policy away again after the next sign-in,
#: late enough for the sign-in to have applied it.
CLEANUP_TASK = "WinMigrate-DefaultApps-Cleanup"
CLEANUP_DELAY = "0003:00"

#: The names a person uses, not the protocol's.
PROTOCOL_LABELS = {"http": "web links", "https": "web links", "mailto": "e-mail links"}


@dataclass
class ProgramDefaults:
    """One program that should be the default for something and is not yet."""

    name: str
    hive: str
    types: list[str] = field(default_factory=list)
    #: Type -> the ProgId this program registers for it *here*, where it does:
    #: what the policy list names. A type it never registered can only be set
    #: on its Settings page.
    prog_ids: dict[str, str] = field(default_factory=dict)

    @property
    def link(self) -> str:
        return settings_link(self.name, self.hive)

    def summary(self, limit: int = 4) -> str:
        """``web links, .pdf, .png and 3 more`` -- what the button is for."""
        labels: list[str] = []
        for kind_name in self.types:
            label = PROTOCOL_LABELS.get(kind_name, kind_name)
            if label not in labels:
                labels.append(label)
        shown = labels[:limit]
        rest = len(labels) - len(shown)
        text = ", ".join(shown)
        return f"{text} and {rest} more" if rest else text


@dataclass
class DefaultsPlan:
    programs: list[ProgramDefaults] = field(default_factory=list)
    #: Type -> the old program's name (or ProgId) where that program is not
    #: on this machine, or not registered with Default apps.
    missing: dict[str, str] = field(default_factory=dict)
    already: int = 0

    @property
    def pending(self) -> int:
        return sum(len(program.types) for program in self.programs) + len(self.missing)


def settings_link(name: str, hive: str) -> str:
    """Settings' page for one registered program, escaped the way it asks."""
    parameter = "registeredAppUser" if hive == HKCU else "registeredAppMachine"
    return f"{SETTINGS_PAGE}?{parameter}={quote(name, safe='')}"


def current_choice(env: Environment, kind_name: str) -> str:
    """The ProgId set for a file type or protocol here, or ''."""
    if kind_name.startswith("."):
        key = f"{associations.FILE_EXTS_KEY}\\{kind_name}\\UserChoice"
    else:
        key = f"{associations.URL_ASSOCIATIONS_KEY}\\{kind_name}\\UserChoice"
    value = env.read_registry_value(HKCU, key, "ProgId")
    return value.strip() if isinstance(value, str) else ""


def plan(record: dict | None, env: Environment) -> DefaultsPlan:
    """Compare the old machine's choices with this one's."""
    result = DefaultsPlan()
    if not isinstance(record, dict):
        return result
    wanted: dict[str, str] = {}
    for part in ("protocols", "associations"):
        choices = record.get(part)
        if isinstance(choices, dict):
            wanted.update(
                {str(k).lower(): str(v).strip() for k, v in choices.items()
                 if isinstance(v, str) and v.strip()}
            )
    if not wanted:
        return result
    names = record.get("programs") if isinstance(record.get("programs"), dict) else {}
    claims = associations.registered_claims(env)
    index = associations.registered_index(env)
    prog_for = {}
    for claim_name, _hive, claim_type, claim_prog in claims:
        prog_for.setdefault((claim_name, claim_type), claim_prog)
    by_name: dict[str, tuple[str, str]] = {}
    for name, hive in index.values():
        by_name.setdefault(name.lower(), (name, hive))
        # A per-user install registers "Brave.ABC123" where the machine-wide
        # one is "Brave": the same program to the person choosing.
        by_name.setdefault(name.lower().split(".", 1)[0], (name, hive))

    def owner(kind_name: str, prog_id: str) -> tuple[str, str] | None:
        return index.get((kind_name, prog_id.lower())) or index.get(("", prog_id.lower()))

    grouped: dict[str, ProgramDefaults] = {}
    for kind_name, prog_id in wanted.items():
        old_name = str(names.get(prog_id) or "")
        target = (
            owner(kind_name, prog_id)
            or by_name.get(old_name.lower().split(".", 1)[0])
        )
        now = current_choice(env, kind_name)
        if now and now.lower() == prog_id.lower():
            result.already += 1
            continue
        if target is None:
            result.missing[kind_name] = old_name or prog_id
            continue
        now_owner = owner(kind_name, now) if now else None
        if now_owner is not None and _same_program(now_owner[0], target[0]):
            # The same program under its own ProgId on this machine.
            result.already += 1
            continue
        program = grouped.setdefault(target[0], ProgramDefaults(target[0], target[1]))
        program.types.append(kind_name)
        if (target[0], kind_name) in prog_for:
            program.prog_ids[kind_name] = prog_for[(target[0], kind_name)]
    # Browsers first -- the one people notice -- then by how much each fixes.
    result.programs = sorted(
        grouped.values(),
        key=lambda p: (not any(t in PROTOCOL_LABELS for t in p.types), -len(p.types), p.name.lower()),
    )
    for program in result.programs:
        program.types.sort(key=lambda t: (t not in PROTOCOL_LABELS, t))
    return result


def _same_program(one: str, other: str) -> bool:
    return one.lower().split(".", 1)[0] == other.lower().split(".", 1)[0]


def open_settings(link: str, env: Environment | None = None) -> bool:
    """Open a Default apps page, as the person at the desktop. True if launched.

    Through Explorer, de-elevated when WinMigrate runs as administrator:
    Settings belongs to the signed-in user, and the choice made there is theirs.
    """
    from . import winlaunch  # noqa: PLC0415

    env = env or Environment.live()
    if not env.is_windows or not winlaunch.is_windows():
        return False
    if not link.startswith(SETTINGS_PAGE):
        log.warning("refusing to open %r: not a Default apps page", link)
        return False
    explorer = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "explorer.exe"
    opened = winlaunch.launch(explorer, [link])
    log.info("default apps page %s: %s", link, "opened" if opened else "could not open")
    return opened


def plan_for_report(report) -> DefaultsPlan | None:
    """The comparison for a finished restore, on the account it restored into."""
    if report is None or getattr(report, "dry_run", False):
        return None
    env = getattr(report, "settings_env", None)
    manifest = getattr(report, "manifest", None) or {}
    for item in manifest.get("items", []) or []:
        if isinstance(item, dict) and item.get("id") == "settings:file_associations":
            if env is None:
                return None
            return plan(item.get("record"), env)
    return None


def describe(result: DefaultsPlan) -> list[str]:
    """The comparison as lines for the command line: each page to open."""
    if not result.pending:
        return []
    lines = [
        f"{result.pending} default app choice(s) from the old PC are not set here. "
        "Windows only lets you set these yourself; open each page and press Set default:"
    ]
    for program in result.programs:
        lines.append(f"  {program.name} ({program.summary()}):  start {program.link}")
    if result.missing:
        names = sorted(set(result.missing.values()))
        lines.append("  Not installed here (yet): " + ", ".join(names))
    return lines


# --- all at once, when asked: Windows' own default-apps policy ---------------
@dataclass
class TakeOver:
    ok: bool
    message: str
    count: int = 0


def settable(result: DefaultsPlan) -> int:
    """How many of the differences the policy list can carry."""
    return sum(len(program.prog_ids) for program in result.programs)


def policy_xml(result: DefaultsPlan) -> str:
    """The list in the format Windows' own export uses (Dism /Export-DefaultAppAssociations)."""
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', "<DefaultAssociations>"]
    for program in result.programs:
        for kind_name in program.types:
            prog_id = program.prog_ids.get(kind_name)
            if prog_id:
                lines.append(
                    f"  <Association Identifier={quoteattr(kind_name)} "
                    f"ProgId={quoteattr(prog_id)} ApplicationName={quoteattr(program.name)} />"
                )
    lines.append("</DefaultAssociations>")
    return "\n".join(lines) + "\n"


def policy_path(environ: dict[str, str] | None = None) -> Path:
    environ = os.environ if environ is None else environ
    return Path(environ.get("ProgramData", r"C:\ProgramData")) / POLICY_FILE


def cleanup_command() -> str:
    """What the one-off task runs: remove the policy value, then itself."""
    return (
        f"cmd.exe /c reg delete HKLM\\{POLICY_KEY} /v {POLICY_VALUE} /f"
        f" & schtasks /delete /tn {CLEANUP_TASK} /f"
    )


def take_over(
    result: DefaultsPlan,
    env: Environment,
    runner=process.run,
    environ: dict[str, str] | None = None,
) -> TakeOver:
    """Ask Windows to set these defaults at the next sign-in. Needs elevation.

    Only ever called after the person said yes to it. Refuses when something
    else already sets this policy -- on a managed PC that is the organisation's
    list, and replacing it is not this tool's call.
    """
    count = settable(result)
    if not count:
        return TakeOver(False, "none of these can be set this way; use the buttons instead")
    existing = env.read_registry_value(HKLM, POLICY_KEY, POLICY_VALUE)
    target = policy_path(environ)
    if isinstance(existing, str) and existing.strip() and Path(existing.strip()) != target:
        return TakeOver(
            False,
            "this PC already gets its default apps from a policy (usually your "
            "organisation's), so WinMigrate leaves it alone; use the buttons instead",
        )
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(policy_xml(result), encoding="utf-8")
    except OSError as exc:
        return TakeOver(False, f"could not write {target}: {exc}")
    task = runner(
        ["schtasks", "/create", "/tn", CLEANUP_TASK, "/sc", "onlogon",
         "/delay", CLEANUP_DELAY, "/ru", "SYSTEM", "/rl", "HIGHEST", "/f",
         "/tr", cleanup_command()],
        timeout=60,
    )
    if not task.ok:
        # Without the clean-up the policy would stay and fight every later
        # change, so no clean-up means no policy.
        return TakeOver(False, f"could not arrange the clean-up ({task.summary()}); nothing was changed")
    policy = runner(
        ["reg", "add", f"HKLM\\{POLICY_KEY}", "/v", POLICY_VALUE, "/t", "REG_SZ",
         "/d", str(target), "/f"],
        timeout=60,
    )
    if not policy.ok:
        runner(["schtasks", "/delete", "/tn", CLEANUP_TASK, "/f"], timeout=60)
        return TakeOver(False, f"could not set the policy ({policy.summary()}); nothing was changed")
    log.info("default apps policy set: %d choice(s) in %s, clean-up task %s", count, target, CLEANUP_TASK)
    return TakeOver(
        True,
        f"Windows will set {count} default app(s) the next time you sign in. Sign out "
        "and back in to finish; a few minutes later the policy removes itself, so you "
        "can change defaults normally again.",
        count,
    )
