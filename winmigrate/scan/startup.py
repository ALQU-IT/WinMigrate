"""What starts when you log in.

Two places hold it, and neither travels today. The Startup folder lives under
``AppData\\Roaming\\Microsoft\\Windows\\Start Menu``, which the file scan
excludes wholesale; the ``Run`` key lives in the registry, which the file scan
never sees at all. So a machine restored from a WinMigrate bundle logs in to a
bare desktop, and the programs somebody expects to already be running -- the
cloud client, the backup agent, the utility that makes their mouse buttons do
what they want -- are not.

Most of them come back on their own once their program is reinstalled, because
installers write these entries themselves. The ones that do not are exactly the
ones nobody remembers: a shortcut dragged into Startup years ago, a tool that
was set up once and has run quietly ever since.

**A Run entry is a command Windows will execute at every login, so this is the
most carefully handled thing in the module.** Every entry is named on screen as
it is applied rather than written quietly, and an entry whose program is not on
the new machine is skipped rather than restored dead -- which is both safer and
more honest, since a dead entry is a login-time error box in perpetuity.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from ..models import (
    Category,
    Item,
    Kind,
    Note,
    RestoreSpec,
    RestoreStrategy,
    Severity,
)
from ..platform_win import HKCU, HKLM, Environment
from ..util import paths as pathutil

log = logging.getLogger(__name__)

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_ONCE_KEY = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"

#: Relative to AppData\Roaming.
STARTUP_FOLDER = ("Microsoft", "Windows", "Start Menu", "Programs", "Startup")


def scan_startup(env: Environment):
    """Return the startup items: the folder, and the Run entries."""
    items: list[Item] = []
    folder = _startup_folder(env)
    if folder is not None:
        items.append(folder)
    entries = _run_entries(env)
    if entries is not None:
        items.append(entries)
    choices = _startup_choices(env)
    if choices is not None:
        items.append(choices)
    return items, []


def startup_path(env: Environment) -> Path:
    return env.appdata_roaming().joinpath(*STARTUP_FOLDER)


def _startup_folder(env: Environment) -> Item | None:
    """The Startup folder, as a folder.

    Its contents are shortcuts naming programs by absolute path. Most of those
    paths are the same on any Windows machine -- Program Files is Program Files
    -- and Windows repairs the rest by itself when it can. A shortcut that
    cannot be repaired does nothing at login, which is the failure mode to
    want: nothing, rather than an error.
    """
    path = startup_path(env)
    if not path.is_dir():
        return None
    relative = pathutil.relative_within(path, env.profile_root)
    if relative is None or relative == ".":
        log.warning("%s is outside the profile root; not captured", path)
        return None
    if not any(path.iterdir()):
        return None
    return Item(
        id="settings:startup_folder",
        category=Category.STARTUP,
        kind=Kind.TREE,
        title="Programs in your Startup folder",
        source_path=str(path),
        archive_path=f"data/{relative}",
        restore=RestoreSpec(
            target="%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            strategy=RestoreStrategy.MERGE,
            notes=["These start at your next sign-in."],
        ),
    )


def _run_entries(env: Environment) -> Item | None:
    """The Run key: per-user programs Windows starts at login.

    RunOnce is deliberately not carried. It is a queue of things waiting to
    happen once on *that* machine -- half-finished installers, pending
    reboots -- and replaying somebody else's pending reboot on a new computer
    is not migration.
    """
    values = env.read_registry_key(HKCU, RUN_KEY) or {}
    entries = {
        name: value
        for name, value in sorted(values.items())
        if isinstance(name, str) and isinstance(value, str) and value.strip()
    }
    if not entries:
        return None
    return Item(
        id="settings:startup_run",
        category=Category.STARTUP,
        kind=Kind.RECORD,
        title=f"Programs that start when you log in ({len(entries)})",
        record={"entries": entries},
        record_public=True,
        restore=RestoreSpec(
            target=f"HKCU\\{RUN_KEY}",
            strategy=RestoreStrategy.MERGE,
            notes=["Re-added for programs that are on the new machine."],
        ),
        notes=[
            Note(
                Severity.INFO,
                "Each of these is a command Windows runs at login. They are named "
                "one by one in the restore report, and any whose program is not on "
                "the new machine is left out rather than restored broken.",
            )
        ],
    )


#: Extensions Windows will start from a Run entry. The path ends at the first
#: of these that stands at a word boundary: in ``cmd.exe /c thing.exe`` the
#: program is cmd, and in ``rundll32.exe x.dll,Entry`` it is rundll32.
EXECUTABLE_PATTERN = re.compile(
    r"^(.*?\.(?:exe|com|bat|cmd|scr|pif))(?=\s|$)", re.IGNORECASE
)


def executable_of(command: str) -> str:
    """The program a Run command line actually starts.

    Windows accepts both ``"C:\\Program Files\\App\\app.exe" --quiet`` and the
    same path unquoted, which is ambiguous by construction: the space could
    separate the program from its arguments or be part of the folder name.

    Three answers, in order of how much they know. A quoted path is taken as
    given. An unquoted one is grown a word at a time until it names something
    that exists, which is what Windows itself does and is exact when the
    program is here. When it is not here -- which is every entry during a
    restore, since these are put back before anything has been installed --
    the path is taken to end at the first word carrying an extension Windows
    executes.
    """
    text = (command or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        closing = text.find('"', 1)
        return text[1:closing] if closing > 1 else text[1:]
    words = text.split(" ")
    for count in range(1, len(words) + 1):
        candidate = " ".join(words[:count])
        # A file, not merely something that exists: "C:\Program Files" is a
        # folder on every machine, and stopping there read the GOG Galaxy entry
        # as a program that was present, so it was put back before GOG was.
        if Path(pathutil.to_posix(candidate)).is_file():
            return candidate
    # Nothing here matched, which on a restore is the normal case rather than
    # the odd one: these entries are put back before their programs have been
    # installed, so growing a word at a time finds nothing and the old fallback
    # of "the first word" turned every unquoted "C:\Program Files\..." into
    # "C:\Program" -- a path that will never exist, reported as a program the
    # machine does not have.
    #
    # So fall back to the shape of the thing instead of to its presence: the
    # first word ending in an extension Windows will execute, which is where
    # the path stops and the arguments start.
    match = EXECUTABLE_PATTERN.match(text)
    if match:
        return match.group(1)
    return words[0]


# --- which of them are switched on -----------------------------------------
#: Where Task Manager's Startup apps page keeps each on/off switch for the Run
#: key and the Startup folder. A program is listed in Run or in the folder; its
#: switch is kept here, under the same name, as a binary value whose first byte
#: is even when it is on and odd when it is off (Windows writes 02 and 03, the
#: off ones followed by when they were switched off). No value means on.
APPROVED_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
#: The lists under it: the Run key, its 32-bit twin, and the Startup folder.
APPROVED_LISTS = ("Run", "Run32", "StartupFolder")

#: Where a Store or packaged app's startup task keeps its switch, one key per
#: package and one below that per task, as a DWORD named State.
PACKAGED_KEY = (
    r"Software\Classes\Local Settings\Software\Microsoft\Windows"
    r"\CurrentVersion\AppModel\SystemAppData"
)
#: StartupTaskState: 0 off, 1 switched off by the user, 2 on. 3 and 4 are set by
#: an administrator's policy, which belongs to that machine and is not carried.
PACKAGED_STATES = (0, 1, 2)


def _startup_choices(env: Environment) -> Item | None:
    """Which of the startup programs are switched on and which are off.

    The list in Task Manager's Startup apps page is two things: the programs
    (the Run key, the Startup folder, packaged apps' startup tasks), and a
    switch beside each. The programs travel above, or come back with their
    installer. The switches are the user's own choices -- this one, not that
    one -- and without them a restored machine starts everything the old one
    had been told not to, because an installer re-adds its Run entry switched
    on.

    Machine-wide switches (HKLM) are carried too, because the page shows those
    programs alongside the user's own and the user switched them off the same
    way. Putting them back needs administrator rights.
    """
    user = _approved(env, HKCU)
    machine = _approved(env, HKLM)
    packaged = _packaged_tasks(env)
    if not (user or machine or packaged):
        return None
    switches = [
        on
        for lists in (user, machine)
        for names in lists.values()
        for on in names.values()
    ] + [state == 2 for tasks in packaged.values() for state in tasks.values()]
    off = sum(1 for on in switches if not on)
    return Item(
        id="settings:startup_choices",
        category=Category.STARTUP,
        kind=Kind.RECORD,
        title=f"Which startup programs are on or off ({len(switches) - off} on, {off} off)",
        record={"user": user, "machine": machine, "packaged": packaged},
        record_public=True,
        restore=RestoreSpec(
            target=f"HKCU\\{APPROVED_KEY}",
            strategy=RestoreStrategy.MERGE,
            notes=["The on/off switches from Task Manager's Startup apps page."],
        ),
    )


def _approved(env: Environment, hive: str) -> dict[str, dict[str, bool]]:
    """Each list's switches under one hive: ``{list: {name: on}}``."""
    found: dict[str, dict[str, bool]] = {}
    for name in APPROVED_LISTS:
        values = env.read_registry_key(hive, f"{APPROVED_KEY}\\{name}") or {}
        switches = {
            entry: is_switched_on(value)
            for entry, value in sorted(values.items())
            if isinstance(entry, str) and entry and isinstance(value, (bytes, bytearray))
            and len(value) > 0
        }
        if switches:
            found[name] = switches
    return found


def is_switched_on(value: bytes) -> bool:
    """A StartupApproved value's answer: an even first byte is on."""
    return bool(value) and value[0] % 2 == 0


def _packaged_tasks(env: Environment) -> dict[str, dict[str, int]]:
    """Packaged apps' startup tasks: ``{package family: {task id: state}}``."""
    found: dict[str, dict[str, int]] = {}
    for package in env.registry_subkeys(HKCU, PACKAGED_KEY):
        tasks: dict[str, int] = {}
        for task in env.registry_subkeys(HKCU, f"{PACKAGED_KEY}\\{package}"):
            state = env.read_registry_value(HKCU, f"{PACKAGED_KEY}\\{package}\\{task}", "State")
            if isinstance(state, int) and not isinstance(state, bool) and state in PACKAGED_STATES:
                tasks[task] = state
        if tasks:
            found[package] = dict(sorted(tasks.items()))
    return dict(sorted(found.items()))


def package_title(family: str) -> str:
    """A readable name for a package family: ``5319275A.WhatsAppDesktop_cv1g..``
    reads as ``WhatsAppDesktop``. Only for the report; nothing is keyed on it."""
    name = family.split("_", 1)[0]
    return name.split(".", 1)[1] if "." in name else name
