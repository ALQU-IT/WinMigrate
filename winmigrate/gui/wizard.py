"""The wizard's shape: which page follows which, and when you may leave one.

Kept apart from the widgets on purpose. A wizard is mostly rules -- you cannot
reach the destination page before the scan has produced something to choose
from, you cannot start a capture with an empty passphrase, Back means different
things on different pages -- and rules buried in button callbacks are rules
nobody can test. tkinter needs a display; this does not.

The page order is the one every Windows installer has trained people to expect:
say what is about to happen, do the slow part with a progress bar, let them
choose, ask where it goes, show a summary they can still back out of, then work,
then report. Nothing here is novel and that is the point -- someone who has
installed software before already knows how to drive it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class Mode(str, Enum):
    """Which of the two jobs the user came to do."""

    BACKUP = "backup"
    RESTORE = "restore"


class Step(str, Enum):
    """The pages. Which of them you see depends on the mode."""

    CHOOSE = "choose"

    # Backing up.
    WELCOME = "welcome"
    SCANNING = "scanning"
    SELECT = "select"
    PASSWORDS = "passwords"
    CREDENTIALS = "credentials"
    DESTINATION = "destination"
    CONFIRM = "confirm"
    WORKING = "working"
    DONE = "done"

    # Putting one back.
    SOURCE = "source"
    OPENING = "opening"
    RESTORE_SELECT = "restore_select"
    RESTORE_CONFIRM = "restore_confirm"
    RESTORING = "restoring"
    SOFTWARE = "software"
    INSTALLING = "installing"
    RESTORE_DONE = "restore_done"


BACKUP_ORDER: tuple[Step, ...] = (
    Step.CHOOSE,
    Step.WELCOME,
    Step.SCANNING,
    Step.SELECT,
    Step.PASSWORDS,
    Step.CREDENTIALS,
    Step.DESTINATION,
    Step.CONFIRM,
    Step.WORKING,
    Step.DONE,
)

RESTORE_ORDER: tuple[Step, ...] = (
    Step.CHOOSE,
    Step.SOURCE,
    Step.OPENING,
    Step.RESTORE_SELECT,
    Step.RESTORE_CONFIRM,
    Step.RESTORING,
    Step.SOFTWARE,
    Step.INSTALLING,
    Step.RESTORE_DONE,
)

#: Kept for the backup path's own sake; ``order()`` is what the window asks.
ORDER = BACKUP_ORDER


def as_mode(mode: Mode | str) -> Mode:
    """Coerce to *this* module's Mode, by value rather than by identity.

    ``Mode`` is a str enum, so a member compares equal to its own value. That
    matters because identity does not survive the module being imported twice --
    which happens more readily than it should: a frozen build, a reload, a test
    that clears sys.modules. An ``is`` check that quietly fails would not raise;
    it would return the backup rail to someone doing a restore.
    """
    try:
        return Mode(mode)
    except ValueError:
        return Mode.BACKUP


def order(mode: Mode | str) -> tuple[Step, ...]:
    return RESTORE_ORDER if as_mode(mode) is Mode.RESTORE else BACKUP_ORDER


#: Pages that run something and move on by themselves. The buttons do not
#: advance from these; the worker finishing does.
AUTOMATIC: frozenset[Step] = frozenset(
    {Step.SCANNING, Step.WORKING, Step.OPENING, Step.RESTORING}
)

#: Pages after which there is nothing to go back to.
TERMINAL: frozenset[Step] = frozenset({Step.DONE, Step.RESTORE_DONE})

#: Headings, as a person would read them.
#: Every page's heading and the sentence under it.
#:
#: Three rules, learned by reading the whole sequence aloud as somebody meeting
#: it for the first time:
#:
#: * **Say what to do before saying what is safe.** The reassurance matters --
#:   this program copies somebody's whole life off a computer -- but it is the
#:   answer to a question they have not asked yet. First tell them what this
#:   page is for.
#: * **Never say the program's name at the person using it.** "WinMigrate never
#:   reads a password store" is how a README talks. A window says "nothing here
#:   reads them", because there is only one thing in the room that could.
#: * **Use the words they use.** Not "profile", which is a Windows word for a
#:   folder they have never opened. Not "passphrase", which is a security
#:   person's word for a password. Not ".dat", which is a file extension.
TITLES: dict[Step, tuple[str, str]] = {
    Step.CHOOSE: (
        "What would you like to do?",
        "Copy everything off this computer, or put a copy onto it.",
    ),
    Step.SOURCE: (
        "Which backup?",
        "Choose the backup file. Its password is needed to look inside, and "
        "nothing is written to this computer until you have seen what is in it.",
    ),
    Step.OPENING: (
        "Opening the backup",
        "Checking it arrived undamaged, and reading what it holds. Nothing is "
        "being written yet.",
    ),
    Step.RESTORE_SELECT: (
        "Choose what to put back",
        "Everything is ticked. Untick anything this computer should not get.",
    ),
    Step.RESTORE_CONFIRM: (
        "Ready to put it back",
        "Nothing has been written yet. Check where it is going, then begin.",
    ),
    Step.RESTORING: (
        "Putting everything back",
        "Anything already here and identical is skipped, so this is safe to run "
        "again if it stops part way.",
    ),
    Step.SOFTWARE: (
        "Your files are back \u2014 now your programs",
        "Windows keeps nothing of an installed program worth copying, so these "
        "come fresh from the people who make them. Nothing installs until you "
        "say so.",
    ),
    Step.INSTALLING: (
        "Installing your programs",
        "This takes a while, and you can keep using the computer. Stop whenever "
        "you like \u2014 anything already installed stays installed.",
    ),
    Step.RESTORE_DONE: (
        "All back",
        "A few last things need you rather than the computer \u2014 signing in, "
        "mostly.",
    ),
    Step.WELCOME: (
        "Copy everything off this computer",
        "Your files, your browsers, the way Windows is set up, and a list of what "
        "you have installed. All of it into one file, locked with a password only "
        "you know.",
    ),
    Step.SCANNING: (
        "Looking at what is here",
        "Nothing is being copied yet. This is counting, so you can see what there "
        "is before deciding.",
    ),
    Step.SELECT: (
        "Choose what to take",
        "Everything is ticked. Untick anything you would rather leave behind.",
    ),
    Step.PASSWORDS: (
        "Saved browser passwords",
        "Your browser can hand its saved passwords over, and it will ask you to "
        "prove it is you first. Nothing here reads them \u2014 the browser does "
        "the work, and what it writes goes into the backup encrypted.",
    ),
    Step.CREDENTIALS: (
        "Saved Windows sign-ins",
        "Windows remembered passwords for network drives, Office, and anything "
        "that kept you signed in. It can hand them over itself; it will ask for "
        "Ctrl+Alt+Del and a password of your choosing.",
    ),
    Step.DESTINATION: (
        "Where should the backup go?",
        "One file, locked with a password only you know. A USB stick or an "
        "external drive is the usual answer \u2014 not this computer's own disk.",
    ),
    Step.CONFIRM: (
        "Ready to start",
        "Nothing has been written yet. Have a last look, then begin.",
    ),
    Step.WORKING: (
        "Making the backup",
        "You can keep using the computer. Closing your browser and Outlook first "
        "gives a cleaner copy of what they hold.",
    ),
    Step.DONE: (
        "All done",
        "Your backup is ready to take to the new computer.",
    ),
}

#: What the forward button says. A wizard whose button always reads "Next" makes
#: the user find out what it did by pressing it.
NEXT_LABEL: dict[Step, str] = {
    Step.CHOOSE: "Continue",
    Step.SOURCE: "Open",
    Step.RESTORE_SELECT: "Next",
    Step.RESTORE_CONFIRM: "Put it back",
    Step.SOFTWARE: "Install them",
    Step.RESTORE_DONE: "Finish",
    Step.WELCOME: "Scan",
    Step.SELECT: "Next",
    Step.PASSWORDS: "Next",
    Step.CREDENTIALS: "Next",
    Step.DESTINATION: "Next",
    Step.CONFIRM: "Start the backup",
    Step.DONE: "Finish",
}


@dataclass
class WizardData:
    """Everything the pages collect, and the facts they are gated on."""

    mode: Mode = Mode.BACKUP

    # Backing up.
    profile_root: str = ""
    scan_done: bool = False
    rows: list = field(default_factory=list)
    selected: set[str] = field(default_factory=set)
    output_path: str = ""
    #: None when nothing is at the output path; otherwise whether the user has
    #: agreed to replace what is there.
    replace_output: bool | None = None
    #: Exports the user completed, by profile key. One record per profile, so
    #: choosing a second file for the same one replaces the first rather than
    #: leaving it behind in a list of files to delete.
    passwords_added: dict = field(default_factory=dict)
    passphrase: str = ""
    passphrase_confirm: str = ""
    capture_done: bool = False

    # Putting one back.
    bundle_path: str = ""
    bundle_passphrase: str = ""
    bundle_open: bool = False
    restore_rows: list = field(default_factory=list)
    restore_selected: set[str] = field(default_factory=set)
    #: Does the backup hold settings as well? Then a restore of no files at all
    #: is still a restore: of those.
    restore_settings: bool = False
    destination: str = ""
    dry_run: bool = False
    overwrite: bool = False
    restore_done: bool = False
    #: The programs the restore can install, and the ones ticked on the
    #: software page, by package id.
    software_total: int = 0
    software_selected: set[str] = field(default_factory=set)


@dataclass(frozen=True, slots=True)
class PasswordExport:
    """One browser profile's export: what it is, and where it came from.

    The path is kept for one purpose -- offering to delete the plaintext file
    once the bundle holds it -- and the item id for the check that makes that
    offer safe: a file that did not end up in the backup must never be deleted
    from the machine, whatever the box says.
    """

    key: str
    label: str
    item_id: str
    csv_path: Path


@dataclass(frozen=True, slots=True)
class Check:
    """Whether the forward button works, and what to say when it does not."""

    ok: bool
    message: str = ""


def next_step(step: Step, mode: Mode | str = Mode.BACKUP) -> Step | None:
    sequence = order(mode)
    if step not in sequence:
        return None
    index = sequence.index(step)
    return sequence[index + 1] if index + 1 < len(sequence) else None


def previous_step(step: Step, mode: Mode | str = Mode.BACKUP) -> Step | None:
    """Where Back goes, or None when there is nowhere sensible to go.

    Back from Select returns to Welcome, which means scanning again -- that is
    what changing the profile or the options is for, and it is the only reason
    to go back from there. The pages that run something are skipped over for the
    same reason: landing on a progress bar that immediately runs again is not
    going back.

    Back is not offered while something is running, nor once it has finished --
    a restore that has written files is not something a button can undo.
    """
    if step in AUTOMATIC or step in TERMINAL or step is Step.CHOOSE:
        return None
    sequence = order(mode)
    if step not in sequence:
        return None
    index = sequence.index(step)
    for candidate in reversed(sequence[:index]):
        if candidate not in AUTOMATIC:
            return candidate
    return None


def can_go_back(step: Step, mode: Mode | str = Mode.BACKUP) -> bool:
    return previous_step(step, mode) is not None


def next_label(step: Step) -> str:
    return NEXT_LABEL.get(step, "Next")


def check(step: Step, data: WizardData) -> Check:
    """May the user leave ``step``? If not, why not -- in words, not a code."""
    if step is Step.CHOOSE:
        return Check(True)

    if step is Step.SOURCE:
        if not data.bundle_path.strip():
            return Check(False, "Choose the backup file to restore from.")
        bundle = Path(data.bundle_path)
        if not bundle.is_file():
            return Check(False, f"{bundle.name} is not there.")
        if not data.bundle_passphrase:
            return Check(False, "The backup's password is needed to open it.")
        return Check(True)

    if step is Step.RESTORE_SELECT:
        if not data.restore_selected and not data.restore_settings:
            return Check(False, "Nothing is selected, so there is nothing to put back.")
        return Check(True)

    if step is Step.RESTORE_CONFIRM:
        # Checked again here, not only on the page that collects it. The field
        # is emptied once the passphrase has been handed to the worker, and
        # without this the button stays live for a second attempt that fails
        # with "the passphrase is wrong, or the file has been altered" -- which
        # is untrue twice over and sends the user looking at their backup.
        if not data.bundle_passphrase:
            return Check(False, "Go back and type the backup's password again.")
        if not data.destination.strip():
            return Check(False, "Choose where the files should go.")
        # The parent has to exist; the destination itself is created.
        parent = Path(data.destination).parent
        if not Path(data.destination).is_dir() and not parent.is_dir():
            return Check(False, f"{parent} does not exist.")
        return Check(True)

    if step is Step.CREDENTIALS:
        # Always passable. The handoff needs Windows' own wizard and a password
        # only the user has; refusing to continue without it would block a
        # backup on something WinMigrate cannot do for them.
        return Check(True)

    if step is Step.SOFTWARE:
        # Installing is the offer, not the requirement: the page carries its
        # own way past, and a restore is finished either way. But "Install
        # them" with nothing ticked is a button that would do nothing.
        if data.software_total and not data.software_selected:
            return Check(False, "Tick the programs to install, or skip this step.")
        return Check(True)

    if step is Step.RESTORE_DONE:
        return Check(True)

    if step is Step.WELCOME:
        if not data.profile_root.strip():
            return Check(False, "Choose the profile folder to back up.")
        return Check(True)

    if step is Step.SELECT:
        if not data.selected:
            return Check(False, "Nothing is selected, so there is nothing to back up.")
        return Check(True)

    if step is Step.PASSWORDS:
        # Never a gate. Exporting passwords is optional by design -- most people
        # are signed in and have nothing to do here -- and a backup must not be
        # blocked on the one page that touches secrets.
        return Check(True)

    if step is Step.DESTINATION:
        if not data.output_path.strip():
            return Check(False, "Choose where to save the backup.")
        parent = Path(data.output_path).parent
        if not parent.is_dir():
            return Check(False, f"{parent} does not exist.")
        if data.replace_output is False:
            # Something is already at that name. Refusing here rather than
            # asking at the end: by the time a capture starts, the old backup
            # is gone whatever the answer.
            return Check(
                False,
                f"{Path(data.output_path).name} is already there. Choose another "
                "name, or tick the box to replace it.",
            )
        if not data.passphrase:
            return Check(False, "Choose a password — the backup is always locked with one.")
        if data.passphrase != data.passphrase_confirm:
            return Check(False, "The two passwords are not the same.")
        return Check(True)

    if step is Step.CONFIRM:
        # The same guard on the way out. Nothing should be able to reach the
        # encryption with an empty passphrase, whatever route it took here.
        if not data.passphrase:
            return Check(False, "Go back and choose a password.")
        return Check(True)

    if step is Step.DONE:
        return Check(True)

    # SCANNING and WORKING advance when their worker finishes, not on a click.
    return Check(False, "")


def title(step: Step) -> tuple[str, str]:
    return TITLES.get(step, (step.value.title(), ""))


def progress_steps(mode: Mode | str = Mode.BACKUP) -> tuple[Step, ...]:
    """The pages worth showing in a progress rail down the side.

    The pages that run something are folded into the step they belong to --
    nobody thinks of "scanning" and "choosing" as separate stages of a backup,
    and a rail entry that highlights for half a second is noise. Choosing the
    mode is not a stage either: by the time there is a rail to look at, that
    decision is made.
    """
    if as_mode(mode) is Mode.RESTORE:
        return (
            Step.SOURCE,
            Step.RESTORE_SELECT,
            Step.RESTORE_CONFIRM,
            Step.SOFTWARE,
            Step.RESTORE_DONE,
        )
    return (
        Step.WELCOME,
        Step.SELECT,
        Step.PASSWORDS,
        Step.CREDENTIALS,
        Step.DESTINATION,
        Step.CONFIRM,
        Step.DONE,
    )


#: Where a page that runs something is shown on the rail.
FOLDED: dict[Step, Step] = {
    Step.SCANNING: Step.WELCOME,
    Step.WORKING: Step.CONFIRM,
    Step.OPENING: Step.SOURCE,
    Step.RESTORING: Step.RESTORE_CONFIRM,
    Step.INSTALLING: Step.SOFTWARE,
}


def rail_index(step: Step, mode: Mode | str = Mode.BACKUP) -> int:
    """Which rail entry to highlight for the page currently showing."""
    target = FOLDED.get(step, step)
    rail = progress_steps(mode)
    return rail.index(target) if target in rail else 0


#: Short labels for the rail.
RAIL_LABELS: dict[Step, str] = {
    Step.WELCOME: "Start",
    Step.SELECT: "Choose",
    Step.PASSWORDS: "Passwords",
    Step.CREDENTIALS: "Sign-ins",
    Step.DESTINATION: "Where to",
    Step.CONFIRM: "Check",
    Step.DONE: "Done",
    Step.SOURCE: "Backup",
    Step.RESTORE_SELECT: "Choose",
    Step.RESTORE_CONFIRM: "Check",
    Step.SOFTWARE: "Programs",
    Step.RESTORE_DONE: "Done",
}
