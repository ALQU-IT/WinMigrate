"""Which program opens which kind of file.

"Why does my PDF open in Edge now?" is one of the most common things somebody
asks about a new computer, and one of the hardest for them to fix: the answer
is buried several screens into Settings, once per file type, and they have to
know the file type to look for.

WinMigrate reads the answers off the old machine and hands them over as a list.
It does not set them, and that is not an oversight. Windows deliberately
protects a default-app choice with a hash over the file type, the user's SID
and a timestamp; a program that writes the choice without the hash is ignored,
and one that forges the hash is doing exactly what the protection exists to
stop -- silently making itself your default browser. So the list is the
deliverable: what was set, in the user's own words, so they can set it again
in a few clicks instead of discovering it a file at a time.

What it can do, and does, is the next best thing: on the new machine it
compares the two, and for each program that should be the default for
something it opens *that program's* page in Settings > Default apps (see
:mod:`winmigrate.defaults`), where the person presses the button themselves.

Scheduled tasks are here for the same reason and are handled the same way: see
:mod:`winmigrate.scan.tasks`.
"""

from __future__ import annotations

import logging

from ..models import (
    Category,
    Followup,
    Item,
    Kind,
    Note,
    RestoreSpec,
    RestoreStrategy,
    Severity,
)
from ..platform_win import HKCU, HKLM, Environment

log = logging.getLogger(__name__)

FILE_EXTS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts"

#: The ones worth naming on a report somebody reads. A profile accumulates
#: hundreds of these, most of them for file types nobody opens by hand, and a
#: list of hundreds is a list nobody reads -- so every choice is recorded, for
#: the new machine to compare against, and only these are named in writing.
EVERYDAY_TYPES: tuple[str, ...] = (
    ".pdf", ".htm", ".html", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".rtf", ".csv", ".odt", ".ods",
    ".jpg", ".jpeg", ".png", ".gif", ".heic", ".bmp", ".tif", ".tiff", ".webp",
    ".mp3", ".wav", ".flac", ".m4a", ".mp4", ".mkv", ".avi", ".mov", ".wmv",
    ".zip", ".7z", ".rar", ".iso", ".eml", ".msg", ".epub",
)

#: Links rather than files: the default browser is whatever opens http.
URL_ASSOCIATIONS_KEY = r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations"
PROTOCOLS: tuple[str, ...] = ("http", "https", "mailto")

#: Where a program announces itself to Default apps, in either hive: a value
#: per program, naming its Capabilities key.
REGISTERED_KEY = r"Software\RegisteredApplications"

#: ProgIds that mean "whatever Windows ships", so saying them back adds nothing.
_UNINTERESTING = ("AppX",)


def scan_associations(env: Environment):
    """Return the file-association report and the follow-up that acts on it."""
    chosen = user_choices(env)
    protocols = protocol_choices(env)
    if not chosen and not protocols:
        return [], []
    record: dict = {"associations": chosen}
    if protocols:
        record["protocols"] = protocols
    # Which program each choice belongs to, by the name Default apps knows it
    # by. A ProgId can differ between two installs of the same program (a
    # per-user Brave adds a suffix), the program's name does not -- so this is
    # what the new machine matches on when the ProgId alone does not.
    index = registered_index(env)
    programs: dict[str, str] = {}
    for kind, choices in (("file", chosen), ("url", protocols)):
        for kind_name, prog_id in choices.items():
            found = index.get((kind_name.lower(), prog_id.lower())) or index.get(
                ("", prog_id.lower())
            )
            if found:
                programs[prog_id] = found[0]
    if programs:
        record["programs"] = programs
    browser = protocols.get("http")
    if browser:
        record["browser"] = {"prog_id": browser, "app": programs.get(browser, "")}

    item = Item(
        id="settings:file_associations",
        category=Category.FILE_ASSOCIATIONS,
        kind=Kind.REPORT,
        title=f"Which program opens which file ({len(chosen)})",
        record=record,
        record_public=True,
        restore=RestoreSpec(
            target="Settings > Apps > Default apps",
            strategy=RestoreStrategy.GUIDED,
            notes=["Set each in Settings; Windows does not let a program set them."],
        ),
        notes=[
            Note(
                Severity.INFO,
                "Read from this machine and written down. Windows protects these "
                "against being set by a program, which is what stops software "
                "making itself your default browser behind your back.",
            )
        ],
    )
    return [item], [_followup(chosen, record.get("browser"))]


def protocol_choices(env: Environment) -> dict[str, str]:
    """What opens web links and e-mail links: the default browser and mail app."""
    chosen: dict[str, str] = {}
    for protocol in PROTOCOLS:
        value = env.read_registry_value(
            HKCU, f"{URL_ASSOCIATIONS_KEY}\\{protocol}\\UserChoice", "ProgId"
        )
        if isinstance(value, str) and value.strip():
            chosen[protocol] = value.strip()
    return chosen


def registered_claims(env: Environment) -> list[tuple[str, str, str, str]]:
    """Every registered program's claims, as ``(name, hive, type, prog_id)``.

    The name is the one Default apps knows a program by -- "Brave", "Google
    Chrome", "Firefox-308046B0AF4A39CB" -- and the hive says whether it was
    installed for this user or for the machine, which is what Settings' link
    asks for. Types are lower-cased. The user's own registrations come first.
    """
    claims_found: list[tuple[str, str, str, str]] = []
    for hive in (HKCU, HKLM):
        apps = env.read_registry_key(hive, REGISTERED_KEY) or {}
        for name, capabilities in sorted(apps.items()):
            if not isinstance(name, str) or not isinstance(capabilities, str):
                continue
            if not name.strip() or not capabilities.strip():
                continue
            for part in ("FileAssociations", "URLAssociations"):
                claims = env.read_registry_key(hive, f"{capabilities.strip()}\\{part}") or {}
                for kind_name, prog_id in claims.items():
                    if isinstance(prog_id, str) and prog_id.strip():
                        claims_found.append((name, hive, str(kind_name).lower(), prog_id.strip()))
    return claims_found


def registered_index(env: Environment) -> dict[tuple[str, str], tuple[str, str]]:
    """The claims as ``(type, prog_id) -> (name, hive)``, ProgIds lower-cased.

    ``("", prog_id)`` holds the first program to claim a ProgId for anything,
    for a type it never listed. The user's own registrations win.
    """
    index: dict[tuple[str, str], tuple[str, str]] = {}
    for name, hive, kind_name, prog_id in registered_claims(env):
        key = prog_id.lower()
        index.setdefault((kind_name, key), (name, hive))
        index.setdefault(("", key), (name, hive))
    return index


def user_choices(env: Environment) -> dict[str, str]:
    """Every file type this user has chosen a program for.

    All of them, not only the everyday ones: the new machine compares, and a
    choice that is already the same there costs nothing. Store apps are left
    out -- those ProgIds are Windows' own (Photos, Media Player) and say
    nothing worth carrying across.
    """
    chosen: dict[str, str] = {}
    suffixes = [name for name in env.registry_subkeys(HKCU, FILE_EXTS_KEY) if name.startswith(".")]
    for suffix in sorted(set(suffixes) | set(EVERYDAY_TYPES)):
        value = env.read_registry_value(
            HKCU, f"{FILE_EXTS_KEY}\\{suffix}\\UserChoice", "ProgId"
        )
        if not isinstance(value, str) or not value.strip():
            continue
        if any(value.startswith(prefix) for prefix in _UNINTERESTING):
            continue
        chosen[suffix.lower()] = value.strip()
    return chosen


def _followup(chosen: dict[str, str], browser: dict | None = None) -> Followup:
    everyday = {suffix: program for suffix, program in chosen.items() if suffix in EVERYDAY_TYPES}
    listed = [f"{suffix} opens with {program}" for suffix, program in sorted(everyday.items())]
    if len(chosen) > len(everyday):
        listed.append(
            f"...and {len(chosen) - len(everyday)} less common type(s); WinMigrate's "
            "last page lists only the ones that differ on the new machine"
        )
    if browser and browser.get("app"):
        listed.insert(
            0,
            f"Default browser: {browser['app']} -- the button on WinMigrate's last page "
            "opens its page in Default apps; press Set default there",
        )
    return Followup(
        id="settings:file_associations:guided",
        title=f"Set which program opens which file ({len(chosen)})",
        why=(
            "Windows will not let a program change these -- the protection that "
            "stops software making itself your default browser also stops a "
            "migration tool putting your choices back. They are written down here "
            "so it is a few clicks rather than a discovery, one file at a time."
        ),
        steps=[
            "On WinMigrate's last page, press the button for each program: it "
            "opens that program's page in Settings > Default apps.",
            "Or open Settings > Apps > Default apps yourself, search for each "
            "file type below and pick the program named.",
            *listed,
        ],
        category=Category.FILE_ASSOCIATIONS,
    )
