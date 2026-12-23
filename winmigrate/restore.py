"""The restore stage: verify a bundle, put the files back, and say what is left.

Restore is the only stage that writes into a user profile, so it is the one that
has to be most careful:

* the bundle's ciphertext digest is checked **before** the passphrase is asked
  for, so transfer damage is caught without anyone typing a secret;
* every chunk is authenticated as it is read, so a truncated or altered bundle
  fails loudly rather than restoring a plausible-looking subset;
* each file is hashed as it is written and checked against the manifest, which
  catches corruption that happened on the source side before encryption;
* an interrupted restore can be re-run: files already present and matching are
  skipped, so progress is never thrown away.

What restore deliberately will **not** do is complete anything the OS gates
behind human authentication. Those become the follow-up list, reproduced from
the manifest, for the user to work through.
"""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import time
from collections.abc import Callable
from typing import Any
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import browserswap
from . import bundle as bundle_mod
from . import keepawake
from . import manifest as manifest_mod
from . import passwordcleanup
from . import relocate
from .errors import IntegrityError, ManifestError, WinMigrateError
from .models import Followup, Note, Severity
from .util import humanize, paths as pathutil

log = logging.getLogger(__name__)

ProgressCallback = Callable[[str, int], None]

COPY_CHUNK = 1024 * 1024

#: Win32 device names. Reserved in every directory, with or without a suffix.
RESERVED_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{n}" for n in range(1, 10)}
    | {f"LPT{n}" for n in range(1, 10)}
)


#: Where the files that "replace files" took the place of are kept.
REPLACED_DIR = "WinMigrate-Replaced"
#: What a file the backup only holds in part is called: "Film (damaged).mp4".
DAMAGED_LABEL = "damaged"
#: How many names a summary spells out; the log has the rest.
NAMES_SHOWN = 5


class RestoreError(WinMigrateError):
    """Restore could not proceed safely."""


class RestoreCancelled(WinMigrateError):
    """The person stopped the restore. What is on disk is whole files."""


@dataclass(slots=True)
class RestoreOptions:
    bundle: Path
    passphrase: str
    destination: Path | None = None   # defaults to the current user's profile
    dry_run: bool = False
    overwrite: bool = False           # replace files that differ, instead of keeping them
    items: tuple[str, ...] = ()       # restore only these item ids
    #: Re-apply the settings that need no identity -- Wi-Fi, network printers,
    #: mapped drives, environment variables. On by default: re-adding eleven
    #: printers by hand is not consent, it is tedium.
    apply_settings: bool = True
    #: Check the destination has room before writing anything.
    space_check: bool = True
    #: Read past damage, and put back everything that is still sound. Never the
    #: default: the result is incomplete, and that has to be somebody's choice.
    salvage: bool = False
    #: The backup's own list, when it has been read already. The window reads
    #: it to show what is inside, and reading it again is a second decrypt of
    #: the whole file before anything is written.
    manifest: dict | None = None
    #: What :func:`verify_sidecar` said, when the file has just been checked.
    integrity: tuple[bool, str | None] | None = None


@dataclass(slots=True)
class RestoreReport:
    """What restore did, and what the user still has to do."""

    bundle: Path
    destination: Path | None = None
    dry_run: bool = False
    restored_files: int = 0
    restored_bytes: int = 0
    skipped_existing: int = 0
    kept_existing: int = 0
    #: Files that had not been uploaded to a sync folder, restored beside a
    #: different file of the same name rather than instead of it.
    kept_both: int = 0
    #: Files of this machine's own that differ from the backup's, and were kept.
    kept_files: list[str] = field(default_factory=list)
    #: Files that were replaced, and the folder the old ones were moved to.
    replaced: int = 0
    replaced_dir: Path | None = None
    #: Browser profiles already used here, moved there whole.
    replaced_profiles: list[str] = field(default_factory=list)
    #: Files the backup does not hold whole: left out, or marked as damaged.
    damaged: list[str] = field(default_factory=list)
    #: Files a damaged backup no longer holds at all, not even their names.
    lost_files: int = 0
    #: The backup's own list is among what was lost.
    list_lost: bool = False
    salvaged: bool = False
    #: Folder name in the backup -> where it is on this machine, for the ones
    #: that are somewhere other than the profile (OneDrive, another drive).
    relocated: dict[str, str] = field(default_factory=dict)
    digest_mismatches: list[str] = field(default_factory=list)
    failures: list[tuple[str, str]] = field(default_factory=list)
    followups: list[Followup] = field(default_factory=list)
    artifacts: object | None = None    # reinstall.Artifacts, when there was software
    #: apply.Result for each setting re-applied, skipped or failed.
    applied: list = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)
    duration_seconds: float = 0.0
    manifest: dict | None = None
    verified: bool = False
    #: The platform_win.Environment the settings were written through -- the
    #: destination's owner's registry. Kept so that what runs after the
    #: install writes to the same account. Not part of any file.
    settings_env: object | None = None

    @property
    def ok(self) -> bool:
        return not (
            self.digest_mismatches or self.failures or self.damaged or self.lost_files
            or self.list_lost
        )


def inspect(bundle_path: os.PathLike[str] | str) -> dict:
    """Read a bundle's plaintext header. No passphrase required."""
    header, _digest, handle = bundle_mod.read_header(bundle_path)
    handle.close()
    return header


def load_sidecar(bundle_path: Path) -> dict | None:
    """Read the public sidecar manifest beside a bundle, if there is one."""
    import json  # noqa: PLC0415

    sidecar = bundle_path.with_suffix(".manifest.json")
    if not sidecar.is_file():
        return None
    try:
        return json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def verify_sidecar(bundle_path: Path) -> tuple[bool, str | None]:
    """Check the bundle against its sidecar manifest, if one is beside it.

    Returns ``(checked, error)``. A missing sidecar is not an error -- the AEAD
    tags still authenticate everything -- but its digest lets damage be caught
    before a passphrase is entered.
    """
    sidecar = bundle_path.with_suffix(".manifest.json")
    if not sidecar.is_file():
        return False, None
    import json  # noqa: PLC0415

    try:
        data = json.loads(sidecar.read_text(encoding="utf-8"))
        expected = data.get("bundle", {}).get("ciphertext", {}).get("sha256")
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"could not read {sidecar.name}: {exc}"
    if not expected:
        return False, None
    try:
        bundle_mod.verify_ciphertext(bundle_path, expected)
    except IntegrityError as exc:
        return True, str(exc)
    return True, None


@dataclass(slots=True)
class _Run:
    """What one restore carries from file to file."""

    options: RestoreOptions
    report: RestoreReport
    destination: Path
    #: Archive prefix -> the folder it goes to, for the folders Windows moves.
    folders: dict[str, Path]
    cancel: Any = None
    #: Archive name -> SHA-256 of what is on disk now.
    written: dict[str, str] = field(default_factory=dict)
    #: Every archive name the backup still gave up.
    seen: set[str] = field(default_factory=set)
    #: Archive names that cannot be compared with the backup's record.
    unverifiable: set[str] = field(default_factory=set)
    #: The browser profiles, which go back whole. See browserswap.
    browsers: browserswap.Swaps = field(default_factory=lambda: browserswap.Swaps(""))

    def check_cancelled(self) -> None:
        if self.cancel is not None and self.cancel.is_set():
            raise RestoreCancelled("the restore was stopped")


def restore(
    options: RestoreOptions, progress: ProgressCallback | None = None, cancel=None
) -> RestoreReport:
    """Restore a bundle onto this machine.

    ``cancel`` is a :class:`threading.Event`. Once it is set this stops at the
    next chunk, removes the file it was in the middle of, and raises
    :class:`RestoreCancelled`. Running the restore again finishes the rest.
    """
    started = time.monotonic()
    bundle_path = Path(os.fspath(options.bundle))
    if not bundle_path.is_file():
        raise RestoreError(f"bundle not found: {bundle_path}")

    report = RestoreReport(bundle=bundle_path, dry_run=options.dry_run, salvaged=options.salvage)
    checked, error = options.integrity or verify_sidecar(bundle_path)
    report.verified = checked and not error
    if error:
        if not options.salvage:
            raise IntegrityError(error)
        log.warning("restoring from a damaged backup, as asked: %s", error)
    if not checked:
        report.notes.append(
            Note(
                Severity.INFO,
                "no sidecar manifest beside the bundle; integrity rests on the "
                "bundle's own authentication tags",
            )
        )

    destination = Path(os.fspath(options.destination)) if options.destination else _default_profile()
    report.destination = destination
    # Everything that can refuse this backup refuses it here, before a file is
    # written. Found out afterwards, it cost the settings and the report.
    listing = _listing_before(bundle_path, options)
    folders = relocate.known_folder_targets(
        listing, destination, settings_environment(destination)
    )
    if not options.dry_run and options.space_check:
        short = space_shortfall(listing, destination, options.items, folders)
        if short is not None:
            raise RestoreError(
                f"not enough free space at {short.where}: putting this back needs about "
                f"{humanize.bytes_(short.needed)} and only {humanize.bytes_(short.free)} is "
                "free. Free some space, restore somewhere else, choose fewer items, or "
                "pass --no-space-check to try anyway."
            )
    prefixes = _selected_prefixes(options, bundle_path)
    run = _Run(
        options, report, destination, folders, cancel,
        browsers=browserswap.Swaps(browserswap.backup_id(bundle_path)),
    )
    padded = _damaged_members(listing)

    with keepawake.KeepAwake("restore"):
        with _open_bundle(bundle_path, options) as reader:
            for info, stream in reader.members():
                run.check_cancelled()
                run.seen.add(info.name)
                if info.name == manifest_mod.MANIFEST_ARCHIVE_NAME and stream is not None:
                    report.manifest = _final_manifest(stream, report)
                    continue
                if prefixes is not None and not _wanted(info.name, prefixes):
                    continue
                if info.isdir():
                    _restore_folder(info, run)
                elif info.isfile() and stream is not None:
                    _restore_member(info, stream, run, progress, info.name in padded)

        if report.manifest is None:
            if not options.salvage:
                raise IntegrityError(
                    "the bundle contains no manifest: it is incomplete or not a WinMigrate bundle"
                )
            report.manifest = _stand_in_manifest(listing, report)
        if options.salvage:
            _find_what_is_lost(run, prefixes)
        _check_digests(run)
        if not options.dry_run:
            browserswap.finish(run.browsers)
        _summarise(report)
        _collect_followups(report)
        run.check_cancelled()  # the last moment: settings are put back in one go
        if not options.dry_run:
            relocate.translate_profile_paths(report.manifest, destination)
            _write_reinstall_artifacts(report, destination)
            if options.apply_settings:
                _apply_settings(report, destination, options.items)
                _settle_followups(report)
            try:
                # Unpacked into some other folder, the files are left to whoever
                # asked for that, like the settings.
                if is_profile(destination):
                    passwordcleanup.after_restore(
                        report, destination, settings_environment(destination)
                    )
            except Exception:  # noqa: BLE001 -- the restore itself already succeeded
                log.warning("could not see to the password files", exc_info=True)
    report.duration_seconds = time.monotonic() - started
    return report


def _open_bundle(bundle_path: Path, options: RestoreOptions):
    if options.salvage:
        from .salvage import SalvageReader  # noqa: PLC0415

        return SalvageReader(bundle_path, options.passphrase)
    return bundle_mod.BundleReader(bundle_path, options.passphrase)


def _listing_before(bundle_path: Path, options: RestoreOptions) -> dict[str, Any]:
    """What is known about the backup's contents before it is opened.

    The authoritative list is the last member of the stream. The window has
    read it already and hands it over; otherwise the plaintext sidecar will do,
    which lists everything but the paths of the secret items. A backup in a
    format this version cannot read is refused here.
    """
    manifest_mod.check_schema_version(inspect(bundle_path).get("schema_version"))
    if options.manifest is not None:
        return options.manifest
    sidecar = load_sidecar(bundle_path)
    if not isinstance(sidecar, dict):
        # Only the backup itself knows, then: which folder is the Desktop, how
        # much room it all needs, whether the list can be used at all. One more
        # pass over the file, and only when its companion has been left behind.
        try:
            return read_manifest(bundle_path, options.passphrase, salvage=options.salvage)
        except IntegrityError:
            if options.salvage:
                return {}
            raise
    try:
        manifest_mod.validate(sidecar)
    except ManifestError:
        # Only the copy beside the backup may be at fault, and it is the one
        # that matters least.
        log.warning("the listing beside the backup is not sound", exc_info=True)
        manifest_mod.drop_repeated_items(sidecar)
        manifest_mod.drop_unusable_items(sidecar)
    return sidecar


def _final_manifest(stream, report: RestoreReport) -> dict | None:
    """The backup's own list, with anything unusable in it left out.

    By now every file is on disk, so a fault in the list is worth a line in the
    report and never the report itself.
    """
    data = stream.read()
    if getattr(stream, "damaged", False):
        return None
    manifest = _load_manifest(data)
    repeated = manifest_mod.drop_repeated_items(manifest)
    if repeated:
        log.warning("the backup lists %d item(s) twice: %s", len(repeated), ", ".join(repeated))
        report.notes.append(Note(
            Severity.INFO,
            f"the backup listed {len(repeated)} item(s) twice; each was restored once",
            "A known fault in older versions when a backup was started a second "
            "time. Nothing is missing because of it.",
        ))
    faults = manifest_mod.drop_unusable_items(manifest)
    if faults:
        log.warning("%d unusable entries in the backup's list: %s", len(faults), "; ".join(faults))
        report.notes.append(Note(
            Severity.WARNING,
            f"{len(faults)} of the entries in the backup's list could not be used",
            "The files are back; settings recorded in those entries are not. "
            + "; ".join(faults[:NAMES_SHOWN]),
        ))
    return manifest


def _stand_in_manifest(listing: dict[str, Any], report: RestoreReport) -> dict:
    """For a damaged backup whose own list is lost: the copy beside it."""
    report.list_lost = True
    report.notes.append(Note(
        Severity.WARNING,
        "the backup's own list of its contents is lost to the damage",
        "The files that could be read are back. Some settings and part of the "
        "program list may be missing."
        + ("" if listing else " How many files are missing cannot be told."),
    ))
    return listing or {"items": [], "followups": []}


def _find_what_is_lost(run: _Run, prefixes: list[str] | None) -> None:
    """Count the files a damaged backup no longer even names.

    Damage in a compressed stretch takes the names of the files in it along,
    so nothing went past for them. The list knows how many there were.
    """
    lost = 0
    named: list[str] = []
    for item in (run.report.manifest or {}).get("items", []):
        archive_path = str(item.get("archive_path") or "")
        expected = int(item.get("file_count") or 0)
        if not archive_path or not expected or item.get("action") != "capture":
            continue
        if prefixes is not None and archive_path not in prefixes:
            continue
        here = sum(
            name == archive_path or name.startswith(f"{archive_path}/") for name in run.seen
        )
        if here < expected:
            lost += expected - here
            named.append(f"{expected - here:,} from {item.get('title') or archive_path}")
            # Compared with its record, the rest would be called corrupt.
            run.unverifiable.add(f"{archive_path}/")
    if lost:
        run.report.lost_files = lost
        run.report.notes.append(Note(
            Severity.WARNING,
            f"{humanize.count(lost, 'file')} could not be recovered from the damaged backup",
            f"{'; '.join(named[:NAMES_SHOWN])}. Copy them again from the old machine if you can",
        ))


def _damaged_members(listing: dict[str, Any]) -> set[str]:
    """Archive names of files the *capture* could only read in part.

    They are in the backup padded with zeros, so that everything after them
    stays readable, and are named in the item's ``damaged_files``.
    """
    found: set[str] = set()
    for item in listing.get("items", []):
        if not isinstance(item, dict) or not isinstance(item.get("damaged_files"), list):
            continue
        archive_path = str(item.get("archive_path") or "")
        for name in item["damaged_files"]:
            found.add(archive_path if item.get("kind") == "file" else f"{archive_path}/{name}")
    return found


#: Where the Wi-Fi profiles land, matching the archive prefix capture uses.
WIFI_RESTORE_DIR = "WinMigrate-WiFi"

#: And where the desktop background lands. It stays on disk after the restore
#: rather than being set and deleted: Windows reads the file every time it
#: draws the desktop, so deleting it is deleting the background.
WALLPAPER_RESTORE_DIR = "WinMigrate-Wallpaper"

#: Categories whose files a running program keeps open, and what to call it.
#: A browser is named from the item's own title, which carries it.
HELD_OPEN: dict[str, str] = {
    "browser_profile": "",
    "browser_passwords": "",
    "outlook": "Outlook",
    "notepad": "Notepad",
}


def programs_to_close(manifest: dict[str, Any], wanted: tuple[str, ...] = ()) -> list[str]:
    """Programs whose own working files this restore would write over.

    Restoring a browser profile into a running browser is the one way this
    tool can damage something: the browser holds those files open, rewrites
    them on its own schedule, and half its database arriving underneath it is
    worse than the restore simply failing. The capture side has always said to
    close things for a cleaner copy; the restore side said nothing, and it is
    the side where it matters.

    Read from the plaintext sidecar as happily as from the manifest -- a
    redacted stub keeps its category and title, which is all this needs.
    """
    names: set[str] = set()
    for item in manifest.get("items", []):
        if not isinstance(item, dict):
            continue
        if item.get("action") != "capture":
            continue
        if wanted and item.get("id") not in wanted:
            continue
        label = HELD_OPEN.get(str(item.get("category", "")))
        if label is None:
            continue
        if label:
            names.add(label)
            continue
        # A browser: its title is "Google Chrome — Person 1", and the program
        # is the half in front.
        title = str(item.get("title", "")).split("—")[0].strip()
        if title:
            names.add(title)
    return sorted(names)


def profiles_already_here(
    manifest: dict[str, Any], destination: Path, wanted: tuple[str, ...] = ()
) -> list[str]:
    """Browser profiles this restore would put back in place of ones already in use.

    Opening a browser on the new machine -- and Edge comes with Windows and
    usually has been, if only to get past its welcome page -- makes a profile
    there. It is moved aside as a whole (see :mod:`winmigrate.browserswap`), and
    somebody who has been using it should hear that before it happens.

    Returns the titles of the affected profiles, for a warning. Asked of the
    manifest rather than the sidecar: browser profiles are encrypted-only, and
    their entries in the plaintext listing carry no path to check.
    """
    found: list[str] = []
    for item in manifest.get("items", []):
        if not isinstance(item, dict) or item.get("action") != "capture":
            continue
        if str(item.get("category", "")) != "browser_profile":
            continue
        if item.get("kind") not in ("tree", None):
            continue
        if wanted and item.get("id") not in wanted:
            continue
        archive_path = item.get("archive_path")
        if not archive_path:
            continue
        folder = _target_for(str(archive_path), destination)
        if folder is None:
            continue
        if browserswap.in_use(folder):
            title = str(item.get("title") or item.get("id") or "a browser profile")
            found.append(title)
    return sorted(found)


#: Which record each kind of applied setting comes from, and so which follow-up
#: it answers. The follow-up's id is the record's with ``:guided`` on the end --
#: :func:`winmigrate.scan.syssettings._guided_followup` mints it that way, and a
#: test holds the two conventions together, because a seam that only a string
#: match joins is exactly where this kind of thing rots.
APPLIED_KINDS: dict[str, str] = {
    "settings:env_vars": "env",
    "settings:mapped_drives": "drive",
    "settings:printers": "printer",
    "wifi:restore": "wifi",
}

GUIDED_SUFFIX = ":guided"
#: The one follow-up this answers that has an id of its own.
WIFI_FOLLOWUP = "wifi:restore"


def _record_wanted(item_id: str, wanted: tuple[str, ...]) -> bool:
    """Is this record part of what the restore was asked for?

    Named, or -- for a browser's list of profiles -- implied. Nobody selects
    that list; they select profiles, and a profile put back without its entry in
    the list is on disk and invisible to the browser. The window adds every
    record to its selection anyway, but "--item browser:brave:profile-1" on the
    command line names the profile alone, and would have brought it back
    exactly as invisible as the bug the list exists to fix.
    """
    if item_id in wanted:
        return True
    if item_id.startswith("browser:") and item_id.endswith(":profile_list"):
        prefix = item_id.rsplit(":", 1)[0] + ":"
        return any(w.startswith(prefix) for w in wanted)
    return False


def _chosen_profiles(item_id: str, record: dict[str, Any], wanted: tuple[str, ...]) -> dict:
    """The browser's profile list, narrowed to the profiles this restore put back.

    The list is not something the user ticks -- it has no files of its own --
    but the profiles in it are. Applied whole, a profile left unticked would
    still be renamed on the new machine whenever a folder of the same name was
    already there, which is most often the one every browser starts with.
    """
    if not wanted:
        return record
    from .scan.browsers import _slug  # noqa: PLC0415

    key = item_id.split(":")[1]
    wanted_set = set(wanted)
    profiles = {
        folder: entry
        for folder, entry in (record.get("profiles") or {}).items()
        if f"browser:{key}:{_slug(folder)}" in wanted_set
    }
    return {**record, "profiles": profiles}


def _start_menu_record(record: dict[str, Any] | None, destination: Path) -> dict | None:
    """The Start-menu record, told where the restore put its file.

    The layout travels as an ordinary bundle member, so it is already on disk
    by the time the settings are applied -- under another name, beside where it
    belongs. The applier decides whether it goes there.
    """
    if not isinstance(record, dict):
        return None
    from .scan.shell import START_LAYOUT  # noqa: PLC0415

    return {**record, "restored_path": str(destination.joinpath("AppData", "Local", *START_LAYOUT))}


def _restored_wallpaper(record: dict[str, Any], destination: Path) -> Path | None:
    """The background image this restore just wrote, if it wrote one.

    The name comes from the record rather than from whatever is in the folder:
    a restore into a destination that already holds an older WinMigrate-Wallpaper
    would otherwise pick up the previous migration's picture.
    """
    name = str(record.get("file_name") or "").strip()
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        return None
    candidate = destination / WALLPAPER_RESTORE_DIR / name
    return candidate if candidate.is_file() else None


def _settle_followups(report: RestoreReport) -> None:
    """Take back the instructions the restore has just carried out.

    The follow-up list is written when the *backup* is made, and nothing at
    that point knows what the restore will manage on its own. So a machine
    whose drives had been re-mapped and whose variables had been set two
    seconds earlier was still told, under a heading reading "These need you
    rather than the tool", to go and do both by hand.

    That is worse than saying nothing. It sends someone to redo finished work,
    and in doing so it buries the one line among them that really was left
    undone. A restore report has one job -- to say what happened -- and a list
    that cannot tell "done" from "your turn" is not doing it.
    """
    from .apply import Outcome  # noqa: PLC0415 -- keeps the import off the scan path

    by_kind: dict[str, list] = {}
    for result in report.applied:
        by_kind.setdefault(result.kind, []).append(result)

    kept: list[Followup] = []
    for followup in report.followups:
        record_id = followup.id.removesuffix(GUIDED_SUFFIX)
        if record_id == followup.id and record_id != WIFI_FOLLOWUP:
            kept.append(followup)
            continue
        results = by_kind.get(APPLIED_KINDS.get(record_id, ""), [])
        if not results:
            # Nothing was even attempted for it: a dry run, --no-apply-settings,
            # a record this restore did not select, or a category the tool does
            # not apply. The instruction stands.
            kept.append(followup)
            continue
        left = [r for r in results if r.outcome is not Outcome.APPLIED]
        if not left:
            log.info("%s was re-applied in full; dropping its follow-up", record_id)
            continue
        kept.append(_remaining_followup(followup, len(results) - len(left), left))
    report.followups = kept


def _remaining_followup(followup: Followup, done: int, left: list) -> Followup:
    """The same follow-up, narrowed to the part the tool could not do.

    Names the setting and never its value. An environment variable can hold a
    token -- that is why its record is encrypted-only -- and a follow-up is
    read off a screen and pasted into chat logs.

    The original by-hand steps come back only when something actually *failed*.
    When the rest were left on purpose -- a user PATH that describes where
    software lived on the old machine -- "set each with setx" is not advice
    that was merely unnecessary, it is advice that breaks the new machine.
    """
    import re  # noqa: PLC0415

    from .apply import Outcome  # noqa: PLC0415

    total = done + len(left)
    base = re.sub(r"\s*\(\d+\)\s*$", "", followup.title)
    failed = [r for r in left if r.outcome is Outcome.FAILED]
    steps = [f"{r.name} -- {r.detail}" if r.detail else r.name for r in left]
    if failed:
        steps.extend(followup.steps)
    return replace(
        followup,
        title=f"{base} -- {len(left)} of {total} still to do",
        why=(
            f"{done} of {total} were re-applied by the restore itself. "
            "These were not, for the reason against each."
            if done
            else "The restore applied none of these. The reason is against each."
        ),
        steps=steps,
    )


def _apply_settings(report: RestoreReport, destination: Path, wanted: tuple[str, ...] = ()) -> None:
    """Re-apply the settings that need no identity.

    Deliberately last: files first, then the settings that point at them. And
    deliberately forgiving -- a printer whose driver is missing is a line in the
    report, not a failed restore. The files are already on disk by this point
    and nothing here can take them away again.

    ``wanted`` is the restore's item selection, if it made one. "Put back just
    my Desktop" is a sentence about one folder, and it used to add eleven
    printers and rewrite the user's environment variables as well, because the
    records were read straight out of the manifest without asking what the
    restore had been asked for.
    """
    from . import apply as apply_mod  # noqa: PLC0415 -- keeps the import off the scan path

    manifest = report.manifest or {}
    records = {
        item.get("id"): item.get("record")
        for item in manifest.get("items", [])
        if isinstance(item, dict) and isinstance(item.get("record"), dict)
        and (not wanted or _record_wanted(str(item.get("id")), wanted))
    }

    env = settings_environment(destination)
    report.settings_env = env
    old_profile = relocate.old_profile(manifest)
    other = bool(getattr(env, "other_account", False))
    if other:
        _note_other_account(report, env)

    applied = report.applied
    artifacts = report.artifacts
    install_folder = (
        Path(str(artifacts.directory)) if artifacts is not None
        else destination / "WinMigrate-Reinstall"
    )
    wifi_dir = destination / WIFI_RESTORE_DIR

    def connections() -> None:
        # Wi-Fi networks, printers and network drives are added for whoever
        # runs the command, and there is no way to add them on someone else's
        # behalf. Adding them for the administrator would put them in the
        # wrong account and report them as done.
        for present, kind, what in (
            (wifi_dir.is_dir() and any(wifi_dir.glob("*.xml")), "wifi", "Wi-Fi networks"),
            ("settings:printers" in records, "printer", "printers"),
            ("settings:mapped_drives" in records, "drive", "network drives"),
        ):
            if present:
                applied.append(apply_mod.Result(
                    kind, what, apply_mod.Outcome.SKIPPED,
                    "these are added for the account running WinMigrate, which is not "
                    "the one being restored; run the restore again from that account "
                    "without administrator rights to add them",
                ))

    def with_record(record_id: str, function, *extra, **options):
        """One step of the list below, for a record this restore has."""
        def step() -> None:
            if record_id in records:
                applied.extend(function(records[record_id], *extra, **options))
        return step

    def browsers() -> None:
        # Dynamic ids -- one per Chromium browser -- so matched by shape.
        for item_id, record in sorted(records.items()):
            if item_id.startswith("browser:") and item_id.endswith(":profile_list"):
                applied.extend(apply_mod.apply_browser_profiles(
                    _chosen_profiles(item_id, record, wanted), destination
                ))

    def windhawk() -> None:
        archive = apply_mod.windhawk_archive(install_folder)
        if archive is not None:
            applied.append(apply_mod.apply_windhawk(archive, env=env))

    def app_registry() -> None:
        for path in app_registry_files(manifest, destination, wanted):
            applied.append(apply_mod.apply_app_registry(
                path, env=env, moved=(old_profile, destination)
            ))

    def wallpaper() -> None:
        record = records.get("settings:wallpaper")
        if record is not None:
            applied.extend(apply_mod.apply_wallpaper(
                record, _restored_wallpaper(record, destination), env=env
            ))

    def shortcuts() -> None:
        later = bool(getattr(artifacts, "winget_import", None))
        applied.extend(
            result for result in apply_mod.repair_shortcuts(env, destination, old_profile)
            # What is missing now may be about to be installed.
            if not (later and result.outcome is apply_mod.Outcome.SKIPPED)
        )

    def layout() -> None:
        taskbar = records.get("shell:taskbar")
        results = apply_mod.apply_shell_layout(
            taskbar,
            records.get("shell:desktop_layout"),
            _start_menu_record(records.get("shell:start_menu"), destination),
            env=env,
            destination=destination,
            refresh=apply_mod.explorer_reads(applied),
        )
        applied.extend(results)
        taskbar_set = any(
            result.name == "your taskbar" and result.outcome is apply_mod.Outcome.APPLIED
            for result in results
        )
        if taskbar_set and getattr(artifacts, "winget_import", None):
            # Programs are about to be installed that some of these pins
            # point at. See apply.keep_taskbar_for_later.
            apply_mod.keep_taskbar_for_later(env, taskbar, install_folder)

    steps: list[tuple[str, Any]] = [("connections", connections)] if other else [
        ("Wi-Fi networks", lambda: applied.extend(apply_mod.apply_wifi(wifi_dir))),
        ("printers", with_record("settings:printers", apply_mod.apply_printers)),
        ("network drives", with_record(
            "settings:mapped_drives", apply_mod.apply_mapped_drives,
            runner=apply_mod.desktop_runner(env),
        )),
    ]
    steps += [
        ("environment variables",
         with_record("settings:env_vars", apply_mod.apply_environment, env=env)),
        ("browser profiles", browsers),
        ("login programs", with_record("settings:startup_run", apply_mod.apply_startup, env=env)),
        ("startup switches",
         with_record("settings:startup_choices", apply_mod.apply_startup_choices, env=env)),
        ("Windows preferences",
         with_record("settings:personalization", apply_mod.apply_personalization, env=env)),
        ("notifications",
         with_record("settings:notifications", apply_mod.apply_notifications, env=env)),
        ("Windhawk mods", windhawk),
        ("program settings", app_registry),
        ("the desktop background", wallpaper),
        ("shortcuts", shortcuts),
        # Last, because it ends by restarting Explorer, and Explorer reads the
        # taskbar's and the desktop's settings only when it starts. Restarted
        # before the rest were written, it showed the new machine's own.
        ("the taskbar and desktop", layout),
    ]
    broken: list[str] = []
    for title, step in steps:
        # Each on its own: one step that trips must not cost the ones after it.
        try:
            step()
        except Exception as exc:  # noqa: BLE001 -- the restore itself already succeeded
            log.warning("could not re-apply %s", title, exc_info=True)
            broken.append(f"{title} ({type(exc).__name__}: {exc})")
    if broken:
        report.notes.append(
            Note(
                Severity.WARNING,
                "some settings could not be re-applied automatically",
                f"{'; '.join(broken)}. The follow-up list has them.",
            )
        )

    # One line per setting, because this is the question people actually ask
    # afterwards -- "why is my drive not mapped?" -- and the report on screen
    # is gone by the time they ask it. Names only: a variable's name says which
    # setting this was, and its value is the part that can hold a token.
    for result in report.applied:
        log.info(
            "re-apply %s %s: %s%s",
            result.kind, result.name, result.outcome.value,
            f" ({result.detail})" if result.detail else "",
        )

    failures = [result for result in report.applied if not result.ok]
    if failures:
        report.notes.append(
            Note(
                Severity.WARNING,
                f"{len(failures)} setting(s) could not be re-applied",
                "They are listed in the report; each can be done by hand.",
            )
        )


def app_registry_files(
    manifest: dict[str, Any], destination: Path, wanted: tuple[str, ...] = ()
) -> list[Path]:
    """Each program's registry settings that this restore put on disk."""
    from .scan import appregistry  # noqa: PLC0415

    found: list[Path] = []
    for item in manifest.get("items", []):
        if not isinstance(item, dict):
            continue
        item_id = str(item.get("id", ""))
        if not item_id.startswith(appregistry.ID_PREFIX) or item.get("action") != "capture":
            continue
        if wanted and item_id not in wanted:
            continue
        archive = str(item.get("archive_path") or "")
        if not archive.startswith(appregistry.ARCHIVE_PREFIX + "/"):
            continue
        path = _target_for(archive, destination)
        if path is not None and path.is_file():
            found.append(path)
    return found


def settings_environment(destination: Path):
    """Where a restore into ``destination`` writes its settings.

    The registry of whoever owns that profile -- which is not the account this
    runs as when somebody started WinMigrate "as administrator" with another
    account's password. See :mod:`winmigrate.accounts`. Off Windows, and in the
    test suite, this is whatever :meth:`Environment.live` is.
    """
    from . import accounts  # noqa: PLC0415
    from .platform_win import Environment  # noqa: PLC0415

    try:
        env = accounts.for_profile(destination)
    except Exception:  # noqa: BLE001 -- never let this cost the settings
        log.warning("could not tell whose profile %s is", destination, exc_info=True)
        return Environment.live()
    # Only somebody else's profile moves anything. A restore into a folder
    # that is nobody's profile -- D:\Restored -- still writes its settings to
    # this account, and has to be judged against this account's real folders:
    # an environment rooted at the destination would say the taskbar's
    # shortcuts are exactly where Explorer looks, whatever the destination.
    return env if env.other_account else Environment.live()


def is_profile(destination: Path) -> bool:
    """Is this folder the profile whose settings a restore into it would write?

    When it is not, the files go there and the settings would still go to this
    account, which is not what unpacking a backup into a folder asks for.
    """
    return relocate.is_a_profile(destination, settings_environment(destination))


def can_be_salvaged(bundle_path: Path, passphrase: str) -> bool:
    """Does the passphrase open this backup, damaged as it is?

    Tells damage from a mistyped passphrase, which the ordinary reader cannot
    when it is the beginning of the file that is damaged.
    """
    from .salvage import SalvageReader  # noqa: PLC0415

    try:
        with SalvageReader(bundle_path, passphrase) as reader:
            return next(iter(reader.members()), None) is not None
    except (WinMigrateError, OSError):
        return False


def _note_other_account(report: RestoreReport, env) -> None:
    """Say, in the report, that this ran as somebody other than the owner."""
    if getattr(env, "personal_registry_unreachable", False):
        report.notes.append(Note(
            Severity.WARNING,
            f"{report.destination} belongs to an account that is not signed in, so "
            "its settings (background, taskbar, login programs and the rest) were "
            "not put back. Sign in to that account and run the restore again; "
            "files already restored are skipped.",
        ))
        return
    report.notes.append(Note(
        Severity.WARNING,
        f"WinMigrate ran as a different account from the owner of "
        f"{report.destination}. Their settings were written to their own account, "
        "and some -- the background, the taskbar -- show only after they sign out "
        "and back in. Wi-Fi networks, printers and network drives were left for them.",
    ))


def _default_profile() -> Path:
    """Where a restore goes when it was not told: the profile of the person here.

    Which is not this process's own when it was started "as administrator"
    from a standard account -- see :mod:`winmigrate.accounts`. The window asks
    the same question for the folder it offers.
    """
    own = Path(os.environ.get("USERPROFILE") or os.path.expanduser("~"))
    try:
        from . import accounts  # noqa: PLC0415
        from .platform_win import Environment  # noqa: PLC0415

        other = accounts.desktop_profile(Environment.live())
    except Exception:  # noqa: BLE001 -- not knowing leaves it as it was
        return own
    return other if other is not None and other.is_dir() else own


def _load_manifest(data: bytes) -> dict:
    import json  # noqa: PLC0415

    try:
        manifest = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError(f"the bundle's manifest is unreadable: {exc}") from exc
    if not isinstance(manifest, dict):
        raise IntegrityError("the bundle's manifest is unreadable: it is not a list of items")
    return manifest


# --- putting one file back --------------------------------------------------
def _restore_folder(info, run: _Run) -> None:
    """A folder that was empty on the old machine: nothing else recreates it."""
    target = _target_for(info.name, run.destination, run.folders)
    if target is None or run.options.dry_run:
        return
    try:
        _make_folder(target)
    except OSError as exc:
        run.report.failures.append((str(target), exc.strerror or str(exc)))


def _restore_member(
    info, stream, run: _Run, progress: ProgressCallback | None, padded: bool = False
) -> None:
    """Put one file back, and say so -- whatever happened to it.

    Every file reports its bytes when it is done with, not only the ones
    written. A restore run a second time finds everything already there and
    writes nothing; when only writes reported, its page sat on whatever the
    first run had last said, for the whole time it took to compare 6.7 GB,
    and looked stuck.
    """
    for prefix, folder in run.folders.items():
        if info.name.startswith(f"{prefix}/"):
            run.report.relocated[prefix.rsplit("/", 1)[-1]] = str(folder)
    shown = _restore_one(info, stream, run, padded)
    if progress is not None:
        progress(shown or info.name.rsplit("/", 1)[-1], info.size)


def _restore_one(info, stream, run: _Run, padded: bool) -> str | None:
    """The work of :func:`_restore_member`. Returns the name to show for it.

    What to do is decided first, from reading the file that is already there
    alongside the one coming in; only then is anything written, and then to a
    temporary name, so an interrupted write never leaves half a file that the
    next run would take for finished work.
    """
    report, options = run.report, run.options
    target = _target_for(info.name, run.destination, run.folders)
    if target is None:
        run.unverifiable.add(info.name)
        report.failures.append((info.name, "Windows does not allow a file of this name"))
        return None
    swap = _browser_profile(info.name, run)
    if swap is not None and not swap.clear:
        run.unverifiable.add(info.name)
        return target.name
    if _is_start_layout(info.name):
        # Never straight over the one here: whether it may be used at all
        # depends on the Windows release. See apply._put_back_start_menu.
        from .scan.shell import START_LAYOUT_STAGED  # noqa: PLC0415

        target = target.with_name(START_LAYOUT_STAGED)
        if not options.dry_run:
            _discard(target)
    keep_both = _is_unsynced(info.name) and not options.overwrite
    # The name the file has in the folder, whichever copy ``target`` becomes:
    # a second copy is named after this, never after the first copy.
    named = target
    if padded:
        # Part of it is zeros. Beside a good copy it does no harm, and it may
        # be the only one there is; in place of a good copy it is a loss.
        target = _beside(named, info.size, label=DAMAGED_LABEL)

    size_here = _size_of(target)
    beside = False
    if size_here is not None and size_here != info.size:
        if keep_both:
            target, beside = _beside(named, info.size), True
            size_here = _size_of(target)
        elif not options.overwrite:
            return _keep(run, info, target)

    temporary = target.with_name(_temporary_name(target.name))
    compared = target
    digest = hashlib.sha256()
    try:
        head = b""
        if size_here is not None:
            matched, head = _read_alongside(stream, target, digest, run)
            if head is None:
                # Byte for byte what is already on disk: nothing to write, and
                # the digest is known, so verifying need not read it again.
                if getattr(stream, "damaged", False):
                    return _lost(run, info, named)
                report.skipped_existing += 1
                run.written[info.name] = digest.hexdigest()
                if not options.dry_run:
                    _set_details(target, info, only_older=True)
                return target.name
            if keep_both:
                target, beside = _beside(named, info.size), True
            elif not options.overwrite and not padded:
                return _keep(run, info, target)
        else:
            matched = 0

        if options.dry_run:
            while stream.read(COPY_CHUNK):
                run.check_cancelled()
            if getattr(stream, "damaged", False):
                return _lost(run, info, named)
        else:
            _make_folder(target.parent)
            with open(pathutil.extended(temporary), "wb") as handle:
                if matched:
                    _copy_start(compared, matched, handle)
                block = head
                while block or (block := stream.read(COPY_CHUNK)):
                    run.check_cancelled()
                    if block is not head:
                        digest.update(block)
                    handle.write(block)
                    block = b""
            if getattr(stream, "damaged", False):
                _discard(temporary)
                return _lost(run, info, named)
            if keep_both and beside:
                target = _beside(named, info.size, digest.hexdigest())
                if _same_contents(target, digest.hexdigest()):
                    # A previous run already put this copy beside it.
                    _discard(temporary)
                    report.skipped_existing += 1
                    run.written[info.name] = digest.hexdigest()
                    return target.name
            _set_details(temporary, info)
            kept = _set_aside(target, info.name, run) if _size_of(target) is not None else None
            try:
                os.replace(pathutil.extended(temporary), pathutil.extended(target))
            except OSError:
                if kept is not None:  # nothing took its place, so it goes back
                    shutil.move(pathutil.extended(kept), pathutil.extended(target))
                    report.replaced -= 1
                raise
            run.written[info.name] = digest.hexdigest()
    except RestoreCancelled:
        _discard(temporary)
        raise
    except OSError as exc:
        # A part-file left in someone's Documents folder is litter, and the next
        # run would write over it anyway.
        _discard(temporary)
        report.failures.append((str(target), exc.strerror or str(exc)))
        run.unverifiable.add(info.name)
        log.warning("could not restore %s: %s", target, exc)
        return target.name

    report.restored_files += 1
    report.restored_bytes += info.size
    if padded:
        report.damaged.append(str(target))
    if beside:
        _note_kept_both(report, named.name, target)
    return target.name


def _browser_profile(archive_name: str, run: _Run) -> browserswap.Swap | None:
    """The browser profile this file is part of, with the way cleared for it.

    Decided once per profile, at its first file: a profile already used on this
    machine is moved aside whole, unless it is the one an earlier run of this
    same restore put there.
    """
    root = browserswap.profile_root(archive_name)
    if root is None or run.options.dry_run:
        return None
    swap = run.browsers.known.get(root)
    if swap is not None:
        return swap
    target = _target_for(root, run.destination, run.folders)
    if target is None:
        return None
    swap = run.browsers.known[root] = browserswap.Swap(root, target)
    if not browserswap.in_use(target) or browserswap.came_from(target) == run.browsers.backup:
        return swap
    aside = _target_for(root, _replaced_folder(run))
    browserswap.make_way(swap, aside)
    if swap.clear:
        run.report.replaced_profiles.append(str(target))
    else:
        run.report.failures.append((
            str(target),
            "this browser profile could not be moved out of the way, most likely because the "
            "browser is running, and was left as it is; close the browser (also in the "
            "notification area) and restore again",
        ))
    return swap


def _keep(run: _Run, info, target: Path) -> str:
    """The person's own version stays, so the backup's cannot be checked."""
    run.unverifiable.add(info.name)
    run.report.kept_existing += 1
    run.report.kept_files.append(str(target))
    log.info("kept the existing %s: it differs from the backup's copy", target)
    return target.name


def _lost(run: _Run, info, target: Path) -> str:
    """Part of this file is gone from the backup. Nothing is written for it."""
    run.unverifiable.add(info.name)
    run.report.damaged.append(str(target))
    log.warning("%s is damaged in the backup and was left out", target)
    return target.name


def _read_alongside(stream, target: Path, digest, run: _Run) -> tuple[int, bytes | None]:
    """Compare the incoming file with the one here, reading each once.

    Returns how many bytes matched, and the first block that did not -- which
    has been hashed and still has to be written. ``None`` for that block means
    there was none: the two are the same.
    """
    matched = 0
    with open(pathutil.extended(target), "rb") as theirs:
        while block := stream.read(COPY_CHUNK):
            run.check_cancelled()
            digest.update(block)
            if theirs.read(len(block)) != block:
                return matched, block
            matched += len(block)
        return (matched, b"") if theirs.read(1) else (matched, None)


def _copy_start(source: Path, size: int, handle) -> None:
    """The part already known to be the same, from the file that has it."""
    with open(pathutil.extended(source), "rb") as existing:
        while size > 0:
            block = existing.read(min(COPY_CHUNK, size))
            if not block:
                raise OSError(f"{source.name} changed while it was being compared")
            handle.write(block)
            size -= len(block)


def _set_aside(target: Path, archive_name: str, run: _Run) -> Path:
    """Move the file about to be replaced out of the way, instead of losing it.

    "Replace files that differ" is one tick for everything in a restore, and
    the person finds out what it meant afterwards. So nothing is overwritten:
    the old file goes to a folder of its own, under the path it came from.
    """
    kept = _target_for(archive_name, _replaced_folder(run))
    if kept is None:  # pragma: no cover -- the same name was accepted just now
        raise OSError("no place to keep the file being replaced")
    _make_folder(kept.parent)
    # move, not rename: a Documents folder can be on another drive.
    shutil.move(pathutil.extended(target), pathutil.extended(kept))
    run.report.replaced += 1
    return kept


def _replaced_folder(run: _Run) -> Path:
    """Where this restore keeps what it replaces. Made when something needs it."""
    if run.report.replaced_dir is None:
        folder = first = run.destination / REPLACED_DIR / time.strftime("%Y%m%d-%H%M%S")
        # Never one that another restore has used: two can start in one second.
        number = 2
        while folder.exists():
            folder = first.with_name(f"{first.name}-{number}")
            number += 1
        run.report.replaced_dir = folder
    return run.report.replaced_dir


def _make_folder(folder: Path) -> None:
    # The long-path form here as well as for the file: without it a deep folder
    # could not be created, and everything in it failed one file at a time.
    os.makedirs(pathutil.extended(folder), exist_ok=True)


def _discard(path: Path) -> None:
    try:
        os.unlink(pathutil.extended(path))
    except OSError:
        pass


def _temporary_name(name: str) -> str:
    """Short whatever the file is called: a name can already be at the limit."""
    return f".{hashlib.sha256(name.encode('utf-8', 'surrogatepass')).hexdigest()[:16]}.winmigrate-part"


def _size_of(target: Path) -> int | None:
    """The size of the file here, or None when there is none.

    Only ever the first question. A file of the same length is a *candidate*
    for having been restored already; whether it is gets decided by reading it,
    because two files of one length are not one file.
    """
    try:
        return os.stat(pathutil.extended(target)).st_size
    except OSError:
        return None


#: File details the capture stores beside a file; both are optional.
ATTRIBUTES_KEY = "WINMIGRATE.attrs"
CREATED_KEY = "WINMIGRATE.btime"
#: Read-only, hidden, system. Nothing else is taken from a backup.
CARRIED_ATTRIBUTES = 0x1 | 0x2 | 0x4


def _set_details(path: Path, info, only_older: bool = False) -> None:
    """Give a restored file its old dates and attributes. Never worth a failure.

    Without this everything carries the day of the restore, and sorting years
    of photographs by date sorts them by nothing.

    ``only_older`` is for a file that was already here with the same contents:
    its date is only ever moved back, which repairs what an earlier version of
    this restored and leaves alone what the person has dated themselves.
    """
    where = pathutil.extended(path)
    headers = getattr(info, "pax_headers", None) or {}
    try:
        if info.mtime > 0 and not (only_older and os.stat(where).st_mtime <= info.mtime):
            os.utime(where, (info.mtime, info.mtime))
        elif only_older:
            return
        created = headers.get(CREATED_KEY)
        if created:
            _set_created(where, float(created))
        attributes = int(headers.get(ATTRIBUTES_KEY) or 0) & CARRIED_ATTRIBUTES
        if attributes and pathutil.is_windows():
            import ctypes  # noqa: PLC0415

            ctypes.windll.kernel32.SetFileAttributesW(ctypes.c_wchar_p(where), attributes)
    except (OSError, OverflowError, ValueError) as exc:
        log.debug("could not set the dates of %s: %s", path, exc)


def _set_created(where: str, seconds: float) -> None:
    if not pathutil.is_windows():
        return
    import ctypes  # noqa: PLC0415
    from ctypes import wintypes  # noqa: PLC0415

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.SetFileTime.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME), wintypes.LPVOID, wintypes.LPVOID,
    ]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    # FILE_WRITE_ATTRIBUTES, sharing everything, OPEN_EXISTING.
    handle = kernel32.CreateFileW(where, 0x100, 0x7, None, 3, 0, None)
    if handle in (None, wintypes.HANDLE(-1).value):
        return
    try:
        ticks = int((seconds + 11_644_473_600) * 10_000_000)
        stamp = wintypes.FILETIME(ticks & 0xFFFFFFFF, ticks >> 32)
        kernel32.SetFileTime(handle, ctypes.byref(stamp), None, None)
    finally:
        kernel32.CloseHandle(handle)


def _is_start_layout(archive_name: str) -> bool:
    from .scan.shell import START_LAYOUT  # noqa: PLC0415

    return archive_name == "/".join(("data", "AppData", "Local", *START_LAYOUT))


def _summarise(report: RestoreReport) -> None:
    """One line for each kind of thing, however many files it was.

    A line per kept file pushed everything else off the last page.
    """
    def names(paths: list[str]) -> str:
        shown = ", ".join(Path(path).name for path in paths[:NAMES_SHOWN])
        more = len(paths) - NAMES_SHOWN
        return shown + (f" and {more:,} more; the log lists them all" if more > 0 else "")

    if report.kept_files:
        count = len(report.kept_files)
        report.notes.append(Note(
            Severity.WARNING,
            f"kept the existing version of {humanize.count(count, 'file')} that "
            f"{'differs' if count == 1 else 'differ'} from the backup",
            f"{names(report.kept_files)}. Restore again with 'replace files' "
            "(--overwrite) to get the backup's versions",
        ))
    if report.damaged:
        report.notes.append(Note(
            Severity.WARNING,
            f"{humanize.count(len(report.damaged), 'file')} in this backup "
            f"{'is' if len(report.damaged) == 1 else 'are'} damaged",
            f"{names(report.damaged)}. Copy them again from the old machine if you can",
        ))
    if report.replaced_profiles:
        count = len(report.replaced_profiles)
        report.notes.append(Note(
            Severity.INFO,
            f"{humanize.count(count, 'browser profile')} already used on this computer "
            f"{'was' if count == 1 else 'were'} replaced; the old "
            f"{'one is' if count == 1 else 'ones are'} kept",
            str(report.replaced_dir),
        ))
    if report.replaced:
        report.notes.append(Note(
            Severity.INFO,
            f"{humanize.count(report.replaced, 'file')} replaced; the old "
            f"{'one is' if report.replaced == 1 else 'ones are'} kept",
            str(report.replaced_dir),
        ))


#: Headroom left free after a restore, matching what capture keeps. Filling a
#: Windows system disk to the last byte does not merely fail the copy: the
#: machine stops being usable while it is happening.
FREE_SPACE_MARGIN = 512 * 1024 * 1024


@dataclass(slots=True, frozen=True)
class Shortfall:
    """A disk that cannot hold what is about to be put on it."""

    where: Path
    needed: int
    free: int


def space_shortfall(
    listing: dict[str, Any],
    destination: Path,
    items: "tuple[str, ...] | set[str]" = (),
    folders: dict[str, Path] | None = None,
) -> Shortfall | None:
    """Is there a disk this restore would fill? Asked before a byte is written.

    Capture has always checked this and restore never did, which is the wrong
    way round: a capture that runs out of space wastes an hour, and a restore
    that runs out fills the disk of a machine someone is standing in front of
    -- usually the new one, mid-migration, with the old one already wiped.

    What is already here is not counted twice, so a restore that was stopped
    near the end can be finished on the space it has left. A size that cannot
    be found out is not a reason to refuse.
    """
    wanted = set(items)
    by_disk: dict[Any, list[tuple[int, Path]]] = {}
    where: dict[Any, Path] = {}
    for item in listing.get("items", []):
        if not isinstance(item, dict) or item.get("action") != "capture":
            continue
        size = int(item.get("size_bytes") or 0)
        if size <= 0 or (wanted and item.get("id") not in wanted):
            continue
        archive_path = str(item.get("archive_path") or "")
        target = _target_for(archive_path, destination, folders) if archive_path else None
        existing = target or destination
        while not existing.exists() and existing != existing.parent:
            existing = existing.parent
        try:
            disk = os.stat(existing).st_dev
        except OSError:
            continue
        where.setdefault(disk, existing)
        by_disk.setdefault(disk, []).append((size, target))
    for disk, entries in by_disk.items():
        try:
            free = shutil.disk_usage(where[disk]).free
        except OSError:  # a path this machine cannot measure
            continue
        needed = sum(size for size, _target in entries)
        if free >= needed + FREE_SPACE_MARGIN:
            continue
        # Only now, because it means walking every folder.
        needed -= sum(min(size, _bytes_under(target)) for size, target in entries)
        if free < needed + FREE_SPACE_MARGIN:
            return Shortfall(where[disk], needed, free)
    return None


def _bytes_under(path: Path | None) -> int:
    if path is None:
        return 0
    size = _size_of(path)
    if size is None:
        return 0
    if not os.path.isdir(pathutil.extended(path)):
        return size
    total = 0
    for folder, _names, files in os.walk(pathutil.extended(path)):
        for name in files:
            try:
                total += os.stat(os.path.join(folder, name)).st_size
            except OSError:
                continue
    return total


def _selected_prefixes(options: RestoreOptions, bundle_path: Path) -> list[str] | None:
    """Archive-path prefixes for ``--item``, or ``None`` to restore everything.

    From the list the window read when it opened the backup, when there is one.
    Else from the sidecar, which redacts secret items: a stub carries no
    ``archive_path``, so selecting one means reading the authoritative list
    first. That is a second full decrypt of the backup, minutes on a large one
    with nothing moving on the page, so it is done only when a selected item
    really needs it -- and never when everything is selected, which is the
    common case.

    An empty list means the selection has no files in it: only settings.
    """
    if not options.items:
        return None
    wanted = set(options.items)
    listing = options.manifest or load_sidecar(bundle_path) or {}
    entries = [e for e in listing.get("items", []) if isinstance(e, dict) and e.get("id")]
    with_files = {
        e["id"] for e in entries
        if e.get("action") == "capture" and (e.get("archive_path") or e.get("redacted"))
    }
    if with_files and with_files <= wanted:
        log.info("everything in the backup is selected; restoring all of it")
        return None
    hidden = any(e["id"] in wanted and e.get("redacted") for e in entries)
    if not entries or hidden:
        listing = read_manifest(bundle_path, options.passphrase, salvage=options.salvage)
        entries = [e for e in listing.get("items", []) if isinstance(e, dict) and e.get("id")]
    unknown = sorted(wanted - {e["id"] for e in entries})
    if unknown:
        raise RestoreError(f"no such item(s) in this bundle: {', '.join(unknown)}")
    return [e["archive_path"] for e in entries if e["id"] in wanted and e.get("archive_path")]


def _wanted(name: str, prefixes: list[str]) -> bool:
    """Is this archive member part of one of the selected items?

    A tree's archive path is a directory and its members sit under it; a single
    file's archive path *is* the member name. Matching only ``prefix + "/"``
    therefore let every tree through and silently dropped every file -- the
    password export a user had just gone through their browser to produce
    included. The trailing slash is still what separates a real child from a
    sibling whose name merely starts the same way.
    """
    return any(name == prefix or name.startswith(f"{prefix}/") for prefix in prefixes)


def read_manifest(bundle_path: Path, passphrase: str, salvage: bool = False) -> dict[str, Any]:
    """Stream a bundle just far enough to read its manifest, writing nothing.

    The manifest is the last member of the tar, so this costs a full decrypt
    pass. The window makes it once, to show what is inside: opening a bundle is
    how a wrong passphrase is caught, and how a list this version cannot use is
    found out, before anything is written.

    With ``salvage`` a damaged backup is read past the damage; if the list
    itself is lost, the copy beside the backup stands in for it.
    """
    log.info("reading the bundle manifest to resolve the selected item(s)")
    options = RestoreOptions(bundle=bundle_path, passphrase=passphrase, salvage=salvage)
    with _open_bundle(bundle_path, options) as reader:
        for info, stream in reader.members():
            if info.name != manifest_mod.MANIFEST_ARCHIVE_NAME or stream is None:
                continue
            data = stream.read()
            if getattr(stream, "damaged", False):
                break
            manifest = _load_manifest(data)
            # Or the restore page lists those items twice.
            manifest_mod.drop_repeated_items(manifest)
            manifest_mod.check_schema_version(manifest.get("schema_version"))
            for fault in manifest_mod.drop_unusable_items(manifest):
                log.warning("left out of the backup's list: %s", fault)
            return manifest
    if salvage and (listing := load_sidecar(bundle_path)):
        return listing
    raise IntegrityError(
        "the bundle contains no manifest: it is incomplete or not a WinMigrate bundle"
    )


#: Where restore finds a sync folder's not-yet-uploaded files in the bundle.
UNSYNCED_PREFIX = "data/unsynced/"
#: What a kept-beside copy is called: "Report (from the old PC).docx".
BESIDE_LABEL = "from the old PC"


def _is_unsynced(archive_name: str) -> bool:
    return archive_name.replace("\\", "/").lstrip("/").startswith(UNSYNCED_PREFIX)


def _note_kept_both(report: RestoreReport, name: str, beside: Path) -> None:
    report.kept_both += 1
    report.notes.append(Note(
        Severity.INFO,
        f"kept both copies of {name}",
        f"the one already here and, beside it, the old machine's newer copy: {beside}",
    ))


def _beside(target: Path, size: int, digest: str | None = None, label: str = BESIDE_LABEL) -> Path:
    """A name next to ``target`` for the backup's copy of it.

    "Report (from the old PC).docx", then "... 2", and so on: the first that
    is free, or one holding what may be a previous run's copy -- a file of the
    same size, and, when ``digest`` is given, the same contents. Without a
    digest the usual comparison on the way in settles it.
    """
    candidate = target
    for number in range(1, 1000):
        words = label if number == 1 else f"{label} {number}"
        candidate = target.with_name(f"{target.stem} ({words}){target.suffix}")
        here = _size_of(candidate)
        if here is None:
            return candidate
        if here == size and (digest is None or _same_contents(candidate, digest)):
            return candidate
    return candidate


def _same_contents(path: Path, digest: str) -> bool:
    """Does ``path`` hold exactly the bytes whose SHA-256 is ``digest``?"""
    from .util.hashing import hash_file  # noqa: PLC0415

    try:
        return hash_file(path) == digest
    except OSError:
        return False


def _target_for(
    archive_name: str, destination: Path, folders: dict[str, Path] | None = None
) -> Path | None:
    """Map an archive path to a real one, refusing anything that escapes.

    A bundle is data, not a trusted instruction: a member named ``../../..`` or
    ``C:\\Windows\\System32\\...`` must not be able to write outside the
    destination just because someone handed the user a bundle.
    """
    name = archive_name.replace("\\", "/").lstrip("/")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        log.warning("refusing bundle member with a parent reference: %s", archive_name)
        return None
    if len(parts) >= 2 and parts[0] == "data" and parts[1] == "user_files":
        parts = parts[2:]
        if parts and parts[0] == "_other":
            parts = parts[1:]
    elif len(parts) >= 2 and parts[0] == "data" and parts[1] == "unsynced":
        # A sync folder's not-yet-uploaded files, back into that folder.
        parts = parts[2:]
    elif parts and parts[0] == "data":
        parts = parts[1:]
    elif parts and parts[0] == "secrets":
        # Encrypted-only material (dev config): the member name after "secrets/"
        # is the profile-relative path it came from, e.g. secrets/.ssh/id_rsa.
        # The tar member names live inside the ciphertext, so this placement
        # information is not exposed by the plaintext sidecar.
        parts = parts[1:]
    if not parts:
        return None
    # Every part, not just the first. Windows path joining treats a drive
    # anywhere in the sequence as a fresh start, so "data/foo/D:/evil.exe"
    # joins to "D:evil.exe" -- outside the destination, on another disk --
    # while a check of parts[0] alone sees an innocent "foo".
    if any(":" in part for part in parts):
        log.warning("refusing bundle member with a drive letter: %s", archive_name)
        return None
    # Windows resolves these to devices wherever they appear, so a member named
    # NUL would "restore" into the bit bucket and report success.
    if any(part.split(".", 1)[0].upper() in RESERVED_DEVICE_NAMES for part in parts):
        log.warning("refusing bundle member named after a device: %s", archive_name)
        return None
    # Desktop, Documents and the rest, where Windows keeps them somewhere else
    # on this machine. The checks above have already run on every part.
    for prefix in sorted(folders or {}, key=len, reverse=True):
        if name == prefix or name.startswith(f"{prefix}/"):
            parts = [part for part in name[len(prefix):].split("/") if part not in ("", ".")]
            destination = folders[prefix]
            break
    target = destination.joinpath(*parts)
    # The checks above enumerate what is known to escape; this one asks the
    # question that actually matters, so a form nobody thought of still fails
    # closed rather than writing somewhere it was never meant to.
    if not pathutil.is_within(target, destination):
        log.warning("refusing bundle member that escapes the destination: %s", archive_name)
        return None
    return target


def _check_digests(run: _Run) -> None:
    """Compare what is now on disk against the digests the manifest recorded.

    The check covers the item's whole file set, files found already in place
    included: they were hashed while being compared. Files that deliberately
    differ (the user kept their own version) or that failed to write cannot be
    checked, and rather than call that a mismatch the item is reported as
    partially verified.
    """
    from .util.hashing import tree_digest  # noqa: PLC0415

    report = run.report
    if report.dry_run:
        return
    for item in (report.manifest or {}).get("items", []):
        archive_path = item.get("archive_path")
        recorded = item.get("digest")
        if not archive_path or not recorded:
            continue
        prefix = f"{archive_path}/"
        single = item.get("kind") == "file"
        if (
            archive_path in run.unverifiable if single
            else any(name.startswith(prefix) for name in run.unverifiable)
        ):
            _note_partial(report, item)
            continue
        if single:
            actual = run.written.get(archive_path)
        else:
            pairs = [
                (name[len(prefix):], digest)
                for name, digest in run.written.items() if name.startswith(prefix)
            ]
            # Nothing of it was restored: it was not asked for, or it is a
            # folder without files.
            actual = tree_digest(pairs) if pairs else None
        if actual is not None and actual != recorded:
            report.digest_mismatches.append(item["id"])
            log.error("digest mismatch for item %s", item["id"])


def _note_partial(report: RestoreReport, item: dict[str, Any]) -> None:
    report.notes.append(
        Note(
            Severity.INFO,
            f"{item.get('title', item.get('id'))} was only partially verified",
            "some of its files were kept as yours or could not be written, so they "
            "cannot be compared against the bundle",
        )
    )


def _company_managed() -> bool:
    """Is the machine being restored onto managed by an organisation (Intune)?"""
    try:
        from .platform_win import Environment  # noqa: PLC0415
        from .scan import intune  # noqa: PLC0415

        return intune.is_enrolled(Environment.live())
    except Exception:  # noqa: BLE001 -- not knowing means "treat it as a private PC"
        log.debug("could not tell whether this machine is managed", exc_info=True)
        return False


def _write_reinstall_artifacts(report: RestoreReport, destination: Path) -> None:
    """Write the reinstall inputs. Installs nothing -- that is a separate step."""
    from . import reinstall as reinstall_mod  # noqa: PLC0415 -- avoid import cycle

    try:
        artifacts = reinstall_mod.write_artifacts(
            report.manifest or {}, destination, company_managed=_company_managed()
        )
    except Exception as exc:  # noqa: BLE001 -- see below
        # Deliberately broad. By this point every file has been written and
        # verified; the reinstall inputs are a convenience on top. Letting
        # anything thrown here escape would replace the restore report -- and
        # with it the follow-up list, which is the whole point of a restore that
        # stops at what needs a person -- with a traceback.
        log.warning("could not write the reinstall files", exc_info=True)
        report.notes.append(
            Note(
                Severity.WARNING,
                "could not write the reinstall files",
                f"{type(exc).__name__}: {exc}. Everything else was restored; "
                f"run 'winmigrate inspect' to read the software list from the bundle.",
            )
        )
        return
    if artifacts.anything_to_do:
        report.artifacts = artifacts
        from . import afterinstall  # noqa: PLC0415

        try:
            afterinstall.keep(
                artifacts.directory, report.manifest or {}, destination,
                app_registry_files(report.manifest or {}, destination),
            )
        except OSError:
            log.warning("could not leave a note for after the install", exc_info=True)


def _collect_followups(report: RestoreReport) -> None:
    for raw in (report.manifest or {}).get("followups", []):
        report.followups.append(
            Followup(
                id=raw.get("id", ""),
                title=raw.get("title", ""),
                why=raw.get("why", ""),
                steps=list(raw.get("steps", [])),
                required=raw.get("required", True),
            )
        )
