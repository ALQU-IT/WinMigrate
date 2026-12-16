"""The capture stage: turn an approved plan into an encrypted bundle.

Capture walks the same :func:`winmigrate.scan.walk_tree` generator the preview
counted, so it cannot take something the preview did not show. Files are
streamed straight into the bundle -- there is no staging directory, because a
217 GiB profile cannot afford a second copy on disk.

Three things make this survivable on a real machine:

* a **space pre-check** before a byte is written, since discovering the disk is
  full 200 GiB in is the worst possible time to find out;
* a **shadow copy** where one can be created, so files held open by running
  programs are captured cleanly rather than skipped or torn;
* **per-file failure isolation** -- one unreadable file is recorded and the
  capture continues, instead of losing the whole run.

Capture cannot be resumed. The bundle is a single authenticated stream, so an
interrupted capture leaves no usable prefix; the partial file is deleted rather
than left looking restorable, and the run must start again.
"""

from __future__ import annotations

import logging
import errno
import os
import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from . import bundle as bundle_mod
from . import compression as compression_mod
from . import crypto, keepawake, manifest as manifest_mod, vss
from .config import ScanConfig, config_for_item
from .errors import WinMigrateError
from .models import Action, Item, Kind, Note, ScanResult, Severity, utcnow
from .platform_win import Environment, expose_cloud_placeholders
from .scan import CaptureFile, walk_tree
from .util import hashing
from .util import paths as pathutil
from .util import humanize

log = logging.getLogger(__name__)

#: Archive-path prefix for material that exists only inside the ciphertext.
SECRETS_PREFIX = "secrets/"

#: Leave the target volume some room rather than filling it exactly.
FREE_SPACE_MARGIN = 512 * 1024 * 1024

ProgressCallback = Callable[[str, int], None]


class CaptureError(WinMigrateError):
    """Capture could not start, or could not finish safely."""


@dataclass(slots=True)
class CaptureOptions:
    output: Path
    passphrase: str
    use_vss: bool = True
    skip_space_check: bool = False
    #: Write over a backup that is already at this path. Off, because the file
    #: it would destroy is a backup: the one kind of file whose whole purpose is
    #: being there when something else is not.
    overwrite: bool = False
    #: "auto" | "none" | "fast" | "best"; see winmigrate.compression.
    compression: str = "auto"


@dataclass(slots=True)
class CaptureReport:
    """What capture actually did, as opposed to what the plan proposed."""

    bundle_path: Path
    manifest_path: Path
    captured_bytes: int = 0
    captured_files: int = 0
    bundle_bytes: int = 0
    duration_seconds: float = 0.0
    used_shadow_copy: bool = False
    compression: str = compression_mod.GZIP
    failures: list[tuple[str, str]] = field(default_factory=list)
    #: Files listed by the walk that were gone by the time they were read.
    #: Normal on a live profile -- a database compacting its own temporary
    #: files -- and reported separately so it does not read as data loss.
    vanished: list[str] = field(default_factory=list)
    #: Files that changed while being read. They are in the bundle at their
    #: declared length, but their contents were caught mid-write.
    changed_while_reading: list[str] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)

    @property
    def compression_ratio(self) -> float:
        return (self.bundle_bytes / self.captured_bytes) if self.captured_bytes else 1.0


def check_free_space(destination: Path, required_bytes: int) -> tuple[bool, int]:
    """Is there room for the bundle? Returns ``(ok, free_bytes)``."""
    target = destination if destination.is_dir() else destination.parent
    target.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(target).free
    return free >= required_bytes + FREE_SPACE_MARGIN, free


def capture(
    scan: ScanResult,
    options: CaptureOptions,
    config: ScanConfig,
    env: Environment,
    progress: ProgressCallback | None = None,
) -> CaptureReport:
    """Write the planned items into an encrypted bundle."""
    started = time.monotonic()
    # The capture may run in a different process from the scan it was planned
    # by, and has to see sync folders the way the scan did.
    expose_cloud_placeholders(env)
    output = Path(os.fspath(options.output))
    if output.suffix != ".dat":
        output = output.with_suffix(".dat")
    manifest_path = output.with_suffix(".manifest.json")

    # files-only promises no credential material travels, and a Wi-Fi export
    # carries the network passwords in the clear.
    if config.include_wifi and not config.files_only:
        _add_wifi_profiles(scan, env)

    totals = scan.totals()
    if not options.skip_space_check:
        ok, free = check_free_space(output, totals.capture_bytes)
        if not ok:
            raise CaptureError(
                f"not enough free space at {output.parent}: the plan needs about "
                f"{humanize.bytes_(totals.capture_bytes)} and only "
                f"{humanize.bytes_(free)} is free. Compression may reduce this, but "
                f"it cannot be relied on for media or disk images. Free some space, "
                f"choose another destination, or pass --no-space-check to try anyway."
            )

    if not options.overwrite and (output.exists() or manifest_path.exists()):
        # A bundle written to a name that is already taken destroys the backup
        # that was there, and nothing about the process says so afterwards: the
        # new file has the same name, the same shape, and none of the old data.
        raise CaptureError(
            f"{output.name} is already there. Writing over it would destroy that "
            f"backup, and it cannot be recovered afterwards. Choose another name, "
            f"or pass --overwrite if replacing it is what you meant."
        )

    report = CaptureReport(bundle_path=output, manifest_path=manifest_path)

    # Writing the bundle into a folder that is being captured is the normal
    # habit -- the Desktop, or Documents -- and without this the walk reaches
    # the bundle and copies it into itself: a partial, useless duplicate that
    # restores onto the new machine looking exactly like a real backup.
    own_files = {
        pathutil.normalize_key(path)
        for path in (output, manifest_path, output.with_suffix(".manifest.json"))
    }
    if pathutil.is_within(output, env.profile_root):
        report.notes.append(
            Note(
                Severity.INFO,
                f"the bundle is being written inside the profile it is capturing "
                f"({pathutil.display(output.parent, env.profile_root)})",
                "It is left out of its own capture; everything else in that "
                "folder is captured as usual.",
            )
        )

    # Anything staged as encrypted-only must not also be swept up as ordinary
    # user data. The case that matters is the password CSV: the browser's export
    # dialog defaults to Downloads or the Desktop, both of which are captured,
    # so the plaintext file would travel a second time as a plain user file --
    # restoring to Downloads on the new machine, outside the WinMigrate-Passwords
    # folder the follow-up tells the user to clear out, and staying there.
    # A whole directory can collide the same way -- a browser profile the user
    # keeps in Documents -- so trees count too, matched by prefix.
    secret_sources = tuple(
        pathutil.normalize_key(item.source_path)
        for item in scan.items
        if item.source_path
        and item.action is Action.CAPTURE
        and (item.archive_path or "").startswith(SECRETS_PREFIX)
    )

    shadow = _open_shadow_copy(scan, options, report, progress)

    algorithm, level = compression_mod.choose(
        options.compression, totals.compressible_bytes, totals.capture_bytes
    )
    report.compression = algorithm
    report.notes.append(
        Note(
            Severity.INFO,
            compression_mod.explain(
                algorithm, totals.compressible_bytes, totals.capture_bytes
            ),
        )
    )

    kdf = crypto.default_kdf_params()
    header = {
        "format": manifest_mod.BUNDLE_FORMAT_VERSION,
        "schema_version": manifest_mod.SCHEMA_VERSION,
        "tool": {"name": "winmigrate", "version": __version__},
        "created_utc": utcnow(),
        "cipher": manifest_mod.CIPHER,
        "compression": algorithm,
        "compression_level": level,
        "kdf": crypto.kdf_params_to_json(kdf),
    }

    try:
        # Held for the whole write. An hour-long capture on a laptop that sleeps
        # at thirty minutes is a bundle that stops halfway with nothing on
        # screen in the morning to say why.
        with keepawake.KeepAwake("capture"), bundle_mod.BundleWriter(
            output, options.passphrase, header
        ) as writer:
            for item in scan.items:
                if item.action is not Action.CAPTURE or item.kind not in {Kind.TREE, Kind.FILE}:
                    continue
                _capture_item(
                    item, writer, scan, config, env, shadow, report, progress,
                    own_files, secret_sources,
                )
            manifest = manifest_mod.build(scan)
            writer.add_bytes(
                manifest_mod.MANIFEST_ARCHIVE_NAME,
                manifest_mod.dumps(manifest).encode("utf-8"),
            )
    finally:
        if shadow is not None:
            shadow.remove()

    result = writer.result
    report.changed_while_reading = list(result.changed_while_reading)
    report.bundle_bytes = result.ciphertext_size
    report.duration_seconds = time.monotonic() - started

    info = manifest_mod.BundleInfo(
        filename=output.name,
        compression=algorithm,
        kdf=crypto.kdf_params_to_json(kdf),
        salt=kdf.salt,
        ciphertext_sha256=result.ciphertext_sha256,
        ciphertext_size=result.ciphertext_size,
        payload_sha256=result.payload_sha256,
        payload_size=result.payload_size,
    )
    full_manifest = manifest_mod.build(scan, info)
    manifest_path.write_text(
        manifest_mod.dumps(manifest_mod.public_view(full_manifest)), encoding="utf-8"
    )
    log.info("bundle written: %s (%s)", output, humanize.bytes_(report.bundle_bytes))
    return report


def _open_shadow_copy(
    scan: ScanResult,
    options: CaptureOptions,
    report: CaptureReport,
    progress: ProgressCallback | None = None,
):
    """Try for a shadow copy; carry on without one, saying so.

    This runs before a single byte is written, and on a busy machine Windows can
    take minutes over it. Until now that time was spent in silence, in front of
    a progress bar truthfully stopped at zero -- which is indistinguishable from
    a hang, and was reported as one. So it says what it is waiting for, both on
    screen and in the log.
    """
    if not options.use_vss or not vss.is_windows():
        return None
    try:
        volume = vss.volume_of(scan.source.profile_path)
        if progress is not None:
            # Zero bytes: this moves the wording, not the bar. Nothing has been
            # captured yet and the bar must not pretend otherwise.
            # ASCII on purpose: this string is also a rich progress description
            # on a console whose code page is often cp1252, where an em dash or
            # an ellipsis is an encoding error instead of a word.
            progress("asking Windows for a shadow copy (this can take a few minutes)", 0)
        log.info("creating a shadow copy of %s (this can take several minutes)", volume)
        started = time.monotonic()
        shadow = vss.create(volume)
        log.info("shadow copy ready after %.0f s", time.monotonic() - started)
        if not vss.usable_for(shadow, scan.source.profile_path):
            # Reading through a snapshot that does not resolve fails every file.
            # Direct reads are what happens without administrator rights anyway,
            # so falling back costs the locked files and nothing else.
            shadow.remove()
            report.notes.append(
                Note(
                    Severity.WARNING,
                    "the shadow copy could not be read, so files are being read "
                    "directly instead",
                    "Files held open by running programs may be unreadable or "
                    "copied in a torn state; they are listed at the end.",
                )
            )
            log.warning("shadow copy created but unusable; falling back to direct reads")
            return None
        report.used_shadow_copy = True
        if progress is not None:
            progress("shadow copy ready; starting the backup", 0)
        return shadow
    except vss.ShadowCopyError as exc:
        report.notes.append(
            Note(
                Severity.WARNING,
                "capturing without a shadow copy: files held open by running "
                "programs may be unreadable or inconsistent",
                str(exc),
            )
        )
        log.warning("no shadow copy: %s", exc)
        return None


def _under_any(key: str, roots: tuple[str, ...]) -> bool:
    """True when a normalized path is, or is inside, one of ``roots``."""
    return any(key == root or key.startswith(root + "/") for root in roots)


def _add_with_fallback(writer, real: Path, shadow, archive_name: str) -> tuple[str | None, str]:
    """Add a file, returning ``(digest, outcome)``.

    ``outcome`` is "captured", "vanished", or a failure reason.

    The walk enumerates the live volume while the reads come from the frozen
    snapshot, so the two do not see quite the same filesystem. A file created
    after the snapshot was taken is listed by the walk and simply is not in the
    snapshot -- which is not an error, it is a browser compacting its LevelDB
    while the capture runs. Those get read from the live volume instead, which
    is where they actually are.

    Only when neither has it is the file really gone: it was created and deleted
    inside the capture window, which for a database's temporary files is normal
    and is worth saying much more quietly than "could not capture".
    """
    source = shadow.map(real) if shadow is not None else real
    try:
        return writer.add_file(source, archive_name), "captured"
    except OSError as exc:
        if exc.errno != errno.ENOENT:
            return None, (exc.strerror or str(exc))

    if shadow is not None:
        # Not in the snapshot; it may be a file the snapshot predates.
        try:
            return writer.add_file(real, archive_name), "captured"
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                return None, (exc.strerror or str(exc))
    return None, "vanished"


def _capture_item(
    item: Item,
    writer: bundle_mod.BundleWriter,
    scan: ScanResult,
    config: ScanConfig,
    env: Environment,
    shadow,
    report: CaptureReport,
    progress: ProgressCallback | None,
    own_files: frozenset[str] | set[str] = frozenset(),
    secret_sources: tuple[str, ...] = (),
) -> None:
    if not item.source_path or not item.archive_path:
        return
    # The secret item is the one place these files are meant to be, so it does
    # not exclude itself; every other item does.
    if item.archive_path.startswith(SECRETS_PREFIX):
        secret_sources = ()
    root = Path(item.source_path)
    digests: list[tuple[str, str]] = []
    captured_bytes = 0

    # A single-file item (a dotfile such as .gitconfig) is added directly rather
    # than walked; only trees go through walk_tree.
    if item.kind is Kind.FILE:
        if pathutil.normalize_key(root) in own_files:
            return
        drop = item.record.get("drop_keys") if isinstance(item.record, dict) else None
        staged = None
        if drop:
            # A copy without the settings that must not travel, written to a
            # temporary file and captured from there. The original is not
            # touched.
            staged, problem = _stage_without_keys(root, shadow, [str(key) for key in drop])
            if staged is None:
                report.failures.append((str(root), problem))
                log.warning("could not capture %s: %s", root, problem)
                item.size_bytes = 0
                item.file_count = 0
                return
        try:
            digest, outcome = _add_with_fallback(
                writer, staged or root, None if staged else shadow, item.archive_path
            )
            size_of = staged or root
            try:
                size = os.stat(pathutil.extended(size_of)).st_size
            except OSError:
                size = 0
        finally:
            if staged is not None:
                shutil.rmtree(staged.parent, ignore_errors=True)
        if digest is None:
            if outcome == "vanished":
                report.vanished.append(str(root))
                log.info("%s vanished while capturing", root)
            else:
                report.failures.append((str(root), outcome))
                log.warning("could not capture %s: %s", root, outcome)
            item.size_bytes = 0
            item.file_count = 0
            return
        report.captured_bytes += size
        report.captured_files += 1
        item.digest = digest
        item.digest_algo = hashing.FILE_DIGEST_ALGO
        item.size_bytes = size
        item.file_count = 1
        if progress is not None:
            progress(item.title, size)
        return

    for event in _tree_files(item, root, config, env, scan):
        if not isinstance(event, CaptureFile):
            continue
        key = pathutil.normalize_key(event.path)
        if key in own_files or _under_any(key, secret_sources):
            continue
        archive_name = f"{item.archive_path}/{event.relative}"
        digest, outcome = _add_with_fallback(writer, event.path, shadow, archive_name)
        if digest is None:
            # One locked or vanished file must not cost the whole capture.
            if outcome == "vanished":
                report.vanished.append(str(event.path))
                log.info("%s vanished while capturing", event.path)
            else:
                report.failures.append((str(event.path), outcome))
                log.warning("could not capture %s: %s", event.path, outcome)
            continue
        digests.append((event.relative, digest))
        captured_bytes += event.size
        report.captured_bytes += event.size
        report.captured_files += 1
        if progress is not None:
            progress(item.title, event.size)

    item.digest = hashing.tree_digest(digests)
    item.digest_algo = hashing.TREE_DIGEST_ALGO
    # Record what was actually taken, which may differ from what was measured if
    # the profile changed between the scan and the capture.
    item.size_bytes = captured_bytes
    item.file_count = len(digests)


def without_keys(data: bytes, keys: list[str]) -> bytes:
    """``data`` -- a settings file of ``key=value`` lines -- without those keys.

    Matched without regard to case, and on the key alone: a line is dropped
    when what stands before its ``=`` is one of ``keys``. Everything else
    keeps its exact bytes, line endings and all, so the program reads back the
    same file less those lines. UTF-16 files, which some Windows programs
    write, are read as such and written back the same way.
    """
    wanted = {key.strip().lower() for key in keys}
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
        text = data.decode(encoding)
        lines = text.splitlines(keepends=True)
        kept = [line for line in lines if _key_of(line) not in wanted]
        return "".join(kept).encode(encoding)
    # Byte for byte otherwise. Latin-1 maps every byte to one character and
    # back, so a key can be read without knowing the file's own encoding.
    lines = data.splitlines(keepends=True)
    kept = [line for line in lines if _key_of(line.decode("latin-1")) not in wanted]
    return b"".join(kept)


def _key_of(line: str) -> str:
    key, separator, _value = line.partition("=")
    return key.strip().lower() if separator else ""


def _stage_without_keys(real: Path, shadow, keys: list[str]) -> tuple[Path | None, str]:
    """A temporary copy of ``real`` without ``keys``. ``(path, "")`` or ``(None, why)``."""
    import tempfile  # noqa: PLC0415

    data = None
    problem = "vanished"
    for source in ([shadow.map(real)] if shadow is not None else []) + [real]:
        try:
            data = Path(pathutil.extended(source)).read_bytes()
            break
        except OSError as exc:
            problem = exc.strerror or str(exc)
    if data is None:
        return None, problem
    folder = Path(tempfile.mkdtemp(prefix="winmigrate-scrub-"))
    staged = folder / real.name
    staged.write_bytes(without_keys(data, keys))
    return staged, ""


def _tree_files(item: Item, root: Path, config: ScanConfig, env: Environment, scan: ScanResult):
    """The files a tree item takes, by the same rule the preview counted with.

    A sync folder's not-yet-uploaded files are the one tree that is not walked
    whole: the folder is left to its client, and only what the client does not
    have comes along. Checked again here, file by file, rather than trusted
    from the preview -- something saved since then is exactly the kind of file
    this exists for.
    """
    if isinstance(item.record, dict) and item.record.get("unsynced_from"):
        from .scan import unsynced as unsynced_mod  # noqa: PLC0415

        return unsynced_mod.walk_unsynced(root, env, config)
    return walk_tree(
        root, config_for_item(config, item), env, scan.sync_roots,
        relative_base=env.profile_root,
    )


def _add_wifi_profiles(scan: ScanResult, env) -> None:  # pragma: no cover - Windows only
    """Export saved Wi-Fi profiles (with keys) and stage them as SECRET items.

    Windows-only: it shells out to netsh. The XML holds the pre-shared keys, so
    each profile is captured encrypted-only, and a single follow-up explains the
    netsh re-import.
    """
    from .models import Severity  # noqa: PLC0415
    from .scan import wifi as wifi_mod  # noqa: PLC0415

    if not vss.is_windows():
        return
    out_dir = wifi_mod.temp_export_dir()
    files, error = wifi_mod.export_profiles(out_dir)
    if error or not files:
        if error:
            scan.add_note(Severity.WARNING, f"Wi-Fi export failed: {error}")
        return
    stage_wifi_items(scan, files)


#: Where the Wi-Fi profiles ride in the bundle; encrypted-only.
WIFI_ARCHIVE_DIR = "secrets/WinMigrate-WiFi"


def stage_wifi_items(scan: ScanResult, files: list[Path]) -> None:
    """Put the exported Wi-Fi profiles into the plan, replacing any put there before.

    A capture can be started more than once with the same plan: a first
    attempt that stopped at "that file is already there" or "not enough free
    space", then a second. Each start exports the profiles again, and this
    used to add them again -- a second item under the same id, which the
    restore then refused as a damaged backup, after unpacking every file in
    it. So what an earlier start added is taken out first.

    Ids are also kept apart for profiles whose names differ only in what an
    id cannot hold: "Alise!" and "Alise?" would both have been wifi:xml:alise-.
    """
    from .models import (  # noqa: PLC0415
        Category,
        Followup,
        Item,
        Kind,
        Note,
        RestoreSpec,
        RestoreStrategy,
        Sensitivity,
        Severity,
    )

    scan.items = [item for item in scan.items if not item.id.startswith("wifi:xml:")]
    scan.followups = [followup for followup in scan.followups if followup.id != "wifi:restore"]
    taken = {item.id for item in scan.items}
    for xml in files:
        slug = "".join(c if c.isalnum() or c in "-_" else "-" for c in xml.stem).lower()
        item_id = f"wifi:xml:{slug}"
        number = 2
        while item_id in taken:
            item_id = f"wifi:xml:{slug}-{number}"
            number += 1
        taken.add(item_id)
        scan.items.append(
            Item(
                id=item_id,
                category=Category.WIFI,
                kind=Kind.FILE,
                title=f"Wi-Fi profile — {xml.stem}",
                source_path=str(xml),
                archive_path=f"{WIFI_ARCHIVE_DIR}/{xml.name}",
                sensitivity=Sensitivity.SECRET,
                restore=RestoreSpec(
                    target=f"%USERPROFILE%\\WinMigrate-WiFi\\{xml.name}",
                    strategy=RestoreStrategy.REPLACE,
                    notes=["Import with: netsh wlan add profile filename=<file>"],
                ),
                notes=[Note(Severity.WARNING, "Contains the network password; encrypted-only.")],
            )
        )
    scan.followups.append(
        Followup(
            id="wifi:restore",
            title=f"Re-add your {len(files)} Wi-Fi network(s)",
            why="Wi-Fi profiles restore as XML in WinMigrate-WiFi\\; add them with netsh.",
            steps=[
                "For each file in WinMigrate-WiFi\\: "
                "netsh wlan add profile filename=<file> user=current",
                "Delete the folder afterwards -- the files contain your network passwords.",
            ],
            category=Category.WIFI,
        )
    )


def default_bundle_name(scan: ScanResult) -> str:
    host = scan.source.hostname or "machine"
    user = scan.source.username or "user"
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return f"{host}-{user}-{stamp}.dat"
