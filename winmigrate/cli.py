"""Command-line interface.

``scan`` inventories a profile and previews the plan; ``capture`` writes that
plan into an encrypted bundle; ``inspect`` reads a bundle's header and sidecar
without a passphrase; ``restore`` puts a bundle back and reports what the user
must finish by hand.

Passphrases are read interactively by default and never appear in a command
line, where they would land in shell history and in the process list.
"""

from __future__ import annotations

import argparse
import codecs
import json
import logging
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeRemainingColumn,
    TransferSpeedColumn,
)

from . import capture as capture_mod, compression as compression_mod, keepawake, logging_setup, presets, report, restore as restore_mod, version_text, vss
from .config import ScanConfig, config_from_dict, load_config_file
from .gui import elevate as elevate_mod
from .util import humanize
from .util import paths as pathutil
from .crypto import DecryptionError
from .errors import ConfigError, WinMigrateError
from .capture import CaptureOptions
from .platform_win import Environment, require_windows
from .restore import RestoreOptions
from .scan import run_scan

log = logging.getLogger(__name__)

EPILOG = """\
WinMigrate is owner-run: it shows what it is doing, keeps everything local, and
leaves anything that needs your identity (account sign-ins, licence activation)
for you to complete, with instructions.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="winmigrate",
        description="Windows user-profile migration and backup, run by the profile's owner.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"winmigrate {version_text()}")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--log-file", type=Path, help="write a detailed log here")
    common.add_argument("-v", "--verbose", action="store_true", help="show every item and debug logging")
    common.add_argument("-q", "--quiet", action="store_true", help="only report errors")
    common.add_argument("--config", type=Path, help="JSON file of scan settings")

    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("scan", "inventory this profile and print what a capture would take"),
        ("preview", "alias for 'scan'"),
    ):
        scan_parser = subparsers.add_parser(name, parents=[common], help=help_text)
        _add_scan_arguments(scan_parser)
        # Not on capture, which shares the rest: it asks questions and draws a
        # progress bar on the same stream, so its output cannot be JSON.
        scan_parser.add_argument(
            "--json", action="store_true", help="print the plan as JSON instead of a table"
        )
        scan_parser.set_defaults(func=cmd_scan)

    capture_parser = subparsers.add_parser(
        "capture", parents=[common], help="write the plan into an encrypted bundle"
    )
    _add_scan_arguments(capture_parser)
    _add_capture_arguments(capture_parser)
    capture_parser.set_defaults(func=cmd_capture)

    inspect_parser = subparsers.add_parser(
        "inspect", parents=[common], help="describe a bundle without decrypting it"
    )
    inspect_parser.add_argument("bundle", type=Path)
    inspect_parser.add_argument("--json", action="store_true", help="raw header and sidecar as JSON")
    inspect_parser.set_defaults(func=cmd_inspect)

    verify_parser = subparsers.add_parser(
        "verify",
        parents=[common],
        help="read a bundle back and check every file against its manifest",
    )
    verify_parser.add_argument("bundle", type=Path)
    verify_parser.add_argument(
        "--passphrase-file", type=Path, help="read the passphrase from this file"
    )
    verify_parser.set_defaults(func=cmd_verify)

    restore_parser = subparsers.add_parser(
        "restore", parents=[common], help="restore a bundle onto this machine"
    )
    _add_restore_arguments(restore_parser)
    restore_parser.set_defaults(func=cmd_restore)

    reinstall_parser = subparsers.add_parser(
        "reinstall",
        parents=[common],
        help="reinstall software from the files a restore wrote",
    )
    _add_reinstall_arguments(reinstall_parser)
    reinstall_parser.set_defaults(func=cmd_reinstall)

    presets_parser = subparsers.add_parser(
        "presets", parents=[common], help="list the exclusion presets you can apply"
    )
    presets_parser.set_defaults(func=cmd_presets)

    gui_parser = subparsers.add_parser(
        "gui", parents=[common], help="open the desktop window"
    )
    # These exist so the window can restart itself with administrator rights and
    # come back looking the way the user left it. A shadow copy needs elevation,
    # elevation restarts the process, and asking after a ten-minute scan would
    # throw that scan away -- so the first page's choices ride across on the
    # command line. Nothing secret is ever among them: the passphrase is
    # collected pages later, in the process that will use it.
    gui_parser.add_argument(
        "--mode", choices=("backup", "restore"), default="", help=argparse.SUPPRESS
    )
    gui_parser.add_argument(
        "--restore-as-admin", action="store_true", help=argparse.SUPPRESS
    )
    gui_parser.add_argument("--profile-root", type=Path, help=argparse.SUPPRESS)
    gui_parser.add_argument("--files-only", action="store_true", help=argparse.SUPPRESS)
    gui_parser.add_argument("--include-wifi", action="store_true", help=argparse.SUPPRESS)
    gui_parser.add_argument(
        "--no-software", dest="include_software", action="store_false", help=argparse.SUPPRESS
    )
    gui_parser.add_argument(
        "--no-notepad", dest="include_notepad", action="store_false", help=argparse.SUPPRESS
    )
    gui_parser.add_argument(
        "--compression", choices=compression_mod.CHOICES, default="auto", help=argparse.SUPPRESS
    )
    gui_parser.add_argument(
        elevate_mod.ALREADY_TRIED_FLAG,
        dest="elevation_attempted",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    gui_parser.set_defaults(func=cmd_gui)
    return parser


def cmd_gui(args: argparse.Namespace, _console: Console) -> int:
    from . import gui  # noqa: PLC0415 -- keeps tkinter out of every other command

    return gui.run(
        {
            "mode": args.mode,
            "restore_as_admin": args.restore_as_admin,
            "profile_root": str(args.profile_root) if args.profile_root else "",
            "files_only": args.files_only,
            "include_wifi": args.include_wifi,
            "include_software": args.include_software,
            "include_notepad": args.include_notepad,
            "compression": args.compression,
            "elevation_attempted": args.elevation_attempted,
            # main() has already configured logging for an explicit --log-file;
            # the window adopts it rather than opening a second one.
            "log_file": str(args.log_file) if args.log_file else "",
        }
    )


def _add_reinstall_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "directory",
        type=Path,
        help="the WinMigrate-Reinstall folder a restore wrote",
    )
    parser.add_argument(
        "--apps", action="store_true", help="install the captured applications with winget, one at a time"
    )
    parser.add_argument(
        "--office",
        type=Path,
        metavar="SETUP_EXE",
        help="run this Office setup.exe with the generated configuration "
        "(not needed with --apps, which fetches Microsoft's tool itself)",
    )
    parser.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    # How the window's elevated helper reports back: one JSON line per package,
    # written as each finishes, which the window reads while it waits. Hidden
    # because it is plumbing, not something to type.
    parser.add_argument("--results", type=Path, help=argparse.SUPPRESS)
    # And which programs: a JSON list of package ids the window wrote when
    # somebody ticked only some of them.
    parser.add_argument("--only", type=Path, help=argparse.SUPPRESS)


def _add_capture_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-o", "--output", type=Path, help="bundle path (default: <host>-<user>-<timestamp>.dat)"
    )
    parser.add_argument(
        "--passphrase-file",
        type=Path,
        help="read the passphrase from this file instead of prompting "
        "(for unattended runs; the file's own permissions are all that protect it)",
    )
    parser.add_argument(
        "--no-vss",
        dest="use_vss",
        action="store_false",
        help="do not create a shadow copy; files held open by programs may be unreadable "
        "(using one can cost an old Windows restore point)",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="replace a backup that is already at the output path",
    )
    parser.add_argument(
        "--no-space-check",
        dest="space_check",
        action="store_false",
        help="write even if the destination looks too small",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="read the bundle back afterwards and check every file against its "
        "manifest, so the source machine can be wiped on more than hope",
    )
    parser.add_argument(
        "--compression",
        choices=compression_mod.CHOICES,
        default="auto",
        help="auto (compress only when the data can actually shrink), none, fast "
        "or best. Most profiles are mostly photos and video, which gzip cannot "
        "shrink; auto skips it there and the capture runs several times faster",
    )
    parser.add_argument(
        "--yes", action="store_true", help="do not ask for confirmation before writing"
    )
    parser.add_argument(
        "--passwords",
        action="append",
        default=[],
        metavar="BROWSER=CSV",
        help="include a password CSV you exported yourself, e.g. chrome=C:\\path\\pw.csv "
        "(repeatable; skips the interactive prompt for that browser)",
    )
    parser.add_argument(
        "--credentials",
        metavar="CRD",
        help="include a Credential Manager backup you exported yourself "
        "(rundll32.exe keymgr.dll,KRShowKeyMgr -> Back up...)",
    )
    parser.add_argument(
        "--no-passwords",
        action="store_true",
        help="do not offer to include browser password exports",
    )


def _add_restore_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("bundle", type=Path)
    parser.add_argument(
        "-d", "--destination", type=Path, help="restore here instead of the current profile"
    )
    parser.add_argument("--passphrase-file", type=Path, help="read the passphrase from this file")
    parser.add_argument(
        "-n", "--dry-run", action="store_true", help="report what would be restored, write nothing"
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="replace existing files that differ from the bundle (default: keep them); "
        "the old ones are moved to a WinMigrate-Replaced folder",
    )
    parser.add_argument(
        "--item",
        action="append",
        default=[],
        metavar="ID",
        help="restore only this item id (repeatable)",
    )
    settings = parser.add_mutually_exclusive_group()
    settings.add_argument(
        "--apply-settings",
        dest="apply_settings",
        action="store_true",
        default=None,
        help="put the settings back even when restoring into a folder that is not "
        "your profile (they always go to your own account)",
    )
    settings.add_argument(
        "--no-apply-settings",
        dest="apply_settings",
        action="store_false",
        help="files only: do not touch Wi-Fi networks, printers, mapped drives, "
        "environment variables, login programs, the taskbar or Windows preferences",
    )
    parser.add_argument(
        "--salvage",
        action="store_true",
        help="restore what can still be read from a damaged backup; the files that "
        "cannot be are listed at the end",
    )
    parser.add_argument(
        "--no-space-check",
        dest="space_check",
        action="store_false",
        help="write even if the destination looks too small",
    )


def _add_scan_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--profile-root",
        type=Path,
        help="scan this directory instead of the live profile (development and testing)",
    )
    parser.add_argument(
        "--no-skip-synced",
        dest="skip_synced",
        action="store_false",
        help="capture cloud-synced folders too, instead of relying on sign-in",
    )
    parser.add_argument(
        "--include-regenerable",
        action="store_true",
        help="keep node_modules, build output and similar regenerable directories",
    )
    parser.add_argument(
        "--all-app-settings",
        action="store_true",
        help="also take the program settings the scan only offers: AppData folders "
        "and registry keys that match no installed program, or are unusually large",
    )
    parser.add_argument(
        "--files-only",
        action="store_true",
        help="exclude all credential material from the plan",
    )
    parser.add_argument(
        "--fast",
        dest="measure_skipped",
        action="store_false",
        help="do not measure the size of what is being skipped (faster, vaguer report)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="additional exclusion pattern (repeatable)",
    )
    parser.add_argument(
        "--add-folder",
        action="append",
        default=[],
        metavar="PATH",
        help="also take this folder or file, from any drive (repeatable)",
    )
    parser.add_argument(
        "--include",
        action="append",
        default=[],
        metavar="PATTERN",
        help="pattern that overrides an exclusion (repeatable)",
    )
    parser.add_argument(
        "--exclude-preset",
        action="append",
        default=[],
        metavar="NAME",
        help="apply a named exclusion preset, e.g. device-backups or vm-images "
        "(repeatable; see 'winmigrate presets')",
    )
    parser.add_argument(
        "--no-software",
        dest="include_software",
        action="store_false",
        help="skip the installed-software and Office inventory (faster)",
    )
    parser.add_argument(
        "--include-wifi",
        action="store_true",
        help="include saved Wi-Fi profiles (their export contains the network passwords)",
    )
    parser.add_argument(
        "--no-notepad",
        dest="include_notepad",
        action="store_false",
        help="skip Notepad's unsaved tabs (they travel encrypted-only by default)",
    )
    parser.add_argument(
        "--save-plan",
        type=Path,
        metavar="PATH",
        help="write the plan as JSON to PATH (it holds the full inventory in plain text, so put it somewhere you control)",
    )


def emit_json(payload: dict) -> None:
    """Write machine-readable JSON to stdout, bypassing rich entirely.

    ``console.print_json`` syntax-highlights its output and, on Windows, routes
    it through the legacy console writer, which raises UnicodeEncodeError as
    soon as a value contains a character the console code page lacks -- exactly
    what happens piping ``scan --json`` into another command. Machine output
    should not be styled anyway.

    UTF-8 is preferred; where the stream cannot represent a character, the
    escaped form is written instead, which is still valid JSON.
    """
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, OSError, ValueError):
        pass
    try:
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    except UnicodeEncodeError:
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def _config_preset_names(args: argparse.Namespace) -> list[str]:
    """Preset names named inside a --config file (key: exclude_presets)."""
    if not getattr(args, "config", None):
        return []
    data = load_config_file(args.config)
    value = data.get("exclude_presets", [])
    if not isinstance(value, list):
        raise ConfigError("config 'exclude_presets' must be a list of preset names")
    return [str(name) for name in value]


def _config_from_args(args: argparse.Namespace) -> ScanConfig:
    config = ScanConfig()
    if args.config:
        config = config_from_dict(load_config_file(args.config), config)
    if args.profile_root is not None:
        config.profile_root = args.profile_root
    config.skip_synced = args.skip_synced and config.skip_synced
    config.include_regenerable = args.include_regenerable or config.include_regenerable
    config.files_only = args.files_only or config.files_only
    config.measure_skipped = args.measure_skipped and config.measure_skipped
    config.include_software = args.include_software and config.include_software
    config.include_wifi = getattr(args, "include_wifi", False) or config.include_wifi
    config.include_notepad = getattr(args, "include_notepad", True) and config.include_notepad
    config.all_app_settings = (
        getattr(args, "all_app_settings", False) or config.all_app_settings
    )
    preset_names = list(getattr(args, "exclude_preset", []) or []) + list(
        _config_preset_names(args)
    )
    if preset_names:
        try:
            preset_patterns = presets.resolve(preset_names)
        except presets.UnknownPreset as exc:
            names = ", ".join(p.name for p in presets.list_presets())
            raise ConfigError(f"unknown exclusion preset {exc}; available: {names}") from exc
        config.extra_excludes = tuple(config.extra_excludes) + preset_patterns
        config.active_presets = tuple(dict.fromkeys(name.strip().lower() for name in preset_names))
    if args.exclude:
        config.extra_excludes = tuple(config.extra_excludes) + tuple(args.exclude)
    if getattr(args, "add_folder", None):
        config.extra_folders = tuple(config.extra_folders) + tuple(args.add_folder)
    if args.include:
        config.extra_includes = tuple(config.extra_includes) + tuple(args.include)
    config._exclude_cache = None
    return config


def cmd_scan(args: argparse.Namespace, console: Console) -> int:
    # A scan against a fixture tree is the supported way to develop off Windows;
    # a scan of a live profile is not, so the platform check still applies.
    require_windows(allow_override=args.profile_root is not None or _override_allowed())

    config = _config_from_args(args)
    env = Environment.fixture(config.profile_root) if config.profile_root else Environment.live()

    status = None
    progress = None
    if not args.quiet and not args.json:
        status = console.status("[cyan]scanning…")
        status.start()
        progress = lambda message: status.update(f"[cyan]{message}…")  # noqa: E731

    try:
        result = run_scan(config, env, progress)
    finally:
        if status is not None:
            status.stop()

    plan = report.preview_to_dict(result)
    _save_plan(args, plan)
    if args.json:
        emit_json(plan)
    else:
        report.render_preview(result, console, verbose=args.verbose)
        _say_plan_saved(args, console)
    return 0


def _save_plan(args: argparse.Namespace, plan: dict) -> None:
    if not args.save_plan:
        return
    args.save_plan.parent.mkdir(parents=True, exist_ok=True)
    args.save_plan.write_text(
        json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    log.info("plan written: %s", args.save_plan)


def _say_plan_saved(args: argparse.Namespace, console: Console) -> None:
    if args.save_plan:
        console.print(f"[dim]plan written to {escape(str(args.save_plan))}[/dim]")


def _ask(console: Console, question: str) -> str:
    """Ask on the console, even under --quiet.

    A quiet console swallows the question and still waits for the answer, which
    is a program that has stopped for no visible reason.
    """
    asking = Console(stderr=True) if console.quiet else console
    return asking.input(question)


def _passphrase_from_file(path: Path) -> tuple[str, bool]:
    """The passphrase in ``path``, and whether the file began with a UTF-8 mark.

    Windows PowerShell and Notepad put an invisible byte order mark at the front
    of a file, or write it as UTF-16. Neither is part of what the user typed.
    """
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ConfigError(f"could not read the passphrase file {path}: {exc}") from exc
    marked = raw.startswith(codecs.BOM_UTF8)
    wide = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    try:
        text = raw.decode("utf-16" if wide else "utf-8-sig").strip("\r\n")
    except UnicodeDecodeError as exc:
        raise ConfigError(
            f"the passphrase file is not UTF-8 or UTF-16 text: {path}. "
            "Save it as UTF-8 and try again."
        ) from exc
    if not text:
        raise ConfigError(f"passphrase file is empty: {path}")
    return text, marked


def _with_passphrase(args: argparse.Namespace, use):
    """Run ``use(passphrase)`` for a command that opens an existing backup.

    Earlier versions kept a file's byte order mark as part of the passphrase, so
    a backup made that way opens only with the mark in front. The same file is
    still the key to it, and this is what keeps it working.
    """
    passphrase = _read_passphrase(args, confirm=False)
    try:
        return use(passphrase)
    except DecryptionError:
        path = getattr(args, "passphrase_file", None)
        if not path or not _passphrase_from_file(path)[1]:
            raise
        log.info("trying the passphrase file again as earlier versions read it")
        return use("\ufeff" + passphrase)


def _read_passphrase(args: argparse.Namespace, *, confirm: bool) -> str:
    """Get the passphrase without ever putting it on a command line.

    A passphrase passed as an argument would be visible in shell history and in
    the process list to every other user on the machine, so there is no flag for
    one -- only an interactive prompt or a file the user controls.
    """
    import getpass  # noqa: PLC0415

    path = getattr(args, "passphrase_file", None)
    if path:
        return _passphrase_from_file(path)[0]
    passphrase = getpass.getpass("Passphrase: ")
    if not passphrase:
        raise ConfigError("a passphrase is required; the bundle is always encrypted")
    if confirm and getpass.getpass("Confirm passphrase: ") != passphrase:
        raise ConfigError("the passphrases did not match")
    return passphrase


def cmd_capture(args: argparse.Namespace, console: Console) -> int:
    require_windows(allow_override=args.profile_root is not None or _override_allowed())
    config = _config_from_args(args)
    env = Environment.fixture(config.profile_root) if config.profile_root else Environment.live()

    result = run_scan(config, env)
    report.render_preview(result, console, verbose=args.verbose)
    _save_plan(args, report.preview_to_dict(result))
    _say_plan_saved(args, console)

    totals = result.totals()
    if totals.capture_files == 0:
        console.print("[yellow]Nothing to capture.[/yellow]")
        return 1

    output = Path(args.output) if args.output else Path(capture_mod.default_bundle_name(result))
    ok, free = capture_mod.check_free_space(output, totals.capture_bytes)
    console.print(
        f"\nDestination [bold]{escape(str(output))}[/bold] — "
        f"{humanize.bytes_(free)} free, plan needs about "
        f"{humanize.bytes_(totals.capture_bytes)}"
        + ("" if ok else " [red](not enough)[/red]")
    )

    _warn_if_no_shadow_copy(args, console, totals)

    if not args.yes:
        console.print(
            "[dim]The bundle is encrypted with a passphrase only you hold. "
            "There is no recovery if you lose it.[/dim]"
        )
        answer = _ask(console, "Write this bundle? \\[y/N] ").strip().lower()
        if answer not in {"y", "yes"}:
            console.print("Nothing was written.")
            return 1

    shred_after = _collect_browser_passwords(args, result, env, console)
    _collect_credential_backup(args, result, console)

    passphrase = _read_passphrase(args, confirm=True)
    options = CaptureOptions(
        output=output,
        passphrase=passphrase,
        use_vss=args.use_vss,
        skip_space_check=not args.space_check,
        compression=getattr(args, "compression", "auto"),
        overwrite=getattr(args, "overwrite", False),
    )

    with Progress(
        SpinnerColumn(),
        TextColumn("[cyan]{task.description}"),
        BarColumn(),
        TransferSpeedColumn(),
        TextColumn("{task.completed:,} / {task.total:,} bytes"),
        TimeRemainingColumn(),
        console=console,
        transient=True,
    ) as bar:
        task = bar.add_task("capturing", total=max(totals.capture_bytes, 1))

        def on_progress(title: str, size: int) -> None:
            bar.update(task, advance=size, description=title)

        capture_report = capture_mod.capture(result, options, config, env, on_progress)

    report.render_capture_report(capture_report, console)

    if getattr(args, "verify", False):
        from . import verify as verify_mod  # noqa: PLC0415

        with console.status("[cyan]reading the bundle back…") as status:
            def on_verify(name: str, _size: int) -> None:
                status.update(f"[cyan]checking {escape(Path(name).name)}…")

            verify_report = verify_mod.verify(
                capture_report.bundle_path, passphrase, on_verify
            )
        report.render_verify_report(verify_report, console)
        if not verify_report.ok:
            if shred_after:
                console.print(
                    "[yellow]The password CSV(s) you exported were left where they are: "
                    "this backup cannot be relied on to hold them.[/yellow]"
                )
            return 3
    # Last, and only for what is in the backup: these files are the only copy
    # of those passwords until the backup has been read back.
    lost = {pathutil.normalize_key(path) for path, _why in capture_report.failures}
    _shred_password_csvs(
        [path for path in shred_after if pathutil.normalize_key(path) not in lost], console
    )
    # 3, not 0: the bundle is valid and worth keeping, but it is not the whole
    # plan, and a script that moves it to the NAS and wipes the source machine
    # has to be able to tell the difference.
    return 0 if not capture_report.failures else 3


def _warn_if_no_shadow_copy(args, console: Console, totals) -> None:
    """Say that a shadow copy is not available *before* the user commits.

    The check itself lived inside the capture, so the warning arrived after the
    passphrase prompt with the progress bar already running -- on a 217 GiB
    profile, two hours after the only moment the user could have acted on it.
    Restarting elevated is cheap before the capture and expensive during it, so
    the question is asked here, with the size in front of the user.
    """
    if not args.use_vss or not vss.is_windows() or vss.is_elevated():
        return
    console.print(
        f"\n[yellow]Not running as administrator, so there will be no shadow copy.[/yellow]\n"
        f"[dim]Files that running programs hold open -- browser databases, Outlook, "
        f"anything mid-write -- may be unreadable or copied in a torn state. They are "
        f"reported at the end rather than silently missed.\n"
        f"To include them, stop now and re-run this from an elevated prompt "
        f"(right-click Terminal or PowerShell, Run as administrator). About "
        f"{humanize.bytes_(totals.capture_bytes)} is planned, so this is the cheap "
        f"moment to decide.[/dim]"
    )


def _collect_credential_backup(args, result, console) -> None:
    """Add a Credential Manager backup the user made, if they made one.

    Never shredded afterwards, unlike a password CSV. That file is theirs: they
    chose where to put it and what password protects it, and Windows' own
    wizard is the only thing that can make another. Deleting it on their behalf
    would be deleting the one copy they were told to keep until the restore.
    """
    from . import credentials as credentials_mod

    raw = getattr(args, "credentials", None)
    if not raw or result.files_only:
        return
    path = Path(str(raw).strip().strip('"'))
    try:
        item = credentials_mod.ingest_backup(path, result)
    except (OSError, ValueError) as exc:
        console.print(f"[yellow]Not including {escape(f'{path}: {exc}')}[/yellow]")
        return
    console.print(
        f"[green]Including your saved Windows sign-ins[/green] "
        f"[dim]({humanize.bytes_(item.size_bytes)}, encrypted-only). Delete "
        f"{path.name} once the new machine has them.[/dim]"
    )


def _collect_browser_passwords(args, result, env, console) -> list[Path]:
    """Add browser password CSVs to the capture, per the agreed handoff.

    WinMigrate never reads a password store: the browser exports the CSV behind
    its own Windows Hello prompt, and this only ingests what the user produced.
    Returns the CSV paths to shred once the bundle is written.

    Two ways in: --passwords BROWSER=CSV for an unattended run, or an
    interactive prompt per browser whose passwords are not already synced.
    """
    from . import passwords as passwords_mod

    if getattr(args, "no_passwords", False) or result.files_only:
        return []

    # Keyed per profile: "brave" when a browser has one, "brave:profile-2" for
    # the extras. A browser key on its own still works while it is unambiguous,
    # which is what anyone typing --passwords brave=... means.
    targets = {t.key: t for t in passwords_mod.export_targets(env)}
    to_shred: list[Path] = []

    # Non-interactive: explicit --passwords BROWSER=CSV pairs.
    explicit: dict[str, str] = {}
    for pair in getattr(args, "passwords", []) or []:
        key, _, path = pair.partition("=")
        if not path:
            raise ConfigError(f"--passwords expects BROWSER=CSV, got {pair!r}")
        explicit[key.strip().lower()] = path.strip()

    for key, path in explicit.items():
        target = _resolve_password_target(targets, key, console)
        if target is None:
            continue
        # A file the user pointed us at is theirs to manage; we do not shred it.
        _ingest_password_csv(target, Path(path), result, console, passwords_mod)

    # Interactive: offer each remaining target, unless this is an unattended run.
    interactive = not args.yes and not getattr(args, "passphrase_file", None)
    if interactive:
        for key, target in targets.items():
            if key in explicit:
                continue
            console.print(
                f"\n[bold]{target.label}[/bold] has passwords saved locally (sync is off)."
            )
            if _ask(
                console,
                f"Export them from {target.label} into the bundle now? \\[y/N] "
            ).strip().lower() not in {"y", "yes"}:
                continue
            opened = passwords_mod.open_export_page(target, env)
            # The address is printed in every case. These are internal browser
            # URLs that differ between versions, and a Chromium ignores its own
            # when another program passes it -- so the user needs to know where
            # to go, and finding that out after the browser opened is too late.
            if not opened:
                lead = f"Could not launch {target.label}. Open it yourself and go to:"
            elif passwords_mod.opens_directly(target):
                lead = f"{target.label} should have opened here:"
            else:
                lead = (
                    f"{target.label} is open at its settings; a browser will not let "
                    "another program open its password page. Go here:"
                )
            console.print(
                f"[dim]{lead}[/dim]\n    [bold]{target.export_page}[/bold]\n"
                "[dim]Use 'Export passwords' (it will ask for Windows Hello), save the "
                "CSV, then paste its path below.[/dim]"
            )
            raw = _ask(console, "Path to the exported CSV (blank to skip): ").strip().strip('"')
            if not raw:
                continue
            item = _ingest_password_csv(target, Path(raw), result, console, passwords_mod)
            if item is not None:
                to_shred.append(Path(raw))

    return to_shred


def _resolve_password_target(targets: dict, key: str, console: Console):
    """Find the profile a --passwords key names, or say why it cannot.

    An exact key wins. A bare browser key matches when that browser has exactly
    one profile offering an export, because that is what it used to mean and
    still means on almost every machine. When it has several, the ambiguity is
    named rather than resolved by picking one: the wrong profile's passwords in
    a bundle is not something to guess at.
    """
    if key in targets:
        return targets[key]
    matches = [target for target in targets.values() if target.browser_key == key]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        console.print(f"[yellow]No browser {key!r} with local passwords; skipping.[/yellow]")
        return None
    console.print(
        f"[yellow]{key!r} has {len(matches)} profiles with local passwords. "
        f"Name one: {', '.join(sorted(target.key for target in matches))}.[/yellow]"
    )
    return None


def _ingest_password_csv(target, csv_path: Path, result, console, passwords_mod):
    """Validate a CSV and add it to the scan as an encrypted-only item.

    The staging itself lives in :func:`winmigrate.passwords.ingest_csv`, which
    the window uses too; what is left here is saying what happened on a console.
    """
    outcome = passwords_mod.ingest_csv(target, csv_path, result)
    if not outcome.ok:
        console.print(f"[yellow]{outcome.message} Skipping {target.title}.[/yellow]")
        return None
    console.print(f"[green]{outcome.message}[/green]")
    return outcome.item


def _shred_password_csvs(paths: list[Path], console: Console) -> None:
    from . import passwords as passwords_mod

    if not paths:
        return
    if _ask(
                console,
                "\nShred the plaintext CSV(s) you exported now that they are in the bundle? \\[Y/n] "
    ).strip().lower() in {"n", "no"}:
        console.print("[dim]Left in place. Delete them yourself once you have verified the bundle.[/dim]")
        return
    for path in paths:
        console.print(("[green]shredded[/green] " if passwords_mod.shred(path) else "[yellow]could not shred[/yellow] ") + str(path))


def cmd_inspect(args: argparse.Namespace, console: Console) -> int:
    header = restore_mod.inspect(args.bundle)
    sidecar = restore_mod.load_sidecar(Path(args.bundle))
    if args.json:
        emit_json({"header": header, "sidecar": sidecar})
    else:
        report.render_bundle_summary(header, sidecar, console)
    checked, error = restore_mod.verify_sidecar(Path(args.bundle))
    if error:
        _error_console().print(
            f"[bold red]integrity: {escape(error)} — do not trust this bundle.[/bold red]"
        )
        return 2
    if args.json:
        # Nothing after the JSON: whatever reads it would choke on a sentence.
        return 0
    console.print(
        "[green]integrity: matches the sidecar digest (transfer intact)[/green]"
        if checked
        else "[dim]integrity: no sidecar manifest beside the bundle to check against[/dim]"
    )
    return 0


def cmd_verify(args: argparse.Namespace, console: Console) -> int:
    """Decrypt a bundle and check it, writing nothing.

    The question someone asks before reformatting a laptop is not "did this file
    arrive intact" but "does it open, and is everything in it still what it was".
    """
    from . import verify as verify_mod  # noqa: PLC0415

    def check(passphrase: str):
        with console.status("[cyan]reading the bundle back…") as status:
            def on_progress(name: str, _size: int) -> None:
                status.update(f"[cyan]checking {escape(Path(name).name)}…")

            return verify_mod.verify(Path(args.bundle), passphrase, on_progress)

    verify_report = _with_passphrase(args, check)
    report.render_verify_report(verify_report, console)
    return 0 if verify_report.ok else 3


def cmd_restore(args: argparse.Namespace, console: Console) -> int:
    require_windows(allow_override=args.destination is not None or _override_allowed())

    apply_settings = _apply_settings_wanted(args, console)

    def put_back(passphrase: str):
        options = RestoreOptions(
            bundle=args.bundle,
            passphrase=passphrase,
            destination=args.destination,
            dry_run=args.dry_run,
            overwrite=args.overwrite,
            items=tuple(args.item),
            apply_settings=apply_settings,
            space_check=getattr(args, "space_check", True),
            salvage=getattr(args, "salvage", False),
        )
        with console.status("[cyan]restoring…"):
            return restore_mod.restore(options)

    if not args.dry_run:
        # Before the work, not in the report afterwards: by then the browser
        # has been written to underneath itself. Read from the plaintext
        # sidecar, so this costs nothing and needs no decryption.
        close_these = restore_mod.programs_to_close(
            restore_mod.load_sidecar(Path(args.bundle)) or {}, tuple(args.item)
        )
        if close_these:
            console.print(
                "[yellow]Close " + ", ".join(close_these) + " first.[/yellow] The files "
                "going back are the ones they keep open; a program writing to them at "
                "the same time can damage its own data."
            )

    restore_report = _with_passphrase(args, put_back)
    report.render_restore_report(restore_report, console, dry_run=args.dry_run)
    _say_default_apps(restore_report, console)
    return 0 if restore_report.ok else 3


def _apply_settings_wanted(args: argparse.Namespace, console: Console) -> bool:
    """Whether to put settings back, when the command did not say.

    Settings go into this account's registry wherever the files go. Unpacking
    a backup into a folder to look at it changed the wallpaper, the taskbar and
    the login programs of whoever looked.
    """
    wanted = getattr(args, "apply_settings", None)
    if wanted is not None:
        return wanted
    if args.destination is None or restore_mod.is_profile(args.destination):
        return True
    console.print(
        f"[dim]{args.destination} is not a user profile, so only files are restored. "
        "Add --apply-settings to put the settings back into your account too.[/dim]"
    )
    return False


def _say_default_apps(restore_report, console: Console) -> None:
    """Which default apps differ, and the Settings page that sets each."""
    from . import defaults as defaults_mod

    try:
        result = defaults_mod.plan_for_report(restore_report)
    except Exception:  # noqa: BLE001 -- a report must not fail the restore
        log.exception("could not compare default apps")
        return
    lines = defaults_mod.describe(result) if result is not None else []
    if lines:
        console.print("\n[bold]Default apps[/bold]")
        for line in lines:
            console.print(line, markup=False, highlight=False)


def cmd_presets(args: argparse.Namespace, console: Console) -> int:
    from rich.table import Table

    table = Table(title="Exclusion presets", title_justify="left", expand=False)
    table.add_column("Name")
    table.add_column("Patterns", justify="right")
    table.add_column("What it leaves out", overflow="fold")
    for preset in presets.list_presets():
        table.add_row(preset.name, str(len(preset.patterns)), preset.summary)
    console.print(table)
    console.print(
        "\n[dim]Apply with:  winmigrate scan --exclude-preset device-backups "
        "--exclude-preset vm-images[/dim]"
    )
    return 0


def _settle_after_install(directory: Path, console: Console) -> None:
    """What the restore asked too early: see :mod:`winmigrate.afterinstall`.

    Each answer is named on its own line, as it is in the restore report,
    because a login program is a command Windows will execute at every login.
    Not from the window's elevated helper, which may be another account: the
    window does it itself.
    """
    from . import afterinstall
    from . import apply as apply_mod
    from . import reinstall as reinstall_mod
    from . import restore as restore_mod

    # The install folder sits in the profile it was restored into, so its
    # parent names whose settings these are -- which is not the account
    # running this when it was started with an administrator's password.
    env = restore_mod.settings_environment(directory.parent)
    # The restore's own answers are not here, so everything counts as still to
    # be asked.
    pending = [apply_mod.Result("env", "Path entry", apply_mod.Outcome.SKIPPED)]
    record = _read_json_record(directory / reinstall_mod.STARTUP_FILE, console) or {}
    for name in record.get("entries") or {}:
        pending.append(apply_mod.Result("startup", str(name), apply_mod.Outcome.SKIPPED))
    if (directory / reinstall_mod.STARTUP_CHOICES_FILE).is_file():
        pending.append(apply_mod.Result("startup_switch", "", apply_mod.Outcome.SKIPPED))
    with console.status("[cyan]finishing up…") as status:
        results = afterinstall.settle(
            directory, directory.parent, env, pending,
            on_step=lambda title: status.update(f"[cyan]putting back {title}…"),
        )
    shown = []
    for result in results:
        if result in pending:
            if result.kind != "startup":
                continue  # the question, with nothing to say in answer
            result.detail = "its program is not on this machine"
        shown.append(result)
    report.render_applied_settings(shown, console)


def _read_json_record(path: Path, console: Console) -> dict | None:
    """A JSON object from the install folder, or None if absent or unreadable."""
    if not path.is_file():
        return None
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        console.print(f"[yellow]Could not read {escape(f'{path.name}: {exc}')}[/yellow]")
        return None
    return record if isinstance(record, dict) else None


def _install_apps(
    import_file: Path, results_file: Path | None, console: Console,
    only: "set[str] | None" = None,
) -> bool:
    """Install each package on its own, saying what happened to each.

    True when every program asked for is on the machine afterwards.
    """
    from . import reinstall as reinstall_mod
    from .util import process as process_mod

    wanted = reinstall_mod.chosen(reinstall_mod.packages(import_file), only)
    if not wanted:
        console.print(
            "[yellow]None of the chosen programs are in the winget file.[/yellow]"
            if only is not None else "[yellow]The winget file lists no packages.[/yellow]"
        )
        return only is None
    if results_file is not None:
        # A fresh file per run: answers from an earlier attempt must not be
        # read as this one's.
        try:
            results_file.unlink()
        except OSError:
            pass
    console.print(
        f"[cyan]Installing {len(wanted)} program(s), one at a time. "
        "This takes a while.[/cyan]"
    )
    marks = {
        "installed": "[green]installed[/green]",
        "already": "[dim]already here[/dim]",
        "not_found": "[yellow]not in winget[/yellow]",
    }

    def started(index: int, package) -> None:
        console.print(f"  ({index + 1}/{len(wanted)}) {package.identifier}\u2026")

    def finished(result) -> None:
        if results_file is not None:
            reinstall_mod.append_result(results_file, result)
        mark = marks.get(result.outcome, f"[red]{result.outcome}[/red]")
        detail = f" -- {result.detail}" if result.detail and result.outcome != "already" else ""
        console.print(f"      {mark}{escape(detail)}")

    # In the console rather than captured: winget's own progress is what
    # somebody watching this window wants to see, and an installer that leaves
    # a program running cannot then hold a pipe open and stall the rest.
    with keepawake.KeepAwake("install"):
        results = reinstall_mod.install_packages(
            wanted, runner=process_mod.run_visible, flags=reinstall_mod.install_flags(),
            on_start=started, on_result=finished, folder=import_file.parent,
            as_user=reinstall_mod.user_runner(import_file.parent),
        )
    counts = reinstall_mod.tally(results)
    # Whatever is not one of the two good answers, however it went wrong, and
    # any that were never reached.
    here = counts.get("installed", 0) + counts.get("already", 0)
    missing = len(wanted) - here
    console.print(
        f"\n[bold]{counts.get('installed', 0)} installed, "
        f"{counts.get('already', 0)} already here, "
        f"{missing} not installed.[/bold]"
    )
    if counts.get("no_winget"):
        console.print(
            "[yellow]winget is not on this machine. Install 'App Installer' from the "
            "Microsoft Store and run this again.[/yellow]"
        )
    return missing == 0


def cmd_reinstall(args: argparse.Namespace, console: Console) -> int:
    """Replay the reinstall files a restore wrote. Always asks before installing."""
    from . import reinstall as reinstall_mod

    directory = Path(args.directory)
    if directory.name != reinstall_mod.ARTIFACTS_DIRECTORY and (
        directory / reinstall_mod.ARTIFACTS_DIRECTORY
    ).is_dir():
        directory = directory / reinstall_mod.ARTIFACTS_DIRECTORY
    if not directory.is_dir():
        raise ConfigError(f"no reinstall folder at {directory}")

    artifacts = reinstall_mod.Artifacts(directory=directory)
    import_file = directory / reinstall_mod.WINGET_IMPORT_FILE
    config_file = directory / reinstall_mod.OFFICE_CONFIG_FILE
    manual_file = directory / reinstall_mod.MANUAL_LIST_FILE
    artifacts.winget_import = import_file if import_file.is_file() else None
    artifacts.office_configuration = config_file if config_file.is_file() else None
    artifacts.manual_list = manual_file if manual_file.is_file() else None
    company_file = directory / reinstall_mod.COMPANY_APPS_FILE
    artifacts.company_apps = company_file if company_file.is_file() else None
    if artifacts.winget_import:
        try:
            export = json.loads(artifacts.winget_import.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise ConfigError(
                f"the program list is damaged and cannot be read: {import_file}: {exc}"
            ) from exc
        artifacts.reinstallable_count = sum(
            len(source.get("Packages", []) or []) for source in export.get("Sources", []) or []
        )

    report.render_reinstall_plan(artifacts, console)

    if not args.apps and args.office is None:
        console.print(
            "\n[dim]Nothing was installed. Add --apps to install the applications, or "
            "--office <setup.exe> to run the Office configuration.[/dim]"
        )
        return 0

    if not args.yes:
        console.print(
            "\n[yellow]This installs software on this machine. It can take a long "
            "time, may prompt for elevation, and installs current versions rather "
            "than the exact versions from the old machine.[/yellow]"
        )
        if _ask(console, "Go ahead? \\[y/N] ").strip().lower() not in {"y", "yes"}:
            console.print("Nothing was installed.")
            return 1

    status = 0
    if args.apps:
        if artifacts.winget_import is None:
            console.print("[yellow]No winget import file in this folder.[/yellow]")
            status = 1
        else:
            only = None
            if args.only is not None:
                try:
                    only = reinstall_mod.read_selection(args.only)
                except ValueError as exc:
                    raise ConfigError(str(exc)) from exc
            if not _install_apps(artifacts.winget_import, args.results, console, only):
                # 3, as elsewhere: it ran, and not everything asked for is here.
                status = 3
            # Not for the window's helper: that runs as whoever typed the
            # administrator password, and login programs belong to the person
            # whose machine this is. The window puts them back itself.
            if args.results is None:
                _settle_after_install(directory, console)

    if args.office is not None:
        if artifacts.office_configuration is None:
            console.print("[yellow]No Office configuration in this folder.[/yellow]")
            status = 1
        elif not Path(args.office).is_file():
            raise ConfigError(f"Office setup.exe not found: {args.office}")
        else:
            console.print("[cyan]Running Office setup…[/cyan]")
            result = reinstall_mod.run_office_install(
                Path(args.office), artifacts.office_configuration
            )
            if not result.ok:
                console.print(f"[red]Office setup failed: {result.summary()}[/red]")
                status = 2
            else:
                console.print("[green]Office installed. Activation is still yours to complete.[/green]")

    if artifacts.manual_list:
        console.print(
            f"\n[bold]Still by hand:[/bold] {artifacts.manual_list}"
        )
    return status


def _override_allowed() -> bool:
    import os

    return os.environ.get("WINMIGRATE_ALLOW_NON_WINDOWS") == "1"


def _error_console() -> Console:
    """Where problems are printed: never swallowed by --quiet, never in the
    way of JSON on stdout."""
    return Console(stderr=True)


#: What Ctrl+C left behind, by command. "Nothing was written" was printed for
#: all of them, including a restore stopped halfway.
INTERRUPTED = {
    "capture": "interrupted; the backup was not finished",
    "restore": "interrupted; files already put back stay where they are. "
               "Run the same command again to finish",
    "reinstall": "interrupted; programs already installed stay installed",
}


def _print_what_it_can() -> None:
    """Show a "?" for a character the output cannot hold, instead of stopping.

    Sent to a file or another program, output is written in the ANSI code page,
    which has no tick mark. A scheduled backup ended there, before its first
    byte, over a table nobody was going to look at.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass  # not a real stream: a test's, or none at all


def main(argv: list[str] | None = None) -> int:
    _print_what_it_can()
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console(stderr=False, quiet=args.quiet)
    # Warnings share the console the progress bar is on, so that the two do not
    # draw over each other -- except where that console is silent, or where
    # stdout belongs to whatever is reading the JSON.
    apart = args.quiet or getattr(args, "json", False)
    try:
        log_path = logging_setup.configure(
            args.log_file, verbose=args.verbose, quiet=args.quiet,
            console=_error_console() if apart else console,
        )
    except OSError as exc:
        _error_console().print(
            f"[bold red]error:[/bold red] could not write the log: {escape(str(exc))}"
        )
        return 2
    if log_path is not None:
        # Only when there is a file to put it in: the banner is for the record,
        # not for the console, which the user is already looking at.
        purpose = getattr(getattr(args, "func", None), "__name__", "run")
        logging_setup.log_start_banner(purpose.replace("cmd_", ""))
    try:
        return args.func(args, console)
    except WinMigrateError as exc:
        _error_console().print(f"[bold red]error:[/bold red] {escape(str(exc))}")
        # The details are for the log. On the console they buried the one
        # sentence that says what to do under a page of Python.
        log.error("%s", exc, exc_info=True, extra=logging_setup.FILE_ONLY)
        return 2
    except KeyboardInterrupt:
        said = INTERRUPTED.get(args.command, "interrupted; nothing was written")
        _error_console().print(f"\n[yellow]{said}[/yellow]")
        return 130
    except OSError as exc:
        # A file that is not there, a drive that is full or was pulled out.
        _error_console().print(f"[bold red]error:[/bold red] {escape(str(exc))}")
        log.error("%s", exc, exc_info=True, extra=logging_setup.FILE_ONLY)
        return 2
    except UnicodeEncodeError as exc:
        # The console's code page cannot represent something being printed --
        # a path or an application name from another script, typically.
        log.error("console encoding failure", exc_info=True, extra=logging_setup.FILE_ONLY)
        sys.stderr.write(
            "error: this console cannot display some of the characters in the "
            f"output ({exc.encoding}).\n"
            "Try 'chcp 65001' first, or set PYTHONIOENCODING=utf-8, or use "
            "--json / --save-plan to write the result to a file instead.\n"
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
