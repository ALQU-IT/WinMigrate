"""Console rendering of a scan: the preview the user approves before anything happens.

The preview is the tool's central promise -- it says exactly what would be
captured, exactly what would be skipped and why, and what the user will still
have to do by hand afterwards. Capture consumes the same
:class:`~winmigrate.models.ScanResult`, so the preview cannot drift from what
actually happens.
"""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .models import Action, Item, Kind, ScanResult, Severity, SkipReason
from .util import humanize
from .util import paths as pathutil

ACTION_STYLE = {
    Action.CAPTURE: "green",
    Action.SKIP: "dim",
    Action.MANUAL: "yellow",
}

SKIP_LABEL = {
    SkipReason.SYNCED: "already synced",
    SkipReason.EXCLUDED: "excluded",
    SkipReason.REGENERABLE: "regenerable",
    SkipReason.CLOUD_PLACEHOLDER: "online-only",
    SkipReason.EMPTY: "empty",
    SkipReason.UNREADABLE: "unreadable",
    SkipReason.NOT_PRESENT: "not present",
    SkipReason.REPARSE_POINT: "junction",
    SkipReason.FILES_ONLY_MODE: "files-only mode",
    SkipReason.DESELECTED: "unticked",
    SkipReason.OPTIONAL: "optional",
}


def render_preview(result: ScanResult, console: Console, *, verbose: bool = False) -> None:
    """Print the full preview. Writes nothing to disk."""
    _render_header(result, console)
    _render_sync_roots(result, console)
    _render_items(result, console, verbose=verbose)
    _render_skipped(result, console)
    _render_followups(result, console)
    _render_notes(result, console)
    _render_totals(result, console)


def _render_header(result: ScanResult, console: Console) -> None:
    source = result.source
    mode = "files-only (no secrets)" if result.files_only else "full"
    lines = [
        f"[bold]{source.hostname or 'this machine'}[/bold]  •  user [bold]{source.username or '?'}[/bold]",
        f"profile: {source.profile_path}",
        f"os: {source.os_name} {source.os_version} {source.os_build} ({source.architecture})",
        f"mode: {mode}   scanned in {humanize.duration(result.duration_seconds)}",
    ]
    preset_note = next(
        (n for n in result.notes if n.message.startswith("Exclusion preset(s) active")), None
    )
    if preset_note is not None:
        lines.append(f"[yellow]{preset_note.message}[/yellow]")
    console.print(Panel("\n".join(lines), title="WinMigrate — scan preview", border_style="cyan"))
    if not source.is_windows:
        console.print(
            "[yellow]Running off Windows: this is a fixture/development scan, "
            "not a real profile.[/yellow]\n"
        )


def _render_sync_roots(result: ScanResult, console: Console) -> None:
    if not result.sync_roots:
        return
    table = Table(title="Cloud-synced folders (not captured)", title_justify="left", expand=False)
    table.add_column("Provider")
    table.add_column("Folder")
    table.add_column("Account")
    table.add_column("Size", justify="right")
    table.add_column("Files", justify="right")
    for root in result.sync_roots:
        table.add_row(
            root.provider,
            pathutil.display(root.root, result.source.profile_path),
            root.account_hint or "—",
            # A floor, when counting was stopped early, must not be shown as a
            # total. "≥" is the whole difference between reporting a number and
            # claiming one.
            ("" if root.measured_fully else "≥ ") + humanize.bytes_(root.bytes_skipped),
            ("" if root.measured_fully else "≥ ") + f"{root.files_skipped:,}",
        )
    console.print(table)
    console.print(
        "[dim]These reach the new machine by signing in to the provider, "
        "so copying them into the bundle would only double its size.[/dim]\n"
    )


def _render_items(result: ScanResult, console: Console, *, verbose: bool) -> None:
    grouped = result.items_by_category()
    for category, items in grouped.items():
        visible = [item for item in items if verbose or _is_interesting(item)]
        if not visible:
            continue
        table = Table(
            title=category.value.replace("_", " ").title(),
            title_justify="left",
            expand=False,
        )
        table.add_column("", width=1)
        table.add_column("Item", no_wrap=True)
        table.add_column("Source", no_wrap=True, overflow="ellipsis", max_width=34)
        table.add_column("Size", justify="right", no_wrap=True)
        table.add_column("Files", justify="right", no_wrap=True)
        table.add_column("Disposition", overflow="fold")
        for item in visible:
            marker = "✓" if item.action is Action.CAPTURE else ("!" if item.action is Action.MANUAL else "·")
            # A record carries no bytes; showing "0 B / 0 files" reads as a
            # failure to capture something rather than as a different shape.
            has_bytes = item.kind in {Kind.TREE, Kind.FILE} and item.action is Action.CAPTURE
            table.add_row(
                Text(marker, style=ACTION_STYLE[item.action]),
                item.title + (" [red](secret)[/red]" if item.is_secret else ""),
                pathutil.display(item.source_path or "", result.source.profile_path),
                humanize.bytes_(item.size_bytes) if has_bytes else "—",
                f"{item.file_count:,}" if has_bytes else "—",
                _disposition(item),
                style=None if item.action is Action.CAPTURE else "dim",
            )
        console.print(table)
        console.print()


def _is_interesting(item: Item) -> bool:
    """Hide empty/absent folders unless --verbose; show anything with content."""
    if item.action is not Action.SKIP:
        return True
    if item.skip_reason in {SkipReason.NOT_PRESENT, SkipReason.EMPTY}:
        return False
    return True


def _disposition(item: Item) -> str:
    if item.action is Action.CAPTURE:
        target = _short_target(item.restore.target) if item.restore else "—"
        skipped = item.skipped_bytes
        suffix = f"  [dim](−{humanize.bytes_(skipped)} skipped)[/dim]" if skipped else ""
        return f"→ {target}{suffix}"
    if item.action is Action.MANUAL:
        return "[yellow]needs you — see follow-ups[/yellow]"
    label = SKIP_LABEL.get(item.skip_reason, item.skip_reason.value if item.skip_reason else "skipped")
    return f"skipped ({label})"


def _short_target(target: str) -> str:
    """``%USERPROFILE%\\Documents`` reads better as ``~\\Documents`` in a table."""
    for variable in ("%USERPROFILE%", "%APPDATA%", "%LOCALAPPDATA%"):
        if target.upper().startswith(variable):
            return "~" + target[len(variable) :] if variable == "%USERPROFILE%" else target
    return target


def _render_skipped(result: ScanResult, console: Console) -> None:
    """Summarize why bytes are not in the bundle, largest reason first."""
    by_reason: dict[SkipReason, tuple[int, int]] = {}
    for item in result.items:
        for group in item.skipped:
            total, files = by_reason.get(group.reason, (0, 0))
            by_reason[group.reason] = (total + group.bytes, files + group.files)
        if item.action is Action.SKIP and item.skip_reason and item.size_bytes:
            total, files = by_reason.get(item.skip_reason, (0, 0))
            by_reason[item.skip_reason] = (total + item.size_bytes, files + item.file_count)
    by_reason = {reason: value for reason, value in by_reason.items() if value[0] or value[1]}
    if not by_reason:
        return
    table = Table(title="Not captured", title_justify="left", expand=False)
    table.add_column("Reason")
    table.add_column("Size", justify="right")
    table.add_column("Files", justify="right")
    for reason, (size, files) in sorted(by_reason.items(), key=lambda kv: -kv[1][0]):
        table.add_row(SKIP_LABEL.get(reason, reason.value), humanize.bytes_(size), f"{files:,}")
    console.print(table)
    console.print()


def _render_followups(result: ScanResult, console: Console) -> None:
    if not result.followups:
        return
    console.print("[bold]After restoring, you will still need to:[/bold]")
    for index, followup in enumerate(result.followups, start=1):
        console.print(f"  [bold]{index}. {followup.title}[/bold]")
        console.print(f"     [dim]{followup.why}[/dim]")
        for step in followup.steps:
            console.print(f"       • {step}")
    console.print()


def _render_notes(result: ScanResult, console: Console) -> None:
    notes = [note for note in result.notes if note.severity is not Severity.INFO]
    item_notes = [
        (item, note)
        for item in result.items
        for note in item.notes
        if note.severity is not Severity.INFO
    ]
    if not notes and not item_notes:
        return
    console.print("[bold yellow]Warnings[/bold yellow]")
    for note in notes:
        console.print(f"  • {note.message}" + (f" [dim]({note.detail})[/dim]" if note.detail else ""))
    for item, note in item_notes:
        console.print(f"  • {item.title}: {note.message}")
    console.print()


def _render_totals(result: ScanResult, console: Console) -> None:
    totals = result.totals()
    lines = [
        f"capture: [bold green]{humanize.bytes_(totals.capture_bytes)}[/bold green] "
        f"in {humanize.count(totals.capture_files, 'file')}",
        f"skipped: {humanize.bytes_(totals.skipped_bytes)} "
        f"in {humanize.count(totals.skipped_files, 'file')}",
        f"items: {totals.item_count}  •  needing you afterwards: {len(result.followups)}",
    ]
    if totals.secret_item_count:
        lines.append(
            f"secret items: {totals.secret_item_count} "
            "[dim](encrypted bundle only; never in the sidecar manifest or log)[/dim]"
        )
    console.print(Panel("\n".join(lines), title="Totals", border_style="green"))
    console.print(
        "[dim]This was a read-only scan. Nothing was copied, changed, or sent anywhere.[/dim]"
    )


def render_reinstall_plan(artifacts, console: Console) -> None:
    """Show what a reinstall run would do, before it does any of it."""
    table = Table(title="Reinstall plan", title_justify="left", expand=False)
    table.add_column("Step")
    table.add_column("Detail", overflow="fold")
    if artifacts.winget_import:
        table.add_row(
            f"winget, one at a time ({artifacts.reinstallable_count} apps)", str(artifacts.winget_import)
        )
    if getattr(artifacts, "company_apps", None):
        table.add_row(
            f"Company Portal ({artifacts.company_count} apps)"
            if artifacts.company_count else "Company Portal",
            f"{artifacts.company_apps} -- open it for a link to each program",
        )
    if artifacts.office_configuration:
        office = artifacts.office
        detail = str(artifacts.office_configuration)
        if office is not None:
            detail += f"\n{', '.join(office.titles)} — {office.platform}, channel {office.channel}"
        table.add_row("Office (installed with the apps)", detail)
    if artifacts.manual_list:
        table.add_row(f"by hand ({artifacts.manual_count} apps)", str(artifacts.manual_list))
    console.print(table)


def preview_to_dict(result: ScanResult) -> dict[str, Any]:
    """Machine-readable form of the preview, for ``--json`` and ``--save-plan``.

    The **full** manifest, not the redacted public view. Redaction exists for
    the sidecar that sits beside a bundle without a passphrase; a preview is the
    user looking at their own machine, and withholding the software inventory
    there only hides it from the person it belongs to.
    """
    from . import manifest as manifest_mod

    return manifest_mod.build(result)


# --- capture and restore reporting ----------------------------------------
def render_capture_report(report, console: Console) -> None:
    """Print what capture actually did."""
    from .util import humanize as _h

    lines = [
        f"bundle: [bold]{report.bundle_path}[/bold]",
        f"captured: [bold green]{_h.bytes_(report.captured_bytes)}[/bold green] "
        f"in {_h.count(report.captured_files, 'file')}",
        f"bundle size: {_h.bytes_(report.bundle_bytes)} "
        f"({report.compression_ratio:.0%} of the source bytes)",
        f"took {_h.duration(report.duration_seconds)}",
        f"shadow copy: {'used' if report.used_shadow_copy else 'not used'}",
    ]
    console.print(Panel("\n".join(lines), title="Capture complete", border_style="green"))

    for note in report.notes:
        if note.severity is not Severity.INFO:
            console.print(f"[yellow]![/yellow] {note.message}" + (f" [dim]({note.detail})[/dim]" if note.detail else ""))

    changed = getattr(report, "changed_while_reading", [])
    if changed:
        console.print(
            f"[yellow]{len(changed)} file(s) changed while being read[/yellow] — they are in "
            "the bundle, but were caught mid-write, so their contents may be inconsistent."
        )
        for path in changed[:10]:
            console.print(f"  [dim]{path}[/dim]")
        if len(changed) > 10:
            console.print(f"  [dim]…and {len(changed) - 10} more; see the log.[/dim]")
        console.print(
            "[dim]Running the capture from an elevated prompt allows a shadow copy, "
            "which gives every file a still point in time.[/dim]"
        )

    if report.failures:
        table = Table(title=f"Could not capture ({len(report.failures)})", title_justify="left")
        table.add_column("Path", overflow="ellipsis", max_width=60)
        table.add_column("Reason")
        for path, reason in report.failures[:20]:
            table.add_row(path, reason)
        console.print(table)
        if len(report.failures) > 20:
            console.print(f"[dim]…and {len(report.failures) - 20} more; see the log.[/dim]")
        console.print(
            "[dim]Locked files are usually captured cleanly by running the capture "
            "from an elevated prompt, which allows a shadow copy.[/dim]"
        )

    if report.vanished:
        # Deliberately one dim line, not a table of errors. A live profile is
        # always churning -- a browser compacting its LevelDB writes and deletes
        # temporary files continuously -- and dressing that up as failure trains
        # people to skim past the list that does matter.
        console.print(
            f"[dim]{len(report.vanished)} temporary file(s) were created and deleted "
            f"while the capture ran (browser and database scratch files). Nothing is "
            f"missing from the bundle; see the log for the names.[/dim]"
        )
    console.print(
        f"[dim]Keep {report.manifest_path.name} beside the bundle: it lets the bundle be "
        "identified and integrity-checked without the passphrase.[/dim]"
    )


def render_restore_report(report, console: Console, *, dry_run: bool | None = None) -> None:
    """Print what restore did, then what the user must still do themselves.

    A dry run must never look like a completed restore. It is titled as a
    preview, and it says outright that nothing was written -- otherwise the
    absence of the destination folder afterwards reads as a failure.
    """
    from .util import humanize as _h

    dry_run = report.dry_run if dry_run is None else dry_run
    verb = "would restore" if dry_run else "restored"
    lines = [
        f"{verb}: [bold green]{_h.bytes_(report.restored_bytes)}[/bold green] "
        f"in {_h.count(report.restored_files, 'file')}",
    ]
    if report.destination:
        lines.append(
            f"{'would go to' if dry_run else 'destination'}: [bold]{report.destination}[/bold]"
        )
    if report.replaced:
        lines.append(
            f"replaced, with the old ones kept in {report.replaced_dir}: {report.replaced:,}"
        )
    if report.salvaged:
        lines.append("[yellow]from a damaged backup: what could be read[/yellow]")
    for name, folder in sorted(report.relocated.items()):
        lines.append(f"{name} is here: {folder}")
    if report.skipped_existing:
        lines.append(
            f"already present and matching: {report.skipped_existing:,} "
            "[dim](a re-run picks up where it left off)[/dim]"
        )
    if report.kept_existing:
        lines.append(f"[yellow]kept existing, differing files: {report.kept_existing:,}[/yellow]")
    if getattr(report, "kept_both", 0):
        lines.append(
            f"[yellow]not yet uploaded, kept beside a different file of the same name "
            f"as \"(from the old PC)\": {report.kept_both:,}[/yellow]"
        )
    lines.append(
        "integrity: "
        + ("[green]verified against the sidecar manifest[/green]" if report.verified
           else "authenticated by the bundle's own tags")
    )
    lines.append(f"took {_h.duration(report.duration_seconds)}")
    if dry_run:
        title, border = "Dry run — nothing was written", "cyan"
    elif report.ok:
        title, border = "Restore complete", "green"
    else:
        title, border = "Restore finished with problems", "red"
    console.print(Panel("\n".join(lines), title=title, border_style=border))
    if dry_run:
        console.print(
            "[dim]This was a preview. No files were written and "
            + (f"{report.destination} was not created. " if report.destination else "")
            + "Re-run without --dry-run to restore for real.[/dim]"
        )

    if report.digest_mismatches:
        console.print(
            f"[bold red]Digest mismatch on {len(report.digest_mismatches)} item(s):[/bold red] "
            + ", ".join(report.digest_mismatches)
        )
        console.print(
            "[red]The restored files do not match what the manifest recorded. "
            "Do not delete the source machine.[/red]"
        )

    if report.failures:
        table = Table(title=f"Could not restore ({len(report.failures)})", title_justify="left")
        table.add_column("Path", overflow="ellipsis", max_width=60)
        table.add_column("Reason")
        for path, reason in report.failures[:20]:
            table.add_row(path, reason)
        console.print(table)

    for note in report.notes:
        if note.severity is not Severity.INFO:
            console.print(f"[yellow]![/yellow] {note.message}" + (f" [dim]({note.detail})[/dim]" if note.detail else ""))

    artifacts = getattr(report, "artifacts", None)
    if artifacts is not None:
        console.print()
        lines = []
        if artifacts.winget_import:
            lines.append(
                f"{artifacts.reinstallable_count} application(s) can be reinstalled by winget"
            )
        if artifacts.manual_count:
            lines.append(f"{artifacts.manual_count} need installing by hand — see the list")
        if getattr(artifacts, "component_count", 0):
            lines.append(
                f"[dim]{artifacts.component_count} runtimes/drivers listed for "
                "completeness; nothing to do[/dim]"
            )
        if artifacts.office_configuration:
            lines.append("Office is installed with them, in the edition you had")
        lines.append(f"files: [bold]{artifacts.directory}[/bold]")
        from .reinstall import console_command  # noqa: PLC0415

        lines.append(
            f"run [bold]{console_command()} reinstall "
            f'"{artifacts.directory}"[/bold] when you are ready'
        )
        console.print(
            Panel("\n".join(lines), title="Software — nothing installed yet", border_style="cyan")
        )

    render_applied_settings(getattr(report, "applied", []), console)

    if report.followups:
        console.print()
        console.print("[bold]Now finish these yourself — they need your identity, not the tool's:[/bold]")
        for index, followup in enumerate(report.followups, start=1):
            console.print(f"  [bold]{index}. {followup.title}[/bold]")
            if followup.why:
                console.print(f"     [dim]{followup.why}[/dim]")
            for step in followup.steps:
                console.print(f"       • {step}")


# --- bundle inspection (no passphrase) -------------------------------------
def render_bundle_summary(header: dict, sidecar: dict | None, console: Console) -> None:
    """A readable description of a bundle from its plaintext header and sidecar.

    Everything here comes from data that needs no passphrase: the header's KDF
    and cipher, and the redacted public sidecar. Secret items appear only as a
    count, never by name.
    """
    from .util import humanize as _h

    kdf = header.get("kdf", {})
    created = header.get("created_utc", "?")
    lines = [
        f"created: {created}",
        f"cipher: {header.get('cipher', '?')}   key: {kdf.get('name', '?')}",
    ]
    if sidecar:
        source = sidecar.get("source", {})
        totals = sidecar.get("totals", {})
        mode = sidecar.get("mode", "full")
        lines.insert(0, f"from: [bold]{source.get('hostname', '?')}[/bold] / user "
                        f"[bold]{source.get('username', '?')}[/bold]  ({mode})")
        lines.append(
            f"contents: {_h.bytes_(totals.get('capture_bytes', 0))} in "
            f"{_h.count(totals.get('capture_files', 0), 'file')}"
        )
        secret = totals.get("secret_item_count", 0)
        if secret:
            lines.append(f"secret items: {secret} (encrypted-only; not described here)")
    console.print(Panel("\n".join(lines), title="WinMigrate bundle", border_style="cyan"))

    if not sidecar:
        console.print(
            "[dim]No sidecar manifest beside the bundle; only the header could be read.[/dim]"
        )
        return

    items = sidecar.get("items", [])
    by_category: dict[str, list[dict]] = {}
    for item in items:
        by_category.setdefault(item.get("category", "?"), []).append(item)
    if by_category:
        table = Table(title="What it holds", title_justify="left", expand=False)
        table.add_column("Category")
        table.add_column("Items", justify="right")
        table.add_column("Size", justify="right")
        for category in sorted(by_category):
            group = by_category[category]
            size = sum(i.get("size_bytes", 0) for i in group)
            label = category.replace("_", " ")
            redacted = sum(1 for i in group if i.get("redacted"))
            suffix = f"  [dim]({redacted} encrypted-only)[/dim]" if redacted else ""
            table.add_row(label + suffix, str(len(group)), _h.bytes_(size))
        console.print(table)

    followups = sidecar.get("followups", [])
    if followups:
        console.print(f"\n[bold]{len(followups)} follow-up(s) after restoring:[/bold]")
        for followup in followups:
            console.print(f"  • {followup.get('title', '')}")


def render_verify_report(verify_report, console: Console) -> None:
    """What reading a bundle back established.

    Written to be read by someone with a reformat pending. The headline is
    whether they can go ahead; everything else is detail underneath it.
    """
    lines = [
        f"checked: {verify_report.files_checked:,} files, "
        f"{humanize.bytes_(verify_report.bytes_checked)}",
        f"items verified against their recorded digest: {verify_report.items_checked}",
    ]
    if verify_report.sidecar_verified:
        lines.append("the bundle also matches the digest in its sidecar")
    lines.append(f"took {humanize.duration(verify_report.duration_seconds)}")

    if verify_report.ok:
        console.print(
            Panel(
                "\n".join(lines),
                title="Verified — the bundle opens and everything in it matches",
                title_align="left",
                border_style="green",
            )
        )
    else:
        console.print(
            Panel(
                "\n".join(lines),
                title="This bundle is not trustworthy",
                title_align="left",
                border_style="red",
            )
        )

    if verify_report.mismatches:
        table = Table(
            title=f"Contents do not match what was recorded ({len(verify_report.mismatches)})",
            title_justify="left",
        )
        table.add_column("Item")
        for item_id in verify_report.mismatches[:20]:
            table.add_row(item_id)
        console.print(table)
    if verify_report.missing:
        table = Table(
            title=f"Listed in the manifest, absent from the archive "
            f"({len(verify_report.missing)})",
            title_justify="left",
        )
        table.add_column("Item")
        for item_id in verify_report.missing[:20]:
            table.add_row(item_id)
        console.print(table)
    if verify_report.unchecked:
        console.print(
            f"[dim]{len(verify_report.unchecked)} item(s) carry no recorded digest and "
            f"could not be compared.[/dim]"
        )
    if not verify_report.ok:
        console.print(
            "[red]Do not rely on this bundle, and do not wipe the machine it came "
            "from.[/red] Capture again, to a different drive if this one may be at "
            "fault."
        )


def render_applied_settings(applied, console: Console) -> None:
    """What was re-applied, what was left, and what refused.

    Shown even when everything worked. A setting silently applied is
    indistinguishable from one silently skipped, and a tool whose premise is
    showing its work does not get to go quiet at the point where it changes the
    machine.
    """
    if not applied:
        return
    from .apply import Outcome  # noqa: PLC0415

    done = [r for r in applied if r.outcome is Outcome.APPLIED]
    skipped = [r for r in applied if r.outcome is Outcome.SKIPPED]
    failed = [r for r in applied if r.outcome is Outcome.FAILED]

    if done:
        console.print(
            f"[green]Re-applied {len(done)} setting(s)[/green] "
            f"[dim]— none of these needs a sign-in, so they were done for you.[/dim]"
        )
    if failed:
        table = Table(
            title=f"Could not re-apply ({len(failed)})", title_justify="left"
        )
        table.add_column("Setting")
        table.add_column("Why")
        for result in failed[:20]:
            table.add_row(f"{result.kind}: {result.name}", result.detail or "—")
        console.print(table)
    if skipped:
        table = Table(
            title=f"Left for you ({len(skipped)})", title_justify="left"
        )
        table.add_column("Setting")
        table.add_column("Why")
        for result in skipped[:20]:
            table.add_row(f"{result.kind}: {result.name}", result.detail or "—")
        console.print(table)
