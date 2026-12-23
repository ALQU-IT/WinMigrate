"""Restored password files delete themselves.

The browsers' exports come back as plain text, because that is what a browser
imports. Nobody can import them but the person, in the browser, and by then
WinMigrate has been closed. So the restore leaves a small Windows task behind,
running as the person and without administrator rights, that looks every ten
minutes and deletes the files once they have been imported, or after a week.
When the last one is gone it removes itself.

**How it knows.** Not by looking into the browser's password store, which
WinMigrate never opens. The *size* of that file is enough: importing 100
passwords made Chromium's grow by 30 KB. A file with fewer than
:data:`FEWEST` passwords disappears in the slack of the database, so for that
one only the week counts. All files for one browser are judged together, since
the size does not say which of them was imported.

**Nothing is lost without a word.** Only files identical to the backup's copy
are deleted. The day before the week is over Windows shows a notice, and what is
deleted without having been imported is named in a text file left in its place,
with the way to get it back.
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import replace
from pathlib import Path, PurePosixPath
from xml.sax.saxutils import escape

from . import passwords
from .platform_win import Environment
from .util import hashing

log = logging.getLogger(__name__)

ITEM_PREFIX = "browser:passwords-csv:"
FOLLOWUP_PREFIX = "browser:passwords:"
DAYS = 7
#: What the store has to grow by for each password. Measured with Chromium 1243
#: on 2026-12-23: 205 to 307 bytes each, for 20 to 400 passwords.
BYTES_EACH = 200
FEWEST = 20
#: A Chromium store nobody has saved anything in is 40 KB. One that turns up
#: only after the restore is taken to have started no larger than this.
EMPTY_STORE = 65536
CONFIRM_SECONDS = 30

SCRIPT_NAME = "delete-password-files.ps1"
STATE_NAME = "password-files.json"
NOTICE_NAME = "Deleted password files.txt"

#: ASCII only: Windows PowerShell reads a script without a mark as ANSI.
SCRIPT = r"""# Left by WinMigrate. Deletes the password files it restored once your browser
# has imported them, or when their time is up. It never opens the browser's own
# password store; it only looks at how large that file is.
$ErrorActionPreference = 'Stop'
$statePath = Join-Path $PSScriptRoot 'password-files.json'
$state = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

function Show-Notice([string]$Text) {
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $icon = New-Object System.Windows.Forms.NotifyIcon
        $icon.Icon = [System.Drawing.SystemIcons]::Information
        $icon.Visible = $true
        $icon.ShowBalloonTip(10000, 'WinMigrate', $Text, 'Info')
        Start-Sleep -Seconds 10
        $icon.Dispose()
    } catch { }
}

function Remove-PasswordFile($File) {
    try {
        $length = ([IO.FileInfo]$File.path).Length
        [IO.File]::WriteAllBytes($File.path, (New-Object byte[] $length))
        [IO.File]::Delete($File.path)
        return $true
    } catch { return $false }
}

# Files that are gone, or that somebody has changed since, are not ours to delete.
$files = @(foreach ($file in $state.files) {
    if (-not [IO.File]::Exists($file.path)) { continue }
    try { $hash = (Get-FileHash -LiteralPath $file.path -Algorithm SHA256).Hash } catch { $file; continue }
    if ($hash -eq $file.sha256) { $file }
})

$grownNow = @()
$imported = @()
$sizes = @($state.sizes)
foreach ($group in @($files | Group-Object -Property browser)) {
    $grown = 0
    foreach ($place in @($state.places | Where-Object { $_.browser -eq $group.Name })) {
        if (-not [IO.Directory]::Exists($place.folder)) { continue }
        foreach ($folder in @($place.folder) + [IO.Directory]::GetDirectories($place.folder)) {
            foreach ($name in $place.names) {
                $path = Join-Path $folder $name
                if (-not [IO.File]::Exists($path)) { continue }
                $size = ([IO.FileInfo]$path).Length
                $known = @($sizes | Where-Object { $_.path -eq $path })
                if ($known.Count -eq 0) {
                    $known = @([pscustomobject]@{ path = $path; size = [Math]::Min([long]$size, [long]$place.empty) })
                    $sizes += $known
                }
                $grown += [Math]::Max([long]0, [long]$size - [long]$known[0].size)
            }
        }
    }
    $rows = ($group.Group | Measure-Object -Property rows -Sum).Sum
    if ($rows -lt $state.fewest -or $grown -lt $rows * $state.bytes_each) { continue }
    # Twice the same, ten minutes apart: the import is over, and there was time
    # to look at what the browser said about it.
    $before = @($state.grown | Where-Object { $_.browser -eq $group.Name -and $_.bytes -eq $grown })
    if ($before.Count) { $imported += $group.Group }
    else { $grownNow += [pscustomobject]@{ browser = $group.Name; bytes = $grown } }
}

$gone = @($imported | Where-Object { Remove-PasswordFile $_ })
$files = @($files | Where-Object { $gone -notcontains $_ })
if ($gone.Count) {
    $names = ($gone | ForEach-Object { $_.label }) -join ', '
    Show-Notice "Your $names passwords are imported, so the file they came in was deleted."
}

$day = 86400
if ($files.Count -and $state.warned -and $now -ge $state.deadline -and $now -ge $state.warned + $day) {
    $late = @($files | Where-Object { Remove-PasswordFile $_ })
    $files = @($files | Where-Object { $late -notcontains $_ })
    if ($late.Count) {
        $names = ($late | ForEach-Object { $_.label }) -join ', '
        foreach ($folder in @($late | ForEach-Object { Split-Path -Parent $_.path } | Select-Object -Unique)) {
            $here = @($late | Where-Object { (Split-Path -Parent $_.path) -eq $folder })
            $lines = @("WinMigrate deleted these password files on $(Get-Date -Format 'yyyy-MM-dd HH:mm'), because",
                'anyone using this computer could read them:', '') +
                @($here | ForEach-Object { '  ' + (Split-Path -Leaf $_.path) }) +
                @('', 'It could not tell whether you had imported them. If you had not, they are still in',
                  'your backup: restore it again and choose only the passwords.')
            Add-Content -LiteralPath (Join-Path $folder 'Deleted password files.txt') -Value $lines -Encoding UTF8
        }
        Show-Notice "The restored $names password file was deleted. If you had not imported it, it is still in your backup."
    }
} elseif ($files.Count -and -not $state.warned -and $now -ge $state.deadline - $day) {
    $state.warned = $now
    $names = ($files | ForEach-Object { $_.label }) -join ', '
    Show-Notice "Import your $names passwords soon: the restored password file is deleted tomorrow."
}

$state.files = $files
$state.sizes = $sizes
$state.grown = $grownNow
$state.checked = $now
if ($files.Count) {
    # Through a second file, so that being switched off here costs nothing.
    [IO.File]::WriteAllText("$statePath.new", (ConvertTo-Json -InputObject $state -Depth 5))
    Move-Item -LiteralPath "$statePath.new" -Destination $statePath -Force
    exit 0
}

foreach ($folder in @($state.folders)) {
    try { [IO.Directory]::Delete($folder) } catch { }  # only when it is empty
}
Remove-Item -LiteralPath $statePath, $PSCommandPath -Force
$ErrorActionPreference = 'SilentlyContinue'  # or its first word of complaint ends this
& "$env:SystemRoot\System32\schtasks.exe" /delete /tn $state.task /f 2>&1 | Out-Null
"""


def restored_files(report, destination: Path) -> list[dict]:
    """The password files this restore put back, as the backup holds them."""
    found = []
    for item in (report.manifest or {}).get("items", []):
        item_id = str(item.get("id") or "")
        name = PurePosixPath(str(item.get("archive_path") or "")).name
        if not item_id.startswith(ITEM_PREFIX) or not name.endswith(".csv"):
            continue
        path = destination / passwords.PASSWORDS_RESTORE_DIR / name
        try:
            digest = hashing.hash_file(path)
            rows = max(0, path.read_bytes().count(b"\n") - 1)
        except OSError:
            continue  # not chosen, or not written
        if digest != item.get("digest"):
            continue  # somebody's own file: not in the backup, so not ours to delete
        key = item_id.removeprefix(ITEM_PREFIX)
        found.append({
            "path": str(path), "sha256": digest, "rows": rows, "browser": key.split(":")[0],
            "label": str(item.get("title") or key).split(" — exported")[0], "key": key,
        })
    return found


def _places(env: Environment, browsers: set[str]) -> list[dict]:
    """Where each browser keeps its password stores: a folder and its subfolders."""
    from .scan.browsers import CHROMIUM_BROWSERS, FIREFOX_RELATIVE  # noqa: PLC0415

    places = [
        {
            "browser": browser.key, "empty": EMPTY_STORE,
            "folder": str((env.appdata_roaming() if browser.roaming else env.appdata_local())
                          / browser.relative),
            "names": ["Login Data", "Login Data For Account"],
        }
        for browser in CHROMIUM_BROWSERS if browser.key in browsers
    ]
    if "firefox" in browsers:
        places.append({
            "browser": "firefox", "empty": 0, "names": ["logins.json"],
            "folder": str(env.appdata_roaming() / FIREFOX_RELATIVE / "Profiles"),
        })
    return places


def _sizes(places: list[dict]) -> list[dict]:
    sizes = []
    for place in places:
        folder = Path(place["folder"])
        for name in place["names"]:
            for path in (folder / name, *sorted(folder.glob(f"*/{name}"))):
                try:
                    sizes.append({"path": str(path), "size": path.stat().st_size})
                except OSError:
                    continue
    return sizes


def task_xml(script: Path, start: float) -> str:
    """Every ten minutes, as the person, also on battery, and late rather than never."""
    arguments = (
        "--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
        f'-File "{script}"'
    )
    begin = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(start))
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Deletes the password files WinMigrate restored, once they are imported.</Description></RegistrationInfo>
  <Triggers><TimeTrigger><Repetition><Interval>PT10M</Interval></Repetition><StartBoundary>{begin}</StartBoundary></TimeTrigger></Triggers>
  <Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author"><Exec><Command>conhost.exe</Command><Arguments>{escape(arguments)}</Arguments></Exec></Actions>
</Task>
"""


def arrange(files: list[dict], env: Environment, runner) -> str:
    """Set the task up and see it run once. Returns what went wrong, or ""."""
    folder = env.appdata_local() / "WinMigrate"
    state_path, script = folder / STATE_NAME, folder / SCRIPT_NAME
    user = re.sub(r"[^\w .-]", "_", env.profile_root.name)
    task = f"WinMigrate password files ({user})"
    now = time.time()
    places = _places(env, {file["browser"] for file in files})
    state = {
        "task": task, "files": files, "places": places, "sizes": _sizes(places), "grown": [],
        "folders": sorted({str(Path(file["path"]).parent) for file in files}),
        "fewest": FEWEST, "bytes_each": BYTES_EACH,
        "deadline": int(now + DAYS * 86400), "warned": 0, "checked": 0,
    }
    definition = folder / "password-files.xml"
    try:
        folder.mkdir(parents=True, exist_ok=True)
        script.write_text(SCRIPT, encoding="ascii")
        state_path.write_text(json.dumps(state, indent=1), encoding="utf-8")
        definition.write_text(task_xml(script, now + 600), encoding="utf-16")
        made = runner(
            ["schtasks", "/create", "/tn", task, "/xml", str(definition), "/f"], timeout=60
        )
        if not made.ok:
            return made.summary()
        # A company's rules can forbid scripts. Better found out now than by
        # somebody who trusted the files to be gone.
        started = runner(["schtasks", "/run", "/tn", task], timeout=60)
        if started.ok and _has_run(state_path):
            return ""
        runner(["schtasks", "/delete", "/tn", task, "/f"], timeout=60)
        return "Windows did not run the clean-up" if started.ok else started.summary()
    except OSError as exc:
        return str(exc)
    finally:
        definition.unlink(missing_ok=True)


def _has_run(state_path: Path) -> bool:
    until = time.monotonic() + CONFIRM_SECONDS
    while True:
        try:
            if json.loads(state_path.read_text(encoding="utf-8-sig")).get("checked"):
                return True
        except (OSError, ValueError):
            pass  # being replaced this moment
        if time.monotonic() >= until:
            return False
        time.sleep(0.5)


def after_restore(report, destination: Path, env: Environment, runner=None) -> None:
    """Have the restored password files deleted, and say so in the report."""
    from . import apply as apply_mod  # noqa: PLC0415

    files = restored_files(report, destination)
    if not files or (runner is None and not apply_mod.touches_machine(env)):
        return
    problem = arrange(files, env, runner or apply_mod.desktop_runner(env))
    if problem:
        log.warning("could not arrange for the password files to be deleted: %s", problem)
        report.applied.append(apply_mod.Result(
            "password files", "automatic deletion", apply_mod.Outcome.FAILED,
            f"{problem}; delete them yourself once you have imported them",
        ))
        return
    report.applied.append(apply_mod.Result(
        "password files", "automatic deletion", apply_mod.Outcome.APPLIED
    ))
    log.info("%d password file(s) will be deleted once imported", len(files))
    last = time.localtime(time.time() + DAYS * 86400)
    day = f"{last.tm_mday} {time.strftime('%B', last)}"
    ours = {FOLLOWUP_PREFIX + file["key"]: file for file in files}
    report.followups = [
        _shorter(followup, ours[followup.id], day) if followup.id in ours else followup
        for followup in report.followups
    ]


def _shorter(followup, file: dict, day: str):
    """The import instruction, without the part that is no longer the person's."""
    name = Path(file["path"]).name
    if file["rows"] >= FEWEST:
        when = f"soon after you have imported it, and on {day} at the latest"
    else:
        when = f"on {day}"
    return replace(
        followup,
        title=f"Import your {file['label']} passwords by {day}",
        why=(
            f"They are in {passwords.PASSWORDS_RESTORE_DIR}\\{name}, which anyone using this "
            f"computer can read. WinMigrate deletes it by itself {when}. Your backup keeps a copy."
        ),
        steps=[
            *(step for step in followup.steps if not step.startswith("Delete ")),
            f"If the browser offers to delete {name} afterwards, say yes: then it is gone at once.",
        ],
    )
