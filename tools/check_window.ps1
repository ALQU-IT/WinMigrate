# Starts the built WinMigrate.exe, waits for its first page, closes it the way a
# person would, and checks that it went away cleanly. Then asks it to act as the
# install helper, with an empty list so that nothing is installed.
#
# Changes nothing on the machine apart from the log files beside the program.
param([Parameter(Mandatory)][string]$Folder)
$ErrorActionPreference = "Stop"

$exe = (Resolve-Path (Join-Path $Folder "WinMigrate.exe")).Path
$work = Join-Path ([IO.Path]::GetTempPath()) "winmigrate-check-$PID"
New-Item -ItemType Directory -Force -Path $work | Out-Null
$log = Join-Path $work "window.log"

function Read-Log { if (Test-Path $log) { Get-Content $log -Raw } else { "" } }

# --elevation-attempted: the point is to see the window, not a UAC prompt.
$window = Start-Process $exe -PassThru -ArgumentList @(
  "gui", "--elevation-attempted", "--log-file", "`"$log`"")
$deadline = (Get-Date).AddSeconds(90)
while ((Read-Log) -notmatch "page: choose") {
  if ($window.HasExited) { Read-Log; throw "the window exited with $($window.ExitCode) before its first page" }
  if ((Get-Date) -gt $deadline) { Read-Log; $window.Kill($true); throw "the window never reached its first page" }
  Start-Sleep -Milliseconds 500
}
Read-Log

# The one-file launcher and the program are two processes; the window belongs to
# the second.
$closed = $false
while (-not $window.HasExited) {
  Get-Process WinMigrate -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $exe -and $_.MainWindowHandle -ne 0 } |
    ForEach-Object { $closed = $_.CloseMainWindow() -or $closed }
  if ((Get-Date) -gt $deadline) { $window.Kill($true); throw "the window did not close when asked" }
  Start-Sleep -Milliseconds 500
}
if (-not $closed) { throw "no window was found to close" }
if ($window.ExitCode -ne 0) { throw "the window closed with $($window.ExitCode)" }
Write-Host "the window opened, reached its first page and closed"

$list = Join-Path $work "WinMigrate-Reinstall"
New-Item -ItemType Directory -Force -Path $list | Out-Null
'{"Sources": []}' | Set-Content (Join-Path $list "winget-import.json")
$helperLog = Join-Path $work "helper.log"
$helper = Start-Process $exe -PassThru -ArgumentList @(
  "reinstall", "`"$list`"", "--apps", "--yes",
  "--results", "`"$(Join-Path $list 'results.jsonl')`"", "--log-file", "`"$helperLog`"")
if (-not $helper.WaitForExit(90000)) { $helper.Kill($true); throw "the install helper did not finish" }
if ($helper.ExitCode -ne 0) {
  if (Test-Path $helperLog) { Get-Content $helperLog }
  throw "the install helper exited with $($helper.ExitCode)"
}
if (-not (Test-Path $helperLog)) { throw "the install helper wrote no log" }
Write-Host "WinMigrate.exe can act as its own install helper"

Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
