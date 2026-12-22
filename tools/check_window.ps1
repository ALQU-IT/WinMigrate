# Starts the built WinMigrate.exe, waits for its first page, closes it the way a
# person would, and checks that it went away cleanly. Then asks it to act as the
# install helper, with an empty list so that nothing is installed.
#
# Changes nothing on the machine apart from the log files beside the program.
param(
  [Parameter(Mandatory)][string]$Folder,
  # Without the switch that says Windows was already asked for administrator
  # rights. Run it as administrator, or Windows asks.
  [switch]$AsStarted,
  # Where to save a picture of the window, and of nothing else on the screen.
  [string]$Picture
)
$ErrorActionPreference = "Stop"

$exe = (Resolve-Path (Join-Path $Folder "WinMigrate.exe")).Path
$work = Join-Path ([IO.Path]::GetTempPath()) "winmigrate-check-$PID"
New-Item -ItemType Directory -Force -Path $work | Out-Null
$log = Join-Path $work "window.log"

# Only this copy, never a WinMigrate somebody has open.
function Stop-All {
  Get-Process WinMigrate -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $exe } | Stop-Process -Force
}
function Read-Log { if (Test-Path $log) { Get-Content $log -Raw } else { "" } }

# --elevation-attempted: the point is to see the window, not a UAC prompt.
$options = @("gui")
if (-not $AsStarted) { $options += "--elevation-attempted" }
$window = Start-Process $exe -PassThru -ArgumentList ($options + @("--log-file", "`"$log`""))
$null = $window.Handle  # or Windows PowerShell forgets the exit code
$deadline = (Get-Date).AddSeconds(90)
while ((Read-Log) -notmatch "page: choose") {
  if ($window.HasExited) { Read-Log; throw "the window exited with $($window.ExitCode) before its first page" }
  if ((Get-Date) -gt $deadline) { Read-Log; Stop-All; throw "the window never reached its first page" }
  Start-Sleep -Milliseconds 500
}
Read-Log

if ($Picture) {
  Add-Type -AssemblyName System.Drawing
  Add-Type @"
using System; using System.Runtime.InteropServices;
public static class CheckWindow {
  [StructLayout(LayoutKind.Sequential)] public struct Rect { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out Rect r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint how);
}
"@
  [CheckWindow]::SetProcessDPIAware() | Out-Null
  Start-Sleep -Seconds 2
  $shown = Get-Process WinMigrate -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $exe -and $_.MainWindowHandle -ne 0 } | Select-Object -First 1
  $at = New-Object CheckWindow+Rect
  if ($shown -and [CheckWindow]::GetWindowRect($shown.MainWindowHandle, [ref]$at)) {
    $image = New-Object System.Drawing.Bitmap ($at.R - $at.L), ($at.B - $at.T)
    $canvas = [System.Drawing.Graphics]::FromImage($image)
    $dc = $canvas.GetHdc()
    # 2 asks for the finished picture, not a repaint the title bar is missing from.
    [CheckWindow]::PrintWindow($shown.MainWindowHandle, $dc, 2) | Out-Null
    $canvas.ReleaseHdc($dc)
    $image.Save($Picture)
    Write-Host "the window is $($image.Width) by $($image.Height) pixels"
  }
}

# The one-file launcher and the program are two processes; the window belongs to
# the second.
$closed = $false
while (-not $window.HasExited) {
  Get-Process WinMigrate -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $exe -and $_.MainWindowHandle -ne 0 } |
    ForEach-Object { $closed = $_.CloseMainWindow() -or $closed }
  if ((Get-Date) -gt $deadline) { Stop-All; throw "the window did not close when asked" }
  Start-Sleep -Milliseconds 500
}
if (-not $closed) { throw "no window was found to close" }
if ($window.ExitCode -ne 0) { throw "the window closed with $($window.ExitCode)" }
Write-Host "the window opened, reached its first page and closed"
if ($AsStarted) { exit 0 }

$list = Join-Path $work "WinMigrate-Reinstall"
New-Item -ItemType Directory -Force -Path $list | Out-Null
'{"Sources": []}' | Set-Content (Join-Path $list "winget-import.json")
$helperLog = Join-Path $work "helper.log"
$helper = Start-Process $exe -PassThru -ArgumentList @(
  "reinstall", "`"$list`"", "--apps", "--yes",
  "--results", "`"$(Join-Path $list 'results.jsonl')`"", "--log-file", "`"$helperLog`"")
$null = $helper.Handle
if (-not $helper.WaitForExit(90000)) { Stop-All; throw "the install helper did not finish" }
if ($helper.ExitCode -ne 0) {
  if (Test-Path $helperLog) { Get-Content $helperLog }
  throw "the install helper exited with $($helper.ExitCode)"
}
if (-not (Test-Path $helperLog)) { throw "the install helper wrote no log" }
Write-Host "WinMigrate.exe can act as its own install helper"

Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
