# Tries a build on this PC with made-up files only, and asks for administrator
# rights once. What it does, and does not do, is at the top of pc_check.py.
#
#   .\tools\check_on_pc.ps1 -Exes <folder with both exes> -Python <python.exe>
#
# The results are in results.txt in the folder it prints.
param(
  [Parameter(Mandatory)][string]$Exes,
  [string]$Python = "python",
  [string]$Work = (Join-Path $env:USERPROFILE "WinMigrate-Test\check-$(Get-Date -Format yyyyMMdd-HHmmss)")
)
$ErrorActionPreference = "Stop"

$Exes = (Resolve-Path $Exes).Path
$Python = (Get-Command $Python).Source
foreach ($name in "WinMigrate.exe", "winmigrate-cli.exe") {
  if (-not (Test-Path (Join-Path $Exes $name))) { throw "$name is not in $Exes" }
}
if (Test-Path $Work) { throw "$Work already exists; this only works in a new folder" }

$arguments = @(
  "`"$(Join-Path $PSScriptRoot 'pc_check.py')`"", "--exes", "`"$Exes`"", "--work", "`"$Work`"")
$rights = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$start = @{ FilePath = $Python; ArgumentList = $arguments; Wait = $true; PassThru = $true }
if ($rights.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  $start.NoNewWindow = $true
} else {
  $start.Verb = "RunAs"
}
# The only prompt. Everything started from here already has the rights, and a
# "no" ends the script.
$run = Start-Process @start

$results = Join-Path $Work "results.txt"
if (Test-Path $results) { Get-Content $results -Encoding UTF8 }
Write-Host "exit code $($run.ExitCode); everything is in $Work"
exit $run.ExitCode
