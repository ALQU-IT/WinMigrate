# WinMigrate

Migrate your Windows user profile — data, settings and installed software — to a
new machine, as a single encrypted, integrity-checked archive.

WinMigrate is **owner-run**: you run it on your own machine, it shows you
everything it is doing, and its only output is a local file you control. It
never uploads anything, and anything Windows deliberately gates behind human
authentication — account sign-ins, licence activation, password import — it
prepares for you and hands over, with instructions. It never impersonates you.

## Get it

Download `WinMigrate.exe` from the
[latest release](https://github.com/ALQU-IT/WinMigrate/releases/latest), copy it
to a USB drive or anywhere else, and start it. It is one file, needs no Python
and no installation, and opens a window that walks you through a backup on the
old computer and a restore on the new one.

`winmigrate-cli.exe`, beside it on the same page, is the command line described
under [Use](#use). It is optional: the window does not need it. Where this page
writes `winmigrate`, type `.\winmigrate-cli.exe`.

The downloads are not code-signed yet, so Windows may show "Windows protected
your PC" the first time. `SHA256SUMS.txt` on the release page lets you check that
a download is the file that was built:

```powershell
Get-FileHash .\WinMigrate.exe
```

The build number is under Properties > Details of either file, in
`winmigrate --version`, and on the first lines of every log. Quote it when
something goes wrong.

## Install from source

Requires Windows and Python 3.11 or newer.

```powershell
py -3.11 -m pip install -e .
```

If `winmigrate` is then "not recognized as a name of a cmdlet", pip installed
the package but its `Scripts` directory is not on your `PATH`. Either use the
module form, which always works:

```powershell
py -3.11 -m winmigrate scan
```

or add the directory to your user `PATH` once, then open a new terminal:

```powershell
$scripts = & py -3.11 -c "import sysconfig; print(sysconfig.get_path('scripts'))"
$userPath = [Environment]::GetEnvironmentVariable('Path','User')
[Environment]::SetEnvironmentVariable('Path', "$userPath;$scripts", 'User')
```

`py -3.11 -m pip show winmigrate` confirms the package is installed.

## Use

```powershell
winmigrate scan                      # inventory this profile and preview the plan
winmigrate scan --verbose            # include folders that are empty or absent
winmigrate scan --json               # the same plan as JSON

winmigrate capture -o mypc.dat       # write the plan into an encrypted bundle
winmigrate inspect mypc.dat          # describe a bundle without its passphrase
winmigrate restore mypc.dat -n       # show what a restore would do
winmigrate restore mypc.dat          # put it back on the new machine
winmigrate reinstall <restore-folder>  # show the software reinstall plan
```

`scan` and `inspect` take `--json`, which prints the JSON and nothing else;
warnings and errors go to the error stream. `capture --save-plan FILE` keeps the
plan of the backup it makes.

A command ends with exit code 0 when everything worked, 3 when it finished but
something is missing (a file that could not be read or restored, a program that
did not install), and 1 or 2 when it could not do what was asked.

Capture prompts for a passphrase and asks before writing. There is no
`--passphrase` flag: a passphrase on a command line lands in shell history and
in the process list, so it is either typed at the prompt or read from a file you
control with `--passphrase-file`.

Run capture from an **elevated** prompt to allow a Volume Shadow Copy, which
lets files held open by running programs be captured cleanly. Without it those
files are reported as failures rather than silently missed.

Windows keeps shadow copies and restore points in one place, and now and then
removes the oldest one there when a newer shadow copy is deleted, as the backup
does with its own when it is done. So a backup can cost you an old restore
point. If you need to keep yours, use `--no-vss`, or untick "Copy files that
programs are using" in the window, and close your programs first.

Useful flags:

| Flag | Effect |
| --- | --- |
| `--include-regenerable` | Keep `node_modules`, build output and similar directories that otherwise rebuild themselves |
| `--no-skip-synced` | Capture cloud-synced folders too, instead of relying on signing in |
| `--files-only` | Plan a migration with no credential material at all |
| `--fast` | Do not measure the size of what is being skipped |
| `--all-app-settings` | Also take the program settings the scan only offers (see [Program settings](#program-settings)) |
| `--exclude PATTERN` / `--include PATTERN` | Adjust the exclusion rules (repeatable) |
| `--add-folder PATH` | Also take this folder or file, from any drive (repeatable) |
| `--exclude-preset NAME` | Apply a named preset, e.g. `device-backups`, `vm-images` (see `winmigrate presets`) |
| `--overwrite` | Replace a backup already at the output path (refused by default) |
| `--log-file PATH` | Write a detailed log |

Restore flags:

| Flag | Effect |
| --- | --- |
| `-n`, `--dry-run` | Report what would be restored, write nothing |
| `--overwrite` | Replace existing files that differ (default: keep yours). The old ones are moved to `WinMigrate-Replaced\` |
| `--item ID` | Restore only these items, e.g. `--item files:documents` (settings are re-applied only if named too) |
| `-d`, `--destination` | Restore somewhere other than the current profile |
| `--no-apply-settings` | Files only: leave every setting as it is |
| `--apply-settings` | Put the settings back even when `--destination` is not a user profile (then the default is files only) |
| `--salvage` | Restore what can still be read from a damaged backup, and list what cannot |
| `--no-space-check` | Write even if the destination looks too small |

An interrupted restore can simply be re-run: files already present and matching
are skipped — matching by content, not by size.

Desktop, Documents, Pictures and the rest go where *this* Windows keeps them,
which with OneDrive's folder backup on is not the profile folder itself; the
report names the ones that went elsewhere. Settings that name the old user
folder are rewritten to the new one. The programs' own files in AppData are
copied as they are, so one of those can still name the old folder when the user
name changed.

A program is often in another folder on the new machine. Shortcuts on the
desktop, in the Startup folder and on the taskbar, and the programs that start
when you sign in, are pointed at where it is now, going by its own Start menu
shortcut. A taskbar pin whose program did not install is left off.

A Chromium browser that has already been used on this computer (Edge nearly
always has) gets the old profile whole: the one that is here is moved to
`WinMigrate-Replaced\`, except for the passwords and cookies saved on this
computer, which stay. While the browser is running its profile is left alone.

Close the browsers and Outlook before restoring. Their profiles are the files
being put back, they rewrite them on their own schedule, and half a database
arriving underneath a running program is worse than a restore that fails: both
the window and the command line name the programs they can see in the backup.

`scan` is read-only: it never opens a file's contents, never writes to the
profile it inspects, and cannot trigger a cloud download.

### What a scan tells you

* how much data would be captured, and from where;
* what would be skipped and **why** — already synced, regenerable build output,
  junk, online-only placeholders, unreadable;
* which cloud-sync folders were found, and which account owns each;
* what you will still have to do yourself once the restore is done.

### Program settings

Programs keep their preferences in three kinds of place, and the backup looks
in all three:

1. **Supported programs.** A list of programs whose settings WinMigrate knows
   exactly: which folder is settings and which is cache, and which file holds
   a sign-in that must stay behind
   ([`scan/appdata.py`](winmigrate/scan/appdata.py)). Today that is
   Thunderbird, Office templates and dictionaries, Quick Access, VPN
   connections, Sticky Notes, VLC, OBS, qBittorrent, KeePass, Audacity,
   Bambu Studio, Logitech G HUB, Roblox Studio plugins, FileZilla; Adobe
   Photoshop, Illustrator, Lightroom Classic and Camera Raw presets, After
   Effects, InDesign and Bridge; VS Code, Windows Terminal, Stream Deck,
   Discord, Battle.net and Minecraft (worlds, options, packs, screenshots);
   plus Notepad++, browser profiles and Windhawk through their own parts of
   the plan. Adding a line to that table is the way to make a program come
   across perfectly.
2. **Every other program's folder under AppData.** Each folder in
   `AppData\Roaming`, `Local` and `LocalLow` (where Unity games keep theirs)
   that nothing else carries is matched against the installed programs by name
   or publisher, and walked without its logs, caches, crash dumps and the web
   storage Electron apps keep sign-in tokens in. One that belongs to an
   installed program and is under 200 MB is ticked; one that matches nothing
   (usually left over from a removed program) or is larger is listed
   unticked for you to choose. A folder holding something that looks like a
   key or a token travels encrypted-only.
3. **Registry settings.** Each vendor key under `HKCU\Software` (7-Zip,
   FL Studio, PuTTY, every Unity game's options) is read with its value types
   and written back on the new PC after the files. Values named like a
   password, token, licence, serial or registration are left out, and Windows',
   drivers' and browsers' keys are never touched. The same ticked/offered rule
   applies.

Already covered elsewhere: `Saved Games` and `Documents` (with `My Games`,
Premiere Pro's and Media Encoder's presets) travel as your files, and Steam,
Epic, Xbox and Battle.net keep cloud saves. What no backup can carry: licence
activation and sign-ins, settings Windows encrypts to the old machine, and
games that save inside their install folder.

### Checking a backup

`winmigrate verify BUNDLE` reads a backup back and compares every file against
what the manifest recorded when it was written — the restore's verification
pass without the restore. `capture --verify` does it in the same run, and the
window offers it as a tick box on the page where the backup is named (on by
default). It is what earns the right to wipe the old machine: `inspect` only
checks the file arrived intact, which is a different question.

### The log

Every run writes one. The command line writes it where `--log-file` says; the
window writes it beside the program itself — the USB drive you started it from,
next to the backup — as `winmigrate-<date>-<time>.log`, and shows the name in
the side rail while it runs. It opens with where and when the run started, which
copy of the program it was, and whether it had administrator rights, then
records each phase as it happens: the scan, the shadow copy Windows can spend
minutes creating before the first byte is written, the capture, the restore.

Secrets never reach it. Passphrases stay in the window they were typed into, and
anything a call site marks as secret is dropped before any handler sees it.

## Reinstalling software

Applications are inventoried, not copied: what travels is the list, so the new
machine installs current builds from its own sources. Restore writes the inputs
into `WinMigrate-Reinstall\` and installs nothing by itself.

```powershell
winmigrate reinstall C:\restored\WinMigrate-Reinstall            # plan only
winmigrate reinstall C:\restored\WinMigrate-Reinstall --apps     # install them, Office included
```

winget's answer about what it can reinstall is not taken as the last word.
It only matches an installed program to a package when the package's manifest
carries `AppsAndFeaturesEntries` lining up with what the installer wrote into
Add/Remove Programs — so a Brave or a Notepad++ installed by downloading its
.exe often does not match, and lands on the by-hand list despite having a
perfectly good package. WinMigrate keeps a short table of the names people
actually have, consulted only for programs winget said it had no package for,
and **every id is checked against that machine's own winget before it is
used** — one that is wrong, renamed or gone is dropped rather than installed.
Adopted ids are added to the export, which is the one place that file stops
being winget's own output verbatim: a faithful export that omits the browser
somebody uses every day is useless to them.

The installers are asked to be quiet. `--disable-interactivity`, which
WinMigrate has always passed, silences winget's own prompts and nothing else --
every installer it then runs is free to open a window, ask where to install and
offer a toolbar, and ninety-seven of those arriving over an hour is not an
unattended migration. `--silent` is the flag that stops it, and since it is not
accepted by every winget, WinMigrate reads `winget install -?` and passes it only
when the flag is there: an option winget does not know is a usage error before
the first package, so nothing would install at all. (Office is separate and
still shows its own installer.)

The window does it for you. A restore that has software in it stops on a page
listing every package it would fetch, and installs none of it until you press
the button; winget's output is shown line by line while it runs, Stop takes
effect at the next package, and what is already installed stays installed. The
finished page then says how it went, with the same folder and commands for
anything left -- a restore that installed ninety-seven applications without
showing them first would be a different tool.

Anything winget has no package for is listed in `reinstall-by-hand.md` rather
than quietly dropped. Office gets a `configuration.xml` reproducing the edition,
bitness, language and channel that were detected, and is installed from it with
the other programs, using Microsoft's own Office Deployment Tool (fetched with
winget). A PC that already has an Office keeps it, and one managed by an
organisation gets Office from there. To use a `setup.exe` of your own:
`winmigrate reinstall <folder> --office C:\ODT\setup.exe`.

## What it will not do

Saved Windows sign-ins move the way Windows itself moves them. After a
migration the files are back, the programs are back, and everything asks you to
sign in again -- a large share of that is Credential Manager: network shares,
mapped drives, Office and Outlook, every "remember me" box ticked years ago.
None of it is in a file a backup can copy, because each entry is encrypted
against the account and machine that made it. So WinMigrate detects what is
there by name only (`cmdkey /list` prints names and never secrets) and hands off
to Credential Manager's own Back up wizard, which asks for Ctrl+Alt+Del and a
password of your choosing and writes the file itself. The window has a page for it, and
`--credentials` does the same from the command line; either way the file rides
in the encrypted bundle; on the far side it
restores next to the matching Restore button. WinMigrate never opens it. Reading
the store directly would mean `CredEnumerate` and `CryptUnprotectData`, which is
a credential dumper however politely it is described -- a test asserts those
names appear nowhere in the module but its own explanation of why.

Two things Windows deliberately will not let a program change come across as
lists rather than as silent writes. **Which program opens which file** is
protected by a hash over the file type, your SID and a timestamp -- the
protection that stops software making itself your default browser also stops a
migration tool putting your choices back -- so WinMigrate reads them off the old
machine and hands you the list, everyday file types only. **Scheduled tasks you
made yourself** are reported and never re-created: a scheduled task is a command
a computer runs unattended, and adding one quietly from a file it was handed is
not something this tool does.

Administrator rights are asked for once, as a question and never as a
requirement. On an administrator account the UAC prompt comes before the window
opens, so WinMigrate starts already elevated rather than closing and reopening
partway through: a backup needs the rights for a shadow copy, which is what
copies the files your browser and Outlook are holding open, and a restore needs
them so winget can install programs for the whole machine. On a standard
account, where saying yes means running as somebody else, nothing is asked at
start: a backup asks when you continue past the first page, and the install
step asks for the installer alone. Declining is not a failure: the files, the
settings, the taskbar and the background all come back without it, and the
software page says plainly what it cannot do rather than offering a button that
will not work.

The scan, the backup and the restore run their PowerShell, `reg` and winget
commands with no console window, so nothing flashes up over the wizard.

The window is meant to be the way this is used, so it behaves like a Windows
program rather than a script: it declares itself DPI-aware (without which, on
the 125% and 150% displays most laptops now ship with, every letter is drawn
small and then bitmap-stretched into a blur — worst for exactly the people who
set 150% in order to read the screen), its spacing grows along with its letters
and it never opens larger than the screen, it honours the Windows text-size setting
in its own text, it opens in the middle of the screen, Enter moves on, Escape
and the X ask before stopping work that is under way, and it has its own icon in the title bar, the taskbar and the
download. The icon is drawn in code at every size it is needed at, so the
16-pixel one is drawn at 16 pixels rather than being a shrunken photograph of a
bigger one.

The window proposes where the backup should go before you have said anything.
Running it from a USB stick already? That stick. Running it from the system disk
-- which is what happens when somebody downloads the program to Downloads and
plugs a stick in -- it looks for a removable drive with room for what is
planned, because proposing you write the backup onto the disk you are backing up
is proposing the one place that cannot work as a backup. An empty 2 GB stick is
not offered for forty gigabytes of photographs.

Your taskbar comes with you. It is two halves that only work together --
shortcut files under `User Pinned`, and a `Taskband` blob saying which are
pinned and in what order -- so both travel, and Explorer is restarted at the
end so you can see them without signing out. Desktop icon positions travel too,
best-effort: Windows records them per screen size, so a machine with a different
screen keeps its own arrangement, which is the right kind of nothing. The Start
menu layout travels with the Windows build it came from and is put back only
onto the same release; on a different one the file is set aside, because a Start
menu half-transplanted from another Windows version is worse than one that
rebuilds itself.

Program data under `AppData` travels for a named list of programs. Excluding
AppData wholesale is the right default -- it is where everything on the machine
keeps its caches, its half-downloaded updates and its machine-bound tokens --
but it is also where Thunderbird keeps entire mailboxes, where Word keeps the
templates you built and the dictionary of names you taught it, and where Windows
keeps the folders pinned to Quick Access and the VPN connections you set up by
hand. None of that is a cache and none of it comes back from an installer. So
the answer is a list: each entry a path, a title, and a sentence saying why
somebody would miss it. Adding to that table is the intended way to make a
migration more complete. Where a program stores passwords in the clear
(FileZilla's Site Manager), the entry is marked as credential material and
rides in the encrypted payload only.

What starts when you log in travels too -- the Startup folder, which lives
under AppData and so was excluded wholesale, and the per-user `Run` key, which
the file scan never saw at all. Each `Run` entry is a command Windows executes
at every login, so each is named individually in the restore report rather than
written quietly, and one whose program is not on the new machine is left out
rather than restored broken: a dead entry is an error box at every login, for
ever, naming a path you have never seen.

How Windows looks and responds travels with you. Ease of Access first --
sticky keys, high contrast, the magnifier, text size, pointer size -- because
somebody who spent an afternoon making the screen readable does not experience
losing it as a setting that failed to migrate, they experience it as the new
computer being unusable. Then keyboard layout and region (a Swiss keyboard that
comes back as a US one puts the letters in the wrong places, including in the
box asking for a password), light or dark and the accent colour, mouse and
double-click speed, keyboard repeat, the sound scheme, the screen saver, which
icons are on the desktop, and File Explorer's own settings. Each one is carried
by name, never by key: a registry key is a shared drawer, and carrying the whole
of one means carrying whatever Microsoft puts in it next.

Your desktop background travels, including when it isn't a picture. A picture
you chose is carried as the file you chose -- not the re-encoded copy Windows
keeps in AppData -- and is set as the background on the new machine, style and
all. Windows Spotlight is carried as *Spotlight*: it is a subscription to a new
photograph every day, not a photograph, so the new machine subscribes rather
than being handed yesterday's. A solid colour comes across as a colour, and a
slideshow is named with what to do, because its pictures are a folder rather
than a setting.

Your user PATH is merged rather than copied or dropped: this machine's entries
stay, in order and first, the old machine's join them where the folder actually
exists here, and the ones pointing at software that did not travel are named in
the report. Copying it wholesale would break every tool that is not in the same
place on the new machine; leaving it out means re-adding from memory the entries
you put there on purpose.

WinMigrate does **not** decrypt browsers' saved-password stores, and will not:
that routine is an infostealer payload regardless of who runs it. Instead it
detects sign-in and sync state from configuration files only, and either tells
you the passwords will sync down when you sign in, or walks you through the
browser's own export and re-import — on its own page in the window, and with
`--passwords BROWSER=CSV` or the interactive prompt on the command line. Per
browser *profile*, because that is how browsers keep passwords: a Brave with a
work profile and a personal one is offered two exports, opened in the right
profile (`--profile-directory`), and each lands in the bundle under its own
name. The button opens that profile at the browser's settings rather than at
the password page itself: Chromium ignores an internal address handed to it by
another program, and that restriction is a good one — so the address is put on
your clipboard for a single paste, and the window says which of the two
happened instead of naming a page that is not on screen. What the
browser writes is plaintext, so it is staged as encrypted-only material: inside
the bundle it is encrypted, in the plaintext sidecar it is a redacted stub, on
restore it lands in `WinMigrate-Passwords\` with an instruction to import it,
and deletes itself once you have, or after seven days if you have not (a notice
comes the day before, and the backup keeps its copy); and the window offers to delete the export from this machine once
the bundle holds it. It likewise detects and reinstalls your
Office edition without ever extracting a product key: the generated
configuration contains no `PIDKEY`, and the only licence detail recorded is the
last five characters that `ospp.vbs` prints itself — enough for you to recognise
which key you need, useless to anyone else.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full boundary and the
principles the code enforces, and [docs/manifest-schema.md](docs/manifest-schema.md)
for the bundle and manifest format.

## Code signing policy

The downloads are not signed yet. WinMigrate intends to apply for free code
signing by [SignPath.io](https://about.signpath.io/) with a certificate from the
[SignPath Foundation](https://signpath.org/), under these rules:

* Only `WinMigrate.exe` and `winmigrate-cli.exe` are signed, and only when GitHub
  Actions built them from this repository
  ([build-exe.yml](.github/workflows/build-exe.yml)).
* Every signature is approved by hand.
* Committer, reviewer and approver: [ALQU-IT](https://github.com/ALQU-IT).

**Privacy.** WinMigrate sends no data to its authors and has no telemetry. A
backup is a file on a disk you choose. Installing programs, or checking whether
one is available, runs Microsoft's `winget`, which contacts its own sources.

## Development

The test suite changes nothing on the computer it runs on: `tests/realmachine.py`
refuses, and fails, any test that would start a program, write the registry or
ask for administrator rights. It runs on any OS: the Windows layer sits behind one
`Environment` object that tests build over a fixture profile tree.

```bash
python -m pip install -e ".[dev]"
python -m pytest
WINMIGRATE_ALLOW_NON_WINDOWS=1 python -m winmigrate scan --profile-root ./fixture-profile
```

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).
