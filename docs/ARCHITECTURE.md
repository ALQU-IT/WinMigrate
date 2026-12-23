# WinMigrate architecture

WinMigrate is a Windows user-profile migration and backup tool, run **by the
owner of the profile it captures**. It inventories a user's data and installed
software, packages it into a single encrypted, integrity-checked archive, and
restores it on a new machine — then tells the user, plainly, what is left for
them to do by hand.

## Operating principles

These are enforced by the code, not just documented:

| Principle | How it shows up in the code |
| --- | --- |
| **Owner-run and visible** | Every stage renders what it touched. `scan` is read-only and its preview is the same `ScanResult` object that capture consumes, so the preview cannot promise something different from what happens. |
| **Nothing leaves the machine** | There is no network client anywhere in the package. The only output is a local file. |
| **Consent-first restore** | Anything the OS gates behind human authentication — account sign-ins, licence activation, password import — is a `RestoreStrategy.GUIDED` item plus a `Followup`. The tool prepares and hands off; it never impersonates the user. |
| **Secrets are encrypted, never logged** | `Sensitivity.SECRET` items are written only into the encrypted payload. `manifest.public_view()` reduces them to a stub, and `SecretRedactingFilter` drops any log record marked as carrying secrets. |

### Explicit boundary: browser passwords

WinMigrate does **not** decrypt browsers' saved-password stores. It will not
read Chromium `Login Data` and call DPAPI `CryptUnprotectData`, and it will not
attempt to defeat app-bound encryption. That routine is an infostealer payload
regardless of who runs it, and it is out of scope.

The sanctioned path, landing in phase 4:

1. Detect sign-in and sync state per browser by **reading configuration files
   only** (Chromium `Preferences`/`Local State`, Firefox `signedInUser.json`
   and `prefs.js`).
2. Sync on → report "these are in the cloud; sign in to `<account>` on the new
   machine and they sync down." Nothing is handled locally.
3. Sync off → guide the user through the browser's own export (Settings →
   Autofill → Passwords → Export), which triggers the browser's legitimate OS
   re-authentication. The tool encrypts the CSV *the user produced* into the
   bundle and guides re-import on restore.

The same rule applies to Office: detect the edition and reinstall it; never
extract or recover a product key.

## Stages

Four stages, each independently testable, each consuming the previous one's
output:

```
scan     → discover what exists; produce a ScanResult and a preview plan
capture  → stream the plan into an encrypted bundle (VSS for locked files),
           compressing, hashing and encrypting in a single pass
restore  → verify, decrypt, put files back, emit a to-do report
```

Collect and package are one stage rather than two: staging a copy of a profile
before packaging it would need a second copy of the data on disk, which a
217 GiB profile cannot afford. Files stream from source to bundle in one pass,
hashed on the way through.

`scan` writes nothing. `capture` writes only its bundle and sidecar. `restore`
is the only stage that writes into a user profile.

## Layout

```
winmigrate/
  cli.py             argparse CLI; the only module that talks to the terminal
  config.py          ScanConfig, exclusion rules, config-file loading
  models.py          the object model: Item, ScanResult, Followup, enums
  manifest.py        manifest build/validate, public view, bundle header spec
  platform_win.py    every Windows-specific read, behind a testable Environment
  logging_setup.py   log file + console handler + secret-redacting filter
  crypto.py          Argon2id/PBKDF2 key derivation and the chunked AEAD stream
  bundle.py          the .dat container: framing, gzip, streamed tar membership
  capture.py         plan → bundle, with space pre-check, hashing and VSS
  restore.py         verify → decrypt → write → report
  relocate.py        where the old machine's folders and paths are on this one
  salvage.py         reading past the damaged part of a backup
  vss.py             Volume Shadow Copy lifecycle and path translation
  winlaunch.py       starting a program as the signed-in user, not as admin
  passwords.py       the browser password handoff (browser exports, we encrypt)
  credentials.py     the Credential Manager handoff (Windows exports, we encrypt)
  apply.py           re-applying the settings that need no identity
  presets.py         named exclusion presets (device backups, VM images, ...)
  odt.py             Office Deployment Tool configuration generation
  reinstall.py       the reinstall artifacts, and running winget/Office setup
  browserswap.py     a browser profile already used here makes way as a whole
  shortcuts.py       shortcuts whose program is in another place on this machine
  taskband.py        the taskbar's list of pins, as far as it must be understood
  afterinstall.py    what a restore asks again once the programs are there
  report.py          rich rendering of the preview, capture and restore reports
  errors.py          exception hierarchy
  unpacked.py        the folder a one-file build unpacks into: old ones, safety
  gui/
    app.py           the window: pages, widgets and the two background workers
    wizard.py        which page follows which, and when the button works
    theme.py         palette, fonts, light/dark detection
    selection.py     ScanResult/manifest -> tickable rows, and back
    defaults.py      where the bundle is proposed: the stick, or the drive it
                     was started from
    elevate.py       the one UAC prompt, asked before the scan
    runlog.py        where the window's log goes, and its start banner
  util/
    paths.py         long-path handling, containment tests, %VAR% expansion
    hashing.py       sha256 and the sha256-tree-v1 directory digest
    humanize.py      byte, count and duration formatting
  scan/
    runner.py        orchestration: profile → ScanResult
    userfiles.py     the profile walk and its skip accounting
    syncroots.py     OneDrive and Nextcloud detection (config-read only)
    unsynced.py      files in a sync folder its client has not uploaded yet
    software.py      installed-software inventory (registry + winget + Appx)
    intune.py        which programs the organisation installed (Company Portal)
    office.py        Click-to-Run detection and licence status (no key extraction)
    devconfig.py     developer/credential config (encrypted-only, secret items)
    browsers.py      browser profiles + sign-in/sync detection (config-read only)
    extensions.py    browser extensions, read from the profile that carries them
    syssettings.py   env vars, mapped drives, printers, fonts, Outlook
    personalization.py  how Windows looks and responds, by named registry value
    wallpaper.py     the desktop background, Spotlight included
    shell.py         the taskbar, desktop icon positions and the Start menu
    startup.py       the Startup folder, the per-user Run key, and the on/off switches
    appdata.py       the named AppData locations (mail, templates, Quick Access)
    appdiscovery.py  every other program's AppData folder, matched to the
                     installed programs; unmatched or large ones are offered
                     unticked (skip reason "optional")
    appregistry.py   each vendor key under HKCU\Software as a typed JSON file,
                     written back by apply.apply_app_registry after the files
    associations.py  which program opens which file, and the default browser
                     (recorded, never set: defaults.py compares on the new PC
                     and opens each program's page in Default apps; on
                     request, hands Windows' own default-apps policy a list
                     that removes itself after the next sign-in)
    tasks.py         scheduled tasks somebody made (reported, never re-created)
    visualstudio.py  which parts of Visual Studio were chosen, via vswhere
    windhawk.py      Windhawk mods and settings, via Windhawk's own
                     windhawk-cli data export / import (2.x), or its
                     registry tree and mod folders by hand (1.x)
    notepad.py       Notepad and Notepad++ sessions, unsaved tabs included
    displays.py      monitor arrangements (reported; replaying them risks a
                     machine that boots to a screen that never lights up)
    wifi.py          Wi-Fi profiles (opt-in; export holds the network keys)
schema/manifest.schema.json   machine-readable mirror of the manifest
docs/manifest-schema.md       prose description of the same
tests/                        pytest suite; runs on any OS via fixture profiles
```

### Why `platform_win.Environment` exists

Every registry read, known-folder resolution and file-attribute check goes
through one object. On Windows it uses `winreg` and `os.stat`; in tests it is
constructed over a fixture profile tree with a supplied registry dictionary. So
the scan logic — including OneDrive Known Folder Move redirection, which is
awkward to reproduce otherwise — is exercised on any OS, and the Windows
specifics stay in one reviewable file.

`require_windows()` still refuses to run against a live profile off Windows;
`--profile-root` (or `WINMIGRATE_ALLOW_NON_WINDOWS=1`) enables only the
read-only stages against a fixture.

## Software is a list, not a payload

Applications are inventoried, never copied. What migrates is the *list*, so the
target machine reinstalls from its own sources — carrying binaries would mean
the wrong build, an unlicensed copy, or something already out of date by the
time it lands.

Three sources are merged because none is complete on its own: registry uninstall
keys (classic desktop installers, per-machine, WOW6432Node and per-user),
`winget export` (what winget can reinstall, and under which package id), and
`Get-AppxPackage` (Store and UWP apps, which appear in neither). Anything winget
cannot reinstall goes into a "by hand" list rather than being quietly dropped.

The import file restore writes is **winget's own export, verbatim**.

Which applications winget can reinstall is answered by `winget list`, not
guessed: it reports every installed application with either a real package id or
a synthetic `ARP\...` id meaning "no package for this", and the display names it
prints come from the same registry values we read, so they join up exactly. A
name-similarity fallback covers only entries `winget list` did not mention, and
even then it decides a report label rather than the reinstall.

The first real machine this ran against showed why that matters: 302
applications, of which the original fuzzy matcher claimed 249 needed installing
by hand. It was taking only the *last* dotted component of a package id, so
`Microsoft.VCRedist.2015+.x64` was matched on `x64` and
`Microsoft.VisualStudio.2022.Community` on `community`. Every contiguous run of
components after the publisher is now tried, longest first.

Runtimes, redistributables and driver packages are classified separately. They
are really installed, but nobody reinstalls them deliberately — whatever needs
them brings them along — so counting them as chores buries the handful that
genuinely need a person. Office's Click-to-Run entries are excluded for the same
reason: it registers one per product and language, and listing them as
applications to reinstall by hand contradicts the Office follow-up printed
directly beneath them.

Three further things that same machine taught, all of them invisible to a
fixture:

* **MSIX packages join on identity, not display name.** `Get-AppxPackage` reports
  `Microsoft.WindowsTerminal`; `winget list` prints `Windows Terminal`. They only
  meet through the package id.
* **Generic words cannot carry a match.** `desktop`, `runtime`, `client` and the
  like appear in half of all package ids and identify nothing, so
  `Microsoft.VCLibs.Desktop.14` was matching `PowerAutomateDesktop` on the word
  "desktop".
* **The join rate is recorded** — rows listed, rows with a package, joins by
  exact and truncated name, and packages that joined to nothing — because it is
  the number that says whether the automatic/manual split can be trusted, and it
  can only be checked on a machine with real software on it.

### Installing is a separate, explicit step

Restore writes the reinstall inputs — the winget import file, an ODT
configuration, the by-hand list — into `WinMigrate-Reinstall\` and installs
nothing. `winmigrate reinstall` is a separate command that shows its plan and
asks before running. Putting files back is what the user asked for; installing
software is slow to undo, may need elevation, and pulls current versions rather
than the ones that were on the source machine.

### Office: reinstall, never key extraction

Click-to-Run's registry configuration gives the product ids, bitness, language
and channel needed to generate a matching ODT `configuration.xml`. `ospp.vbs
/dstatus` gives the licence family and status.

**No product key is extracted.** `ospp.vbs` itself prints the last five
characters of an installed key, and that is all that is recorded — enough for
the user to recognise which key they need, useless to anyone else. The generated
configuration sets `AUTOACTIVATE=0` and contains no `PIDKEY`. Reactivation is
the user's step, and the follow-up text differs by licence type: a subscription
reactivates on sign-in, retail needs the key the user owns, volume goes through
their administrator.

## Secret material: encrypted-only, placed by convention

Developer and credential config -- `.ssh`, `.aws/credentials`, `.gitconfig`,
`.npmrc` and the like -- is captured on by default and marked
`Sensitivity.SECRET`. Such items live only in the encrypted payload: the
plaintext sidecar carries a redacted stub (id, size, count -- no path, no
contents), the log never sees them, and `--files-only` drops them entirely
while still reporting that they were found.

Their placement is by archive-path convention, the same mechanism user files
use, under a `secrets/` prefix: `.ssh/id_rsa` is stored as `secrets/.ssh/id_rsa`
and restores to `~/.ssh/id_rsa`. This is safe precisely because tar member names
live *inside* the ciphertext -- a holder of the `.dat` without the passphrase
cannot read them, so the placement information is not exposed even though it is
not itself in the (encrypted) authoritative manifest's redacted twin. WSL
distributions are recorded as a list only; the virtual disks are not copied.

Browser profiles are captured the same way -- a folder copy under `secrets/`,
marked SECRET -- but with two deliberate omissions. Caches (the bulk of a
profile's size) are dropped as regenerable, and the password and cookie stores
(`Login Data`, `Cookies`) are dropped as well: they are DPAPI-encrypted to the
source machine, so they are useless on a different machine and account, and
carrying them would be pure risk. What crosses is bookmarks, history,
extensions, preferences and open tabs.

Sign-in and sync state is read from configuration files only -- Chromium's
`Preferences` JSON (`account_info`, `sync`) and Firefox's `prefs.js`
(`services.sync.username`). Nothing opens `Login Data` or calls
`CryptUnprotectData`. That detection drives the password follow-up: sync on
means "sign in and they come back"; sync off means "use the browser's own
export, behind its own Windows Hello prompt" -- the browser does the
decryption, never WinMigrate.

## The browser password handoff

WinMigrate never reads a browser's saved-password store and never calls DPAPI --
that routine is out of scope by design. The one legitimate way to move saved
passwords is the browser's *own* export, which prompts for OS re-authentication
(Windows Hello, where present) and writes a CSV itself. WinMigrate only brackets
that: it works out which installed browsers have local (un-synced) passwords,
opens the browser at its password page on request, and ingests the CSV the user
produced -- sanity-checking it is a password export by its header, never reading
the rows. The CSV is captured as encrypted-only material, restored into a named
`WinMigrate-Passwords\` folder with an instruction to import it, and the
plaintext source is shredded (best effort) once it is in the bundle. A browser
with sync on is not offered at all: its passwords return on sign-in.

On the new machine the restored file deletes itself. `passwordcleanup.py` leaves
a scheduled task, without administrator rights, that watches only the *size* of
the browser's `Login Data`: an import makes it grow by some 300 bytes a password.
Seen twice, the file is deleted; with fewer than 20 passwords the growth proves
nothing, and only the seven-day limit applies. The task is run once during the
restore, and when that fails the report still tells the person to delete the file.
Reading the store to be certain would break the rule above.

"Opens the browser at its password page" is as close as a browser permits.
Chromium filters the addresses another program hands it at startup down to
web-safe schemes, `file:`, and -- of its own pages -- the settings root alone;
everything below it is dropped silently, on the reasoning that a program able to
steer someone's browser into its password settings from outside is the start of
an attack. That reasoning is right, so WinMigrate works inside it rather than
around it: the browser is launched (de-elevated, in the correct profile) at its
settings root, the real address goes on the clipboard, and both front ends say
which of the two happened. Defeating that filter would be the same kind of move
as decrypting the password store, and is refused for the same reason.

## Saved Windows credentials

The same boundary as browser passwords, reached from the other side. Credential
Manager holds the sign-ins for network shares, mapped drives and every program
that remembered you; all of it is DPAPI-encrypted against the account and
machine that created it, so nothing a backup copies will decrypt on the far
side. Reading it properly means `CredEnumerate` plus `CryptUnprotectData` --
which is a credential dumper, and out of scope for exactly the reason the
browser password stores are.

Windows supplies the supported path: Credential Manager backs its own store up
to a `.crd`, behind a secure-desktop prompt and a password the user chooses.
WinMigrate detects what is stored (`cmdkey /list`, which prints names and never
secrets), says what would otherwise be lost, and ingests whatever the user hands
back as encrypted-only material. It never opens the file. A test parses the
module and asserts the credential-reading APIs appear nowhere in its code.

## The desktop background

Three registry locations decide what a Windows desktop shows, and reading only
the obvious one gets it wrong. `Control Panel\Desktop\Wallpaper` names a file,
but usually `TranscodedWallpaper` -- a re-encoded copy in AppData, with no
extension -- rather than the picture the user chose, which is kept in
`BackgroundHistoryPath0`. `...\Explorer\Wallpapers\BackgroundType` says what
*kind* of background is on, and it is the value that matters most: a machine
showing Windows Spotlight looks, through the wallpaper value alone, exactly like
a machine showing whatever photograph Spotlight last cached.

So the type is read first. A picture is carried as a file, into
`WinMigrate-Wallpaper\`, and set with `SystemParametersInfoW` so it appears at
once rather than at the next sign-in. Spotlight is carried as the setting and
nothing else -- copying the cached photograph would replace a background that
changes daily with one frozen image, the same mistake as restoring a shortcut by
copying what it points at. A solid colour is three numbers. A slideshow points
at a folder of pictures, which is not a setting this can reproduce, so it is
named and handed over.

## Writing the bundle

The bundle is written as `<name>.dat.part`, flushed to the drive and then
renamed over the old one, so a backup already there survives until there is a
finished one. An error *reading* costs one file: up to 8 MB it is left out,
past that its tar header is already written, so the unreadable part is zero
bytes and the item lists it under `damaged_files`. An error *writing* stops the
backup (`BundleWriteError`), as does the caller's `cancel` event
(`CaptureCancelled`); either way the unfinished file is deleted.

Each fixed drive the plan reads from gets a shadow copy of its own. Windows
cannot be interrupted while making one, so on a timeout or a stop a marker file
tells the PowerShell that is still running to delete what it made.

Empty folders are directory members, outside the file count and the digest.
Hidden, read-only and system attributes and the creation time travel as the
PAX fields `WINMIGRATE.attrs` and `WINMIGRATE.btime`; readers that do not know
them ignore them. Compressed bundles have a full flush point about every 4 MB.

## Skip accounting

A migration tool that quietly drops data is worse than one that copies too much,
so every byte not captured is attributed to a reason: `synced`, `regenerable`,
`excluded`, `cloud_placeholder`, `reparse_point`, `unreadable`, `empty`,
`not_present`, `files_only_mode`.

Two rules keep the numbers honest:

* **Synced content is counted once, on the sync root.** A folder can be both
  inside `C:\Users\me\OneDrive` and the target of Known Folder Move; counting it
  in the folder *and* on the sync root would inflate the total. `syncroots.measure()`
  measures each root once, and the profile walk records synced subtrees as
  explanatory entries carrying no bytes.
* **"Synced" means the client has it, not that it is in the folder.** A file in
  a OneDrive folder that OneDrive has not uploaded -- new, edited since, stuck
  on an error, or behind a paused client -- exists only on this disk. Windows
  records each file's Cloud Files state (placeholder, in sync), which
  `scan/unsynced.py` reads from the directory listing without opening anything,
  so those files are captured as `files:unsynced:<n>` under `data/unsynced/`.
  Restore puts them back in the same folder for the client to upload, and keeps
  a different file already there, writing the backup's copy beside it as
  "name (from the old PC)". A client that does not report the state is left
  alone, with a note, rather than guessed at.
* **A name is not evidence.** `Build`, `Bin`, `Target` and the like are left
  out as build output only beside the project file that makes them (or inside
  AppData). Files loose in the profile folder, unknown dot folders (as secrets)
  and a OneDrive folder no account claims are all in the plan.
* **Company apps go back to the company.** A program installed by Intune
  (through Company Portal, or pushed) is found from Intune's own records:
  `EnterpriseDesktopAppManagement` for MSI packages, matched exactly by product
  code, and the Intune agent's `Win32Apps` key for packaged apps, named from
  the agent's logs and matched to installed programs by name, strictly. Only
  an app's id and name are taken from a log line; the rest of the policy,
  install command included, is never kept. The scan only flags them. The
  restore decides: on a machine Intune manages they come off the winget and
  by-hand lists and are listed in `company-portal-apps.html`, each with its
  documented web Company Portal link; on a private machine they are
  reinstalled like anything else, because Company Portal will not have them.
* **`--fast` reduces precision, not honesty.** It skips the extra walk into
  subtrees that will not be captured, so those report zero bytes rather than a
  guess.

## Phase plan

| Phase | Contents | Status |
| --- | --- | --- |
| 1 | Project structure, manifest schema, `scan` + preview, config, logging | **shipped** |
| 1b | File capture with sync-skip, packaging (AES-256-GCM + Argon2id), manifest hashes, restore with verification | **shipped** |
| 2 | VSS for locked files, resume, space pre-check, long-path handling, restore report | **shipped** (VSS untested on real Windows) |
| 3 | App inventory + `winget import`; Office detect + ODT reinstall | **shipped** (untested against real winget/Office) |
| 4 | Dev config, game launchers, and browser profiles + sign-in/sync detection **shipped**; the browser password-export handoff, Wi-Fi, printers, env vars, fonts, Outlook next | in progress |
| 5 | Exclusion presets **shipped** and config-file presets; the window (`WinMigrate.exe`) **shipped**; files-only polish still to come | in progress |

## Why the payload is encrypted in chunks

AES-GCM is safe for roughly 64 GiB under one (key, nonce) pair, and a single
`encrypt()` cannot exceed 2^39-256 bits at all. The first real profile this was
run against had 217 GiB to capture, so a one-shot encrypt is not merely slow —
it is invalid. The payload is therefore a sequence of independently
authenticated chunks, each binding its associated data to the bundle header, its
index in the stream, and whether it is the last one. That makes reordering,
duplication, splicing between bundles and truncation all detectable, and keeps
memory flat regardless of profile size.

The manifest is the **last** member of the tar, because per-item digests are not
known until the files have been read and reading a 217 GiB profile twice is not
acceptable. Restore hashes each file as it extracts and checks the manifest when
it arrives. Bundle authenticity does not depend on that ordering — the AEAD tags
already guarantee it — so the per-item digests serve their real purpose:
catching corruption that happened on the *source* side, before encryption.

## What cannot be resumed, and why

Restore resumes: files already present and matching are skipped, so an
interrupted run picks up where it left off, and each file is written to a
temporary name and renamed, so a half-written file is never mistaken for a
finished one.

**A damaged backup can be read in part.** The ordinary reader stops at the first
chunk that fails its tag. With `--salvage` (or a yes in the window) `salvage.py`
skips that chunk and carries on at the next tar header; in a compressed backup
it needs one of the full-flush marks the writer leaves every few megabytes, so
one made before those existed is lost from the damage onwards. No byte that
failed its tag is ever written: a file with one in it is left out and listed.

**Capture cannot be resumed.** The bundle is one authenticated stream, so an
interrupted capture leaves no usable prefix. The partial file is deleted rather
than left looking restorable, and the run starts again. Splitting bundles into
resumable volumes would change that, at the cost of a more complex format; it is
not currently implemented.

## Scope assumption

The target case is **cross-machine, different Windows account**. Cloud-attached
state does not travel in the bundle and is not meant to: OneDrive and Nextcloud
content, browser passwords held by sync, and Microsoft 365 activation all
reattach on the new machine by signing in. The bundle carries what sign-in will
not bring back, and the follow-up list carries the rest.
