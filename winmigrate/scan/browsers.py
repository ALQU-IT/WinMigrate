"""Browser profiles and sign-in state -- by folder copy and config reads only.

This module does two separable things, and it is important which is which:

* It copies each browser **profile folder** (bookmarks, history, extensions,
  preferences, open tabs), minus caches and minus the credential and cookie
  stores. The password and cookie databases are DPAPI-encrypted to the source
  machine, so they are dead weight on a different machine and account -- and
  carrying them is pure risk -- so they are excluded, not decrypted.

* It reads each browser's **configuration** to work out whether the user is
  signed in and whether sync is on, so the report can say how passwords come
  across. This is a read of JSON/ini files only. Nothing here opens ``Login
  Data`` or calls ``CryptUnprotectData``; that routine is out of scope by
  design, and the sanctioned paths (sync, or the browser's own export) are what
  the follow-ups point at.

Captured profiles are marked ``SECRET``: browsing history and autofill are
private even with the password store left behind, so they live in the encrypted
payload only.
"""

from __future__ import annotations

import configparser
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..models import (
    Category,
    Followup,
    Item,
    Kind,
    Note,
    RestoreSpec,
    RestoreStrategy,
    Sensitivity,
    Severity,
    SkipReason,
)
from ..platform_win import Environment
from ..util import paths as pathutil
from . import extensions as extensions_mod

log = logging.getLogger(__name__)

SECRETS_ARCHIVE_PREFIX = "secrets"


@dataclass(frozen=True, slots=True)
class ChromiumBrowser:
    """A Chromium-family browser and where its ``User Data`` lives."""

    key: str
    title: str
    relative: str  # under %LOCALAPPDATA%, POSIX form
    #: Under %APPDATA% instead.
    roaming: bool = False


#: The Chromium-family browsers WinMigrate knows, and their User Data location
#: relative to %LOCALAPPDATA%, or to %APPDATA% for Opera.
CHROMIUM_BROWSERS: tuple[ChromiumBrowser, ...] = (
    ChromiumBrowser("chrome", "Google Chrome", "Google/Chrome/User Data"),
    ChromiumBrowser("edge", "Microsoft Edge", "Microsoft/Edge/User Data"),
    ChromiumBrowser("brave", "Brave", "BraveSoftware/Brave-Browser/User Data"),
    ChromiumBrowser("vivaldi", "Vivaldi", "Vivaldi/User Data"),
    ChromiumBrowser("chromium", "Chromium", "Chromium/User Data"),
    ChromiumBrowser("opera", "Opera", "Opera Software/Opera Stable", roaming=True),
    ChromiumBrowser("opera_gx", "Opera GX", "Opera Software/Opera GX Stable", roaming=True),
)

FIREFOX_RELATIVE = "Mozilla/Firefox"  # under %APPDATA%


@dataclass(slots=True)
class SignInState:
    """What the config files say about sign-in and sync. Config-read only."""

    signed_in: bool = False
    sync_on: bool = False
    account_email: str | None = None
    #: False when sync is on and passwords are a part of it left switched off.
    sync_includes_passwords: bool = True

    @property
    def passwords_synced(self) -> bool:
        """Will signing in bring the saved passwords back? Only then is it safe
        not to ask for an export: a wrong yes here loses every one of them."""
        return self.sync_on and self.sync_includes_passwords

    def to_json(self) -> dict:
        return {
            "signed_in": self.signed_in,
            "sync_on": self.sync_on,
            "account_email": self.account_email,
            "passwords_synced": self.passwords_synced,
        }


@dataclass(slots=True)
class BrowserProfile:
    """One profile of one browser."""

    browser_key: str
    browser_title: str
    engine: str            # "chromium" | "firefox"
    profile_dir: Path
    display_name: str
    state: SignInState = field(default_factory=SignInState)
    #: Read from the extensions' own manifests. Kept on the item's record, which
    #: is redacted from the plaintext sidecar along with the rest of a SECRET
    #: item -- an extension list says a lot about someone.
    extensions: list = field(default_factory=list)


# --- Chromium --------------------------------------------------------------
def _chromium_profile_dirs(user_data: Path) -> list[Path]:
    """Profile subdirectories of a Chromium ``User Data`` folder.

    A profile is a directory containing a ``Preferences`` file: ``Default`` and
    ``Profile 1``, ``Profile 2`` and so on. ``System Profile`` and ``Guest
    Profile`` are excluded -- they hold nothing the user put there.
    """
    profiles: list[Path] = []
    try:
        entries = sorted(user_data.iterdir(), key=lambda p: p.name)
    except OSError:
        return profiles
    for entry in entries:
        if entry.name in {"System Profile", "Guest Profile"}:
            continue
        if (entry / "Preferences").is_file():
            profiles.append(entry)
    if not profiles and (user_data / "Preferences").is_file():
        # Opera before it had profiles, and Opera GX: the folder is the profile.
        profiles.append(user_data)
    return profiles


def parse_chromium_signin(preferences_text: str, *, by_account: bool = True) -> SignInState:
    """Read sign-in and sync state from a Chromium ``Preferences`` JSON.

    Uses only ``account_info`` (a signed-in account, with its email) and the
    ``sync`` section. It never touches the password store, which is a separate,
    encrypted file this code does not open.

    The ``sync`` section outlives signing out, so on its own it says that sync
    was on once. ``by_account`` is False for Brave, whose sync joins devices
    with a code and has no account to look for.
    """
    state = SignInState()
    try:
        prefs = json.loads(preferences_text or "{}")
    except json.JSONDecodeError:
        return state
    if not isinstance(prefs, dict):
        return state

    account_info = prefs.get("account_info")
    if isinstance(account_info, list) and account_info:
        first = account_info[0]
        if isinstance(first, dict):
            state.signed_in = True
            email = first.get("email")
            if isinstance(email, str) and email:
                state.account_email = email

    sync = prefs.get("sync")
    if isinstance(sync, dict) and (state.signed_in or not by_account):
        # Different Chromium versions spell this differently; any truthy
        # completion flag means the user turned sync on at some point.
        for flag in ("has_setup_completed", "requested", "initial_sync_done"):
            if sync.get(flag):
                state.sync_on = True
                break
        state.sync_includes_passwords = _sync_has_passwords(sync, by_account)
    return state


def _sync_has_passwords(sync: dict, by_account: bool) -> bool:
    """Are passwords among the things this profile syncs?

    "Sync everything" is the default and written down only once changed. After
    that each kind has a switch of its own, off unless it says otherwise. Newer
    versions keep the switches per account instead.
    """
    everything = sync.get("keep_everything_synced", by_account)
    if not everything and sync.get("passwords") is not True:
        return False
    accounts = sync.get("selected_types_per_account")
    for chosen in accounts.values() if isinstance(accounts, dict) else ():
        if isinstance(chosen, dict) and False in (
            chosen.get("passwords"), chosen.get("sync.passwords")
        ):
            return False
    return True


def detect_chromium(env: Environment, browser: ChromiumBrowser) -> list[BrowserProfile]:
    base = env.appdata_roaming() if browser.roaming else env.appdata_local()
    user_data = base / Path(browser.relative)
    if not user_data.is_dir():
        return []
    profiles: list[BrowserProfile] = []
    for profile_dir in _chromium_profile_dirs(user_data):
        state = _read_chromium_state(profile_dir, by_account=browser.key != "brave")
        profiles.append(
            BrowserProfile(
                browser_key=browser.key,
                browser_title=browser.title,
                engine="chromium",
                profile_dir=profile_dir,
                display_name=_chromium_profile_name(profile_dir),
                state=state,
            )
        )
    return profiles


def _read_chromium_state(profile_dir: Path, *, by_account: bool = True) -> SignInState:
    prefs = profile_dir / "Preferences"
    try:
        return parse_chromium_signin(
            prefs.read_text(encoding="utf-8", errors="replace"), by_account=by_account
        )
    except OSError:
        return SignInState()


def _chromium_profile_name(profile_dir: Path) -> str:
    """The name the browser itself shows for this profile.

    Chromium keeps two of these and they disagree. The one inside the profile's
    own ``Preferences`` is the name it was *created* with, and renaming a
    profile in the browser does not change it -- so a profile somebody made
    years ago and renamed to "Demo Work" still reads "Personal" in there. The
    name on screen lives in the user data directory's ``Local State``, under
    ``profile.info_cache`` keyed by the profile's folder name, and that one is
    kept up to date.

    Reading the wrong one is not cosmetic. These names are how the window asks
    which profile's passwords to export, and how the restore instructions say
    which profile to import them back into -- so a person following them opens
    the wrong profile and puts their passwords in it.
    """
    for candidate in (
        _name_from_local_state(profile_dir),
        _name_from_preferences(profile_dir),
    ):
        if candidate:
            return candidate
    return profile_dir.name


def _name_from_local_state(profile_dir: Path) -> str:
    """The display name Chromium keeps beside the profiles, or ""."""
    try:
        state = json.loads(
            (profile_dir.parent / "Local State").read_text(
                encoding="utf-8", errors="replace"
            )
        )
        cache = state.get("profile", {}).get("info_cache", {})
        name = (cache.get(profile_dir.name) or {}).get("name")
    except (OSError, json.JSONDecodeError, AttributeError):
        return ""
    return name.strip() if isinstance(name, str) and name.strip() else ""


#: Everything in ``Local State`` that is not the profile list. ``os_crypt``
#: holds the DPAPI-wrapped key for the password and cookie stores, and neither
#: of those is captured -- but the key has no business in a bundle either way,
#: and restoring one machine's key onto another is actively harmful: DPAPI on
#: the new machine cannot unwrap it, so Chromium is handed a key it cannot use
#: for a store it did not write.
#:
#: Rather than filter the file, the record is *built* from the profile list
#: alone. Nothing else is read, so nothing else can be carried by accident when
#: a future Chromium puts something new in there.
def profile_list(user_data: Path, folders: list[str]) -> dict[str, dict]:
    """What Chromium records about each profile, for the profiles we captured.

    This is the file that makes a profile *exist*. A profile directory restored
    without its entry here is on disk, complete, and invisible: the browser
    reads its list of profiles from ``Local State`` and simply does not know
    the folder is there. Which is exactly what "it only copied one of my two
    profiles" looks like from the outside.
    """
    try:
        state = json.loads(
            (user_data / "Local State").read_text(encoding="utf-8", errors="replace")
        )
        cache = state.get("profile", {}).get("info_cache", {})
    except (OSError, json.JSONDecodeError, AttributeError):
        return {}
    if not isinstance(cache, dict):
        return {}
    entries: dict[str, dict] = {}
    for folder in folders:
        entry = cache.get(folder)
        if isinstance(entry, dict):
            # The whole entry: the name, the avatar, whether the name is the
            # default one. It is profile metadata, no part of it is a
            # credential, and the item carrying it is encrypted-only anyway --
            # the same treatment the profile's own files already get.
            entries[folder] = entry
    return entries


def _name_from_preferences(profile_dir: Path) -> str:
    """The name the profile was created with, or "". A fallback, not the answer."""
    try:
        prefs = json.loads(
            (profile_dir / "Preferences").read_text(encoding="utf-8", errors="replace")
        )
        name = prefs.get("profile", {}).get("name")
    except (OSError, json.JSONDecodeError, AttributeError):
        return ""
    return name.strip() if isinstance(name, str) and name.strip() else ""


# --- Firefox ---------------------------------------------------------------
def _firefox_profiles(profiles_ini_text: str) -> list[tuple[str, str, bool]]:
    """Parse ``profiles.ini`` into ``(name, path, is_relative)`` tuples."""
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(profiles_ini_text)
    except configparser.Error:
        return []
    out: list[tuple[str, str, bool]] = []
    for section in parser.sections():
        if not section.lower().startswith("profile"):
            continue
        path = parser.get(section, "Path", fallback="").strip()
        if not path:
            continue
        name = parser.get(section, "Name", fallback=path).strip()
        is_relative = parser.get(section, "IsRelative", fallback="1").strip() != "0"
        out.append((name, path, is_relative))
    return out


SYNC_USERNAME_PATTERN = re.compile(
    r'user_pref\(\s*"services\.sync\.username"\s*,\s*"([^"]*)"\s*\)'
)


SYNC_PASSWORDS_OFF_PATTERN = re.compile(
    r'user_pref\(\s*"services\.sync\.engine\.passwords"\s*,\s*false\s*\)'
)


def parse_firefox_prefs(prefs_js_text: str) -> SignInState:
    """Read Firefox sync state from ``prefs.js`` -- config only.

    ``services.sync.username`` is set to the account email once sync is
    configured; its presence is the signal. No credential store is read.
    """
    state = SignInState()
    match = SYNC_USERNAME_PATTERN.search(prefs_js_text or "")
    if match and match.group(1):
        state.signed_in = True
        state.sync_on = True
        state.account_email = match.group(1)
        state.sync_includes_passwords = not SYNC_PASSWORDS_OFF_PATTERN.search(prefs_js_text)
    return state


def detect_firefox(env: Environment) -> list[BrowserProfile]:
    root = env.appdata_roaming() / Path(FIREFOX_RELATIVE)
    ini = root / "profiles.ini"
    if not ini.is_file():
        return []
    try:
        entries = _firefox_profiles(ini.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return []
    profiles: list[BrowserProfile] = []
    for name, rel, is_relative in entries:
        profile_dir = (root / rel) if is_relative else Path(rel)
        if not profile_dir.is_dir():
            continue
        profiles.append(
            BrowserProfile(
                browser_key="firefox",
                browser_title="Mozilla Firefox",
                engine="firefox",
                profile_dir=profile_dir,
                display_name=name,
                state=_read_firefox_state(profile_dir),
            )
        )
    return profiles


def _read_firefox_state(profile_dir: Path) -> SignInState:
    state = SignInState()
    prefs = profile_dir / "prefs.js"
    if prefs.is_file():
        try:
            state = parse_firefox_prefs(prefs.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
    # signedInUser.json is a second, independent signal of a signed-in account.
    signed = profile_dir / "signedInUser.json"
    if signed.is_file() and not state.signed_in:
        state.signed_in = True
    return state


# --- assembling the scan ---------------------------------------------------
def scan_browsers(env: Environment, files_only: bool = False):
    """Return browser-profile items and password follow-ups for this profile."""
    profiles: list[BrowserProfile] = []
    for browser in CHROMIUM_BROWSERS:
        profiles.extend(detect_chromium(env, browser))
    profiles.extend(detect_firefox(env))

    items: list[Item] = []
    followups: list[Followup] = []
    notes: list[Note] = []

    for profile in profiles:
        profile.extensions = extensions_mod.inventory(profile.profile_dir, profile.engine)
        items.append(_profile_item(profile, env, files_only))

    items.extend(_profile_list_items(profiles, env, files_only))

    for followup in _password_followups(profiles):
        followups.append(followup)
    followups.extend(_relocation_followups(profiles, env))
    followups.extend(_extension_followups(profiles))

    return items, followups, notes


def _extension_followups(profiles: list[BrowserProfile]) -> list[Followup]:
    """One follow-up per browser that has extensions, naming them.

    This is the step people are most surprised by. The extension code and
    everything each extension saved are both in the bundle and both restore, but
    Chromium keeps its extension registry in ``Secure Preferences`` behind an
    HMAC tied to the machine, so a profile opened on a different computer
    generally comes up with those extensions disabled or absent. It looks like
    the migration lost them. It did not -- installing each one again picks the
    restored data straight back up, which is why the list is worth carrying:
    without it there is nothing on the new machine that says what you had.
    """
    followups: list[Followup] = []
    seen: set[str] = set()
    for profile in profiles:
        if profile.browser_key in seen or not profile.extensions:
            continue
        seen.add(profile.browser_key)
        same = [p for p in profiles if p.browser_key == profile.browser_key]
        by_id = {ext.ext_id: ext for p in same for ext in p.extensions}
        listed = sorted(by_id.values(), key=lambda ext: ext.name.lower())
        with_data = [ext for ext in listed if ext.has_data]
        store = (
            "addons.mozilla.org" if profile.engine == "firefox" else "the Chrome Web Store"
        )
        followups.append(
            Followup(
                id=f"browser:extensions:{profile.browser_key}",
                title=f"{profile.browser_title}: reinstall {len(listed)} extension(s)",
                why=(
                    f"{len(listed)} extension(s) travelled with the profile, "
                    f"{len(with_data)} of them carrying saved settings. "
                    f"{profile.browser_title} ties its extension registry to the "
                    "machine, so they usually need installing again on the new "
                    "computer -- their data is already restored and comes back with "
                    "them, so this is a reinstall, not a reconfigure."
                ),
                steps=[
                    f"Open {profile.browser_title} and check which extensions are "
                    "already active -- if sync was on, some will have returned by "
                    "themselves.",
                    f"Install the rest from {store}:",
                    *[
                        f"    {ext.name}" + (f" ({ext.version})" if ext.version else "")
                        + ("  -- has saved data" if ext.has_data else "")
                        for ext in listed
                    ],
                    "Open each one's options page and confirm your settings are "
                    "there before changing anything.",
                    "Anything installed from outside the store (a developer or "
                    "sideloaded extension) has no store page: its files are under "
                    "the profile's Extensions folder, to load unpacked if you need it.",
                ],
                category=Category.BROWSER_PROFILE,
            )
        )
    return followups


def _relocation_followups(profiles: list[BrowserProfile], env: Environment) -> list[Followup]:
    """One follow-up per profile that could not be stored where it lives.

    Restoring the data is only half the job for these: the browser looks for the
    profile at the path it was configured with, so unless the user puts it back
    (or repoints the browser), the restored copy sits there unused.
    """
    followups: list[Followup] = []
    for profile in profiles:
        relative, relocated = _placement(profile, env)
        if not relocated:
            continue
        landing = "%USERPROFILE%\\" + relative.replace("/", "\\")
        followups.append(
            Followup(
                id=f"browser:relocated:{profile.browser_key}:{_slug(profile.profile_dir.name)}",
                title=f"{profile.browser_title}: put {profile.display_name} back where it lives",
                why=(
                    f"This profile was at {profile.profile_dir}, outside your user folder, so "
                    f"the bundle could not record that location. It restores to {landing}; "
                    f"{profile.browser_title} will not find it there."
                ),
                steps=[
                    f"Close {profile.browser_title}.",
                    f"Move the restored folder from {landing} to {profile.profile_dir} "
                    "(create the parent folders, or the drive, if the new machine lacks them).",
                    f"If you would rather keep it where it landed, point "
                    f"{profile.browser_title} at the new path instead: Firefox uses "
                    "profiles.ini in %APPDATA%\\Mozilla\\Firefox; Chromium browsers use "
                    "the --user-data-dir switch on the shortcut.",
                    f"Start {profile.browser_title} and confirm your bookmarks are there.",
                ],
                category=Category.BROWSER_PROFILE,
            )
        )
    return followups


#: Where a profile that lives outside the user profile is put on restore. Its
#: real home is on another drive, which the bundle cannot address, so it is
#: parked here in the open and the user is told to move it back.
RELOCATED_DIR = "WinMigrate-Relocated"


def _placement(profile: BrowserProfile, env: Environment) -> tuple[str, bool]:
    """Return the profile-relative path to store the profile at, and whether it
    had to be relocated to get there.

    Firefox's ``profiles.ini`` may point anywhere -- ``D:\\FFProfiles\\work`` is a
    perfectly ordinary setup for someone who keeps their profile off the system
    drive. Archive names under ``secrets/`` are profile-relative by convention,
    so such a profile cannot be expressed in it. It used to be run through the
    drive-stripping fallback, which produced ``secrets/FFProfiles/work`` and
    quietly restored the profile to ``%USERPROFILE%\\FFProfiles\\work`` -- a
    path that means nothing to anyone, with no indication it had moved.
    """
    relative = pathutil.relative_within(profile.profile_dir, env.profile_root)
    if relative is not None and relative != ".":
        return relative, False
    return f"{RELOCATED_DIR}/{profile.browser_key}/{profile.profile_dir.name}", True


def _profile_item(profile: BrowserProfile, env: Environment, files_only: bool) -> Item:
    relative, relocated = _placement(profile, env)
    item = Item(
        # Keyed on the profile *directory* (Default, Profile 1, or Firefox's
        # random-suffixed dir), which is unique within a browser. The friendly
        # name is not: Chromium names every new profile "Person 1" by default,
        # so two profiles would otherwise collide on one id and the manifest
        # would fail validation on restore.
        id=f"browser:{profile.browser_key}:{_slug(profile.profile_dir.name)}",
        category=Category.BROWSER_PROFILE,
        kind=Kind.TREE,
        title=f"{profile.browser_title} — {profile.display_name}",
        source_path=str(profile.profile_dir),
        archive_path=f"{SECRETS_ARCHIVE_PREFIX}/{relative}",
        sensitivity=Sensitivity.SECRET,
        restore=RestoreSpec(
            target="%USERPROFILE%\\" + relative.replace("/", "\\"),
            strategy=RestoreStrategy.MERGE,
            notes=["Close the browser before restoring so files are not overwritten under it."],
        ),
        record={
            "sign_in": profile.state.to_json(),
            "engine": profile.engine,
            "extensions": [ext.to_json() for ext in profile.extensions],
        },
    )
    item.notes.append(
        Note(
            Severity.INFO,
            "Bookmarks, history, extensions and settings; caches and the password "
            "and cookie stores are left out (they do not transfer between machines).",
        )
    )
    item.notes.append(
        Note(
            Severity.INFO,
            "Your open tabs travel with the profile, and the saved session holds "
            "the cookies for them.",
            "So you may arrive still signed in to sites that were open. Close the "
            "tabs you would rather not carry before capturing.",
        )
    )
    if profile.extensions:
        with_data = [ext for ext in profile.extensions if ext.has_data]
        item.notes.append(
            Note(
                Severity.INFO,
                f"{len(profile.extensions)} extension(s), "
                f"{len(with_data)} with saved data (settings, rules, lists).",
                "The code and the data both travel. Chromium ties its extension "
                "registry to the machine, so expect to reinstall them on the new "
                "computer -- the saved data is already there and comes back with "
                "them.",
            )
        )
    if relocated:
        item.notes.append(
            Note(
                Severity.WARNING,
                f"This profile lives outside your user folder, at {profile.profile_dir}.",
                f"It restores to %USERPROFILE%\\{RELOCATED_DIR}\\{profile.browser_key}"
                f"\\{profile.profile_dir.name} instead; see the follow-up to put it back.",
            )
        )
    if (profile.profile_dir / "Local State").is_file():
        # Where the folder is the profile, this file is inside it. It holds
        # the key to the password store; see ``profile_list``.
        item.record["exclude"] = ["Local State"]
    if files_only:
        from ..models import Action  # noqa: PLC0415

        item.action = Action.SKIP
        item.skip_reason = SkipReason.FILES_ONLY_MODE
    return item


def _profile_list_items(
    profiles: list[BrowserProfile], env: Environment, files_only: bool
) -> list[Item]:
    """One item per Chromium browser: its own record of which profiles exist.

    Restoring a profile folder is not enough to restore a profile. Chromium
    keeps the list of them in ``Local State``, beside the folders rather than
    inside them, and a browser that has never heard of "Profile 1" does not
    show it however complete the folder is. Second and subsequent profiles
    therefore arrived on disk and vanished from the browser.

    Not a file copy. ``Local State`` also holds the key for the password store
    and whatever else that Chromium keeps there, and the copy on the new
    machine belongs to the browser already installed on it. So the list is
    carried as a record and merged into whatever is there, which is the only
    form of this that cannot destroy the target's own settings.
    """
    from ..models import Action  # noqa: PLC0415

    items: list[Item] = []
    by_browser: dict[str, list[BrowserProfile]] = {}
    for profile in profiles:
        if profile.engine == "chromium":
            by_browser.setdefault(profile.browser_key, []).append(profile)

    for key, group in sorted(by_browser.items()):
        user_data = group[0].profile_dir.parent
        entries = profile_list(user_data, [p.profile_dir.name for p in group])
        if not entries:
            continue
        relative = pathutil.relative_within(user_data, env.profile_root)
        if relative is None or relative == ".":
            # A user data directory outside the profile cannot be addressed in
            # the bundle. The profiles themselves are relocated and explained;
            # their list has nowhere to be merged into and is left out.
            continue
        item = Item(
            id=f"browser:{key}:profile_list",
            category=Category.BROWSER_PROFILE,
            kind=Kind.RECORD,
            title=f"{group[0].browser_title} — which profiles exist ({len(entries)})",
            sensitivity=Sensitivity.SECRET,
            # The browser's name travels with the list so the restore report can
            # say "Brave" rather than naming the folder it wrote into, which is
            # called "User Data" for every Chromium browser there is.
            record={"browser": group[0].browser_title, "user_data": relative,
                    "profiles": entries},
            restore=RestoreSpec(
                target=f"%USERPROFILE%\\{relative.replace('/', chr(92))}\\Local State",
                strategy=RestoreStrategy.MERGE,
                notes=[
                    "Merged into the browser's own list, so its existing "
                    "profiles and settings are kept.",
                ],
            ),
            notes=[
                Note(
                    Severity.INFO,
                    "Without this the browser does not list a restored profile "
                    "even though its files are all there.",
                )
            ],
        )
        if files_only:
            item.action = Action.SKIP
            item.skip_reason = SkipReason.FILES_ONLY_MODE
        items.append(item)
    return items


def _password_followups(profiles: list[BrowserProfile]) -> list[Followup]:
    """One password follow-up per *profile*, saying which of the two it is.

    Per profile, because the answer differs per profile. Aggregating to one note
    per browser meant a Brave with a synced personal profile and a local work
    one reported "they sync down on sign-in" -- true of the half it looked at,
    and the reason the other half's passwords would have been left behind
    without anyone being told.
    """
    from .. import passwords as passwords_mod  # noqa: PLC0415 -- avoid a cycle

    followups: list[Followup] = []
    for profile in profiles:
        same = [p for p in profiles if p.browser_key == profile.browser_key]
        suffix = passwords_mod.profile_suffix(profile, same)
        named = f"{profile.browser_title} — {profile.display_name}" if len(same) > 1 else (
            profile.browser_title
        )
        in_profile = f" in the {profile.display_name} profile" if len(same) > 1 else ""
        account = profile.state.account_email

        if profile.state.passwords_synced:
            followups.append(
                Followup(
                    id=passwords_mod.followup_id(profile.browser_key, suffix),
                    title=f"{named}: passwords sync down on sign-in",
                    why=(
                        f"{named} sync is on, so its saved passwords are in "
                        "the cloud, not in this bundle. Signing in on the new machine brings "
                        "them back. WinMigrate never reads the password store."
                    ),
                    steps=[
                        f"Install {profile.browser_title} and sign in"
                        + (f" as {account}" if account else "")
                        + ".",
                        "Wait for sync to finish; passwords, bookmarks and extensions reappear.",
                    ],
                    category=Category.BROWSER_PASSWORDS,
                )
            )
        else:
            followups.append(
                Followup(
                    id=passwords_mod.followup_id(profile.browser_key, suffix),
                    title=f"{named}: passwords need exporting from the old machine",
                    why=(
                        f"{named} "
                        + (
                            "syncs without its passwords" if profile.state.sync_on
                            else "sync is off" if profile.state.signed_in
                            else "sync is not set up"
                        )
                        + ", so its passwords exist only on the old machine and are not in "
                        "this bundle. WinMigrate does not read the password store; the "
                        "browser's own export does, behind its own Windows Hello prompt. "
                        "The backup offers to walk you through that export -- if this "
                        "follow-up is still here, it was not done."
                    ),
                    # Written to be read on the *new* machine, because that is
                    # where a follow-up list is read. "Settings -> Passwords ->
                    # Export" with no machine named is an instruction somebody
                    # follows on the computer in front of them, exporting the
                    # empty store of a browser they have just installed.
                    steps=[
                        "Do this on the OLD machine, while you still have it. Once it is "
                        "wiped these passwords are gone -- nothing in this bundle has them.",
                        f"There: open {profile.browser_title}{in_profile}, go to Settings → "
                        "Passwords → Export, and authenticate when Windows asks.",
                        "Bring the CSV across, then import it in the same place in "
                        f"{profile.browser_title} here.",
                        "Delete the CSV afterwards -- it is plaintext.",
                    ],
                    category=Category.BROWSER_PASSWORDS,
                )
            )
    return followups


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "profile"
