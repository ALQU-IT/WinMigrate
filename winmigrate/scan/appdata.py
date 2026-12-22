"""The program data that lives under AppData, named one program at a time.

``AppData`` is excluded from the file scan, and that default is right: it is
where Windows and every program on the machine keep their caches, their
half-downloaded updates, their machine-bound tokens and their crash dumps.
Copying it wholesale would double the size of a backup with things that are
worthless on the far side, and would carry credential material nobody asked to
move.

But the same folder is also where a large class of desktop programs keep
everything that makes them *yours*. Thunderbird keeps entire mailboxes there.
Word keeps the templates you made and the dictionary of names you taught it.
Windows keeps the folders pinned to Quick Access and the VPN connections you
set up. None of that is a cache, and none of it comes back from an installer.
So the answer is not "carry AppData" and not "carry none of it" -- it is a list
of named locations, each with a reason it is on the list.

**Adding to this table is the intended way to make a migration more complete.**
An entry is a path, a title, a sentence saying why somebody would miss it, and
-- where the program stores credentials -- a flag that puts it in the encrypted
payload only. Nothing here parses what it copies.
"""

from __future__ import annotations

import fnmatch
import logging
import re
from dataclasses import dataclass
from pathlib import Path

from ..models import (
    Category,
    Item,
    Kind,
    Note,
    RestoreSpec,
    RestoreStrategy,
    Sensitivity,
    Severity,
)
from ..platform_win import Environment
from ..util import paths as pathutil

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AppLocation:
    """One program's data, under Roaming or Local."""

    slot: str
    parts: tuple[str, ...]
    title: str
    why: str
    #: True for Local rather than Roaming. Roaming is where settings belong and
    #: is the default; Local is where a few things genuinely live, Store apps
    #: most of all.
    local: bool = False
    #: Credential material: encrypted payload only, redacted from the sidecar,
    #: dropped entirely by --files-only.
    secret: bool = False
    #: Shown on the restore side when the program has to exist first.
    needs_program: str = ""
    #: One file in that folder rather than all of it: where a folder mixes
    #: what makes a program yours with what it can rebuild, or with what it
    #: must not carry.
    file: str = ""
    #: Settings in ``file`` left out when it is copied -- a sign-in token,
    #: say -- matched without regard to case against each ``key=`` line. The
    #: rest of the file travels as it was. Signing in stays the person's own
    #: step on the new machine.
    drop_keys: tuple[str, ...] = ()


#: What travels. Ordered by how much somebody would miss it.
LOCATIONS: tuple[AppLocation, ...] = (
    AppLocation(
        slot="thunderbird",
        parts=("Thunderbird",),
        title="Thunderbird mail",
        why=(
            "Every message, folder, address book and account setting. Thunderbird "
            "keeps the whole mailbox here, so this is the mail itself and not a "
            "pointer to it. Saved mail passwords are not copied; Thunderbird "
            "asks for each of them once on the new machine."
        ),
        needs_program="Thunderbird",
    ),
    AppLocation(
        slot="office_templates",
        parts=("Microsoft", "Templates"),
        title="Word and Excel templates",
        why="The letterheads and documents you built to start from.",
    ),
    AppLocation(
        slot="office_dictionary",
        parts=("Microsoft", "UProof"),
        title="Your custom dictionary",
        why=(
            "Every name and word you ever told Word to stop underlining. Nobody "
            "rebuilds this; they just live with the red lines."
        ),
    ),
    AppLocation(
        slot="office_spelling",
        parts=("Microsoft", "Spelling"),
        title="Windows spelling dictionary",
        why="The same, for the spell checker Windows itself provides.",
    ),
    AppLocation(
        slot="excel_startup",
        parts=("Microsoft", "Excel", "XLSTART"),
        title="Excel startup workbooks",
        why="Personal macro workbooks -- the macros somebody wrote for themselves.",
    ),
    AppLocation(
        slot="word_startup",
        parts=("Microsoft", "Word", "STARTUP"),
        title="Word startup add-ins",
        why="Templates and add-ins Word loads every time it opens.",
    ),
    AppLocation(
        slot="quick_access",
        parts=("Microsoft", "Windows", "Recent", "AutomaticDestinations"),
        title="Quick Access and recent files",
        why=(
            "The folders pinned down the side of every Explorer window, and the "
            "recent-file lists behind each program on the taskbar."
        ),
    ),
    AppLocation(
        slot="jump_lists",
        parts=("Microsoft", "Windows", "Recent", "CustomDestinations"),
        title="Program jump lists",
        why="The shortcuts programs put on their own taskbar menus.",
    ),
    AppLocation(
        slot="vpn",
        parts=("Microsoft", "Network", "Connections", "Pbk"),
        title="VPN connections",
        why=(
            "The VPN entries somebody set up by hand. The passwords are not in "
            "here -- Windows keeps those separately -- so each will ask once."
        ),
    ),
    AppLocation(
        slot="sticky_notes",
        parts=("Packages", "Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe", "LocalState"),
        title="Sticky Notes",
        why="The notes on the desktop, which are usually the only copy.",
        local=True,
        needs_program="Sticky Notes",
    ),
    AppLocation(
        slot="vlc",
        parts=("vlc",),
        title="VLC settings",
        why="Playback preferences and the list of what was played.",
        needs_program="VLC",
    ),
    AppLocation(
        slot="obs",
        parts=("obs-studio",),
        title="OBS scenes and profiles",
        why="Scene collections, which are hours of work and live nowhere else.",
        needs_program="OBS Studio",
    ),
    AppLocation(
        slot="qbittorrent",
        parts=("qBittorrent",),
        title="qBittorrent settings",
        why="Preferences and the list of what is still transferring.",
        needs_program="qBittorrent",
    ),
    AppLocation(
        slot="keepass",
        parts=("KeePass",),
        title="KeePass settings",
        why=(
            "Its configuration and recent-database list. The database itself is "
            "one of your own files and travels with them."
        ),
        needs_program="KeePass",
    ),
    AppLocation(
        slot="audacity_macros",
        parts=("audacity", "Macros"),
        title="Audacity macros",
        why="The chains of effects you built to run on a file in one go.",
        needs_program="Audacity",
    ),
    AppLocation(
        slot="audacity_settings",
        parts=("audacity",),
        file="audacity.cfg",
        title="Audacity settings",
        why=(
            "Preferences, devices, shortcuts and recent files. The audio.com "
            "sign-in kept in the same file is left out, so you sign in again "
            "yourself."
        ),
        drop_keys=("refreshToken",),
        needs_program="Audacity",
    ),
    AppLocation(
        slot="bambu_presets",
        parts=("BambuStudio", "user"),
        title="Bambu Studio presets",
        why=(
            "Your own printer, filament and process presets -- the settings "
            "behind every good print, which Bambu Studio cannot download back."
        ),
        needs_program="Bambu Studio",
    ),
    AppLocation(
        slot="bambu_settings",
        parts=("BambuStudio",),
        file="BambuStudio.conf",
        title="Bambu Studio settings and printers",
        why=(
            "The app's settings and the printers it connects to, with each "
            "printer's access code. That code works like a password, so this "
            "travels in the encrypted payload only."
        ),
        secret=True,
        needs_program="Bambu Studio",
    ),
    AppLocation(
        slot="g_hub",
        parts=("LGHUB",),
        file="settings.db",
        title="Logitech G HUB profiles",
        why=(
            "Every device profile, macro, button assignment and lighting effect, "
            "all in this one file. It may also hold your Logitech sign-in, so it "
            "travels in the encrypted payload only."
        ),
        local=True,
        secret=True,
        needs_program="Logitech G HUB",
    ),
    AppLocation(
        slot="roblox_plugins",
        parts=("Roblox", "Plugins"),
        title="Roblox Studio local plugins",
        why=(
            "Plugins saved as files -- often your own code. Plugins from the "
            "Creator Store come back by signing in to Studio."
        ),
        local=True,
        needs_program="Roblox Studio",
    ),
    AppLocation(
        slot="roblox_plugin_settings",
        parts=("Roblox", "InstalledPlugins", "0"),
        title="Roblox Studio plugin settings",
        why="What the local plugins remember between sessions.",
        local=True,
        needs_program="Roblox Studio",
    ),
    AppLocation(
        slot="filezilla",
        parts=("FileZilla",),
        title="FileZilla sites",
        why=(
            "The Site Manager, which stores server passwords in the clear. It "
            "travels in the encrypted payload only."
        ),
        secret=True,
        needs_program="FileZilla",
    ),
    # --- Adobe -------------------------------------------------------------
    # Adobe keeps a folder per version. Each is carried under its own name,
    # and that is what lets a newer version on the new machine find it:
    # Photoshop and Illustrator look for the previous version's folder the
    # first time they open and offer to bring its settings and presets in.
    # Premiere Pro, Media Encoder and Audition keep theirs under Documents\Adobe,
    # which travels with Documents.
    AppLocation(
        slot="adobe_photoshop",
        parts=("Adobe", "Adobe Photoshop *"),
        title="Photoshop settings, actions and presets",
        why=(
            "Preferences, workspaces, keyboard shortcuts, actions, and the "
            "brushes, swatches and styles you saved. Photoshop offers to bring "
            "these into a newer version the first time it opens."
        ),
        needs_program="Adobe Photoshop",
    ),
    AppLocation(
        slot="adobe_illustrator",
        parts=("Adobe", "Adobe Illustrator * Settings"),
        title="Illustrator settings and workspaces",
        why="Preferences, workspaces, shortcuts and the presets you saved.",
        needs_program="Adobe Illustrator",
    ),
    AppLocation(
        slot="adobe_camera_raw",
        parts=("Adobe", "CameraRaw", "Settings"),
        title="Lightroom and Camera Raw presets",
        why=(
            "Your develop presets, shared by Lightroom Classic and Camera Raw "
            "in Photoshop. Usually years of tuning, and nowhere else."
        ),
        needs_program="Adobe Lightroom Classic or Photoshop",
    ),
    AppLocation(
        slot="adobe_lightroom",
        parts=("Adobe", "Lightroom"),
        title="Lightroom Classic preferences and templates",
        why=(
            "Preferences and your export, import, metadata, print and "
            "watermark presets. The catalog itself sits with your pictures."
        ),
        needs_program="Adobe Lightroom Classic",
    ),
    AppLocation(
        slot="adobe_after_effects",
        parts=("Adobe", "After Effects"),
        title="After Effects preferences and shortcuts",
        why="Preferences, keyboard shortcuts and workspaces, per version.",
        needs_program="Adobe After Effects",
    ),
    AppLocation(
        slot="adobe_indesign",
        parts=("Adobe", "InDesign"),
        title="InDesign workspaces and shortcuts",
        why="Workspaces, keyboard shortcut sets and saved presets, per version.",
        needs_program="Adobe InDesign",
    ),
    AppLocation(
        slot="adobe_bridge",
        parts=("Adobe", "Bridge *"),
        title="Bridge preferences and collections",
        why="Collections, favourites, workspaces and metadata templates.",
        needs_program="Adobe Bridge",
    ),
    # --- editors and tools ---------------------------------------------------
    AppLocation(
        slot="vscode_settings",
        parts=("Code", "User"),
        file="settings.json",
        title="VS Code settings",
        why=(
            "Your settings.json. Settings Sync does this too, but only for "
            "people who turned it on."
        ),
        needs_program="Visual Studio Code",
    ),
    AppLocation(
        slot="vscode_keybindings",
        parts=("Code", "User"),
        file="keybindings.json",
        title="VS Code keyboard shortcuts",
        why="Every keyboard shortcut you rebound or added.",
        needs_program="Visual Studio Code",
    ),
    AppLocation(
        slot="vscode_snippets",
        parts=("Code", "User", "snippets"),
        title="VS Code snippets",
        why="The snippets you wrote for yourself.",
        needs_program="Visual Studio Code",
    ),
    AppLocation(
        slot="windows_terminal",
        parts=("Packages", "Microsoft.WindowsTerminal_8wekyb3d8bbwe", "LocalState"),
        file="settings.json",
        title="Windows Terminal settings",
        why="Profiles, colour schemes, fonts and key bindings.",
        local=True,
    ),
    AppLocation(
        slot="stream_deck",
        parts=("Elgato", "StreamDeck", "ProfilesV2"),
        title="Stream Deck profiles",
        why="Every button, folder and action on every page you set up.",
        needs_program="Elgato Stream Deck",
    ),
    # --- games and launchers -------------------------------------------------
    # Most game settings and saves already travel: Saved Games and
    # Documents\My Games come with your files, Unity games' folders under
    # LocalLow and their registry keys are found by the app-settings scan,
    # and Steam, Epic and Xbox keep cloud saves.
    AppLocation(
        slot="discord_settings",
        parts=("discord",),
        file="settings.json",
        title="Discord app settings",
        why=(
            "How the app itself behaves -- start-up, tray, hardware "
            "acceleration. Your servers and messages live on Discord's side; "
            "the sign-in stays behind, so you sign in again."
        ),
        needs_program="Discord",
    ),
    AppLocation(
        slot="battlenet",
        parts=("Battle.net",),
        file="Battle.net.config",
        title="Battle.net launcher settings",
        why="Install folders, start-up and download preferences.",
        needs_program="Battle.net",
    ),
    AppLocation(
        slot="minecraft_saves",
        parts=(".minecraft", "saves"),
        title="Minecraft worlds",
        why="Your single-player worlds. Minecraft Java keeps them only on this PC.",
        needs_program="Minecraft Launcher",
    ),
    AppLocation(
        slot="minecraft_options",
        parts=(".minecraft",),
        file="options.txt",
        title="Minecraft options",
        why="Video, sound and control settings, key bindings included.",
        needs_program="Minecraft Launcher",
    ),
    AppLocation(
        slot="minecraft_resourcepacks",
        parts=(".minecraft", "resourcepacks"),
        title="Minecraft resource packs",
        why="The packs you downloaded or made.",
        needs_program="Minecraft Launcher",
    ),
    AppLocation(
        slot="minecraft_shaderpacks",
        parts=(".minecraft", "shaderpacks"),
        title="Minecraft shader packs",
        why="The shader packs you downloaded.",
        needs_program="Minecraft Launcher",
    ),
    AppLocation(
        slot="minecraft_screenshots",
        parts=(".minecraft", "screenshots"),
        title="Minecraft screenshots",
        why="Every F2 screenshot, which lands here rather than in Pictures.",
    ),
)


def scan_app_data(env: Environment, files_only: bool = False):
    """Return an item per named AppData location that exists in this profile."""
    items: list[Item] = []
    for location in LOCATIONS:
        for path, suffix, label in _matches(env, location):
            item = _item_for(env, location, files_only, path, suffix, label)
            if item is not None:
                items.append(item)
    return items, []


def path_for(env: Environment, location: AppLocation) -> Path:
    root = env.appdata_local() if location.local else env.appdata_roaming()
    folder = root.joinpath(*location.parts)
    return folder / location.file if location.file else folder


def _matches(env: Environment, location: AppLocation) -> list[tuple[Path, str, str]]:
    """Where a location is on this machine: one path, or one per version.

    A part with ``*`` in it matches folder names, for programs that keep a
    folder per version ("Adobe Photoshop 2025"). Each match is its own item,
    and the matched name goes into its id so two versions do not collide.
    """
    if not any("*" in part for part in location.parts):
        return [(path_for(env, location), "", "")]
    root = env.appdata_local() if location.local else env.appdata_roaming()
    found: list[tuple[Path, str, str]] = [(root, "", "")]
    for part in location.parts:
        following: list[tuple[Path, str, str]] = []
        for folder, suffix, label in found:
            if "*" not in part:
                following.append((folder / part, suffix, label))
                continue
            try:
                children = sorted(folder.iterdir()) if folder.is_dir() else []
            except OSError:
                children = []
            for child in children:
                if child.is_dir() and fnmatch.fnmatchcase(child.name.lower(), part.lower()):
                    following.append(
                        (child, f"{suffix}:{_slug(child.name)}", label or child.name)
                    )
        found = following
    return [
        (folder / location.file if location.file else folder, suffix, label)
        for folder, suffix, label in found
    ]


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "x"


def _item_for(
    env: Environment, location: AppLocation, files_only: bool,
    path: Path | None = None, suffix: str = "", label: str = "",
) -> Item | None:
    path = path if path is not None else path_for(env, location)
    if location.file:
        try:
            if not path.is_file() or path.stat().st_size == 0:
                return None
        except OSError:
            return None
    else:
        if not path.is_dir():
            return None
        try:
            if not any(path.iterdir()):
                return None
        except OSError:
            return None
    relative = pathutil.relative_within(path, env.profile_root)
    if relative is None or relative == ".":
        log.warning("%s is outside the profile root; not captured", path)
        return None

    notes = [Note(Severity.INFO, location.why)]
    if location.needs_program:
        notes.append(
            Note(
                Severity.INFO,
                f"Install {location.needs_program} on the new machine before opening "
                "it, so it finds this rather than writing over it.",
            )
        )
    # Both prefixes carry a *profile-relative* path, because that is what the
    # restore rebuilds against the new profile: "secrets/AppData/Roaming/X",
    # not "secrets/X", which would land it in the profile root.
    archive = f"secrets/{relative}" if location.secret else f"data/{relative}"
    item = Item(
        id=f"appdata:{location.slot}{suffix}",
        category=Category.APP_DATA,
        kind=Kind.FILE if location.file else Kind.TREE,
        title=f"{location.title} ({label})" if label else location.title,
        source_path=str(path),
        archive_path=archive,
        sensitivity=Sensitivity.SECRET if location.secret else Sensitivity.NORMAL,
        restore=RestoreSpec(
            target=str(path),
            strategy=RestoreStrategy.MERGE,
            notes=[location.why],
        ),
        notes=notes,
        # Read by the capture: settings in the file that are not copied.
        record={"drop_keys": list(location.drop_keys)} if location.drop_keys else None,
    )
    if location.file:
        try:
            item.size_bytes = path.stat().st_size
            item.file_count = 1
        except OSError:
            pass
    if location.secret and files_only:
        from ..models import Action, SkipReason  # noqa: PLC0415

        item.action = Action.SKIP
        item.skip_reason = SkipReason.FILES_ONLY_MODE
    return item
