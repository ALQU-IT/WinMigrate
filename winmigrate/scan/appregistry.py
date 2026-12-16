"""Program settings kept in the registry, one vendor key at a time.

Plenty of programs keep their preferences in ``HKCU\\Software\\<Vendor>``
rather than in a file: 7-Zip, FL Studio, PuTTY, WinSCP, IrfanView, and every
Unity game, whose options (resolution, volume, key bindings) live under
``HKCU\\Software\\<Studio>\\<Game>``. None of that is in any folder, so no file
copy brings it back.

So each vendor key under ``HKCU\\Software`` is read whole -- values with their
types -- into a small JSON file that rides in the bundle like any other file,
and is written back value by value on the new machine (see
:func:`winmigrate.apply.apply_app_registry`). It is matched to the installed
programs the same way as the AppData folders are
(:func:`winmigrate.scan.appdiscovery.match`): a key that belongs to an
installed program is taken, one that does not is offered unticked.

What does not travel:

* Windows' own keys, drivers', browsers' and Windhawk's (:data:`SKIP_VENDORS`)
  -- those are carried by their own parts of the plan, or are the machine's.
* Any value or key whose name says it is a password, a token, a licence or an
  activation (:data:`SECRET_NAME`). Licences and activations are bound to the
  old machine, and signing in stays the person's own step.
* A vendor key too large to be settings (:data:`MAX_KEYS`, :data:`MAX_BYTES`).
"""

from __future__ import annotations

import base64
import json
import logging
import re
import tempfile
from pathlib import Path
from typing import Any

from ..config import ScanConfig
from ..models import (
    Action,
    Category,
    Item,
    Kind,
    Note,
    RestoreSpec,
    RestoreStrategy,
    Severity,
    SkipReason,
)
from ..platform_win import HKCU, REGISTRY_KINDS, Environment
from .appdiscovery import Program, match

log = logging.getLogger(__name__)

FORMAT = 1
SOFTWARE = "Software"
#: Where the files ride in the bundle, and land on the new machine.
FOLDER = "WinMigrate-Reinstall/app-registry"
ARCHIVE_PREFIX = f"data/{FOLDER}"
ID_PREFIX = "appreg:"

#: Vendor keys never read. Lower case.
SKIP_VENDORS: frozenset[str] = frozenset({
    "microsoft", "classes", "policies", "wow6432node", "appdatalow", "clients",
    "registeredapplications", "windows", "microsoft corporation", "im providers",
    "intel", "nvidia corporation", "nvidia", "amd", "ati technologies", "realtek",
    "google", "mozilla", "bravesoftware", "chromium", "vivaldi", "opera software",
    "windhawk", "python", "javasoft", "oracle", "odbc", "khronos", "netscape",
    "partner", "syncengines", "1password", "bitwarden", "dashlane", "lastpass",
    "adobe", "winmigrate",
})

#: A value or subkey whose name matches is not carried.
SECRET_NAME = re.compile(
    r"password|passwd|passphrase|pwd|token|secret|credential|cookie|api_?key|"
    r"access_?key|private_?key|licen[cs]e|serial|activation|oauth|refresh|"
    r"session_?key|unlock_?code|registration|reg_?code",
    re.IGNORECASE,
)

MAX_DEPTH = 12
MAX_KEYS = 4_000
MAX_BYTES = 4 * 1024 * 1024
MAX_VALUE_BYTES = 256 * 1024


class TooLarge(Exception):
    pass


def read_vendor(env: Environment, vendor: str) -> tuple[dict[str, dict[str, list]], int]:
    """``({relative key: {name: [type, value]}}, values dropped)`` for one vendor.

    The relative key of the vendor key itself is ``""``. Binary values are
    base64; everything else is as JSON can hold it.
    """
    root = f"{SOFTWARE}\\{vendor}"
    keys: dict[str, dict[str, list]] = {}
    dropped = 0
    budget = {"keys": 0, "bytes": 0}

    def walk(relative: str, depth: int) -> None:
        nonlocal dropped
        budget["keys"] += 1
        if budget["keys"] > MAX_KEYS:
            raise TooLarge(f"more than {MAX_KEYS:,} keys")
        full = f"{root}\\{relative}" if relative else root
        values = env.read_registry_typed(HKCU, full) or {}
        kept: dict[str, list] = {}
        for name, (kind, value) in values.items():
            if name and SECRET_NAME.search(name):
                dropped += 1
                continue
            encoded = _encode(kind, value)
            if encoded is None:
                continue
            size = len(str(encoded[1]))
            if size > MAX_VALUE_BYTES:
                dropped += 1
                continue
            budget["bytes"] += size + len(name)
            if budget["bytes"] > MAX_BYTES:
                raise TooLarge(f"more than {MAX_BYTES // (1024 * 1024)} MB of values")
            kept[name] = encoded
        if kept:
            keys[relative] = kept
        if depth >= MAX_DEPTH:
            return
        for child in env.registry_subkeys(HKCU, full):
            if SECRET_NAME.search(child):
                dropped += 1
                continue
            walk(f"{relative}\\{child}" if relative else child, depth + 1)

    walk("", 0)
    return keys, dropped


def _encode(kind: str, value: Any) -> list | None:
    if kind not in REGISTRY_KINDS:
        return None
    if kind == "binary":
        if not isinstance(value, (bytes, bytearray)):
            return None
        return [kind, base64.b64encode(bytes(value)).decode("ascii")]
    if kind in ("dword", "qword"):
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        return [kind, value]
    if kind == "multi_sz":
        if not isinstance(value, list):
            return None
        return [kind, [str(entry) for entry in value]]
    if not isinstance(value, str):
        return None
    return [kind, value]


def decode(kind: str, value: Any) -> Any | None:
    """A value from the file, ready to write, or ``None`` if it is not one."""
    if kind not in REGISTRY_KINDS:
        return None
    if kind == "binary":
        if not isinstance(value, str):
            return None
        try:
            return base64.b64decode(value.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            return None
    if kind == "dword":
        ok = isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**32
        return value if ok else None
    if kind == "qword":
        ok = isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**64
        return value if ok else None
    if kind == "multi_sz":
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return None
        return value
    return value if isinstance(value, str) else None


def vendor_allowed(vendor: str) -> bool:
    """Is this a vendor key the restore may write under?"""
    return (
        bool(vendor.strip())
        and "\\" not in vendor
        and "/" not in vendor
        and vendor not in (".", "..")
        and vendor.lower() not in SKIP_VENDORS
    )


def key_allowed(relative: str) -> bool:
    if relative == "":
        return True
    parts = relative.split("\\")
    return all(part and part not in (".", "..") for part in parts) and not any(
        SECRET_NAME.search(part) for part in parts
    )


def scan_registry(
    env: Environment,
    config: ScanConfig,
    programs: list[Program],
    out_dir: Path | None = None,
) -> tuple[list[Item], list[Note]]:
    """An item per vendor key under ``HKCU\\Software`` with settings in it."""
    vendors = [
        vendor for vendor in env.registry_subkeys(HKCU, SOFTWARE) if vendor_allowed(vendor)
    ]
    if not vendors:
        return [], []
    items: list[Item] = []
    too_large: list[str] = []
    used: set[str] = set()
    for vendor in sorted(vendors, key=str.lower):
        try:
            keys, dropped = read_vendor(env, vendor)
        except TooLarge as exc:
            log.info("app registry: %s left out (%s)", vendor, exc)
            too_large.append(vendor)
            continue
        if not keys:
            continue
        slug = _slug(vendor, used)
        out_dir = out_dir or Path(tempfile.mkdtemp(prefix="winmigrate-registry-"))
        path = out_dir / f"{slug}.json"
        payload = {
            "format": FORMAT,
            "hive": HKCU,
            "vendor": vendor,
            "keys": keys,
        }
        try:
            path.write_text(json.dumps(payload, indent=1, ensure_ascii=False), encoding="utf-8")
        except OSError as exc:
            log.warning("app registry: could not stage %s: %s", vendor, exc)
            continue
        items.append(_item(vendor, slug, path, keys, dropped, programs, config))
    notes: list[Note] = []
    if too_large:
        notes.append(Note(
            Severity.INFO,
            f"{len(too_large)} registry key(s) were too large to carry as settings: "
            + ", ".join(too_large[:8]) + (" ..." if len(too_large) > 8 else ""),
        ))
    return items, notes


def _item(
    vendor: str,
    slug: str,
    path: Path,
    keys: dict[str, dict[str, list]],
    dropped: int,
    programs: list[Program],
    config: ScanConfig,
) -> Item:
    values = sum(len(entries) for entries in keys.values())
    # A Unity game's key is the studio's, with the game one level down.
    program = match(vendor, programs) or next(
        (found for sub in {key.split("\\", 1)[0] for key in keys if key}
         if (found := match(sub, programs)) is not None),
        None,
    )
    notes = [Note(
        Severity.INFO,
        f"{values} value(s) under HKCU\\Software\\{vendor}, written back on the "
        "new machine.",
    )]
    if program is not None:
        notes.append(Note(Severity.INFO, f"Belongs to {program.display}."))
    else:
        notes.append(Note(
            Severity.INFO,
            "No installed program matched this key; it may be left over from one "
            "that was removed. Offered, not ticked.",
        ))
    if dropped:
        notes.append(Note(
            Severity.INFO,
            f"{dropped} value(s) named like a password, token or licence were left out.",
        ))
    item = Item(
        id=f"{ID_PREFIX}{slug}",
        category=Category.APP_DATA,
        kind=Kind.FILE,
        title=f"{vendor} settings (registry)",
        source_path=str(path),
        archive_path=f"{ARCHIVE_PREFIX}/{slug}.json",
        size_bytes=path.stat().st_size,
        file_count=1,
        restore=RestoreSpec(
            target=f"%USERPROFILE%\\{FOLDER.replace('/', chr(92))}\\{slug}.json",
            strategy=RestoreStrategy.GUIDED,
            notes=["Written back into HKCU\\Software once the files are restored."],
        ),
        notes=notes,
        record={"vendor": vendor, "values": values},
    )
    if program is None and not config.all_app_settings:
        item.action = Action.SKIP
        item.skip_reason = SkipReason.OPTIONAL
    return item


def _slug(vendor: str, used: set[str]) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", vendor.lower()).strip("-") or "vendor"
    slug, n = base, 2
    while slug in used:
        slug, n = f"{base}-{n}", n + 1
    used.add(slug)
    return slug
