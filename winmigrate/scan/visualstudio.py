"""Which parts of Visual Studio are installed.

winget reinstalls Visual Studio bare: an editor with no compiler, no .NET and
no C++, because everything else is a choice made in its installer. The choice is
what this reads, so the restore can hand it to Visual Studio's own setup as a
``.vsconfig`` file.

It asks ``vswhere``, the small program Microsoft installs beside Visual Studio
for exactly this question. Visual Studio's own "export configuration" gives the
same list, but it starts the installer, which may first update itself or ask
for administrator rights. vswhere only reads.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import PureWindowsPath
from typing import Any

from ..platform_win import Environment
from ..util import process

log = logging.getLogger(__name__)

PRODUCT_PREFIX = "Microsoft.VisualStudio.Product."
WINGET_PREFIX = "microsoft.visualstudio."
#: What a ``.vsconfig`` lists. Everything else vswhere names is a package that
#: comes along with one of these.
CHOSEN_TYPES = frozenset({"workload", "component"})


def command(env: Environment) -> list[str]:
    programs = env.env_var("ProgramFiles(x86)") or r"C:\Program Files (x86)"
    vswhere = PureWindowsPath(programs, "Microsoft Visual Studio", "Installer", "vswhere.exe")
    return [
        str(vswhere), "-all", "-prerelease", "-products", "*",
        "-include", "packages", "-format", "json", "-utf8",
    ]


def scan(
    env: Environment, winget_ids: list[str], runner=process.run
) -> tuple[list[dict[str, Any]], str | None]:
    """The installed Visual Studios, and what went wrong if they are unknown."""
    result = runner(command(env))
    if result.unavailable:
        return [], None  # no Visual Studio, which is most machines
    if not result.ok:
        return [], result.summary()
    try:
        return parse(result.stdout, winget_ids), None
    except ValueError as exc:
        return [], f"vswhere's answer could not be read: {exc}"


def parse(text: str, winget_ids: list[str]) -> list[dict[str, Any]]:
    """vswhere's JSON, down to what the restore needs."""
    if not text.strip():
        return []
    found = []
    instances = json.loads(text)
    for instance in instances if isinstance(instances, list) else []:
        if not isinstance(instance, dict):
            continue
        product = str(instance.get("productId") or "")
        packages = instance.get("packages")
        components = sorted({
            package["id"]
            for package in (packages if isinstance(packages, list) else [])
            if isinstance(package, dict)
            and isinstance(package.get("id"), str)
            and str(package.get("type") or "").lower() in CHOSEN_TYPES
        })
        if not product or not components:
            continue
        catalog = instance.get("catalog")
        year = catalog.get("productLineVersion") if isinstance(catalog, dict) else None
        found.append({
            "name": str(instance.get("displayName") or product),
            "product_id": product,
            "year": str(year or ""),
            "prerelease": bool(instance.get("isPrerelease")),
            "winget_id": winget_id(
                product, str(year or ""), bool(instance.get("isPrerelease")), winget_ids
            ),
            "components": components,
        })
    return found


def winget_id(product: str, year: str, prerelease: bool, winget_ids: list[str]) -> str | None:
    """Which of the packages winget will reinstall is this Visual Studio.

    Only an id winget itself reported, and only when a single one fits: the
    parts of one edition given to another would be refused by its setup.
    """
    if not product.startswith(PRODUCT_PREFIX):
        return None
    edition = product.removeprefix(PRODUCT_PREFIX).lower()
    fits = []
    for identifier in winget_ids:
        if not identifier.lower().startswith(WINGET_PREFIX):
            continue
        parts = identifier.lower().removeprefix(WINGET_PREFIX).split(".")
        years = [part for part in parts if re.fullmatch(r"20\d\d", part)]
        if (
            edition in parts
            and ("preview" in parts or "insiders" in parts) == prerelease
            and (not years or years == [year])
        ):
            fits.append((not years, identifier))
    # An id that names the year is the better answer than one that does not.
    named = [identifier for unnamed, identifier in fits if not unnamed]
    candidates = named or [identifier for _unnamed, identifier in fits]
    return candidates[0] if len(candidates) == 1 else None
