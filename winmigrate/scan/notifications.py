"""Notification preferences: which programs may show notifications, and how.

Windows keeps them in two places under HKCU:

* ``...\\Notifications\\Settings`` -- one subkey per app, named by its app id,
  holding the switches Settings > System > Notifications writes for it.
  ``Enabled`` = 0 is the documented "this app may not notify". Beside the
  subkeys sit the global switches, ``NOC_GLOBAL_SETTING_*``: notifications on
  the lock screen, notification sounds.
* ``...\\PushNotifications\\ToastEnabled`` -- notifications on or off at all.

Windows Backup carries these as part of "other Windows settings". They are
numbers, carried as they are and put back as they were; nothing here decides
what any of them means beyond being a number. An app id names an installed
program, so the record stays out of the plaintext listing beside the bundle,
as the software inventory does.
"""

from __future__ import annotations

import logging
from typing import Any

from ..models import Category, Item, Kind, Note, RestoreSpec, RestoreStrategy, Severity
from ..platform_win import HKCU, Environment

log = logging.getLogger(__name__)

SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings"
PUSH_KEY = r"Software\Microsoft\Windows\CurrentVersion\PushNotifications"
GLOBAL_PREFIX = "NOC_GLOBAL_SETTING_"
PUSH_VALUES = ("ToastEnabled",)

#: A registry key name is at most 255 characters; an app id longer than that,
#: or one carrying a separator, did not come from Windows.
MAX_APP_ID = 255


def is_number(value: Any) -> bool:
    """A REG_DWORD as winreg reads one: an int from 0 to 2**32 - 1."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 0xFFFFFFFF


def safe_app_id(name: Any) -> bool:
    return (
        isinstance(name, str) and 0 < len(name) <= MAX_APP_ID
        and "\\" not in name and "/" not in name and not any(ord(c) < 32 for c in name)
    )


def read(env: Environment) -> dict[str, Any]:
    """What this profile has set, as numbers. Empty when nothing was ever changed."""
    record: dict[str, Any] = {}
    top = env.read_registry_key(HKCU, SETTINGS_KEY) or {}
    globals_ = {
        name: value for name, value in sorted(top.items())
        if name.startswith(GLOBAL_PREFIX) and is_number(value)
    }
    if globals_:
        record["global"] = globals_
    apps: dict[str, dict[str, int]] = {}
    for app_id in env.registry_subkeys(HKCU, SETTINGS_KEY):
        if not safe_app_id(app_id):
            continue
        values = env.read_registry_key(HKCU, f"{SETTINGS_KEY}\\{app_id}") or {}
        numbers = {name: value for name, value in sorted(values.items())
                   if isinstance(name, str) and name and is_number(value)}
        if numbers:
            apps[app_id] = numbers
    if apps:
        record["apps"] = apps
    push = env.read_registry_key(HKCU, PUSH_KEY) or {}
    toast = {name: push[name] for name in PUSH_VALUES if is_number(push.get(name))}
    if toast:
        record["push"] = toast
    return record


def scan_notifications(env: Environment):
    """Return the notification-preferences item, or nothing if none were set."""
    record = read(env)
    if not record:
        return [], []
    apps = len(record.get("apps", {}))
    return [
        Item(
            id="settings:notifications",
            category=Category.PERSONALIZATION,
            kind=Kind.RECORD,
            title=f"Notification preferences ({apps} app(s))",
            record=record,
            restore=RestoreSpec(
                target=f"HKCU\\{SETTINGS_KEY}",
                strategy=RestoreStrategy.MERGE,
                notes=["Re-applied on the new machine; some show after signing out."],
            ),
            notes=[
                Note(
                    Severity.INFO,
                    "Which programs may show notifications, whether they make a sound, "
                    "and whether they appear on the lock screen.",
                )
            ],
        )
    ], []
