"""Passwords that sync, passwords that do not, and other languages than English."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from winmigrate import credentials, passwords
from winmigrate.platform_win import Environment
from winmigrate.scan import browsers, wifi
from winmigrate.util import staging

SIGNED_IN = {"account_info": [{"email": "a@example.com"}]}
ON = {"has_setup_completed": True}


@pytest.mark.parametrize(
    ("prefs", "synced"),
    [
        ({**SIGNED_IN, "sync": ON}, True),
        ({"sync": ON}, False),  # signed out; the flag stays behind
        ({**SIGNED_IN, "sync": {**ON, "keep_everything_synced": False}}, False),
        ({**SIGNED_IN, "sync": {**ON, "keep_everything_synced": False, "passwords": True}}, True),
        ({**SIGNED_IN, "sync": {
            **ON, "selected_types_per_account": {"x": {"sync.passwords": False}}}}, False),
    ],
)
def test_passwords_count_as_synced_only_when_they_are(prefs, synced):
    assert browsers.parse_chromium_signin(json.dumps(prefs)).passwords_synced is synced


def test_brave_syncs_without_an_account():
    prefs = json.dumps({"sync": {**ON, "passwords": True}})
    assert browsers.parse_chromium_signin(prefs, by_account=False).passwords_synced
    bookmarks_only = json.dumps({"sync": ON})
    assert not browsers.parse_chromium_signin(bookmarks_only, by_account=False).passwords_synced


def test_firefox_with_password_sync_switched_off_is_offered_for_export():
    prefs = 'user_pref("services.sync.username", "a@example.com");\n'
    assert browsers.parse_firefox_prefs(prefs).passwords_synced
    off = prefs + 'user_pref("services.sync.engine.passwords", false);\n'
    state = browsers.parse_firefox_prefs(off)
    assert state.sync_on and not state.passwords_synced


def test_opera_and_opera_gx_are_found(tmp_path: Path):
    base = tmp_path / "AppData" / "Roaming" / "Opera Software"
    for folder in ("Opera Stable/Default", "Opera GX Stable"):
        (base / folder).mkdir(parents=True)
        (base / folder / "Preferences").write_text("{}", encoding="utf-8")
    (base / "Opera GX Stable" / "Local State").write_text("{}", encoding="utf-8")
    env = Environment.fixture(tmp_path, {})
    items = {item.id: item for item in browsers.scan_browsers(env)[0]}
    gx = items["browser:opera_gx:opera-gx-stable"]
    assert gx.record["exclude"] == ["Local State"]  # it holds the key to the passwords
    assert "browser:opera:default" in items
    targets = {target.browser_key: target for target in passwords.export_targets(env)}
    assert passwords.launch_arguments(targets["opera_gx"])[0] == "opera://settings/"
    assert passwords.launch_arguments(targets["opera"])[0] == "--profile-directory=Default"


GERMAN_WIFI = """
Profile auf Schnittstelle WLAN:

Gruppenrichtlinienprofile (schreibgeschützt)
---------------------------------
    <Kein>

Benutzerprofile
---------------
    Profil für alle Benutzer : Heimnetz
    Profil für alle Benutzer : Café: Gäste
"""


def test_wifi_names_are_read_in_any_language():
    assert wifi.parse_profile_names(GERMAN_WIFI) == ["Heimnetz", "Café: Gäste"]


GERMAN_CMDKEY = """
Aktuell gespeicherte Anmeldeinformationen:

    Ziel: Domain:target=fileserver
    Typ: Domänenkennwort
    Benutzer: CONTOSO\\maria
    Persistenz des lokalen Computers

    Ziel: LegacyGeneric:target=git:https://github.com
    Typ: Generisch
"""


def test_saved_sign_ins_are_read_in_any_language():
    entries = credentials.parse_cmdkey(GERMAN_CMDKEY)
    assert [entry["target"] for entry in entries] == [
        "Domain:target=fileserver", "LegacyGeneric:target=git:https://github.com",
    ]
    assert entries[0]["user"] == "CONTOSO\\maria"
    assert entries[1]["user"] == ""


def test_staged_settings_are_deleted_when_the_program_ends():
    folder = staging.folder("winmigrate-test-")
    (folder / "x.json").write_text("{}", encoding="utf-8")
    staging.clean_up()
    assert not folder.exists()
