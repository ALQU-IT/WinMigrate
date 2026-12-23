"""Taking a pin out of the taskbar's list, whose format nobody wrote down."""

from __future__ import annotations

import base64
import struct
from pathlib import Path

import pytest
from test_shortcuts import NEW_BRAVE, OLD_BRAVE, Machine, lnk

from winmigrate import apply as apply_mod
from winmigrate import taskband
from winmigrate.apply import Outcome
from winmigrate.scan.shell import TASKBAND_KEY


# Brave's pin on a real taskbar, and as it was after giving it the installed
# Brave's app ID, which put its window under the pin.
REAL = bytes.fromhex(
    "3a001f80c827341f105c1042aa032ee45287d668260001002600efbe12000000dccdef299130db01b89f9152"
    "9130db016438dcdc426cdb0114005600310000000000355a68a311005461736b42617200400009000400efbe"
    "665937aa355a68a32e000000b3a801000000010000000000000000000000000000001c44b100540061007300"
    "6b0042006100720000001600a800320065090000355ab299200042726176652e6c6e6b00440009000400efbe"
    "355a69a3355a69a32e0000007bf7010000002b000000000000000000000000000000e0be2c01420072006100"
    "760065002e006c006e006b0000001800120000002b00efbef09adcdc426cdb011800180000001d00efbe0200"
    "4200720061007600650000001800220000001e00efbe02005500730065007200500069006e006e0065006400"
    "000018000000"
)
OLD_ID = "180000001d00efbe0200" + "Brave\0".encode("utf-16-le").hex() + "1800"
NEW_NAME = "Brave.CAWZDSOPS5MDLCQSH7WCGMAEHA"
NEW_ID = "4e0000001d00efbe0200" + f"{NEW_NAME}\0".encode("utf-16-le").hex() + "1800"
REAL_AFTER = bytes.fromhex(
    REAL.hex().replace("a80032006509", "de0032006509").replace(OLD_ID, NEW_ID))


def pin(name: str, app_id: str = "an.id") -> bytes:
    def block(version: int, signature: int, body: bytes) -> bytes:
        body = struct.pack("<HI", version, signature) + body + b"\x18\x00"
        return struct.pack("<H", len(body) + 2) + body

    def wide(text: str) -> bytes:
        return f"{text}\0".encode("utf-16-le")

    item = (b"2\0" + b"x" * 20
            + block(9, 0xBEEF0004, bytes(34) + b"\xe0\xbe\x2c\x01" + wide(f"{name}.lnk"))
            + block(0, 0xBEEF001D, b"\x02\0" + wide(app_id)))
    folder = b"\x06\0ab\0\0"
    return folder + struct.pack("<H", len(item) + 2) + item + b"\0\0"


def lists(*names: str) -> tuple[bytes, bytes]:
    pins = b"".join(b"\0" + struct.pack("<I", len(pin(n))) + pin(n) for n in names) + b"\xff"
    links = [b"L\0\0\0" + n.encode() for n in names]
    return pins, b"".join(struct.pack("<I", len(link)) + link for link in links)


def test_one_pin_is_taken_out_and_the_rest_keep_their_order():
    whole = lists("Explorer", "Brave", "RealVNC Viewer", "Outlook")
    assert taskband.without(*whole, ["RealVNC Viewer"]) == (
        *lists("Explorer", "Brave", "Outlook"), ["RealVNC Viewer"])
    assert taskband.without(*whole, ["Viewer", "Other"]) == (*whole, [])
    assert taskband.without(whole[0], None, ["Brave"])[0] == lists(
        "Explorer", "RealVNC Viewer", "Outlook")[0]


def test_a_real_pin_is_understood_and_changed_as_windows_accepts_it():
    whole = taskband.join([pin("Explorer"), REAL, pin("Old Brave")])
    assert taskband.with_app_ids(whole, {"Brave": NEW_NAME}) == taskband.join(
        [pin("Explorer"), REAL_AFTER, pin("Old Brave")])
    assert (len(REAL), len(REAL_AFTER)) == (314, 368)
    assert taskband.without(whole, None, ["Brave"]) == (
        taskband.join([pin("Explorer"), pin("Old Brave")]), None, ["Brave"])


@pytest.mark.parametrize("damaged", [
    REAL[:-3], REAL.replace(b"\x1d\0\xef\xbe", b"\x1d\0\xef\xbf"), b"", b"\0\0", b"\x01\0", REAL[:80],
])
def test_a_pin_of_another_shape_keeps_its_bytes(damaged):
    whole = taskband.join([damaged])
    assert taskband.with_app_ids(whole, {"Brave": NEW_NAME}) == whole
    assert taskband.without(whole, None, ["Brave"]) == (whole, None, [])


@pytest.mark.parametrize("change", [
    lambda pins, links: (pins[:-1], links),
    lambda pins, links: (pins + b"\0", links),
    lambda pins, links: (b"\0\xff\xff\xff\xff" + pins, links),
    lambda pins, links: (pins, links[:-1]),
    lambda pins, links: (pins, lists("Brave")[1]),
    lambda pins, links: (b"", links),
])
def test_a_list_of_another_shape_is_left_alone(change):
    whole = change(*lists("Explorer", "Brave"))
    assert taskband.without(*whole, ["Brave"]) == (*whole, [])


def test_after_the_install_no_pin_is_blank(tmp_path: Path):
    """Brave's pin started a program in Program Files, and Brave was in the user's
    folder; RealVNC did not install at all. Both were blank squares, and the
    taskbar was reported as set."""
    machine = Machine(tmp_path)
    lnk(machine.pins / "Brave.lnk", OLD_BRAVE, "--source-shortcut-location=taskbar")
    lnk(machine.pins / "RealVNC Viewer.lnk", r"C:\Program Files\RealVNC\VNC Viewer\vncviewer.exe")
    pins, links = lists("Brave", "RealVNC Viewer")
    record = {"values": {
        "Favorites": {"base64": base64.b64encode(pins).decode()},
        "FavoritesResolve": {"base64": base64.b64encode(links).decode()},
    }}
    stash = apply_mod.keep_taskbar_for_later(machine.env, record, tmp_path / "R")
    (machine.pins / "Brave.lnk").unlink()
    machine.install(NEW_BRAVE, "Brave", app_id="Brave.HERE")

    taskbar, left_off, _explorer = apply_mod.repin_taskbar(stash, machine.env)

    assert taskbar.outcome is Outcome.APPLIED
    assert left_off.outcome is Outcome.SKIPPED and "RealVNC Viewer" in left_off.detail
    written = machine.env.registry["HKCU\\" + TASKBAND_KEY]
    # Under the ID this Brave has, or its window gets an icon of its own.
    assert written["Favorites"] == taskband.join([pin("Brave", "Brave.HERE")])
    assert written["FavoritesResolve"] == lists("Brave")[1]
    assert [p.name for p in machine.pins.iterdir()] == ["Brave.lnk"]
    assert (machine.pins / "Brave.lnk").read_bytes() == (machine.programs / "Brave.lnk").read_bytes()

    # Installed later, and Install pressed again: the pin comes back.
    machine.install("Program Files/RealVNC/VNC Viewer/vncviewer.exe", "VNC")
    results = apply_mod.repin_taskbar(stash, machine.env)
    assert "left off the taskbar" not in [r.name for r in results]
    assert machine.env.registry["HKCU\\" + TASKBAND_KEY]["Favorites"] == taskband.join(
        [pin("Brave", "Brave.HERE"), pin("RealVNC Viewer")])
