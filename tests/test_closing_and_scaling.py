"""Closing the window while it is busy, and drawing it on a scaled display."""

from __future__ import annotations

import sys
import threading
import time

import pytest

from winmigrate.gui import desktop, theme
from winmigrate.gui.wizard import Mode, Step

from guistub import open_window


def _answer(monkeypatch, answer=True) -> list[str]:
    asked: list[str] = []
    monkeypatch.setattr(
        sys.modules["tkinter.messagebox"], "askyesno",
        lambda title, text: asked.append(text) or answer,
    )
    return asked


def _closed(wizard) -> bool:
    return getattr(wizard.root, "destroyed", False)


def _capturing(monkeypatch, wizard, work):
    """Put the wizard on the working page with ``work`` as the backup."""
    from winmigrate.gui import app

    monkeypatch.setattr(app.capture_mod, "capture", work)
    monkeypatch.setattr(app.selection, "apply", lambda result, chosen: object())
    wizard.output_var.set("backup.dat")
    wizard._show(Step.WORKING)


def test_the_x_button_goes_through_the_same_question_as_cancel(monkeypatch):
    wizard, _ = open_window(monkeypatch)
    assert wizard.root.protocols["WM_DELETE_WINDOW"] == wizard._cancel


@pytest.mark.parametrize("step", [Step.SELECT, Step.DESTINATION, Step.CONFIRM])
def test_nothing_is_thrown_away_without_asking(monkeypatch, step):
    wizard, _ = open_window(monkeypatch)
    wizard._show(step)
    asked = _answer(monkeypatch, False)

    wizard.root.bindings["<Escape>"](None)

    assert len(asked) == 1
    assert not _closed(wizard)


def test_the_first_page_closes_without_a_question(monkeypatch):
    wizard, _ = open_window(monkeypatch)
    asked = _answer(monkeypatch)
    wizard._cancel()
    assert asked == [] and _closed(wizard)


@pytest.mark.parametrize("takes_cancel", [True, False])
def test_stopping_a_backup_waits_for_it_to_tidy_up(monkeypatch, takes_cancel):
    wizard, _ = open_window(monkeypatch)
    _answer(monkeypatch)
    started, tidied = threading.Event(), threading.Event()

    def with_cancel(plan, options, config, env, progress, cancel=None):
        started.set()
        cancel.wait(10)
        tidied.set()
        raise RuntimeError("cancelled")

    def without(plan, options, config, env, progress):
        started.set()
        try:
            while True:
                progress("a file", 1)
                time.sleep(0.01)
        finally:
            tidied.set()

    _capturing(monkeypatch, wizard, with_cancel if takes_cancel else without)
    assert started.wait(10)
    wizard._cancel()
    assert not _closed(wizard), "the window went before the worker had finished"

    while not _closed(wizard):
        wizard._handle(*wizard.events.get(timeout=10))
    assert tidied.is_set()


def test_a_backup_that_finishes_first_is_shown_not_discarded(monkeypatch):
    wizard, _ = open_window(monkeypatch)
    _answer(monkeypatch)
    monkeypatch.setattr(wizard, "_start_capture", lambda: None)
    wizard._show(Step.WORKING)
    wizard._cancel()

    from winmigrate.capture import CaptureReport

    monkeypatch.setattr(wizard, "_done_summary", lambda: "")
    report = CaptureReport.__new__(CaptureReport)
    for name, value in (("bundle_path", "b.dat"), ("bundle_bytes", 1), ("duration_seconds", 1)):
        setattr(report, name, value)
    wizard._handle("captured", report)

    assert not _closed(wizard)
    assert wizard.step is Step.DONE


def test_an_answer_that_came_too_late_does_not_close_the_result(monkeypatch):
    wizard, _ = open_window(monkeypatch)
    monkeypatch.setattr(wizard, "_start_restore", lambda: None)
    wizard.mode_var.set(Mode.RESTORE.value)
    wizard._show(Step.RESTORING)

    def answer(title, text):
        wizard.step = Step.RESTORE_DONE  # finished while the question was up
        return True

    monkeypatch.setattr(sys.modules["tkinter.messagebox"], "askyesno", answer)
    wizard._cancel()
    assert not _closed(wizard)


def test_a_second_press_can_leave_at_once(monkeypatch):
    wizard, _ = open_window(monkeypatch)
    _answer(monkeypatch)
    monkeypatch.setattr(wizard, "_start_capture", lambda: None)
    wizard._show(Step.WORKING)
    wizard._cancel()
    assert not _closed(wizard)
    wizard._cancel()
    assert _closed(wizard)


# --- keyboard ---------------------------------------------------------------
def test_the_lists_can_be_ticked_from_the_keyboard(monkeypatch):
    wizard, _ = open_window(monkeypatch)
    wizard._software_packages = [("A.A", "A"), ("B.B", "B")]
    wizard._render_software_rows()
    wizard.software_tree.focus("B.B")

    assert wizard.software_tree.bindings["<space>"](None) == "break"
    assert wizard.data.software_selected == {"B.B"}
    # The list was redrawn, and the keyboard is still where it was.
    assert wizard.software_tree.focus() == "B.B"
    for tree in (wizard.tree, wizard.restore_tree):
        assert "<space>" in tree.bindings


# --- scaling ----------------------------------------------------------------
class _Screen:
    def __init__(self, width, height):
        self.width, self.height = width, height

    def winfo_screenwidth(self):
        return self.width

    def winfo_screenheight(self):
        return self.height


def test_the_window_grows_with_the_display_but_not_past_it():
    assert desktop.fit_to_screen(_Screen(3840, 2160), 2000, 1400) == (2000, 1400)
    width, height = desktop.fit_to_screen(_Screen(1920, 1080), 2000, 1400)
    assert width < 1920 and height < 1080


def test_pixel_measurements_follow_the_scaling(monkeypatch):
    monkeypatch.setattr(desktop, "apply_scaling", lambda root: 2 * 96 / 72)
    wizard, _ = open_window(monkeypatch)
    assert wizard._px(10) == 20
    assert wizard._px((8, 0)) == (16, 0)
    assert wizard.style.styles["Wizard.Treeview"]["rowheight"] == 60


def test_the_styles_are_unchanged_at_a_hundred_percent():
    from guistub import Style

    style = Style()
    theme.apply(style, "Segoe UI")
    assert style.styles["Wizard.Treeview"]["rowheight"] == 30
    assert style.styles["Accent.TButton"]["padding"] == (22, 9)
