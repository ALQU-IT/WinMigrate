"""The window: a setup wizard over the same pipeline the command line drives.

One page at a time, in the order every Windows installer has trained people to
expect. The rules about which page follows which, and when the forward button
works, live in :mod:`winmigrate.gui.wizard`; the palette lives in
:mod:`winmigrate.gui.theme`; what a bundle contains lives in the scan and
capture modules. What is left here is widgets and wiring, which is the only part
that genuinely needs a display.

Three things this window does that a console does not have to think about:

* **The scan starts by itself.** Someone who opened a backup tool wants to know
  what is on the machine, and making them press a button to find out is a step
  that exists only because it was easy to write.
* **Elevation is asked for once, at the start.** A shadow copy needs
  administrator rights, and elevation restarts the process -- so the prompt has
  to come before the scan, not after, or minutes of work are thrown away.
* **Slow work runs off the UI thread.** A scan takes minutes and a capture an
  hour. On the main thread Windows paints a frozen "not responding" window over
  a tool whose entire premise is showing what it is doing.
"""

from __future__ import annotations

import dataclasses
import inspect
import logging
import os
import queue
import sys
import threading
import traceback
from pathlib import Path
from typing import Any

from .. import capture as capture_mod, keepawake, logging_setup, unpacked
from ..capture import CaptureOptions
from ..config import ScanConfig
from ..manifest import detect_source_machine
from ..models import ScanResult, Severity
from ..platform_win import Environment
from ..scan import run_scan
from ..util import humanize, paths as pathutil
from . import defaults, desktop, elevate, glass, runlog, selection, theme
from .wizard import Mode, PasswordExport, Step, WizardData


def _credential_label(entry: dict) -> str:
    """A saved sign-in, named the way a person would recognise it.

    Windows stores these as "Domain:target=fileserver" and
    "LegacyGeneric:target=git:https://github.com". The half after the equals
    sign is the part somebody recognises; the prefix is bookkeeping.
    """
    target = str(entry.get("target") or "")
    _, _, tail = target.partition("target=")
    return (tail or target).strip() or "an unnamed sign-in"

log = logging.getLogger(__name__)

TICKED = "☑"
UNTICKED = "☐"
BLOCKED = "–"


def fatal(message: str) -> None:
    """Say something the user will actually see.

    A ``--windowed`` build has no console, so ``print`` goes nowhere and a
    traceback disappears entirely. MessageBoxW is Win32, needs no Tcl, and
    therefore still works when the reason for the message is that Tcl does not.
    """
    log.error("%s", message)
    if sys.platform == "win32":
        try:
            import ctypes  # noqa: PLC0415

            # MB_ICONERROR | MB_OK
            ctypes.windll.user32.MessageBoxW(None, message, "WinMigrate", 0x10)
            return
        except Exception:  # noqa: BLE001 -- fall through to stdout
            pass
    print(message)


def scrub_tcl_environment() -> None:
    """Drop TCL_LIBRARY and TK_LIBRARY when they point outside this program.

    Another Python on the machine can leave these set system-wide, and Tcl
    believes them over anything the frozen build says -- so a perfectly good
    build looks for init.tcl in some other installation's folder and reports
    that "Tcl wasn't installed properly". Only inherited values are removed;
    the ones PyInstaller sets point inside the application and are what makes
    it work.
    """
    if not getattr(sys, "frozen", False):
        return
    here = Path(sys.executable).resolve().parent
    bundled = Path(getattr(sys, "_MEIPASS", here)).resolve()
    for name in ("TCL_LIBRARY", "TK_LIBRARY", "TCLLIBPATH"):
        value = os.environ.get(name)
        if not value:
            continue
        try:
            resolved = Path(value).resolve()
        except (OSError, ValueError):
            os.environ.pop(name, None)
            continue
        if not (resolved.is_relative_to(bundled) or resolved.is_relative_to(here)):
            log.info("ignoring inherited %s=%s", name, value)
            os.environ.pop(name, None)


TCL_ADVICE = (
    "WinMigrate could not start its window because Tcl/Tk, the toolkit it draws "
    "with, could not be loaded.\n\n"
    "WinMigrate unpacks itself into your local application data folder when it "
    "starts. A full disk, or security software that removed part of it, causes "
    "this. Free some space or allow WinMigrate, then start it again.\n\n"
    "The command-line version does not use Tcl/Tk:\n"
    "    winmigrate-cli.exe scan\n\n"
    "Details: {error}"
)


def run(options: dict | None = None) -> int:
    """Open the window. ``options`` carries the first page's choices across an
    elevation restart. Returns a process exit code."""
    options = dict(options or {})
    scrub_tcl_environment()
    # Administrator rights are asked for here, before anything is shown, so
    # the window opens already elevated instead of closing and reopening
    # halfway through the first page. Before the log too: the copy that hands
    # over to the elevated one should not leave a log of its own behind.
    elevation = ""
    if elevate.should_elevate_at_start(options):
        if elevate.relaunch_as_admin(elevate.arguments_for(options)):
            return 0
        options["elevation_attempted"] = True
        elevation = elevate.last_problem or "administrator mode was not started"
    # Before the window, before tkinter: the failures worth having a log for
    # include the one where no window appears at all.
    if options.get("log_file"):
        # winmigrate gui --log-file. The command line has opened it already;
        # WinMigrate.exe has not, and used to leave no log at all.
        log_path = Path(options["log_file"])
        if not logging_setup.is_logging_to(log_path):
            try:
                logging_setup.configure(log_path)
                logging_setup.log_start_banner("window")
            except OSError as exc:
                log_path = runlog.begin("window", {"log asked for": f"{log_path}: {exc}"})
    else:
        log_path = runlog.begin(
            "window",
            {"elevation attempted": "yes" if options.get("elevation_attempted") else "no"},
        )
    if log_path is not None:
        options["log_path"] = str(log_path)
    if elevation:
        log.info("asked for administrator rights at start; continuing without "
                 "them: %s", elevation)
    try:
        import tkinter as tk  # noqa: PLC0415
    except ImportError as exc:
        fatal(
            "The graphical interface needs tkinter, which is missing from this "
            "Python installation. Use the command line instead: winmigrate --help"
            f"\n\nDetails: {exc}"
        )
        return 2
    # Both of these have to happen before the first window exists: Windows
    # decides how to treat a process when it first shows one, and will not be
    # told afterwards.
    desktop.make_dpi_aware()
    desktop.set_taskbar_identity()
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        # The failure this build is shaped to avoid, reported in words rather
        # than as a PyInstaller crash dialog quoting search paths.
        fatal(TCL_ADVICE.format(error=exc))
        return 2
    threading.Thread(target=unpacked.look_after, daemon=True).start()
    WinMigrateWizard(root, options)
    root.mainloop()
    return 0


def home_profile() -> Path:
    """The profile of the person at the screen, which is the one to offer.

    ``Path.home()`` is the home of the account this runs as. Those differ when
    somebody without administrator rights starts WinMigrate "as
    administrator": it then runs as the administrator whose password was
    typed, and offering *their* folder -- to back up, or to restore into --
    means working on the wrong person's profile while looking like the right
    one.
    """
    from .. import accounts  # noqa: PLC0415
    from ..platform_win import Environment  # noqa: PLC0415

    try:
        other = accounts.desktop_profile(Environment.live())
    except Exception:  # noqa: BLE001 -- not knowing leaves it as it was
        log.debug("could not tell who is signed in here", exc_info=True)
        other = None
    if other is not None and other.is_dir():
        log.info("running as %s; offering the profile of the person signed in "
                 "here instead: %s", Path.home(), other)
        return other
    return Path.home()


def _file_key(path: Path) -> tuple | None:
    """Which file this is, for remembering what was found out about it.

    The path with its size and time of last change, so that a file replaced
    under the same name -- a fresh copy over a damaged one -- is checked anew.
    """
    try:
        stat = path.stat()
    except OSError:
        return None
    return (str(path), stat.st_size, stat.st_mtime_ns)


def typeset(text: str) -> str:
    """Text written for a console, made fit for the window.

    Follow-ups, notes and warnings are written once and shown in two places.
    Their source uses "--" where a dash belongs, and deliberately: the console
    build prints them too, and a Windows console on an old code page cannot
    encode an em dash at all -- it raises, which is why the command line carries
    a handler for exactly that. So the source keeps the two hyphens and the
    window, which can draw anything, turns them into the dash they stand for
    here, at the one place text crosses into it.
    """
    return (
        text.replace(" -- ", " \u2014 ")
        .replace(" --\n", " \u2014\n")
        .replace("\n-- ", "\n\u2014 ")
    )


class Stopped(Exception):
    """Raised inside a worker when the user asked for it to stop."""


def stoppable(function: Any, stop: threading.Event) -> dict:
    """``cancel=stop`` for a function that takes it, and nothing for one that
    does not."""
    try:
        takes = "cancel" in inspect.signature(function).parameters
    except (TypeError, ValueError):
        takes = False
    return {"cancel": stop} if takes else {}


class WinMigrateWizard:
    """The window, its pages, and the two background workers."""

    def __init__(self, root: Any, options: dict) -> None:
        import tkinter as tk  # noqa: PLC0415
        from tkinter import ttk  # noqa: PLC0415

        self.tk = tk
        self.ttk = ttk
        self.root = root
        # Tk prints an error in a button's handler to stderr, and the windowed
        # build has none: the click did nothing, and nothing said why.
        root.report_callback_exception = lambda kind, value, trace: log.error(
            "a window action failed", exc_info=(kind, value, trace)
        )
        self.options = options

        self.data = WizardData(profile_root=options.get("profile_root") or str(home_profile()))
        self.step = Step.CHOOSE
        self.manifest: dict | None = None
        self.restore_report: Any = None
        self.install_result: Any = None
        self.credential_entries: list | None = None
        self.credential_backup: Path | None = None
        self.install_lines: list[str] = []
        #: What checking each backup file against its sidecar found, by file,
        #: and which checks are still running. See _describe_bundle.
        self._integrity: dict[tuple, tuple[bool, str | None]] = {}
        self._integrity_running: set[tuple] = set()
        #: The damaged backup somebody chose to restore what is left of.
        self._salvage_key: tuple | None = None
        #: The destination the settings box was last decided for.
        self._settings_decided_for: str | None = None
        self._settings_for_profile = True
        #: Windhawk's own import, running in the background after the install.
        self.windhawk_running = False
        #: (package id, name shown) for the software page, and the restore the
        #: ticks on it belong to.
        self._software_packages: list[tuple[str, str]] = []
        self._software_chosen_for: Any = None
        self._install_counting = False
        self._install_stop = threading.Event()
        self.scan_result: ScanResult | None = None
        self.capture_report: Any = None
        self.verify_report: Any = None
        self.verify_failure: str = ""
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.elevation_attempted = bool(options.get("elevation_attempted"))
        self.log_path = Path(options["log_path"]) if options.get("log_path") else None
        self._capture_total = 1
        self._capture_done = 0
        #: Set to ask the running backup or restore to stop. The window closes
        #: when the worker says it has, not before: it is still tidying up.
        self._stop = threading.Event()
        self._closing = False
        self._verifying = False

        root.title("WinMigrate")
        # Scaling first: it decides how large the window's own points are, so
        # a size chosen before it would be a size in the wrong units.
        self.scaling = desktop.apply_scaling(root)
        # Fonts are measured in points and grow with the display by themselves.
        # Everything else in the window is measured in pixels and does not, so
        # at 200% twice the text was being fitted into the same thousand
        # pixels. This is what one of the design's pixels is worth here.
        self.ui_scale = max(
            1.0, self.scaling / (desktop.BASE_DPI / desktop.POINTS_PER_INCH)
        )
        width, height = desktop.fit_to_screen(
            root, self._px(theme.WINDOW_WIDTH), self._px(theme.WINDOW_HEIGHT)
        )
        desktop.centre(root, width, height)
        root.minsize(min(width, self._px(820)), min(height, self._px(560)))
        desktop.set_icon(root)

        self.family = theme.font_family()
        # Windows keeps the light/dark choice in the registry; matching it is
        # the difference between a tool that belongs on the desktop and one that
        # flashes white at someone working in the dark.
        self.dark = theme.detect_dark_mode()
        self.palette = theme.palette_for(self.dark)
        self.style = ttk.Style(root)
        theme.apply(self.style, self.family, self.palette, self.ui_scale)
        # After apply(), which sets the colours these are drawn from, and needs
        # the tkinter module because the artwork is a photo image.
        theme.round_buttons(self.style, tk, self.palette, self.ui_scale)
        # Scaling was set before any of this; the tick box is drawn at the size
        # it will be shown, because unlike a button it cannot stretch.
        theme.tick_boxes(self.style, tk, self.palette, self.ui_scale)
        root.configure(background=self.palette.wash_top)
        log.info("theme: %s", "dark" if self.dark else "light")

        self._build_chrome()
        # After the chrome, so the caption is painted the colour of the wash it
        # sits above rather than a colour chosen before there was one.
        desktop.apply_window_material(root, self.palette)
        self._build_pages()
        # The first page opens on whichever branch is likelier, so its options
        # have to match that branch before anybody has clicked anything.
        self._sync_mode_options()
        self._bind_keys()
        # The X in the corner, Alt+F4 and "Close window" on the taskbar. With
        # no handler Tk destroys the window on the spot, and a backup half
        # written went with it, without a question.
        root.protocol("WM_DELETE_WINDOW", self._cancel)
        self._show(Step.CHOOSE)
        self.root.after(80, self._drain_events)

    # --- the frame around every page ---------------------------------------
    def _px(self, value: Any) -> Any:
        """One of the design's pixel measurements, at this display's scaling.

        Takes a number or a pair of them, as ``padx`` and ``pady`` do.
        """
        if isinstance(value, tuple):
            return tuple(self._px(part) for part in value)
        return round(value * self.ui_scale)

    def _build_chrome(self) -> None:
        """The window's furniture: the wash, the three panels, and the rail.

        Everything sits on one canvas. The canvas paints the colour wash and
        the frosted panels; the panels' contents are ordinary ttk frames
        embedded in it, so the text stays real text that ttk styles and the
        user can select. Only the surfaces underneath are drawn.

        Packing the frames directly into the window instead would be simpler
        and would also hide the wash completely: a ttk frame paints one opaque
        colour over every pixel it covers, and frames packed edge to edge cover
        all of them. The gaps are the design.
        """
        ttk = self.ttk

        self.backdrop_canvas = self.tk.Canvas(
            self.root,
            highlightthickness=0,
            borderwidth=0,
            # Matched to the top of the wash so the split second before the
            # first paint is not a white flash on a dark theme.
            background=self.palette.wash_top,
        )
        self.backdrop_canvas.pack(fill="both", expand=True)
        self.backdrop = glass.Backdrop(
            self.backdrop_canvas, self.palette, self._px(theme.CARD_RADIUS)
        )

        body = ttk.Frame(self.backdrop_canvas, style="Page.TFrame")

        self.rail = ttk.Frame(self.backdrop_canvas, style="Rail.TFrame",
                              width=self._px(theme.RAIL_WIDTH))
        ttk.Label(self.rail, text="WinMigrate", style="RailTitle.TLabel").pack(
            anchor="w", padx=self._px(18), pady=self._px((22, 2))
        )
        ttk.Label(self.rail, text="profile backup", style="RailNote.TLabel").pack(
            anchor="w", padx=self._px(18), pady=self._px((0, 18))
        )
        self.rail_labels: list[Any] = []
        from .wizard import RAIL_LABELS, progress_steps

        for entry in progress_steps():
            label = ttk.Label(
                self.rail, text=f"  {RAIL_LABELS[entry]}", style=theme.RAIL_OFF
            )
            # Filled across the rail rather than sized to its text, so the step
            # the user is on reads as a selected row instead of a stray
            # coloured word.
            label.pack(fill="x", padx=self._px(10), pady=self._px(2))
            self.rail_labels.append(label)

        # Pinned to the bottom of the rail rather than mentioned once at the
        # end: the moment someone wants the log is the moment something looks
        # wrong, which is in the middle, not after.
        # A link rather than the file's name. The name is thirty characters on
        # a rail with room for about twenty, so it broke in the middle of the
        # date and still told nobody where the file was. Clicking it opens the
        # log itself, which is what someone reaching for it wants to read.
        self.log_label = ttk.Button(
            self.rail,
            text=self._log_note(),
            style="RailLink.TButton",
            command=self._open_log,
            cursor="hand2",
        )
        if self.log_path is not None:
            self.log_label.pack(side="bottom", anchor="w", padx=self._px(12), pady=self._px((0, 14)))

        head = ttk.Frame(body, style="Page.TFrame")
        head.pack(fill="x", padx=self._px(theme.PAD), pady=self._px((22, 0)))
        self.title_label = ttk.Label(
            head, text="", style="Title.TLabel", wraplength=self._px(720), justify="left"
        )
        self.title_label.pack(anchor="w")
        self.subtitle_label = ttk.Label(
            head, text="", style="Subtitle.TLabel", wraplength=self._px(640), justify="left"
        )
        self.subtitle_label.pack(anchor="w", pady=self._px((8, 0)))
        # A one-pixel line in the rule colour, not a ttk.Separator: every theme
        # draws that as a groove -- a grey line over a white one -- whatever
        # colour it is given, which on a frosted page reads as an engraved
        # 1990s divider.
        self.tk.Frame(
            body, height=1, background=self.palette.rule,
            highlightthickness=0, borderwidth=0,
        ).pack(fill="x", padx=self._px(theme.PAD), pady=self._px(16))

        # A viewport, not a frame. A page is as tall as its content, the panel
        # is as tall as the window, and when the first exceeds the second the
        # bottom of the page is simply not drawn -- no clipping indicator, no
        # scrollbar, nothing. Three browser profiles was enough to push "delete
        # the exported files" off the end of the passwords page, where it was
        # both invisible and ticked.
        holder = ttk.Frame(body, style="Page.TFrame")
        holder.pack(fill="both", expand=True, padx=self._px(theme.PAD), pady=self._px((0, 16)))
        surfaces = theme.surfaces_for(self.palette)
        self.page_canvas = self.tk.Canvas(
            holder, highlightthickness=0, borderwidth=0, background=surfaces.page
        )
        self.page_scroll = ttk.Scrollbar(
            holder, orient="vertical", command=self.page_canvas.yview,
            style="Wizard.Vertical.TScrollbar",
        )
        self.page_canvas.configure(yscrollcommand=self._page_scrolled)
        self.page_canvas.pack(side="left", fill="both", expand=True)
        # Held as state rather than read back off the widget, and started
        # hidden: nothing is known about the page's height until Tk has laid it
        # out, and a scrollbar shown before then says "there is more below" on
        # a page that has not got any.
        self._scrollbar_shown = False
        self.page_scroll.pack_forget()

        # The pages themselves are packed into this exactly as before, so every
        # page gets the viewport without knowing it is in one.
        self.page_area = ttk.Frame(self.page_canvas, style="Page.TFrame")
        self._page_window = self.page_canvas.create_window(
            0, 0, window=self.page_area, anchor="nw"
        )
        self.page_area.bind("<Configure>", self._page_resized)
        self.page_canvas.bind("<Configure>", self._fit_page_width)
        for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.page_canvas.bind_all(sequence, self._wheel)

        inner = ttk.Frame(self.backdrop_canvas, style="Band.TFrame")
        self.hint = ttk.Label(inner, text="", style="BandHint.TLabel")
        self.hint.pack(side="left", padx=self._px(theme.PAD))
        # The one button the page is asking for is filled with the accent; the
        # other two are outlines. A row of three identical buttons makes
        # somebody read all three to find out which one means "carry on".
        self.next_button = self.ttk.Button(
            inner, text="Next", style="Accent.TButton", command=self._go_next
        )
        self.next_button.pack(side="right", padx=self._px((0, theme.PAD)))
        self.back_button = self.ttk.Button(
            inner, text="Back", style="Wizard.TButton", command=self._go_back
        )
        self.back_button.pack(side="right", padx=self._px((0, 8)))
        self.cancel_button = self.ttk.Button(
            inner, text="Cancel", style="Wizard.TButton", command=self._cancel
        )
        self.cancel_button.pack(side="right", padx=self._px((0, 8)))
        self._cancel_shown = True

        # Embedded rather than packed, so the canvas can place them over the
        # panels it paints and leave the gaps between them showing.
        canvas = self.backdrop_canvas
        self._panels = {
            "rail": canvas.create_window(0, 0, window=self.rail, anchor="nw"),
            "page": canvas.create_window(0, 0, window=body, anchor="nw"),
            "band": canvas.create_window(0, 0, window=inner, anchor="nw"),
        }
        canvas.bind("<Configure>", self._relayout)

    def _page_resized(self, _event: Any = None) -> None:
        """The page changed height, so the canvas has a new amount to scroll."""
        try:
            self.page_canvas.configure(scrollregion=self.page_canvas.bbox("all"))
        except Exception:  # noqa: BLE001 -- not laid out yet
            pass

    def _fit_page_width(self, event: Any = None) -> None:
        """Keep the page as wide as the viewport.

        A window embedded in a canvas is sized to its content, so without this
        every page would be as wide as its widest label and the rest of the
        panel would be bare.
        """
        width = int(getattr(event, "width", 0) or self.page_canvas.winfo_width())
        if width > 1:
            self.page_canvas.itemconfigure(self._page_window, width=width)
            self._fit_text(self.page_area, width)
            self._fit_text(self.title_label.master, width)

    def _fit_text(self, parent: Any, width: int) -> None:
        """Wrap text to the page when the page is narrower than it was designed.

        A label wraps at a fixed length. On a small screen at a high scaling
        the window cannot be as wide as it asks to be, and the end of every
        line ran off the page.
        """
        for child in parent.winfo_children():
            if child.winfo_class() == "TLabel":
                wanted = getattr(child, "designed_wrap", None)
                if wanted is None:
                    try:
                        wanted = int(str(child.cget("wraplength")) or 0)
                    except ValueError:
                        wanted = 0
                    child.designed_wrap = wanted
                if wanted:
                    room = width - self._px(theme.INDENT + 8)
                    child.configure(wraplength=max(self._px(120), min(wanted, room)))
            else:
                self._fit_text(child, width)

    def _page_scrolled(self, first: str, last: str) -> None:
        """Show the scrollbar only when there is something to scroll.

        A permanent scrollbar on pages that almost never need one is a strip of
        furniture that says "there is more below" on every page that has not
        got any.
        """
        self.page_scroll.set(first, last)
        try:
            needed = float(first) > 0.0 or float(last) < 1.0
        except (TypeError, ValueError):
            needed = False
        if needed and not self._scrollbar_shown:
            self.page_scroll.pack(side="right", fill="y")
            self._scrollbar_shown = True
        elif not needed and self._scrollbar_shown:
            self.page_scroll.pack_forget()
            self._scrollbar_shown = False

    #: Widgets that scroll themselves. The page's wheel binding is on "all", so
    #: it fires for every widget in the window as well as each one's own; over
    #: a list or a box of text that scrolls, both moved at once, and the line
    #: somebody was reading slid away in two directions.
    SCROLLS_ITSELF = frozenset({"Text", "Treeview", "Listbox", "Canvas"})

    def _wheel(self, event: Any) -> None:
        """Scroll the page under the wheel, when there is anywhere to scroll."""
        if not self._scrollbar_shown:
            return
        widget = getattr(event, "widget", None)
        try:
            owner = widget.winfo_class() if widget is not None else ""
        except Exception:  # noqa: BLE001 -- a widget destroyed mid-event
            owner = ""
        # The page canvas is itself a Canvas, and is the one widget of that
        # class this should still scroll.
        if owner in self.SCROLLS_ITSELF and widget is not self.page_canvas:
            return
        delta = getattr(event, "delta", 0)
        number = getattr(event, "num", 0)
        if number == 4:
            step = -1
        elif number == 5:
            step = 1
        elif delta:
            # Windows reports multiples of 120; X11 reports the button instead.
            step = -1 if delta > 0 else 1
        else:
            return
        self.page_canvas.yview_scroll(step * 3, "units")

    #: How tall the button band is. Fixed rather than measured: measuring means
    #: laying out the buttons, reading their height, then laying everything out
    #: again around it, and the window visibly settles while it happens.
    FOOTER_HEIGHT = 62

    def _relayout(self, event: Any = None) -> None:
        """Repaint the wash and put the three panels back where they belong.

        Runs on every resize, so it repaints rather than animating: a canvas
        with a few hundred rectangles on it is cheap to throw away and redraw,
        and cheaper than working out which of them moved.
        """
        canvas = self.backdrop_canvas
        width = int(getattr(event, "width", 0) or canvas.winfo_width())
        height = int(getattr(event, "height", 0) or canvas.winfo_height())
        if width <= 1 or height <= 1:  # not laid out yet
            return

        gap = self._px(theme.CARD_GAP)
        surfaces = theme.surfaces_for(self.palette)
        rail_right = gap + self._px(theme.RAIL_WIDTH)
        band_top = height - gap - self._px(self.FOOTER_HEIGHT)
        body_bottom = band_top - gap
        page_left = rail_right + gap
        page_right = width - gap

        self.backdrop.clear()
        self.backdrop.paint_wash(width, height, theme.BLOOMS)
        self.backdrop.paint_panel(gap, gap, rail_right, body_bottom, surfaces.rail)
        self.backdrop.paint_panel(page_left, gap, page_right, body_bottom, surfaces.page)
        self.backdrop.paint_panel(gap, band_top, width - gap, height - gap, surfaces.band)

        # Inset by the corner radius so a panel's rounded corner is not clipped
        # off by the square frame sitting inside it.
        inset = self._px(theme.CARD_RADIUS) // 2
        for name, (x0, y0, x1, y1) in (
            ("rail", (gap, gap, rail_right, body_bottom)),
            ("page", (page_left, gap, page_right, body_bottom)),
            ("band", (gap, band_top, width - gap, height - gap)),
        ):
            canvas.coords(self._panels[name], x0 + inset, y0 + inset)
            canvas.itemconfigure(
                self._panels[name],
                width=max(1, x1 - x0 - inset * 2),
                height=max(1, y1 - y0 - inset * 2),
            )

    def _bind_keys(self) -> None:
        """Enter goes on, Escape backs out.

        Somebody who fills a field and presses Enter expects to move on; a
        window where that does nothing feels broken before anything has gone
        wrong. Enter is deliberately inert when the button is disabled, so it
        cannot skip a page whose question has not been answered, and inert in a
        text box that wants a newline of its own.
        """
        self.root.bind("<Return>", self._on_return)
        self.root.bind("<KP_Enter>", self._on_return)
        self.root.bind("<Escape>", lambda _event: self._cancel())

    def _bind_list_keys(self, tree: Any, toggle: Any) -> None:
        """Let a list be ticked without a mouse: arrows to move, Space to tick.

        Without this somebody who works from the keyboard, or with a screen
        reader, could reach the list and change nothing in it.
        """
        def space(_event: Any) -> str:
            row = tree.focus()
            if row:
                toggle(row)
            return "break"

        def arrived(_event: Any) -> None:
            rows = tree.get_children()
            if rows and not tree.focus():
                tree.focus(rows[0])
                tree.selection_set(rows[0])

        tree.bind("<space>", space)
        tree.bind("<FocusIn>", arrived)

    @staticmethod
    def _keep_place(tree: Any, fill: Any) -> None:
        """Refill a list without losing where the user was in it.

        Every tick redraws the list, and a redrawn list starts at the top: a
        tick on row twenty threw the reader back to row one.
        """
        seen = tree.yview()
        focused = tree.focus()
        tree.delete(*tree.get_children())
        fill()
        if focused and focused in tree.get_children():
            tree.focus(focused)
            tree.selection_set(focused)
        if seen:
            tree.yview_moveto(seen[0])

    def _on_return(self, event=None) -> None:
        widget = getattr(event, "widget", None)
        if widget is not None and getattr(widget, "winfo_class", None):
            try:
                if widget.winfo_class() == "Text":
                    return
            except Exception:  # noqa: BLE001 -- a stub widget, or one going away
                pass
        if str(self.next_button.cget("state")) == "disabled":
            return
        self._go_next()

    def _log_note(self) -> str:
        """The rail's link to the log, or nothing when there is no log.

        The full path goes in the log itself and on the last page, where there
        is room for it.
        """
        if self.log_path is None:
            return ""
        return "Open the log"

    def _open_log(self) -> None:
        """Show the log in whatever opens .log files -- Notepad, by default."""
        if self.log_path is None:
            return
        try:
            if elevate.is_windows():
                os.startfile(str(self.log_path))  # noqa: S606 -- the user's own log
        except OSError as exc:
            log.warning("could not open the log %s: %s", self.log_path, exc)
            self._open_folder(self.log_path.parent)

    # --- pages -------------------------------------------------------------
    def _build_pages(self) -> None:
        self.pages: dict[Step, Any] = {}
        for step, builder in (
            (Step.CHOOSE, self._page_choose),
            (Step.SOURCE, self._page_source),
            (Step.OPENING, self._page_opening),
            (Step.RESTORE_SELECT, self._page_restore_select),
            (Step.RESTORE_CONFIRM, self._page_restore_confirm),
            (Step.RESTORING, self._page_restoring),
            (Step.SOFTWARE, self._page_software),
            (Step.INSTALLING, self._page_installing),
            (Step.RESTORE_DONE, self._page_restore_done),
            (Step.WELCOME, self._page_welcome),
            (Step.SCANNING, self._page_scanning),
            (Step.SELECT, self._page_select),
            (Step.PASSWORDS, self._page_passwords),
            (Step.CREDENTIALS, self._page_credentials),
            (Step.DESTINATION, self._page_destination),
            (Step.CONFIRM, self._page_confirm),
            (Step.WORKING, self._page_working),
            (Step.DONE, self._page_done),
        ):
            frame = self.ttk.Frame(self.page_area, style="Page.TFrame")
            builder(frame)
            self.pages[step] = frame

    def _page_choose(self, page: Any) -> None:
        tk, ttk = self.tk, self.ttk
        # A backup sitting in the same folder as the program is a strong signal
        # about why someone is here: they have carried a USB drive to the new
        # machine and plugged it in. Defaulting to backup in that situation is
        # the wrong guess, and the wrong guess is the one that writes files.
        self.found_bundles = defaults.bundles_beside_program()
        opening = Mode.RESTORE.value if self.found_bundles else Mode.BACKUP.value
        # A copy relaunched for administrator rights says which branch it was
        # on. Reopening on the other one, to somebody halfway through a
        # restore, reads as the program having forgotten -- and the only thing
        # worse than that is their agreeing to it.
        opening = str(self.options.get("mode") or opening)
        self.mode_var = tk.StringVar(value=opening)
        for value, heading, blurb in (
            (
                Mode.BACKUP.value,
                "Back up this machine",
                "Look through this profile and copy what you choose into one "
                "encrypted file. Your files and settings stay as they are.",
            ),
            (
                Mode.RESTORE.value,
                "Restore a backup onto this machine",
                "Open a backup made elsewhere and put its files here. Files "
                "already here are kept unless you say otherwise.",
            ),
        ):
            ttk.Radiobutton(
                page,
                text=heading,
                value=value,
                variable=self.mode_var,
                style="Wizard.TRadiobutton",
                command=self._mode_changed,
            ).pack(anchor="w", pady=self._px((14, 0)))
            ttk.Label(page, text="" + blurb, style="Hint.TLabel", wraplength=self._px(600),
                      justify="left").pack(anchor="w", padx=self._px((theme.INDENT, 0)))
            if value == Mode.RESTORE.value:
                # Ticked before anything has been typed, because agreeing to it
                # restarts the program: asking later would throw away the
                # backup's password along with everything else on the page.
                self.restore_as_admin = tk.BooleanVar(
                    value=bool(self.options.get("restore_as_admin"))
                )
                self.admin_check = ttk.Checkbutton(
                    page,
                    # Indented by packing, not by spaces in the text. Leading
                    # spaces sit between the box and its words, which pushes the
                    # words away from the box they belong to and leaves the box
                    # itself out at the margin.
                    text="Also install my programs (Windows will ask for permission)",
                    variable=self.restore_as_admin,
                    style="Wizard.TCheckbutton",
                )
                self.admin_hint = ttk.Label(
                    page,
                    text="Installing programs for the whole machine needs "
                    "administrator rights. Without them the files, settings and "
                    "taskbar still come back \u2014 the programs are listed for you "
                    "to install yourself.",
                    style="Hint.TLabel",
                    wraplength=self._px(600),
                    justify="left",
                )
                self.admin_check.pack(anchor="w", pady=self._px((6, 0)), padx=self._px((26, 0)))
                self.admin_hint.pack(anchor="w", padx=self._px((26 + theme.INDENT, 0)))
            if value == Mode.RESTORE.value and self.found_bundles:
                found = defaults.describe_bundle_file(self.found_bundles[0])
                extra = (
                    f" (and {len(self.found_bundles) - 1} more)"
                    if len(self.found_bundles) > 1 else ""
                )
                ttk.Label(
                    page,
                    text=f"Found here: {found}{extra}",
                    style="Good.TLabel",
                    wraplength=self._px(600),
                    justify="left",
                ).pack(anchor="w", padx=self._px((theme.INDENT, 0)))

    def _page_source(self, page: Any) -> None:
        tk, ttk = self.tk, self.ttk
        ttk.Label(page, text="Backup file", style="Body.TLabel").pack(anchor="w")
        row = ttk.Frame(page, style="Page.TFrame")
        row.pack(fill="x", pady=self._px((4, 2)))
        self.bundle_var = tk.StringVar(value="")
        ttk.Entry(row, textvariable=self.bundle_var).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse…", command=self._pick_bundle).pack(side="left", padx=self._px((8, 0)))
        self.bundle_summary = ttk.Label(
            page, text="", style="Hint.TLabel", wraplength=self._px(620), justify="left"
        )
        self.bundle_summary.pack(anchor="w", pady=self._px((6, 18)))

        ttk.Label(
            page, text="The backup's password", style="Body.TLabel"
        ).pack(anchor="w")
        self.bundle_passphrase = ttk.Entry(page, show="•")
        self.bundle_passphrase.pack(fill="x", pady=self._px((4, 6)))
        self.bundle_passphrase.bind("<KeyRelease>", lambda _e: self._refresh_buttons())
        self.reveal_bundle_password = self._reveal_toggle(page, self.bundle_passphrase)
        ttk.Label(
            page,
            text="Used only to open the backup and read what is in it. Nothing is "
            "written to this machine until you have chosen what to put back.",
            style="Hint.TLabel",
            wraplength=self._px(620),
            justify="left",
        ).pack(anchor="w", pady=self._px((4, 0)))

    #: The item lists' columns: name, heading, width, anchor, stretch. The widths
    #: add up to less than the narrowest page, which is the whole point of
    #: writing them down in one place. They used to add up to 826 pixels in a
    #: page 670 wide, and Tk does not complain about that -- it clips. The note
    #: column, which is where "not on this machine" and "encrypted" are written,
    #: was cut to "not on t", and the scrollbar went with it.
    ITEM_COLUMNS: tuple[tuple[str, str, int, str, bool], ...] = (
        ("pick", "", 30, "center", False),
        ("title", "Item", 200, "w", True),
        ("kind", "Kind", 110, "w", False),
        ("size", "Size", 72, "e", False),
        ("files", "Files", 52, "e", False),
        ("note", "", 150, "w", True),
    )
    #: The programs a restore can install: a tick, the name the old machine
    #: showed for it, and winget's own id for anyone who wants to look it up.
    SOFTWARE_COLUMNS: tuple[tuple[str, str, int, str, bool], ...] = (
        ("pick", "", 30, "center", False),
        ("name", "Program", 300, "w", True),
        ("package", "Package", 220, "w", True),
    )
    #: Rows shown before the list scrolls. Enough for a typical profile's
    #: folders and browsers, and few enough that the buttons under the list stay
    #: on screen at the window's smallest size.
    ITEM_ROWS = 11

    def _text_box(
        self, page: Any, *, height: int, wrap: str, monospace: bool = False,
        pady: tuple[int, int] = (0, 0),
    ) -> tuple[Any, Any]:
        """A scrolling box of text on the page. Returns ``(text, holder)``.

        One builder for the three there were, which had each been written out
        in full and had each come out the same wrong way:

        * No font, so Tk used its fixed-width terminal font, and the list of
          things still to do after a restore -- the page this whole tool ends
          on -- read like a log file.
        * The flat page colour as background, not the frosted panel's, so on
          the dark theme each box was a visibly different slab on its card.
        * The scrollbar packed after the text, so a narrow page squeezed it out
          of existence, as it did the item lists.
        """
        surfaces = theme.surfaces_for(self.palette)
        field = glass.blend(surfaces.page, self.palette.ink, 0.035)
        holder = self.ttk.Frame(page, style="Page.TFrame")
        holder.pack(fill="both", expand=True, pady=pady)
        text = self.tk.Text(
            holder, height=height, wrap=wrap, relief="flat",
            background=field, foreground=self.palette.ink,
            insertbackground=self.palette.ink,
            selectbackground=self.palette.accent,
            selectforeground=self.palette.accent_ink,
            borderwidth=0, highlightthickness=1,
            highlightbackground=self.palette.rule, highlightcolor=self.palette.accent,
            padx=self._px(10), pady=self._px(8),
            # "TkFixedFont" is a named font and must be passed as a name: in a
            # tuple it is read as a family of that name, which does not exist.
            font="TkFixedFont" if monospace else (self.family, theme.BODY_SIZE),
        )
        bar = self.ttk.Scrollbar(
            holder, orient="vertical", command=text.yview,
            style="Wizard.Vertical.TScrollbar",
        )
        text.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        text.pack(side="left", fill="both", expand=True)
        return text, holder

    def _item_list(self, page: Any, columns: Any = None, rows: int | None = None) -> Any:
        """A list of things to tick, with a scrollbar that stays visible.

        One builder for both lists, because there were two copies and both were
        wrong the same way. The scrollbar is packed *before* the list. Pack hands
        out space in the order widgets are packed, so a list packed first takes
        everything it asks for and the scrollbar after it gets whatever is left
        -- which, with a list asking for more than the page has, was nothing.
        The rows past the eleventh were then unreachable, with no sign there was
        anything below. On the backup page that was where the browser profiles
        were.
        """
        ttk = self.ttk
        holder = ttk.Frame(page, style="Page.TFrame")
        holder.pack(fill="both", expand=True)
        columns = columns or self.ITEM_COLUMNS
        tree = ttk.Treeview(
            holder, columns=[c[0] for c in columns], show="headings",
            selectmode="browse", style="Wizard.Treeview", height=rows or self.ITEM_ROWS,
        )
        for name, heading, width, anchor, stretch in columns:
            tree.heading(name, text=heading)
            tree.column(name, width=self._px(width), minwidth=self._px(24),
                        anchor=anchor, stretch=stretch)
        bar = ttk.Scrollbar(
            holder, orient="vertical", command=tree.yview,
            style="Wizard.Vertical.TScrollbar",
        )
        tree.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        return tree

    #: What a password field shows in place of each character.
    MASK = "•"

    def _reveal_toggle(self, page: Any, *entries: Any) -> Any:
        """A tick box that shows what was typed in these password fields.

        This password cannot be recovered by anyone, so a mistake in it is
        permanent -- and typing it twice does not catch the one mistake most
        likely to happen, which is making the same one twice: Caps Lock on, a
        keyboard set to another layout, a neighbouring key under a thumb.
        Looking at it does. Windows puts the same control on its own password
        fields.

        Off by default, and switched off again whenever the page is left, so a
        password shown once is not still on screen the next time the window is
        looked at over a shoulder.
        """
        tk, ttk = self.tk, self.ttk
        shown = tk.BooleanVar(value=False)

        def apply() -> None:
            for entry in entries:
                entry.configure(show="" if shown.get() else self.MASK)

        ttk.Checkbutton(
            page, text="Show what I typed", variable=shown, command=apply,
            style="Wizard.TCheckbutton",
        ).pack(anchor="w", pady=self._px((0, 4)))
        shown.apply = apply  # type: ignore[attr-defined] -- for _hide_passwords
        self._reveal_toggles = [*getattr(self, "_reveal_toggles", []), shown]
        return shown

    def _hide_passwords(self) -> None:
        """Put every password field back behind its mask."""
        for shown in getattr(self, "_reveal_toggles", []):
            if shown.get():
                shown.set(False)
                shown.apply()

    def _mode_changed(self) -> None:
        """Backup or restore was chosen: show only the options that apply to it."""
        self._sync_mode_options()
        self._refresh_buttons()

    def _sync_mode_options(self) -> None:
        """Grey out "Also install my programs" unless a restore is chosen.

        It only means anything on a restore, but it sat live on the page while
        "Back up this machine" was selected -- so somebody backing up would read
        it as a question about the backup, tick it, and wonder what installing
        programs had to do with copying them.

        Greyed rather than hidden: the choice between the two branches is made
        on this page, and a checkbox that appears and disappears under the
        pointer as they read makes the page jump.
        """
        check = getattr(self, "admin_check", None)
        if check is None:
            return
        restoring = self.mode_var.get() == Mode.RESTORE.value
        check.configure(state="normal" if restoring else "disabled")

    def _page_opening(self, page: Any) -> None:
        ttk = self.ttk
        self.open_bar = ttk.Progressbar(page, mode="indeterminate")
        self.open_bar.pack(fill="x", pady=self._px((30, 14)))
        self.open_status = ttk.Label(page, text="Checking the file…", style="Body.TLabel")
        self.open_status.pack(anchor="w")

    def _page_restore_select(self, page: Any) -> None:
        ttk = self.ttk
        self.restore_tree = self._item_list(page)
        self.restore_tree.tag_configure("secret", foreground=self.palette.secret)
        self.restore_tree.bind("<Button-1>", self._on_restore_tree_click)
        self._bind_list_keys(self.restore_tree, self._toggle_restore_item)

        row = ttk.Frame(page, style="Page.TFrame")
        row.pack(fill="x", pady=self._px((10, 4)))
        ttk.Button(row, text="Select all", command=lambda: self._set_all_restore(True)).pack(
            side="left"
        )
        ttk.Button(row, text="Select none", command=lambda: self._set_all_restore(False)).pack(
            side="left", padx=self._px(8)
        )
        self.restore_total = self.ttk.Label(row, text="", style="Body.TLabel")
        self.restore_total.pack(side="right")

    SETTINGS_HINT = (
        "Wi-Fi networks, printers, mapped drives, environment variables, login "
        "programs, the taskbar, desktop background, notifications, Windows "
        "preferences and program settings. Nothing that needs a password or a "
        "licence: those stay on the list at the end for you to do."
    )
    SETTINGS_ELSEWHERE_HINT = (
        "Switched off because that folder is not your profile: the settings would "
        "change your own account, not the folder. Tick it if you want them anyway."
    )

    def _page_restore_confirm(self, page: Any) -> None:
        tk, ttk = self.tk, self.ttk
        ttk.Label(page, text="Put the files into", style="Body.TLabel").pack(anchor="w")
        row = ttk.Frame(page, style="Page.TFrame")
        row.pack(fill="x", pady=self._px((4, 2)))
        self.destination_var = tk.StringVar(value="")
        destination_entry = ttk.Entry(row, textvariable=self.destination_var)
        destination_entry.pack(side="left", fill="x", expand=True)
        # A path typed rather than picked has to update the page as well: the
        # "Into:" line and the warnings under it are all about this folder, and
        # only "Change…" was refreshing them.
        destination_entry.bind("<FocusOut>", lambda _e: self._refresh_restore_summary())
        destination_entry.bind("<Return>", self._destination_entered)
        ttk.Button(row, text="Change…", command=self._pick_destination).pack(
            side="left", padx=self._px((8, 0))
        )
        ttk.Label(
            page,
            text="Defaults to this machine's own profile, which is where a migration "
            "goes. Point it somewhere else to unpack a backup without touching your "
            "own files.",
            style="Hint.TLabel",
            wraplength=self._px(620),
            justify="left",
        ).pack(anchor="w", pady=self._px((0, 16)))

        self.dry_run_var = tk.BooleanVar(value=False)
        self.overwrite_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            page, text="Practice run — report what would happen, write nothing",
            variable=self.dry_run_var, style="Wizard.TCheckbutton",
            command=self._refresh_restore_summary,
        ).pack(anchor="w")
        ttk.Checkbutton(
            page, text="Replace files that are already here and differ",
            variable=self.overwrite_var, style="Wizard.TCheckbutton",
            command=self._refresh_restore_summary,
        ).pack(anchor="w", pady=self._px((6, 0)))
        ttk.Label(
            page,
            text="Off, your own version of a file is kept and the backup's copy "
            "is left out. On, your version is moved to a WinMigrate-Replaced "
            "folder first. Identical files are skipped either way.",
            style="Hint.TLabel",
            wraplength=self._px(620),
            justify="left",
        ).pack(anchor="w", padx=self._px((theme.INDENT, 0)))
        # A restore changes more than files, and the window was not saying so.
        # The command line has always had --no-apply-settings; this is the same
        # choice, made where the person can see what it covers.
        self.apply_settings_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            page,
            text="Also put back settings that need no sign-in",
            variable=self.apply_settings_var, style="Wizard.TCheckbutton",
            command=self._refresh_restore_summary,
        ).pack(anchor="w", pady=self._px((6, 0)))
        self.apply_settings_hint = ttk.Label(
            page,
            text=self.SETTINGS_HINT,
            style="Hint.TLabel",
            wraplength=self._px(620),
            justify="left",
        )
        self.apply_settings_hint.pack(anchor="w", padx=self._px((theme.INDENT, 0)))

        self.restore_summary = ttk.Label(
            page, text="", style="Body.TLabel", justify="left", wraplength=self._px(640)
        )
        self.restore_summary.pack(anchor="w", pady=self._px((18, 0)))

    def _page_restoring(self, page: Any) -> None:
        ttk = self.ttk
        self.restore_bar = ttk.Progressbar(page, mode="determinate", maximum=1000)
        self.restore_bar.pack(fill="x", pady=self._px((30, 14)))
        self.restore_status = ttk.Label(page, text="Starting…", style="Body.TLabel")
        self.restore_status.pack(anchor="w")
        self.restore_detail = ttk.Label(page, text="", style="Hint.TLabel", wraplength=self._px(640))
        self.restore_detail.pack(anchor="w", pady=self._px((6, 0)))

    def _page_software(self, page: Any) -> None:
        """What is about to be installed, and the way past it.

        The list is shown before anything runs because this is the one step
        that reaches outside the backup: the packages come from the internet,
        at today's versions, and installing ninety-seven of them is not
        something to start by accident.
        """
        ttk = self.ttk
        self.software_text = ttk.Label(
            page, text="", style="Body.TLabel", justify="left", wraplength=self._px(640)
        )
        self.software_text.pack(anchor="w", pady=self._px((6, 8)))
        # One box for the usual answer -- everything -- above a list for the
        # other one. Somebody moving house wants all of it back; somebody
        # taking the chance to leave half of it behind can untick what they
        # no longer use, and until now could only take all or nothing.
        row = ttk.Frame(page, style="Page.TFrame")
        row.pack(fill="x", pady=self._px((0, 4)))
        self.software_all = self.tk.BooleanVar(value=True)
        ttk.Checkbutton(
            row, text="All programs", variable=self.software_all,
            style="Wizard.TCheckbutton",
            command=lambda: self._set_all_software(bool(self.software_all.get())),
        ).pack(side="left")
        self.software_count = ttk.Label(row, text="", style="Body.TLabel")
        self.software_count.pack(side="right")
        self.software_tree = self._item_list(page, self.SOFTWARE_COLUMNS, rows=8)
        self.software_tree.bind("<Button-1>", self._on_software_click)
        self._bind_list_keys(self.software_tree, self._toggle_software)
        self.software_note = ttk.Label(
            page, text="", style="Hint.TLabel", justify="left", wraplength=self._px(640)
        )
        self.software_note.pack(anchor="w", pady=self._px((8, 0)))
        ttk.Button(
            page, text="Skip this \u2014 I will install them myself",
            command=lambda: self._show(Step.RESTORE_DONE),
        ).pack(anchor="w", pady=self._px((8, 0)))

    def _page_installing(self, page: Any) -> None:
        ttk = self.ttk
        self.install_bar = ttk.Progressbar(page, mode="indeterminate")
        self.install_bar.pack(fill="x", pady=self._px((24, 12)))
        self.install_status = ttk.Label(page, text="Starting\u2026", style="Body.TLabel",
                                        wraplength=self._px(640), justify="left")
        self.install_status.pack(anchor="w")
        # winget's own output, which lines things up in columns and draws its
        # progress bars out of characters: the one place a fixed-width font is
        # the right one.
        self.install_output, _holder = self._text_box(
            page, height=9, wrap="word", monospace=True, pady=self._px((10, 0))
        )
        self.install_stop_button = ttk.Button(
            page, text="Stop installing", command=self._stop_install
        )
        self.install_stop_button.pack(anchor="w", pady=self._px((10, 0)))

    def _page_restore_done(self, page: Any) -> None:
        ttk = self.ttk
        self.restore_done_text = ttk.Label(
            page, text="", style="Body.TLabel", justify="left", wraplength=self._px(640)
        )
        self.restore_done_text.pack(anchor="w", pady=self._px((6, 8)))
        self.reinstall_button = ttk.Button(
            page, text="Open the reinstall folder…", command=self._open_reinstall_folder
        )
        self.company_apps_button = ttk.Button(
            page, text="Show my organisation's programs…", command=self._open_company_apps
        )
        # The way back to the install. This page is the end of the wizard and
        # Back is off -- a restore cannot be undone by a button -- so without
        # this, "press Install again" named a button nobody could reach, and a
        # mis-clicked No on the Windows prompt meant restoring all over again.
        self.install_again_button = ttk.Button(
            page, text="", command=self._install_from_last_page
        )
        # Default apps: one button per program that should be the default for
        # something and is not yet. Rebuilt on every visit, because the install
        # (and the person, in Settings) changes the answer.
        self.defaults_frame = ttk.Frame(page, style="Page.TFrame")
        self.defaults_label = ttk.Label(
            self.defaults_frame, text="", style="Body.TLabel", justify="left", wraplength=self._px(640)
        )
        self.defaults_label.pack(anchor="w", pady=self._px((0, 4)))
        self.default_app_buttons: list[Any] = []
        # Opt-in: Windows' own default-apps policy sets them all at the next
        # sign-in. Asked for by the person, never assumed.
        self.defaults_take_over_button = ttk.Button(
            self.defaults_frame, text="", command=self._take_over_defaults
        )
        self.defaults_result = ttk.Label(
            self.defaults_frame, text="", style="Hint.TLabel", justify="left", wraplength=self._px(640)
        )
        self.defaults_result.pack(anchor="w", side="bottom", pady=self._px((2, 0)))
        self.defaults_plan: Any = None
        self.followup_box, self.followup_holder = self._text_box(page, height=10, wrap="word")

    def _page_welcome(self, page: Any) -> None:
        tk, ttk = self.tk, self.ttk
        ttk.Label(page, text="Profile to back up", style="Body.TLabel").pack(anchor="w")
        row = ttk.Frame(page, style="Page.TFrame")
        row.pack(fill="x", pady=self._px((4, 2)))
        self.profile_var = tk.StringVar(value=self.data.profile_root)
        ttk.Entry(row, textvariable=self.profile_var).pack(
            side="left", fill="x", expand=True
        )
        ttk.Button(row, text="Change…", command=self._pick_profile).pack(
            side="left", padx=self._px((8, 0))
        )
        ttk.Label(
            page,
            text="Detected automatically. Change it only to back up a different account.",
            style="Hint.TLabel",
        ).pack(anchor="w", pady=self._px((0, 18)))

        ttk.Label(page, text="Options", style="Body.TLabel").pack(anchor="w")
        options = ttk.Frame(page, style="Page.TFrame")
        options.pack(fill="x", pady=self._px((6, 0)))

        self.use_vss = tk.BooleanVar(value=self.options.get("use_vss", True))
        self.files_only = tk.BooleanVar(value=self.options.get("files_only", False))
        self.include_wifi = tk.BooleanVar(value=self.options.get("include_wifi", False))
        self.include_software = tk.BooleanVar(value=self.options.get("include_software", True))
        self.include_notepad = tk.BooleanVar(value=self.options.get("include_notepad", True))

        for text, var, hint in (
            (
                "Copy files that programs are using (recommended)",
                self.use_vss,
                "Uses a shadow copy, which needs administrator rights. Windows will ask. "
                "It can cost you an old restore point.",
            ),
            (
                "Include the software list",
                self.include_software,
                "What is installed, so it can be reinstalled on the new machine.",
            ),
            (
                "Include Wi-Fi networks",
                self.include_wifi,
                "Their saved passwords travel with them, encrypted.",
            ),
            (
                "Files only — leave all credentials behind",
                self.files_only,
                "No browser profiles, no keys, no saved passwords of any kind.",
            ),
        ):
            ttk.Checkbutton(
                page, text=text, variable=var, style="Wizard.TCheckbutton",
                command=self._refresh_buttons,
            ).pack(anchor="w", pady=self._px((8, 0)))
            ttk.Label(page, text=hint, style="Hint.TLabel", wraplength=self._px(600),
                      justify="left").pack(anchor="w", padx=self._px((theme.INDENT, 0)))

        self.elevation_note = ttk.Label(page, text="", style="Warn.TLabel", wraplength=self._px(620))
        self.elevation_note.pack(anchor="w", pady=self._px((16, 0)))

    def _page_scanning(self, page: Any) -> None:
        ttk = self.ttk
        self.scan_bar = ttk.Progressbar(page, mode="indeterminate")
        self.scan_bar.pack(fill="x", pady=self._px((30, 14)))
        self.scan_status = ttk.Label(page, text="Starting…", style="Body.TLabel")
        self.scan_status.pack(anchor="w")
        ttk.Label(
            page,
            text="Large folders take a moment. Nothing is written during this step.",
            style="Hint.TLabel",
        ).pack(anchor="w", pady=self._px((6, 0)))

    def _page_select(self, page: Any) -> None:
        ttk = self.ttk
        self.tree = self._item_list(page)
        self.tree.tag_configure("secret", foreground=self.palette.secret)
        self.tree.tag_configure("blocked", foreground=self.palette.ink_faint)
        self.tree.bind("<Button-1>", self._on_tree_click)
        self._bind_list_keys(self.tree, self._toggle_item)

        row = ttk.Frame(page, style="Page.TFrame")
        row.pack(fill="x", pady=self._px((10, 4)))
        ttk.Button(row, text="Select all", command=lambda: self._set_all(True)).pack(side="left")
        ttk.Button(row, text="Select none", command=lambda: self._set_all(False)).pack(
            side="left", padx=self._px(8)
        )
        self.add_folder_button = ttk.Button(
            row, text="Add a folder\u2026", command=self._pick_extra_folder
        )
        self.add_folder_button.pack(side="left")
        self.total_label = ttk.Label(row, text="", style="Body.TLabel")
        self.total_label.pack(side="right")
        self.scan_warnings = ttk.Label(
            page, text="", style="Hint.TLabel", justify="left", wraplength=self._px(640)
        )
        self.scan_warnings.pack(anchor="w", pady=self._px((4, 0)))

    def _pick_extra_folder(self) -> None:
        """Take a folder the scan had no reason to look in, such as D:\\Photos."""
        from tkinter import filedialog  # noqa: PLC0415

        chosen = filedialog.askdirectory(title="Also back up this folder")
        if not chosen or self.scan_result is None:
            return
        self.add_folder_button.configure(state="disabled")
        self.scan_warnings.configure(text=f"Counting what is in {Path(chosen)}\u2026")
        threading.Thread(
            target=self._extra_folder_worker,
            args=(self.scan_result, Path(chosen), self._config()),
            daemon=True,
        ).start()

    def _extra_folder_worker(self, plan: Any, folder: Path, config: ScanConfig) -> None:
        # Counted against a copy: the plan belongs to the window's own thread.
        from ..scan.runner import add_extra_folder  # noqa: PLC0415

        trial = dataclasses.replace(plan, items=list(plan.items), notes=[])
        try:
            item, _long = add_extra_folder(trial, folder, config, self._environment(config))
            said = "; ".join(note.message for note in trial.notes)
        except Exception as exc:  # noqa: BLE001 -- surfaced on the page
            log.error("could not add %s", folder, exc_info=True)
            item, said = None, f"{folder} could not be added: {exc}"
        self.events.put(("folder-added", (plan, folder, item, said)))

    def _folder_added(self, plan: Any, folder: Path, item: Any, said: str) -> None:
        from ..models import Action  # noqa: PLC0415

        self.add_folder_button.configure(state="normal")
        if plan is not self.scan_result or self.step in (Step.WORKING, Step.DONE):
            return  # scanned again, or already being written, in the meantime
        if item is not None:
            if item.action is Action.CAPTURE:
                plan.items.append(item)
                self.data.rows = selection.rows_for(plan)
                self.data.selected.add(item.id)
                log.info("added a folder to the plan (%d files)", item.file_count)
            else:
                said = f"There is nothing in {folder} to back up."
        self._render_rows()
        if said:
            self.scan_warnings.configure(text=said)

    def _render_scan_warnings(self) -> None:
        """What the scan warned about, on the page where it can still be acted on."""
        found = [
            note.message for note in (self.scan_result.notes if self.scan_result else [])
            if note.severity is not Severity.INFO
        ]
        lines = [f"\u26a0 {message}" for message in found[:3]]
        if len(found) > 3:
            lines.append(f"and {len(found) - 3} more warnings")
        self.scan_warnings.configure(text=typeset("\n".join(lines)))

    def _page_credentials(self, page: Any) -> None:
        """The Credential Manager handoff, which only the command line had.

        Same rule as the page before it: WinMigrate never opens the credential
        store. Windows backs it up itself, behind a Ctrl+Alt+Del and a password
        the user chooses, and this takes the file they saved and puts it in the
        encrypted bundle. Reachable here because a command-line flag is not a
        feature for the person this tool is for.
        """
        ttk = self.ttk
        self.credentials_intro = ttk.Label(
            page, text="", style="Body.TLabel", justify="left", wraplength=self._px(640)
        )
        self.credentials_intro.pack(anchor="w", pady=self._px((0, 10)))

        self.credentials_list = ttk.Label(
            page, text="", style="Hint.TLabel", justify="left", wraplength=self._px(640)
        )
        self.credentials_list.pack(anchor="w", pady=self._px((0, 12)))

        row = ttk.Frame(page, style="Page.TFrame")
        row.pack(fill="x")
        ttk.Button(
            row, text="Open Windows' backup wizard", command=self._open_credential_manager
        ).pack(side="left")
        ttk.Button(
            row, text="Choose the file I saved\u2026", command=self._pick_credential_backup
        ).pack(side="left", padx=self._px((8, 0)))

        self.credentials_status = ttk.Label(
            page, text="", style="Hint.TLabel", justify="left", wraplength=self._px(640)
        )
        self.credentials_status.pack(anchor="w", pady=self._px((12, 0)))

    def _render_credentials(self) -> None:
        count = len(self._saved_sign_ins())
        if not count:
            self.credentials_intro.configure(
                text="Windows has no saved sign-ins on this machine, so there is "
                "nothing to carry here."
            )
            self.credentials_list.configure(text="")
            self.credentials_status.configure(text="")
            return

        self.credentials_intro.configure(
            text=f"Windows has {count} saved sign-in(s). Press the first button, "
            "choose 'Back up\u2026', and follow the prompts \u2014 then press the "
            "second button and pick the file it saved.\n\n"
            "Windows will ask for Ctrl+Alt+Del and then for a password of your "
            "choosing. Write that one down: it is separate from your backup "
            "password, and it is the only thing that opens the file.\n\n"
            "These sign-ins are locked to this computer, so no backup can simply "
            "copy them. Windows has to hand them over itself."
        )
        named = ", ".join(
            sorted({_credential_label(entry) for entry in self.credential_entries})[:6]
        )
        self.credentials_list.configure(
            text=f"They include: {named}." if named else ""
        )
        if not self.credentials_status.cget("text"):
            self.credentials_status.configure(
                text="Nothing has been exported yet. You can skip this and sign in "
                "again on the new machine instead."
            )

    def _open_credential_manager(self) -> None:
        from .. import credentials as credentials_mod  # noqa: PLC0415

        opened = credentials_mod.open_manager(self._environment(self._config()))
        log.info("credential manager: %s", "opened" if opened else "could not open")
        if opened:
            self.credentials_status.configure(
                text="Credential Manager should now be open. Choose 'Back up\u2026', "
                "then come back and press the second button."
            )
        else:
            self.credentials_status.configure(
                text="Could not open it. Press Windows+R and run:  "
                "rundll32.exe keymgr.dll,KRShowKeyMgr"
            )

    def _pick_credential_backup(self) -> None:
        from tkinter import filedialog  # noqa: PLC0415

        chosen = filedialog.askopenfilename(
            title="The file Windows saved",
            filetypes=[("Credential backup", "*.crd"), ("All files", "*.*")],
        )
        if chosen:
            self._ingest_credential_backup(Path(chosen))

    def _ingest_credential_backup(self, path: Path) -> None:
        """Stage the user's backup as encrypted-only material.

        The same :func:`winmigrate.credentials.ingest_backup` the command line
        uses, so there is one answer to what a credential backup is and where
        it lands. The path is not logged: it names a file holding every saved
        sign-in they have.
        """
        from .. import credentials as credentials_mod  # noqa: PLC0415
        from . import selection  # noqa: PLC0415

        if self.scan_result is None:
            return
        try:
            item = credentials_mod.ingest_backup(path, self.scan_result)
        except (OSError, ValueError) as exc:
            log.info("credential backup refused: %s", exc)
            self.credentials_status.configure(text=f"That file cannot be used: {exc}")
            return
        log.info("credential backup accepted (%s bytes)", item.size_bytes)
        self.credentials_status.configure(
            text=f"{path.name} will travel inside the encrypted backup. Delete it "
            "from this machine once the new one has your sign-ins back."
        )
        # The item arrived after the choosing page was built, so the rows are
        # rebuilt: otherwise it counts as deselected and is silently left out.
        self.data.rows = selection.rows_for(self.scan_result)
        self.data.selected.add(item.id)
        self.credential_backup = path

    def _page_passwords(self, page: Any) -> None:
        """The browser password handoff, which only the command line had.

        The rule this page exists to keep: WinMigrate never reads a password
        store and never touches DPAPI. The browser does its own export, behind
        its own Windows Hello prompt, and all this does is open the right page,
        take the file the user saved, and put it in the encrypted bundle. The
        tool never sees the OS credential and never decrypts anything.
        """
        tk, ttk = self.tk, self.ttk
        self.passwords_intro = ttk.Label(
            page, text="", style="Body.TLabel", justify="left", wraplength=self._px(640)
        )
        self.passwords_intro.pack(anchor="w", pady=self._px((0, 12)))

        self.passwords_area = ttk.Frame(page, style="Page.TFrame")
        self.passwords_area.pack(fill="x")

        self.passwords_cloud = ttk.Label(
            page, text="", style="Hint.TLabel", justify="left", wraplength=self._px(640)
        )
        self.passwords_cloud.pack(anchor="w", pady=self._px((12, 0)))

        self.shred_after = tk.BooleanVar(value=True)
        self.shred_check = ttk.Checkbutton(
            page,
            text="Delete the exported file(s) from this machine once the backup is written",
            variable=self.shred_after,
            style="Wizard.TCheckbutton",
        )
        self.shred_hint = ttk.Label(
            page,
            text="Recommended: what the browser wrote is plaintext. The copy "
            "inside the backup is encrypted.",
            style="Hint.TLabel",
        )
        # Both are packed only once there is a file to delete.
        self.password_rows: dict[str, Any] = {}
        self.password_status: dict[str, Any] = {}
        self.password_targets: list = []
        self.password_cloud_accounts: list = []
        self.password_targets_by_key: dict[str, Any] = {}
        #: Browser key -> when its export page was opened. While a key is here
        #: the page looks for the file the browser saves, and adds it itself.
        self.password_watch: dict[str, float] = {}
        self.password_watch_scheduled = False
        #: Looked up once. Coming back to this page must not re-read every
        #: browser's preferences, and must not lose what has already been added.
        self.password_state_known = False

    def _render_passwords(self) -> None:
        """Say something true about every browser found, not only the ones
        with work to do.

        Three states, and the page shows whichever applies: passwords saved
        locally (export them), passwords already synced (nothing to do, sign in
        on the new machine), and files-only mode (no credential material travels
        at all). A page that only ever listed the first would look broken on the
        machines where there is nothing to list.
        """
        ttk = self.ttk
        for frame in self.password_rows.values():
            frame.destroy()
        self.password_rows.clear()
        self.password_status.clear()

        if self.files_only.get():
            self.passwords_intro.configure(
                text="Files-only mode: no credential material of any kind travels in "
                "this backup, so there is nothing to export here."
            )
            self.passwords_cloud.configure(text="")
            return

        if not self.password_state_known:
            self._find_password_targets()

        cloud = self.password_cloud_accounts
        if self.password_targets:
            self.passwords_intro.configure(
                text="These browsers have passwords saved on this machine rather "
                "than in an account. Export them from the browser itself — it will "
                "ask for Windows Hello — and hand the file to WinMigrate, which "
                "encrypts it into the backup. This is optional; you can skip it."
            )
        elif cloud:
            self.passwords_intro.configure(
                text="Nothing to do here: every browser found keeps its passwords "
                "in an account, so they come back when you sign in on the new machine."
            )
        else:
            self.passwords_intro.configure(
                text="No browser with passwords saved on this machine was found, so "
                "there is nothing to export."
            )

        for target in self.password_targets:
            frame = ttk.Frame(self.passwords_area, style="Page.TFrame")
            frame.pack(fill="x", pady=self._px((0, 14)))
            ttk.Label(
                frame, text=f"{target.label} — saved on this machine", style="Body.TLabel"
            ).pack(anchor="w")
            ttk.Label(
                frame,
                text=f"Export page: {target.export_page or 'the browser password manager'}",
                style="Hint.TLabel",
            ).pack(anchor="w")
            buttons = ttk.Frame(frame, style="Page.TFrame")
            buttons.pack(anchor="w", pady=self._px((6, 0)))
            key = target.key
            ttk.Button(
                buttons,
                text=f"Open {target.label}",
                command=lambda k=key: self._open_export_page(k),
            ).pack(side="left")
            ttk.Button(
                buttons,
                text="Choose the exported file…",
                command=lambda k=key: self._pick_password_csv(k),
            ).pack(side="left", padx=self._px((8, 0)))
            status = ttk.Label(frame, text="", style="Hint.TLabel", wraplength=self._px(620))
            status.pack(anchor="w", pady=self._px((6, 0)))
            self.password_rows[key] = frame
            self.password_status[key] = status
            added = self.data.passwords_added.get(key)
            if added is not None:
                status.configure(
                    text=f"Added — {added.label} passwords travel encrypted only "
                    f"(from {added.csv_path.name})."
                )

        self.passwords_cloud.configure(
            text=(
                "Already in the cloud: "
                + "; ".join(
                    f"{account.label}"
                    + (f" (sign in as {account.account_email})" if account.account_email else "")
                    for account in cloud
                )
                + "."
                if cloud
                else ""
            )
        )
        self._refresh_shred_box()

    def _refresh_shred_box(self) -> None:
        if self.data.passwords_added:
            self.shred_check.pack(anchor="w", pady=self._px((16, 0)))
            self.shred_hint.pack(anchor="w", padx=self._px((theme.INDENT, 0)))
        else:
            self.shred_check.pack_forget()
            self.shred_hint.pack_forget()

    def _find_password_targets(self) -> None:
        """Which browsers have local passwords, and which are already synced.

        Read-only, and only configuration: the sign-in state comes out of the
        browser's own preferences files. No password store is opened.
        """
        from .. import passwords as passwords_mod  # noqa: PLC0415

        try:
            env = self._environment(self._config())
            self.password_targets = passwords_mod.export_targets(env)
            self.password_cloud_accounts = passwords_mod.synced_browsers(env)
        except Exception as exc:  # noqa: BLE001 -- a page, not the backup
            log.warning("could not work out the browser password state: %s", exc)
            self.password_targets = []
            self.password_cloud_accounts = []
        self.password_targets_by_key = {t.key: t for t in self.password_targets}
        self.password_state_known = True
        log.info(
            "browser passwords: %s local, %s already synced",
            len(self.password_targets),
            len(self.password_cloud_accounts),
        )

    def _open_export_page(self, key: str) -> None:
        """Open the browser on its own export page.

        An internal browser URL means nothing to the Windows shell, so the
        browser's own executable is launched with the address as an argument.
        When it cannot be found the address is shown instead -- a wrong dialog
        is worse than none.
        """
        from .. import passwords as passwords_mod  # noqa: PLC0415

        target = self.password_targets_by_key.get(key)
        status = self.password_status.get(key)
        if target is None or status is None:
            return
        opened = passwords_mod.open_export_page(target, self._environment(self._config()))
        direct = passwords_mod.opens_directly(target)
        copied = self._copy_address(target.export_page)
        log.info(
            "export page for %s: %s (%s)",
            key,
            "opened" if opened else "could not open",
            "on the page" if direct else f"at {passwords_mod.landing_page(target)}",
        )
        # The address goes on the clipboard in all three cases. A browser that
        # was already open can come to the front on the page it was last
        # showing, and a Chromium ignores an internal address handed to it from
        # outside — so being told to type "brave://password-manager/settings" by
        # hand is exactly the fiddling this button exists to remove.
        paste = " The address is on your clipboard." if copied else ""
        if not opened:
            where = (
                f"Could not start {target.label}. Open it yourself and go to "
                f"{target.export_page}."
            )
        elif direct:
            where = f"{target.label} should now be showing {target.export_page}."
        else:
            # Saying the browser is on a page it is not sends the user hunting
            # for a tab that was never opened. It is on its settings, because
            # that is the only one of its own pages Chromium will accept from
            # another program, and the last hop is theirs.
            where = (
                f"{target.label} is open at its settings — a browser will not let "
                f"another program open its password page. Paste {target.export_page} "
                "into the address bar, or find Passwords in settings."
            )
        if opened:
            self._watch_for_export(key)
        watching = (
            " WinMigrate picks the file up by itself as soon as it is saved."
            if key in self.password_watch else " Then choose the file you saved."
        )
        status.configure(
            text=where
            + paste
            + " Use 'Export passwords' there — it will ask for Windows Hello — "
            "and save the file." + watching
        )

    #: How often to look, and for how long after the browser was opened.
    PASSWORD_WATCH_MS = 1500
    PASSWORD_WATCH_SECONDS = 15 * 60

    def _watch_for_export(self, key: str) -> None:
        """Start looking for the export this browser is about to save.

        Only after the person pressed the button, only for files saved after
        that moment, and only ones whose header is a password export's. The
        browser does the export behind its own Windows Hello prompt; this just
        saves the trip to "Choose the exported file…".
        """
        import time  # noqa: PLC0415

        self.password_watch[key] = time.time() - 2  # a coarse file clock
        log.info("watching for the %s password export", key)
        if not self.password_watch_scheduled:
            self.password_watch_scheduled = True
            self.root.after(self.PASSWORD_WATCH_MS, self._poll_password_exports)

    def _poll_password_exports(self) -> None:
        import time  # noqa: PLC0415

        from .. import passwords as passwords_mod  # noqa: PLC0415

        self.password_watch_scheduled = False
        now = time.time()
        for key, since in list(self.password_watch.items()):
            if now - since > self.PASSWORD_WATCH_SECONDS or key not in self.password_targets_by_key:
                del self.password_watch[key]
        # Only while the page is showing: once the backup is under way, a file
        # that turns up can no longer be part of it.
        if not self.password_watch or self.scan_result is None or self.step is not Step.PASSWORDS:
            self.password_watch.clear()
            return
        try:
            folders = passwords_mod.watch_folders(self._environment(self._config()))
            taken = {export.csv_path for export in self.data.passwords_added.values()}
            found = passwords_mod.find_new_export(
                folders, min(self.password_watch.values()), ignore=taken
            )
        except Exception:  # noqa: BLE001 -- a convenience; the button still works
            log.exception("could not look for the password export")
            found = None
        if found is not None:
            labels = {key: target.title for key, target in self.password_targets_by_key.items()}
            key = passwords_mod.which_browser(found, self.password_watch, labels)
            if key is not None:
                del self.password_watch[key]
                log.info("found the %s password export", key)
                self._ingest_password_csv(key, found)
                status = self.password_status.get(key)
                if status is not None and key in self.data.passwords_added:
                    status.configure(
                        text=f"Found {found.name} in {found.parent.name} and added it "
                        "— it travels encrypted only."
                    )
        if self.password_watch:
            self.password_watch_scheduled = True
            self.root.after(self.PASSWORD_WATCH_MS, self._poll_password_exports)

    def _copy_address(self, address: str) -> bool:
        """Put the export page's address on the clipboard. True when it went.

        Nothing secret: it is a fixed page inside the browser, the same string
        already printed on screen.
        """
        if not address:
            return False
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(address)
            return True
        except Exception as exc:  # noqa: BLE001 -- a convenience, never a failure
            log.info("could not use the clipboard: %s", exc)
            return False

    def _pick_password_csv(self, key: str) -> None:
        from tkinter import filedialog  # noqa: PLC0415

        target = self.password_targets_by_key.get(key)
        if target is None:
            return
        chosen = filedialog.askopenfilename(
            title=f"The file {target.label} exported",
            filetypes=[("Password export (CSV)", "*.csv"), ("All files", "*.*")],
        )
        if not chosen:
            return
        self._ingest_password_csv(key, Path(chosen))

    def _ingest_password_csv(self, key: str, csv_path: Path) -> None:
        """Stage the user's export as encrypted-only material.

        The same :func:`winmigrate.passwords.ingest_csv` the command line uses,
        so there is one answer to what a password export is and where it lands.
        The item is SECRET: it exists only inside the encrypted payload and the
        plaintext sidecar carries a redacted stub.
        """
        from .. import passwords as passwords_mod  # noqa: PLC0415

        target = self.password_targets_by_key.get(key)
        status = self.password_status.get(key)
        if target is None or self.scan_result is None:
            return
        outcome = passwords_mod.ingest_csv(target, csv_path, self.scan_result)
        if status is not None:
            status.configure(text=outcome.message)
        # The browser and the outcome, never the path: it points at a plaintext
        # password file, and the log is written to the drive the backup is on.
        log.info("password export for %s: %s", key, "accepted" if outcome.ok else "refused")
        if not outcome.ok:
            return
        # Keyed by profile, so choosing a second file for the same one replaces
        # the first. The old record going away is the point: the file it names
        # is no longer in the bundle, and nothing may offer to delete it.
        self.data.passwords_added[key] = PasswordExport(
            key=key,
            label=target.label,
            item_id=outcome.item.id if outcome.item is not None else "",
            csv_path=csv_path,
        )
        # The item arrived after the choosing page was built. Without this it
        # would be marked "deselected" at capture time and silently left out --
        # the one item the user went furthest out of their way to include.
        self.data.rows = selection.rows_for(self.scan_result)
        if outcome.item is not None:
            self.data.selected.add(outcome.item.id)
        self._refresh_shred_box()
        self._refresh_buttons()

    def _shred_exported_csvs(self) -> list[str]:
        """Delete the plaintext exports, once the bundle really holds them.

        Deleting a file that did not reach the backup is the worst thing this
        page could do: what the browser wrote is the only copy, and the user
        exported it precisely because it is not in the cloud. So the box being
        ticked is not enough on its own. Three ways a staged export can fail to
        be in the bundle, all of which happened:

        * the user went back and scanned again, which builds a new plan the
          export was never added to (the records are dropped then, so this
          sees nothing);
        * they unticked the row on the choosing page, leaving the item in the
          plan but marked as skipped;
        * the capture could not read the file.

        Each is checked against what the capture actually did, not against what
        was asked for.
        """
        from ..models import Action  # noqa: PLC0415
        from .. import passwords as passwords_mod  # noqa: PLC0415

        if not self.data.passwords_added or not self.shred_after.get():
            return []
        captured = {
            item.id
            for item in (self.scan_result.items if self.scan_result else [])
            if item.action is Action.CAPTURE
        }
        failed = {
            pathutil.normalize_key(Path(path)) for path, _reason in
            (self.capture_report.failures if self.capture_report else [])
        }
        done: list[str] = []
        # A backup that did not pass its check, or whose check never finished,
        # is not a reason to delete the only other copy of anything.
        checked = self.verify_report
        if self.verify_failure or (checked is not None and not checked.ok):
            log.info("not shredding the exported passwords: the backup did not check out")
            return ["The passwords you exported were left where they are, because the "
                    "backup did not pass its check."]
        seen: set[str] = set()
        for export in self.data.passwords_added.values():
            path = export.csv_path
            key = pathutil.normalize_key(path)
            if key in seen:
                continue
            seen.add(key)
            if export.item_id not in captured or key in failed:
                log.info("not shredding %s: it is not in the backup", path.name)
                done.append(f"{path.name} is not in the backup, so it was left alone")
                continue
            ok = passwords_mod.shred(path)
            log.info("shred %s: %s", path.name, "done" if ok else "failed")
            done.append(f"{path.name} deleted" if ok else f"{path.name} could not be deleted")
        return done

    def _page_destination(self, page: Any) -> None:
        tk, ttk = self.tk, self.ttk
        ttk.Label(page, text="Save the backup as", style="Body.TLabel").pack(anchor="w")
        row = ttk.Frame(page, style="Page.TFrame")
        row.pack(fill="x", pady=self._px((4, 2)))
        self.output_var = tk.StringVar(value="")
        ttk.Entry(row, textvariable=self.output_var).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Change…", command=self._pick_output).pack(
            side="left", padx=self._px((8, 0))
        )
        self.output_hint = ttk.Label(page, text="", style="Hint.TLabel", wraplength=self._px(620))
        self.output_hint.pack(anchor="w", pady=self._px((0, 20)))
        # Shown only when a file of that name is already there. A backup is the
        # one kind of file whose whole purpose is being there when something
        # else is not, so replacing one is a decision, not a default.
        self.replace_var = tk.BooleanVar(value=False)
        self.replace_check = ttk.Checkbutton(
            page,
            text="Replace the backup that is already there",
            variable=self.replace_var,
            style="Wizard.TCheckbutton",
            command=self._refresh_buttons,
        )

        # "Password", not "passphrase". The second is a security person's word
        # for the first, and somebody who does not know it is the same thing
        # spends the page wondering what they are being asked for. Named for
        # this backup so it is not mistaken for the Windows one.
        ttk.Label(
            page, text="Password for this backup", style="Body.TLabel"
        ).pack(anchor="w")
        self.passphrase = ttk.Entry(page, show="•")
        self.passphrase.pack(fill="x", pady=self._px((4, 10)))
        self.passphrase.bind("<KeyRelease>", lambda _e: self._refresh_buttons())
        ttk.Label(page, text="Type it again", style="Body.TLabel").pack(anchor="w")
        self.passphrase2 = ttk.Entry(page, show="•")
        self.passphrase2.pack(fill="x", pady=self._px((4, 6)))
        self.passphrase2.bind("<KeyRelease>", lambda _e: self._refresh_buttons())
        self.reveal_backup_password = self._reveal_toggle(
            page, self.passphrase, self.passphrase2
        )
        ttk.Label(
            page,
            text="This password is the only way back into the backup. Nobody can "
            "recover it for you — not us, not Microsoft. Write it down somewhere "
            "that is not the machine you are replacing.",
            style="Warn.TLabel",
            wraplength=self._px(620),
            justify="left",
        ).pack(anchor="w", pady=self._px((10, 0)))

        # The command line has --verify and the window had nothing: after an
        # hour-long backup there was no way to find out whether it opens,
        # short of running the console tool. The question it answers is the
        # one asked just before a machine is wiped.
        self.verify_after = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            page,
            text="Check the backup afterwards",
            variable=self.verify_after,
            style="Wizard.TCheckbutton",
        ).pack(anchor="w", pady=self._px((16, 0)))
        ttk.Label(
            page,
            text="Reads the whole backup back and compares every file against "
            "what was recorded. It takes about as long again as writing it, and it "
            "is what earns the right to wipe this machine.",
            style="Hint.TLabel",
            wraplength=self._px(620),
            justify="left",
        ).pack(anchor="w", padx=self._px((theme.INDENT, 0)))

    def _page_confirm(self, page: Any) -> None:
        self.confirm_text = self.ttk.Label(
            page, text="", style="Body.TLabel", justify="left", wraplength=self._px(640)
        )
        self.confirm_text.pack(anchor="w", pady=self._px((6, 0)))

    def _page_working(self, page: Any) -> None:
        ttk = self.ttk
        self.capture_bar = ttk.Progressbar(page, mode="determinate", maximum=1000)
        self.capture_bar.pack(fill="x", pady=self._px((30, 14)))
        self.capture_status = ttk.Label(page, text="Starting…", style="Body.TLabel")
        self.capture_status.pack(anchor="w")
        self.capture_detail = ttk.Label(page, text="", style="Hint.TLabel", wraplength=self._px(640))
        self.capture_detail.pack(anchor="w", pady=self._px((6, 0)))

    def _page_done(self, page: Any) -> None:
        self.done_text = self.ttk.Label(
            page, text="", style="Body.TLabel", justify="left", wraplength=self._px(640)
        )
        self.done_text.pack(anchor="w", pady=self._px((6, 0)))
        self.open_button = self.ttk.Button(
            page, text="Open the folder", command=self._open_output_folder
        )
        self.open_button.pack(anchor="w", pady=self._px((18, 0)))

    # --- navigation --------------------------------------------------------
    def _show(self, step: Step) -> None:
        from . import wizard

        # The log's spine: every later line is read against the page that was
        # on screen when it was written.
        log.info("page: %s", getattr(step, "value", step))

        # The mode lives in a widget until it is collected, and the rail, the
        # buttons and the validation all depend on it. _refresh_buttons collects
        # and repaints at the end of this method, which is what actually keeps
        # the rail honest; doing it here as well means nothing in between reads
        # a stale mode.
        self._collect()
        # Whatever page is next, a password shown on the last one is masked
        # again: it is still in the field, and the field may come back.
        self._hide_passwords()
        for frame in self.pages.values():
            frame.pack_forget()
        self.step = step
        heading, subtitle = wizard.title(step)
        self.title_label.configure(text=heading)
        self.subtitle_label.configure(text=subtitle)
        self.pages[step].pack(fill="both", expand=True)

        self._paint_rail()
        self._on_enter(step)
        self._refresh_buttons()

    def _paint_rail(self) -> None:
        """Draw the rail for the job being done and the page showing.

        Label and marker together, in one pass. They were two passes reading the
        mode at different moments, which is how the rail ended up describing one
        job while the window was doing the other.

        Backing up and restoring have a different number of stages, so the
        entries are rewritten rather than one rail being made to describe both
        badly, and the spare entry is hidden rather than left showing a step
        that will never arrive.
        """
        from .wizard import RAIL_LABELS, progress_steps, rail_index

        entries = progress_steps(self.data.mode)
        current = rail_index(self.step, self.data.mode)
        for index, label in enumerate(self.rail_labels):
            if index >= len(entries):
                label.pack_forget()
                continue
            marker = theme.rail_marker(index, current)
            label.configure(
                text=f"{marker}  {RAIL_LABELS[entries[index]]}",
                style=theme.rail_style(index, current),
            )
            # The same packing as when the rail was built. It used to differ, so
            # a step hidden for one mode and shown again for the other came
            # back sized to its words, and its highlight was half as wide as
            # every other row's.
            label.pack(fill="x", padx=self._px(10), pady=self._px(2))

    def _on_enter(self, step: Step) -> None:
        if step is Step.SOURCE:
            if not self.bundle_var.get() and getattr(self, "found_bundles", None):
                self.bundle_var.set(str(self.found_bundles[0]))
            self._describe_bundle()
        elif step is Step.OPENING:
            self.open_bar.start(14)
            self._start_open()
        elif step is Step.RESTORE_SELECT:
            self._render_restore_rows()
        elif step is Step.RESTORE_CONFIRM:
            if not self.destination_var.get():
                self.destination_var.set(str(home_profile()))
            self._refresh_restore_summary()
        elif step is Step.RESTORING:
            self._start_restore()
        elif step is Step.SOFTWARE:
            self._render_software()
        elif step is Step.INSTALLING:
            self._start_install()
        elif step is Step.RESTORE_DONE:
            self._render_restore_done()
            self._forget_passphrases()
        elif step is Step.WELCOME:
            self._update_elevation_note()
        elif step is Step.SCANNING:
            self.scan_bar.start(14)
            self._start_scan()
        elif step is Step.SELECT:
            self._render_rows()
            self._render_scan_warnings()
        elif step is Step.PASSWORDS:
            self._render_passwords()
        elif step is Step.CREDENTIALS:
            self._render_credentials()
        elif step is Step.DESTINATION:
            if not self.output_var.get():
                self.output_var.set(str(self._proposed_output()))
            self._update_output_hint()
        elif step is Step.CONFIRM:
            self.confirm_text.configure(text=self._confirm_summary())
        elif step is Step.WORKING:
            self._start_capture()
        elif step is Step.DONE:
            # Before the summary, so it can say what happened to them: the
            # plaintext exports have served their purpose once the bundle holds
            # an encrypted copy.
            self.shred_results = self._shred_exported_csvs()
            self.done_text.configure(text=typeset(self._done_summary()))
            self._forget_passphrases()

    def _forget_passphrases(self) -> None:
        """Empty the passphrase fields, once the job they were for is over.

        Not when the work starts, which is what this used to do. A capture that
        fails at ninety per cent, or a restore that cannot write one file, sends
        the user back to try again -- and they would find the field empty, the
        button still live, and the retry failing with a message about the
        passphrase being wrong. Held until the job is genuinely finished, and
        then dropped.
        """
        for field in (self.passphrase, self.passphrase2, self.bundle_passphrase):
            field.delete(0, "end")
        self.data.passphrase = ""
        self.data.passphrase_confirm = ""
        self.data.bundle_passphrase = ""

    def _collect(self) -> None:
        """Pull the widgets' values into the data the rules are checked against."""
        self.data.mode = Mode(self.mode_var.get())
        self.data.profile_root = self.profile_var.get()
        self.data.output_path = self.output_var.get()
        self.data.replace_output = self.replace_var.get() if self._output_exists() else None
        self.data.passphrase = self.passphrase.get()
        self.data.passphrase_confirm = self.passphrase2.get()
        self.data.bundle_path = self.bundle_var.get()
        self.data.bundle_passphrase = self.bundle_passphrase.get()
        self.data.destination = self.destination_var.get()
        self.data.dry_run = self.dry_run_var.get()
        self.data.overwrite = self.overwrite_var.get()

    def _refresh_buttons(self) -> None:
        from . import wizard

        self._collect()
        verdict = wizard.check(self.step, self.data)
        automatic = self.step in wizard.AUTOMATIC
        self.next_button.configure(
            text=wizard.next_label(self.step),
            state="disabled" if (automatic or not verdict.ok) else "normal",
        )
        self.back_button.configure(
            state="normal" if wizard.can_go_back(self.step, self.data.mode) else "disabled"
        )
        # On the last page "Close" and "Finish" both closed the window, side by
        # side -- two buttons offering the same thing, which makes somebody stop
        # and wonder what the difference is. There is none, so one goes.
        finished = self.step in wizard.TERMINAL
        if finished and self._cancel_shown:
            self.cancel_button.pack_forget()
            self._cancel_shown = False
        elif not finished and not self._cancel_shown:
            # Packed after Next and Back originally, so packing it again last
            # puts it back where it was.
            self.cancel_button.pack(side="right", padx=self._px((0, 8)))
            self._cancel_shown = True
        self.hint.configure(text=verdict.message if not verdict.ok else "")
        # Choosing the job on the first page changes what the rail says, and
        # waiting for the next page to redraw it means the user picks Restore
        # and watches a rail that still describes a backup.
        self._paint_rail()
        if self.step is Step.WELCOME:
            self._update_elevation_note()

    def _go_next(self) -> None:
        from . import wizard

        self._collect()
        if not wizard.check(self.step, self.data).ok:
            return
        if self.step in wizard.TERMINAL:
            self.root.destroy()
            return
        if self.step is Step.WELCOME and self._maybe_elevate():
            return
        if self.step is Step.CHOOSE and self._maybe_elevate_for_restore():
            return
        self._show_next(wizard.next_step(self.step, self.data.mode), wizard.next_step)

    def _go_back(self) -> None:
        from . import wizard

        self._show_next(
            wizard.previous_step(self.step, self.data.mode), wizard.previous_step
        )

    def _show_next(self, step, walk) -> None:
        """Move to ``step``, stepping over any page with nothing on it.

        A page that says "there is nothing to do here" is a page that should
        not have been shown. Somebody who has never had a password saved in a
        browser should not have to read a screen about browser passwords, and
        then another about Windows sign-ins, to get to the one asking where the
        backup goes. Skipped in both directions, so Back does not walk into the
        empty page Next stepped over.
        """
        while step is not None and self._page_is_empty(step):
            log.info("skipping %s: nothing on it", getattr(step, "value", step))
            step = walk(step, self.data.mode)
        if step is not None:
            self._show(step)

    def _page_is_empty(self, step: Step) -> bool:
        """Is there genuinely nothing for the user to do on this page?

        Only ever True for the two handoff pages, and only once their own
        detection has actually run. "Not detected yet" is not "nothing", and a
        page skipped because a check had not finished is a feature the user
        never learns exists.
        """
        if step is Step.PASSWORDS:
            self._find_password_targets()
            return not self.password_targets and not self.password_cloud_accounts
        if step is Step.CREDENTIALS:
            return not self._saved_sign_ins()
        return False

    def _saved_sign_ins(self) -> list:
        """What Credential Manager holds, asked once and remembered."""
        if self.credential_entries is None:
            self._look_up_sign_ins(self._environment(self._config()))
        return self.credential_entries

    def _look_up_sign_ins(self, env: Environment) -> None:
        """Ask Windows, during the scan: on the page itself it froze the window."""
        from .. import credentials as credentials_mod  # noqa: PLC0415

        if self.credential_entries is not None:
            return
        entries: list = []
        if env.is_windows:
            entries, error = credentials_mod.list_credentials()
            if error:
                log.info("could not list saved sign-ins: %s", error)
        self.credential_entries = entries
        log.info("saved sign-ins: %s", len(entries))

    def _closing_question(self) -> str:
        """What closing the window now would cost, or "" when it costs nothing.

        Each of these leaves something different half-done, and telling someone
        stopping a restore that their "backup" is unusable is alarming and
        untrue.
        """
        if self.step is Step.WORKING:
            if self._verifying:
                return (
                    "Close without checking the backup?\n\nThe backup itself is "
                    "written. Only the check that it reads back correctly is left."
                )
            return (
                "Stop the backup?\n\nWhat has been written so far is not a usable "
                "backup."
            )
        if self.step is Step.RESTORING:
            return (
                "Stop the restore?\n\nThe files put back so far stay where they are. "
                "Running the restore again finishes the rest; nothing is written twice."
            )
        if self.step is Step.INSTALLING:
            return "Stop installing and close?\n\n" + (
                "What is already installed stays installed."
                if self._can_install_programs()
                else "The administrator window carries on by itself until you close it."
            )
        if self.step is Step.SOFTWARE:
            return (
                "Close without installing your programs?\n\nYour files are back. The "
                "list of programs is kept in the restored folder."
            )
        if self.step is Step.RESTORE_DONE and self.windhawk_running:
            return (
                "Close now?\n\nYour Windhawk mods are still being put back, and "
                "closing stops that."
            )
        if self.step in (
            Step.SCANNING, Step.SELECT, Step.PASSWORDS, Step.CREDENTIALS,
            Step.DESTINATION, Step.CONFIRM,
        ):
            return (
                "Close WinMigrate?\n\nNothing has been backed up yet, and the scan "
                "would have to be run again."
            )
        if self.step in (Step.RESTORE_SELECT, Step.RESTORE_CONFIRM):
            return "Close WinMigrate?\n\nNothing has been put back yet."
        return ""

    def _cancel(self) -> None:
        """Cancel, Escape, or the X: ask when there is something to lose."""
        from tkinter import messagebox  # noqa: PLC0415

        if self._closing:
            # Asked already, and the worker is tidying up. A second press is
            # somebody who has waited long enough.
            if messagebox.askyesno(
                "WinMigrate",
                "Still stopping.\n\nClose now anyway? An unfinished file may be "
                "left behind.",
            ):
                self._destroy()
            return
        question = self._closing_question()
        asked_on = self.step
        if question and not messagebox.askyesno("WinMigrate", question):
            return
        if self.step is not asked_on:
            # The work finished while the question was on screen, so the answer
            # was to a question that no longer applies: show the result.
            log.info("closing was agreed to, but the work has finished meanwhile")
            return
        if self.step not in (Step.WORKING, Step.RESTORING, Step.INSTALLING):
            self._destroy()
            return
        log.info("stopping on request, on page %s", self.step.value)
        self._closing = True
        self._stop.set()
        self._install_stop.set()
        status = {
            Step.WORKING: self.capture_status,
            Step.RESTORING: self.restore_status,
            Step.INSTALLING: self.install_status,
        }[self.step]
        status.configure(text="Stopping\u2026")
        self.title_label.configure(text="Stopping")
        self.subtitle_label.configure(
            text="Tidying up first. The window closes by itself when that is done."
        )

    def _destroy(self) -> None:
        self._destroyed = True
        self.root.destroy()

    def _worker_progress(self, kind: str) -> Any:
        """A progress callback that also ends the work when asked to stop.

        The backup and the restore look at the stop event themselves; this
        covers the parts that only report, such as the check afterwards.
        """
        def report(title: str, size: int) -> None:
            if self._stop.is_set():
                raise Stopped
            self.events.put((kind, (title, size)))

        return report

    def _failed(self, exc: Exception) -> None:
        """A worker ended early: because it was told to, or because it broke."""
        if self._stop.is_set():
            log.info("the work stopped: %s", exc or type(exc).__name__)
            self.events.put(("stopped", None))
        else:
            self.events.put(("error", (str(exc), traceback.format_exc())))

    # --- elevation ---------------------------------------------------------
    def _update_elevation_note(self) -> None:
        if not elevate.should_offer(self.use_vss.get(), self.elevation_attempted):
            if self.use_vss.get() and elevate.is_windows() and elevate.is_elevated():
                self.elevation_note.configure(
                    text="Running as administrator — files that programs are using "
                    "will be copied cleanly."
                )
            elif self.use_vss.get() and self.elevation_attempted:
                self.elevation_note.configure(
                    text="Continuing without administrator rights. Files held open by "
                    "running programs may be skipped; they are listed at the end."
                )
            else:
                self.elevation_note.configure(text="")
            return
        self.elevation_note.configure(
            text="Windows will ask for administrator rights when you continue. "
            "That is what allows a shadow copy, which is the only way to copy "
            "files your browser and Outlook are holding open."
        )

    def _maybe_elevate(self) -> bool:
        """Restart elevated if that is what the options need. True means this
        process is going away and should do nothing further."""
        if not elevate.should_offer(self.use_vss.get(), self.elevation_attempted):
            return False
        arguments = elevate.forward_arguments(
            mode=Mode.BACKUP.value,
            profile_root=self.profile_var.get(),
            files_only=self.files_only.get(),
            include_wifi=self.include_wifi.get(),
            include_software=self.include_software.get(),
            include_notepad=self.include_notepad.get(),
        )
        log.info("asking Windows for administrator rights (for a shadow copy)")
        if elevate.relaunch_as_admin(arguments):
            # This process is about to disappear; the elevated one opens its own
            # log, and its banner says it was started by an elevation request.
            log.info("elevated copy started; this one is closing")
            self.root.destroy()
            return True
        # Declined, or no UAC to ask. Carrying on without a shadow copy is what
        # the command line does, so it is what this does -- with the note on the
        # page updated to say so rather than a dialog nobody reads.
        log.info("continuing without a shadow copy: %s",
                 elevate.last_problem or "administrator mode was not started")
        self.elevation_attempted = True
        self._update_elevation_note()
        return False

    def _maybe_elevate_for_restore(self) -> bool:
        """Restart elevated when the restore asked to install programs.

        True means this process is going away. Nothing has been typed yet --
        that is the whole reason the question is on the first page: agreeing
        restarts the program, and asking on the page that collects the backup's
        password would throw that password away along with everything else.

        Declining is not a failure and does not end anything. The files, the
        settings and the taskbar all come back without administrator rights;
        only the installing needs them, and the software page says so plainly
        when it gets there.
        """
        from . import wizard  # noqa: PLC0415

        if wizard.as_mode(self.mode_var.get()) is not Mode.RESTORE:
            return False
        wanted = bool(getattr(self, "restore_as_admin", None) and self.restore_as_admin.get())
        if not elevate.should_offer(wanted, self.elevation_attempted):
            return False
        if elevate.elevation_switches_account():
            # A standard user: "Yes" would restart this as the administrator
            # whose password is typed, and the restore would then put the
            # settings in that account. The install step asks for rights on
            # its own, for the installer alone, so nothing is lost by staying.
            log.info("not restarting in administrator mode: this is a standard "
                     "account, and the restore has to run as its owner; the "
                     "install step will ask for permission itself")
            self.elevation_attempted = True
            return False
        log.info("asking Windows for administrator rights (to install programs)")
        if elevate.relaunch_as_admin(
            elevate.forward_arguments(mode=Mode.RESTORE.value, restore_as_admin=True)
        ):
            log.info("elevated copy started; this one is closing")
            self.root.destroy()
            return True
        # Not the end of installing: the Install button asks Windows again, for
        # winget alone, once there is something to install.
        log.info("not restarting in administrator mode (%s); the install step "
                 "will ask again", elevate.last_problem or "no reason given")
        self.elevation_attempted = True
        return False

    def _can_install_programs(self) -> bool:
        """Will the install step actually be able to do anything?"""
        return not elevate.is_windows() or elevate.is_elevated()

    # --- the list ----------------------------------------------------------
    def _render_rows(self) -> None:
        def fill() -> None:
            # What can be chosen first, and what cannot after it. The scan lists
            # things in category order, so every known folder that is not on this
            # machine -- Videos, Favorites, Links, Saved Games, Contacts -- sat
            # between the folders that are and the browser profiles, and pushed the
            # profiles below the edge of the list. A row that says "not on this
            # machine" is worth showing, so the answer is complete; it is not worth
            # the space above the things somebody might actually untick. A stable
            # sort, so each group keeps the scan's order.
            for row in sorted(self.data.rows, key=lambda r: not r.selectable):
                if row.selectable:
                    mark = TICKED if row.item_id in self.data.selected else UNTICKED
                    # An offered row says why it is not ticked yet.
                    note = row.reason or ("encrypted only" if row.secret else "")
                    tags = ("secret",) if row.secret else ()
                else:
                    mark, note, tags = BLOCKED, row.reason, ("blocked",)
                self.tree.insert(
                    "",
                    "end",
                    iid=row.item_id,
                    values=(
                        mark,
                        row.title,
                        row.category,
                        humanize.bytes_(row.size_bytes) if row.size_bytes else "",
                        f"{row.file_count:,}" if row.file_count else "",
                        note,
                    ),
                    tags=tags,
                )

        self._keep_place(self.tree, fill)
        total_bytes, total_files = selection.selected_totals(
            self.data.rows, self.data.selected
        )
        available = sum(r.size_bytes for r in self.data.rows if r.selectable)
        self.total_label.configure(
            text=f"{humanize.bytes_(total_bytes)} in {total_files:,} files, "
            f"of {humanize.bytes_(available)}"
        )
        self._refresh_buttons()

    def _on_tree_click(self, event: Any) -> None:
        if self.tree.identify_region(event.x, event.y) != "cell":
            return
        self._toggle_item(self.tree.identify_row(event.y))

    def _toggle_item(self, item_id: str) -> None:
        """Tick or untick one thing to back up."""
        row = next((r for r in self.data.rows if r.item_id == item_id), None)
        if row is None or not row.selectable:
            return
        if item_id in self.data.selected:
            self.data.selected.discard(item_id)
        else:
            self.data.selected.add(item_id)
        self._render_rows()

    def _set_all(self, on: bool) -> None:
        self.data.selected = (
            {r.item_id for r in self.data.rows if r.selectable} if on else set()
        )
        self._render_rows()

    # --- pickers -----------------------------------------------------------
    def _pick_profile(self) -> None:
        from tkinter import filedialog  # noqa: PLC0415

        chosen = filedialog.askdirectory(
            title="Profile folder", initialdir=self.profile_var.get()
        )
        if chosen:
            self.profile_var.set(chosen)
            self.output_var.set("")
            self._refresh_buttons()

    def _pick_output(self) -> None:
        from tkinter import filedialog  # noqa: PLC0415

        current = Path(self.output_var.get() or self._proposed_output())
        chosen = filedialog.asksaveasfilename(
            title="Save the backup as",
            initialdir=str(current.parent),
            initialfile=current.name,
            defaultextension=".dat",
            filetypes=[("WinMigrate backup", "*.dat")],
        )
        if chosen:
            self.output_var.set(chosen)
            self._update_output_hint()
            self._refresh_buttons()

    def _proposed_output(self) -> Path:
        # What the capture is planned to write, so a drive is not proposed that
        # cannot hold it. Zero when the scan has not run, which just means no
        # removable drive is ruled out on size.
        needed = 0
        if self.scan_result is not None:
            try:
                needed = int(self.scan_result.totals().capture_bytes)
            except Exception:  # noqa: BLE001 -- a default must always appear
                needed = 0
        try:
            source = detect_source_machine(self.profile_var.get())
            return defaults.default_bundle_path(
                source.hostname, source.username, needed_bytes=needed
            )
        except Exception:  # noqa: BLE001 -- a default must always appear
            return defaults.default_bundle_path(needed_bytes=needed)

    def _update_output_hint(self) -> None:
        output = self.output_var.get()
        drive = defaults.program_drive()
        if output and self._output_exists():
            self.output_hint.configure(
                text=f"There is already a backup called {Path(output).name} there. "
                "Writing over it destroys it, and nothing afterwards says what it "
                "held. Choose another name, or tick the box to replace it."
            )
            self.replace_check.pack(anchor="w", pady=self._px((0, 16)))
            return
        self.replace_var.set(False)
        self.replace_check.pack_forget()
        needed, _files = selection.selected_totals(self.data.rows, self.data.selected)
        problem = capture_mod.destination_problem(Path(output).parent, needed) if output else None
        if problem:
            self.output_hint.configure(text=problem[:1].upper() + problem[1:])
            return
        if output and defaults.same_drive(output, self.profile_var.get()):
            self.output_hint.configure(
                text="This is the same drive the profile is on, so it needs as much "
                "free space again as the backup will take. An external drive is safer."
            )
        else:
            self.output_hint.configure(
                text=f"Suggested: {drive}. A USB stick or an external drive is "
                "safer than this computer's own disk \u2014 a backup on the disk you "
                "are backing up is lost with it."
            )

    def _output_exists(self) -> bool:
        """Is there already a backup at the chosen path?

        The sidecar counts as well as the bundle: half of a pair left behind is
        still someone's backup, and overwriting one of the two leaves a bundle
        and a manifest that describe different things.
        """
        raw = self.output_var.get().strip()
        if not raw:
            return False
        output = Path(raw)
        if output.suffix.lower() != ".dat":
            output = output.with_suffix(".dat")
        try:
            return output.exists() or output.with_suffix(".manifest.json").exists()
        except OSError:
            return False

    # --- summaries ---------------------------------------------------------
    def _confirm_summary(self) -> str:
        total_bytes, total_files = selection.selected_totals(
            self.data.rows, self.data.selected
        )
        secret = sum(
            1 for r in self.data.rows if r.secret and r.item_id in self.data.selected
        )
        elevated = elevate.is_windows() and elevate.is_elevated()
        # "Shadow copy: no" was accurate and meant nothing to the person
        # reading it. What they want to know is what happens to the files their
        # programs have open -- a mailbox, a browser's history -- so say that.
        if not self.use_vss.get():
            open_files = "skipped (you turned this off)"
        elif elevated:
            open_files = "copied as well"
        else:
            open_files = "may be skipped (see below)"
        # Built in order rather than inserted at counted positions: two
        # optional lines addressed by index is a summary that reorders itself
        # the first time both of them appear.
        lines = [
            f"From:         {self.profile_var.get()}",
            f"To:           {self.output_var.get()}",
        ]
        if self.replace_var.get():
            lines.append("Replaces:     the backup already at that name")
        lines += [
            "",
            f"Items:        {len(self.data.selected)} selected",
            f"Size:         {humanize.bytes_(total_bytes)} in {total_files:,} files",
        ]
        if secret:
            # "Encrypted-only items: 2" -- when the whole backup is encrypted --
            # read as though the rest were not. These are the ones never written
            # anywhere but inside the lock, not even into the file listing
            # beside it.
            lines.append(f"Private:      {secret} item(s), never listed outside the lock")
        if self.data.passwords_added:
            lines.append(
                "Passwords:    exported from "
                + ", ".join(sorted(e.label for e in self.data.passwords_added.values()))
                + " (encrypted only)"
            )
        lines += [
            f"Open files:   {open_files}",
            "",
            "The backup is locked with the password you chose. Nothing is",
            "uploaded anywhere; the file stays where you put it.",
        ]
        if self.use_vss.get() and not elevated:
            lines.append("")
            lines.append(
                "Without administrator rights, files that programs are holding open"
            )
            lines.append("may be skipped. They are listed at the end.")
        return "\n".join(lines)

    def _done_summary(self) -> str:
        report = self.capture_report
        if report is None:
            return "Nothing was written."
        lines = [
            f"Backup:       {report.bundle_path}",
            f"Contents:     {report.captured_files:,} files, "
            f"{humanize.bytes_(report.captured_bytes)}",
            f"File size:    {humanize.bytes_(report.bundle_bytes)}",
            "Open files:   "
            + ("copied as well" if report.used_shadow_copy else "any in use were skipped"),
            "",
            f"Keep {report.manifest_path.name} beside the backup. It lets the backup "
            "be checked without the password.",
        ]
        # The capture's own warnings, which only the log and the console version
        # were showing: a shadow copy that could not be read means files held
        # open by a program were copied live, and that is worth knowing before
        # the old machine is wiped.
        for note in report.notes:
            if note.severity is Severity.WARNING:
                lines += ["", f"⚠ {note.message}"]
        if report.failures:
            lines += ["", f"{len(report.failures)} file(s) could not be read. See the log."]
        if self.data.passwords_added:
            lines += [
                "",
                "Exported passwords travelled encrypted only, from "
                + ", ".join(sorted(e.label for e in self.data.passwords_added.values()))
                + ". Import them on the new machine and delete the file afterwards.",
            ]
        for line in getattr(self, "shred_results", []):
            lines += ["", line]
        if self.log_path is not None:
            lines += ["", f"Log:          {self.log_path}"]
        if self.verify_failure:
            lines += [
                "",
                "⚠ The backup was written, but the check could not be completed: "
                f"{self.verify_failure}",
                # The window cannot check a backup it did not just write, so this
                # one stays a command -- named after the binary that can run it,
                # for the same reason the reinstall command is.
                f'  Check it before relying on it: {self._program_name()} verify '
                f'"{self.output_var.get()}"',
            ]
        checked = self.verify_report
        if checked is not None:
            if checked.ok:
                lines += [
                    "",
                    f"Checked:      every file read back and matched "
                    f"({checked.files_checked:,} files, "
                    f"{humanize.bytes_(checked.bytes_checked)}).",
                ]
            else:
                lines += [
                    "",
                    f"⚠ The check found problems: {len(checked.mismatches)} item(s) did "
                    f"not match and {len(checked.missing)} were missing. Do not rely on "
                    "this backup — make another one before wiping anything.",
                ]
        if report.changed_while_reading:
            lines += [
                "",
                f"{len(report.changed_while_reading)} file(s) were being written while "
                "they were copied, so their contents may be mid-change. Closing your "
                "browser and Outlook first, or letting the shadow copy run, avoids it.",
            ]
        if report.vanished:
            lines += [
                "",
                f"{len(report.vanished)} temporary file(s) disappeared while the backup "
                "ran. Nothing is missing.",
            ]
        followups = len(self.scan_result.followups) if self.scan_result else 0
        if followups:
            lines += [
                "",
                # Not a command to type. This page is read by somebody who used
                # the window, and on the new machine they will use the window
                # again -- "winmigrate restore" is the console build's name for
                # it, and typed at a WinMigrate.exe it opens a backup wizard.
                f"{followups} thing(s) will still need you on the new computer — "
                "mostly signing in to accounts. Open WinMigrate there, choose "
                "'Restore a backup onto this machine', and it will list them "
                "when it has finished.",
            ]
        return "\n".join(lines)

    def _open_output_folder(self) -> None:
        self._open_folder(Path(self.output_var.get()).parent)

    def _open_folder(self, target: Path) -> None:
        import subprocess  # noqa: PLC0415

        try:
            if elevate.is_windows():
                subprocess.Popen(["explorer", str(target)])  # noqa: S603, S607
        except OSError as exc:
            log.warning("could not open %s: %s", target, exc)

    # --- restoring ---------------------------------------------------------
    def _pick_bundle(self) -> None:
        from tkinter import filedialog  # noqa: PLC0415

        chosen = filedialog.askopenfilename(
            title="Choose the backup",
            filetypes=[("WinMigrate backup", "*.dat"), ("All files", "*.*")],
        )
        if chosen:
            self.bundle_var.set(chosen)
            self._describe_bundle()
            self._refresh_buttons()

    def _describe_bundle(self) -> None:
        """What can be said about the file without the passphrase.

        The header and the sidecar are plaintext by design, so the machine it
        came from and when it was made can be shown before anyone commits to
        typing anything -- and the transfer check can run, which catches a
        truncated copy without asking for a secret.
        """
        path = self.bundle_var.get().strip()
        if not path or not Path(path).is_file():
            self.bundle_summary.configure(text="")
            return
        from .. import restore as restore_mod  # noqa: PLC0415

        try:
            header = restore_mod.inspect(path)
        except Exception as exc:  # noqa: BLE001 -- a bad file is a message, not a crash
            self.bundle_summary.configure(text=f"This does not look like a backup: {exc}")
            return
        parts = [f"Made {humanize.when(header.get('created_utc'))}"]
        sidecar = restore_mod.load_sidecar(Path(path))
        if isinstance(sidecar, dict):
            source = sidecar.get("source") or {}
            if isinstance(source, dict) and source.get("hostname"):
                parts.append(f"on {source['hostname']}")
                if source.get("username"):
                    parts[-1] += f" ({source['username']})"
            items = sidecar.get("items")
            if isinstance(items, list):
                parts.append(f"{len(items)} item(s)")
        # Reading every byte of the file to check it against its sidecar is
        # minutes for a backup of any size on a network share -- and this ran
        # on the thread that draws the window, every time the page was shown.
        # After a mistyped password the page comes back, the check ran again,
        # and the window stopped responding until it finished: Windows offered
        # to close it, which is what a crash looks like. It runs beside the
        # window now, once per file, and the page fills in when it is done.
        key = _file_key(Path(path))
        verdict = self._integrity.get(key) if key is not None else None
        if verdict is None:
            parts.append("checking that it arrived intact\u2026")
            if key is not None and key not in self._integrity_running:
                self._integrity_running.add(key)
                threading.Thread(
                    target=self._check_bundle_worker, args=(Path(path), key), daemon=True
                ).start()
        else:
            checked, error = verdict
            if error:
                parts.append(f"⚠ {error} — do not trust this file")
            elif checked:
                parts.append("arrived intact")
        self.bundle_summary.configure(text=" · ".join(parts))

    def _check_bundle_worker(self, path: Path, key: tuple) -> None:
        from .. import restore as restore_mod  # noqa: PLC0415

        try:
            verdict = restore_mod.verify_sidecar(path)
        except Exception as exc:  # noqa: BLE001 -- a message on the page, not a crash
            verdict = (False, f"could not be checked: {exc}")
        self.events.put(("bundle-checked", (key, verdict)))

    def _start_open(self) -> None:
        threading.Thread(
            target=self._open_worker,
            args=(Path(self.bundle_var.get()), self.bundle_passphrase.get()),
            daemon=True,
        ).start()

    def _salvaging(self, bundle: Path) -> bool:
        """Did somebody choose to restore what is left of this damaged file?"""
        return self._salvage_key is not None and self._salvage_key == _file_key(bundle)

    def _offer_salvage(self, problem: str) -> bool:
        """A damaged backup: ask whether to restore what can still be read."""
        from tkinter import messagebox  # noqa: PLC0415

        accepted = messagebox.askyesno(
            "WinMigrate",
            f"This backup is damaged.\n\n{problem}\n\n"
            "If you can copy it again from where it was made, do that first.\n\n"
            "Otherwise, restore what can still be read? Files that are damaged are "
            "left out and listed at the end.",
        )
        log.info("damaged backup: restoring what is left was %s",
                 "accepted" if accepted else "declined")
        if accepted:
            self._salvage_key = _file_key(Path(self.bundle_var.get().strip()))
        return bool(accepted)

    def _open_worker(self, bundle: Path, passphrase: str) -> None:
        from .. import restore as restore_mod  # noqa: PLC0415

        try:
            self.events.put(("status", "Checking the file arrived intact…"))
            if self._salvaging(bundle):
                manifest = restore_mod.read_manifest(bundle, passphrase, salvage=True)
            else:
                manifest = restore_mod.read_manifest(bundle, passphrase)
            self.events.put(("opened", manifest))
        except Exception as exc:  # noqa: BLE001 -- surfaced on the page
            log.info("the backup could not be opened: %s", exc)
            damaged = not self._salvaging(bundle) and restore_mod.can_be_salvaged(
                bundle, passphrase
            )
            self.events.put(("open-damaged" if damaged else "open-failed", str(exc)))

    def _render_restore_rows(self) -> None:
        def fill() -> None:
            for row in self.data.restore_rows:
                mark = TICKED if row.item_id in self.data.restore_selected else UNTICKED
                self.restore_tree.insert(
                    "",
                    "end",
                    iid=row.item_id,
                    values=(
                        mark,
                        row.title,
                        row.category,
                        humanize.bytes_(row.size_bytes) if row.size_bytes else "",
                        f"{row.file_count:,}" if row.file_count else "",
                        "encrypted only" if row.secret else "",
                    ),
                    tags=("secret",) if row.secret else (),
                )

        self._keep_place(self.restore_tree, fill)
        total_bytes, total_files = selection.selected_totals(
            self.data.restore_rows, self.data.restore_selected
        )
        self.restore_total.configure(
            text=f"{humanize.bytes_(total_bytes)} in {total_files:,} files"
        )
        self._refresh_buttons()

    def _on_restore_tree_click(self, event: Any) -> None:
        if self.restore_tree.identify_region(event.x, event.y) != "cell":
            return
        self._toggle_restore_item(self.restore_tree.identify_row(event.y))

    def _toggle_restore_item(self, item_id: str) -> None:
        """Tick or untick one thing to put back."""
        if not any(r.item_id == item_id for r in self.data.restore_rows):
            return
        if item_id in self.data.restore_selected:
            self.data.restore_selected.discard(item_id)
        else:
            self.data.restore_selected.add(item_id)
        self._render_restore_rows()

    def _set_all_restore(self, on: bool) -> None:
        self.data.restore_selected = (
            {r.item_id for r in self.data.restore_rows} if on else set()
        )
        self._render_restore_rows()

    def _pick_destination(self) -> None:
        from tkinter import filedialog  # noqa: PLC0415

        chosen = filedialog.askdirectory(
            title="Restore into", initialdir=self.destination_var.get() or str(home_profile())
        )
        if chosen:
            self.destination_var.set(chosen)
            self._refresh_restore_summary()
            self._refresh_buttons()

    def _refresh_restore_summary(self) -> None:
        total_bytes, total_files = selection.selected_totals(
            self.data.restore_rows, self.data.restore_selected
        )
        self._decide_settings_box()
        lines = [
            f"From:   {self.bundle_var.get()}",
            f"Into:   {self.destination_var.get()}",
            "",
            f"{len(self.data.restore_selected)} item(s), "
            f"{humanize.bytes_(total_bytes)} in {total_files:,} files",
        ]
        from ..restore import programs_to_close  # noqa: PLC0415

        close_these = programs_to_close(
            self.manifest or {}, tuple(sorted(self.data.restore_selected))
        )
        if close_these and not self.dry_run_var.get():
            lines += [
                "",
                "⚠ Close " + ", ".join(close_these) + " before starting. The files "
                "going back are the ones they keep open, and a program writing to "
                "them at the same time can damage its own data.",
            ]
        lines += self._profiles_in_use_warning()
        short = self._room_shortfall()
        if short:
            lines += ["", short]
        if self.apply_settings_var.get() and not self.dry_run_var.get():
            lines += ["", "Your settings will be put back too."]
        if self.dry_run_var.get():
            lines += ["", "Practice run: nothing will be written."]
        elif self.overwrite_var.get():
            lines += [
                "",
                "Files already here that differ will be replaced. The old ones are "
                "kept in a WinMigrate-Replaced folder.",
            ]
        else:
            lines += ["", "Files already here that differ will be kept, not replaced."]
        self.restore_summary.configure(text="\n".join(lines))
        self._refresh_buttons()

    def _decide_settings_box(self) -> None:
        """Untick the settings when the files go somewhere that is not a profile.

        Settings go into this account's registry wherever the files go, so
        unpacking a backup into a folder to look at it changed the background,
        the taskbar and the login programs of whoever looked. Only when the
        answer changes: the tick is the person's own after that.
        """
        from .. import restore as restore_mod  # noqa: PLC0415

        raw = self.destination_var.get().strip()
        if not raw or raw == self._settings_decided_for:
            return
        self._settings_decided_for = raw
        try:
            profile = restore_mod.is_profile(Path(raw))
        except Exception:  # noqa: BLE001 -- not knowing leaves the box as it is
            log.warning("could not tell whether %s is a profile", raw, exc_info=True)
            return
        if profile != self._settings_for_profile:
            self._settings_for_profile = profile
            self.apply_settings_var.set(profile)
        self.apply_settings_hint.configure(
            text=self.SETTINGS_HINT if profile else self.SETTINGS_ELSEWHERE_HINT
        )

    def _destination_entered(self, _event: Any = None) -> str:
        """Enter in the destination field takes the path, and goes no further.

        Enter moves the window on everywhere else, and on this page moving on
        means starting the restore. Pressing it after typing a path is a reflex
        that means "use this one" -- and it would have started writing before
        the page had shown what that folder holds, including the warning about
        a browser already in use there. "break" keeps it from reaching the
        window's own binding.
        """
        self._refresh_restore_summary()
        return "break"

    def _profiles_in_use_warning(self) -> list[str]:
        """Say when a browser here has already been used, and what happens to that.

        The profile that is here is moved aside and the old one takes its place,
        whatever "Replace" says: a profile kept file by file is half of each.
        Somebody who has been using this browser should know before the restore.

        Not said on a practice run, which writes nothing.
        """
        from ..restore import profiles_already_here  # noqa: PLC0415

        raw = self.destination_var.get().strip()
        if not raw or self.dry_run_var.get():
            return []
        try:
            in_use = profiles_already_here(
                self.manifest or {}, Path(raw),
                tuple(sorted(self.data.restore_selected)),
            )
        except OSError:
            return []
        if not in_use:
            return []
        named = ", ".join(in_use)
        one = len(in_use) == 1
        return [
            "",
            f"\u26a0 {named} {'has' if one else 'have'} already been used on this "
            f"computer. The {'profile' if one else 'profiles'} from here will be moved to "
            "the WinMigrate-Replaced folder, and the old computer's put in "
            f"{'its' if one else 'their'} place. To keep what is here, go back and "
            f"untick {'it' if one else 'them'}.",
        ]

    def _record_ids(self) -> set[str]:
        """The manifest's record items -- printers, drives, the software list.

        They carry no files, so they are not in the choosing list, and a restore
        that names only file items would leave them out along with everything
        else the user did untick.
        """
        manifest = self.manifest or {}
        return {
            str(item.get("id"))
            for item in manifest.get("items", [])
            if isinstance(item, dict)
            and item.get("kind") not in ("tree", "file")
            and item.get("id")
        }

    def _room_shortfall(self) -> str:
        """Say on the page, not in an error afterwards, when there is no room.

        The restore refuses either way; being told before pressing Start is the
        difference between choosing fewer items and finding out at the end of a
        page you have already left. The same sum as the restore's own, so that
        the two never disagree.
        """
        from .. import relocate  # noqa: PLC0415
        from .. import restore as restore_mod  # noqa: PLC0415

        raw = self.destination_var.get().strip()
        chosen = tuple(self.data.restore_selected)
        if not raw or self.dry_run_var.get() or not chosen:
            return ""
        destination, manifest = Path(raw), self.manifest or {}
        try:
            folders = relocate.known_folder_targets(
                manifest, destination, restore_mod.settings_environment(destination)
            )
            short = restore_mod.space_shortfall(manifest, destination, chosen, folders)
        except (OSError, ValueError):
            return ""
        if short is None:
            return ""
        return (
            f"⚠ Not enough room at {short.where}: this needs about "
            f"{humanize.bytes_(short.needed)} and {humanize.bytes_(short.free)} is "
            "free. Untick some items, or restore to another drive."
        )

    def _start_restore(self) -> None:
        from ..restore import RestoreOptions  # noqa: PLC0415

        bundle = Path(self.bundle_var.get())
        # The file has been checked and its list read; both are handed over, or
        # the restore reads the whole backup twice more before it starts.
        verdict = self._integrity.get(_file_key(bundle))
        if verdict is not None and verdict[1] and not self._salvaging(bundle):
            if not self._offer_salvage(verdict[1]):
                self._show(Step.RESTORE_CONFIRM)
                return
        total_bytes, _files = selection.selected_totals(
            self.data.restore_rows, self.data.restore_selected
        )
        self._restore_total = max(total_bytes, 1)
        self._restore_done_bytes = 0
        self.restore_bar.configure(value=0)
        # A second run -- after an error, say -- must not open on the first
        # run's last words. "6.7 GB of 6.7 GB" over an empty bar reads as
        # finished and stuck at once.
        self.restore_status.configure(text="Starting\u2026")
        self.restore_detail.configure(text="")
        options = RestoreOptions(
            bundle=bundle,
            passphrase=self.bundle_passphrase.get(),
            manifest=self.manifest,
            integrity=verdict,
            salvage=self._salvaging(bundle),
            destination=Path(self.destination_var.get()),
            dry_run=self.dry_run_var.get(),
            overwrite=self.overwrite_var.get(),
            # The records travel with the selection. They are not tick boxes --
            # the printers, the software list and the follow-ups are how a
            # restore explains itself -- but they have to be named, because
            # naming items is what tells a restore to leave the rest out.
            items=tuple(sorted(self.data.restore_selected | self._record_ids())),
            apply_settings=self.apply_settings_var.get(),
        )
        log.info(
            "restore started: %s items, %s, from %s into %s%s",
            len(self.data.restore_selected),
            humanize.bytes_(total_bytes),
            options.bundle,
            options.destination,
            " (practice run)" if options.dry_run else "",
        )
        threading.Thread(target=self._restore_worker, args=(options,), daemon=True).start()

    def _restore_worker(self, options: Any) -> None:
        from .. import restore as restore_mod  # noqa: PLC0415

        try:
            report = restore_mod.restore(
                options,
                self._worker_progress("restore-bytes"),
                **stoppable(restore_mod.restore, self._stop),
            )
            self.events.put(("restored", report))
        except Exception as exc:  # noqa: BLE001 -- surfaced in the window
            self._failed(exc)

    def _applied_lines(self, report: Any) -> list[str]:
        """The settings a restore put back, grouped by what happened to them."""
        from ..apply import Outcome  # noqa: PLC0415

        results = list(getattr(report, "applied", []) or [])
        if not results:
            return []
        applied = [r for r in results if r.outcome is Outcome.APPLIED]
        failed = [r for r in results if r.outcome is Outcome.FAILED]
        lines = ["", "Settings put back:"]
        if applied:
            lines.append("  " + ", ".join(sorted(f"{r.kind} {r.name}" for r in applied)))
        else:
            lines.append("  none — nothing in this backup needed re-applying")
        for result in failed:
            lines.append(f"  ⚠ {result.kind} {result.name}: {result.detail or 'failed'}")
        return lines

    def _software_to_install(self) -> Any:
        """The winget import this restore wrote, if it wrote one."""
        artifacts = getattr(self.restore_report, "artifacts", None)
        if artifacts is None or not getattr(artifacts, "winget_import", None):
            return None
        return artifacts

    def _render_software(self) -> None:
        from .. import reinstall as reinstall_mod  # noqa: PLC0415

        artifacts = self._software_to_install()
        if artifacts is None:
            self._software_packages = []
            self.data.software_total = 0
            self.data.software_selected = set()
            self._render_software_rows()
            self.software_text.configure(
                text="There is nothing here to install: this backup carried no "
                "software list, or nothing in it has a package."
            )
            self.software_note.configure(text="")
            return

        packages = reinstall_mod.package_identifiers(Path(str(artifacts.winget_import)))
        names = reinstall_mod.display_names(getattr(self.restore_report, "manifest", None))
        # By name, as the old machine listed them: that is how they are looked
        # for. winget's ids sort by publisher, which nobody knows by heart.
        self._software_packages = sorted(
            ((identifier, names.get(identifier.lower(), identifier)) for identifier in packages),
            key=lambda pair: pair[1].lower(),
        )
        self.data.software_total = len(packages)
        if self._software_chosen_for is not self.restore_report:
            # A new restore starts from "everything". Coming back to the page
            # -- from the last one, to install after all -- keeps what was ticked.
            self._software_chosen_for = self.restore_report
            self.data.software_selected = set(packages)
        else:
            self.data.software_selected &= set(packages)
        self._render_software_rows()
        manual = getattr(artifacts, "manual_count", 0)
        lines = [
            f"{len(packages)} application(s) can be installed for you, straight from "
            "their publishers, at today's versions."
        ]
        if manual:
            lines.append(
                f"{manual} more have no package and stay on the list at the end "
                "for you to fetch by hand."
            )
        company = getattr(artifacts, "company_count", 0)
        if company and getattr(artifacts, "company_managed", False):
            lines.append(
                f"{company} came from your organisation and are left to Company "
                "Portal; the last page has the list."
            )
        self.software_text.configure(text="\n".join(lines))

        # Said here rather than discovered halfway through, and said as the
        # thing it actually is: without the rights most of these will not
        # install at all, and saying "Windows will ask permission" invites
        # somebody to press a button that cannot work.
        if not self._can_install_programs():
            self.software_note.configure(
                text="Windows will ask for permission once when you press Install, "
                "and then nothing else will interrupt: the installers run with "
                "administrator rights, in their own window, without asking again "
                "for each program. Your files, settings and taskbar are already "
                "back either way."
            )
        else:
            self.software_note.configure(
                text="Nothing is downloaded or installed until you press Install them."
            )

    def _render_software_rows(self) -> None:
        """Redraw the list of programs with its ticks, and the count beside it."""
        chosen = self.data.software_selected
        def fill() -> None:
            for identifier, name in self._software_packages:
                self.software_tree.insert(
                    "", "end", iid=identifier,
                    values=(
                        TICKED if identifier in chosen else UNTICKED,
                        name,
                        # Not twice, when the name is all there is.
                        identifier if name != identifier else "",
                    ),
                )

        self._keep_place(self.software_tree, fill)
        total = len(self._software_packages)
        self.software_all.set(bool(total) and len(chosen) == total)
        self.software_count.configure(
            text=f"{len(chosen)} of {total} selected" if total else ""
        )
        self._refresh_buttons()

    def _on_software_click(self, event: Any) -> None:
        if self.software_tree.identify_region(event.x, event.y) != "cell":
            return
        self._toggle_software(self.software_tree.identify_row(event.y))

    def _toggle_software(self, identifier: str) -> None:
        """Tick or untick one program."""
        if not any(identifier == known for known, _name in self._software_packages):
            return
        if identifier in self.data.software_selected:
            self.data.software_selected.discard(identifier)
        else:
            self.data.software_selected.add(identifier)
        self._render_software_rows()

    def _set_all_software(self, on: bool) -> None:
        """The "All programs" box: everything, or -- unticked -- a clean slate."""
        self.data.software_selected = (
            {identifier for identifier, _name in self._software_packages} if on else set()
        )
        self._render_software_rows()

    def _chosen_packages(self, import_file: Path) -> tuple[list, bool]:
        """The packages to install, and whether that is all of them."""
        from .. import reinstall as reinstall_mod  # noqa: PLC0415

        everything = reinstall_mod.packages(import_file)
        if self._software_chosen_for is not self.restore_report:
            # The install was reached without the page being drawn for this
            # restore, so nothing has been chosen: that means everything.
            return everything, True
        wanted = reinstall_mod.chosen(everything, self.data.software_selected)
        return wanted, len(wanted) == len(everything)

    def _start_install(self) -> None:
        from .. import reinstall as reinstall_mod  # noqa: PLC0415

        artifacts = self._software_to_install()
        if artifacts is None:
            self.events.put(("installed", None))
            return
        self.install_lines = []
        self._install_stop = threading.Event()
        self.install_output.configure(state="normal")
        self.install_output.delete("1.0", "end")
        self.install_output.configure(state="disabled")
        self._install_counting = False
        self.install_bar.configure(mode="indeterminate", value=0)
        self.install_bar.start(14)
        self.install_status.configure(text="Asking winget for the first package\u2026")
        import_file = Path(str(artifacts.winget_import))
        wanted, everything = self._chosen_packages(import_file)
        log.info(
            "installing software from %s: %s", import_file,
            "all of it" if everything else f"{len(wanted)} chosen program(s)",
        )
        if not everything:
            chosen = {package.identifier for package in wanted}
            log.info("not selected: %s", ", ".join(
                package.identifier for package in reinstall_mod.packages(import_file)
                if package.identifier not in chosen
            ))
        threading.Thread(
            target=self._install_worker, args=(import_file, wanted, everything), daemon=True,
        ).start()

    def _install_worker(self, import_file: Path, wanted: list, everything: bool) -> None:
        from .. import reinstall as reinstall_mod  # noqa: PLC0415

        try:
            if not wanted:
                run = reinstall_mod.InstallRun(0)
            else:
                # An hour or two of downloads with nobody touching the machine
                # is exactly when Windows decides to sleep.
                with keepawake.KeepAwake("install"):
                    run = (
                        self._install_here(wanted, import_file.parent)
                        if self._can_install_programs()
                        else self._install_elevated(import_file, wanted, everything)
                    )
            settled = self._settled_after_install(run)
            if settled is not None:
                self.events.put(("install-settled", settled))
            self.events.put(("installed", run))
        except Exception as exc:  # noqa: BLE001 -- surfaced in the window
            log.warning("the install could not be run", exc_info=True)
            self.events.put(("install-failed", str(exc)))

    def _install_here(self, wanted: list, folder: Path) -> Any:
        """Install each package from this process, which already has the rights."""
        from .. import reinstall as reinstall_mod  # noqa: PLC0415
        from ..util import process  # noqa: PLC0415

        def runner(command: list[str], timeout: int):
            return process.stream(
                command,
                lambda line: self.events.put(("install-line", line)),
                timeout=timeout,
                cancelled=self._install_stop.is_set,
            )

        results = reinstall_mod.install_packages(
            wanted,
            runner,
            reinstall_mod.install_flags(),
            on_start=lambda index, package: self.events.put(
                ("install-progress", (index, len(wanted), package.identifier))
            ),
            on_result=lambda result: self.events.put(("install-result", result)),
            cancelled=self._install_stop.is_set,
            folder=folder,
            as_user=reinstall_mod.user_runner(folder),
        )
        stopped = self._install_stop.is_set() or any(r.outcome == "stopped" for r in results)
        return reinstall_mod.InstallRun(len(wanted), results, "stopped" if stopped else None)

    def _install_elevated(self, import_file: Path, wanted: list, everything: bool = True) -> Any:
        """Install with administrator rights, asked for here rather than earlier.

        The tick on the first page is the tidy way: agree before anything has
        been done, and the whole program comes back elevated. But somebody who
        did not tick it -- or did not know yet that there was software to
        install -- reaches this button and presses it, and restarting the
        program now would throw away the restore that just finished.

        So a helper is elevated: the console build, installing one package at
        a time (see :func:`reinstall.helper_command`). Windows asks once. The
        helper shows its progress in its own window and writes each answer to
        a file, which this reads as it goes, so this page follows along.
        """
        from .. import reinstall as reinstall_mod  # noqa: PLC0415

        total = len(wanted)
        directory = import_file.parent
        results_file = directory / reinstall_mod.RESULTS_FILE
        try:
            results_file.unlink()
        except OSError:
            pass
        # The helper reads the same list this did. When only some were ticked
        # it is told which, in a file: ninety ids are too many for a command
        # line to be a comfortable place for them.
        only = None if everything else reinstall_mod.write_selection(
            directory, [package.identifier for package in wanted]
        )
        helper = reinstall_mod.helper_command(
            import_file, results_file, directory / "install.log", only=only
        )
        self.events.put(
            ("install-line", "Asking Windows for permission to install\u2026")
        )
        handle = elevate.start_elevated(helper[0], helper[1])
        if handle is None:
            problem = elevate.last_problem
            log.info("the install helper did not start: %s", problem or "declined")
            declined = not problem or "declined" in problem
            return reinstall_mod.InstallRun(total, error="declined" if declined else problem)
        self.events.put(
            ("install-line",
             "Installing with administrator rights, in their own window. "
             "This page follows along.")
        )
        self.events.put(("install-progress", (0, total, wanted[0].identifier)))
        seen = 0

        def follow() -> None:
            nonlocal seen
            results = reinstall_mod.read_results(results_file)
            for result in results[seen:]:
                self.events.put(("install-result", result))
            if len(results) > seen and len(results) < total:
                self.events.put(
                    ("install-progress",
                     (len(results), total, wanted[len(results)].identifier))
                )
            seen = max(seen, len(results))

        def waiting() -> bool:
            follow()
            return not self._install_stop.is_set()

        code = elevate.wait_for(handle, waiting=waiting)
        follow()
        results = reinstall_mod.read_results(results_file)
        if code is None:
            # Stopped watching: the helper may well still be going.
            return reinstall_mod.InstallRun(total, results, "stopped")
        if not results:
            log.warning("the install helper wrote no results (exit %s)", code)
            return reinstall_mod.InstallRun(
                total, results,
                f"the installer stopped before installing anything (exit {code})"
                if code else "the installer stopped before installing anything",
            )
        return reinstall_mod.InstallRun(total, results)

    def _install_line(self, line: str) -> None:
        """One more line in the install's running record on the page."""
        self.install_lines.append(line)
        if not self._install_counting:
            self.install_status.configure(text=line)
        self.install_output.configure(state="normal")
        self.install_output.insert("end", line + "\n")
        # Bounded, because ninety-seven installs write thousands of lines and
        # the whole of it in a Text widget is a window that stops repainting.
        # The log keeps all of it.
        if len(self.install_lines) > 400:
            self.install_output.delete("1.0", "2.0")
        self.install_output.see("end")
        self.install_output.configure(state="disabled")

    def _stop_install(self) -> None:
        """Stop at the next line. What is installed stays installed.

        When the install is running with administrator rights, in its own
        window, this stops *watching* it -- a program without those rights
        cannot stop one that has them. Saying so beats a button that looks like
        it did something.
        """
        self._install_stop.set()
        self.install_status.configure(
            text="Stopping after the package that is running\u2026"
            if self._can_install_programs()
            else "No longer watching. Close the administrator window to stop it."
        )
        log.info("install stopped by the user")

    def _install_lines(self) -> list[str]:
        """What the install did, for the page that reports a finished restore."""
        run = self.install_result
        if run is None:
            return []
        # A standard account's "Yes" runs the installer as the administrator
        # whose password was typed, which changes what two of these lines mean.
        as_another = not self._can_install_programs() and elevate.elevation_switches_account()
        if run.unavailable and as_another:
            # winget is registered per account. It can be working for the
            # person at the screen and missing for an administrator who has
            # never signed in here -- "not on this machine" would send them to
            # install something they already have.
            return [
                "",
                "Software: nothing was installed \u2014 winget is not set up for the "
                "administrator account whose password was typed. Sign in to that "
                "account once so Windows sets it up, then press Install again; or "
                "run the command below from that account.",
            ]
        if run.unavailable:
            return [
                "",
                "Software: winget is not on this machine, so nothing was installed. "
                "Install 'App Installer' from the Microsoft Store and run the command "
                "below.",
            ]
        if run.error == "declined":
            return [
                "",
                "Software: nothing was installed \u2014 Windows was not given "
                "permission. Press Install again and choose Yes, or run the "
                "command below yourself.",
            ]
        if run.error and run.error != "stopped":
            return ["", f"\u26a0 Software: the install did not finish \u2014 {run.error}"]

        counts = run.counts
        installed = counts.get("installed", 0)
        already = counts.get("already", 0)
        missed = [r for r in run.results if r.outcome in {"failed", "not_found"}]
        untried = run.total - len(run.results)
        summary = f"{installed} of {run.total} program(s) installed"
        if already:
            summary += f", {already} already here"
        lines = ["", f"Software: {summary}."]
        if run.error == "stopped":
            if self._can_install_programs():
                lines.append(
                    "  You stopped the install. What had finished is installed"
                    + (f"; {untried} were not tried." if untried else ".")
                )
            else:
                # The elevated helper is in a window this process cannot close.
                lines.append(
                    "  You stopped watching; the install carries on in its own "
                    "window \u2014 close that window to stop it."
                )
        elif untried:
            # The installer ended before the end of its list -- its window was
            # closed, or it failed. Saying only "12 of 97 installed" would
            # leave the other 85 looking like failures with no reason.
            lines.append(
                f"  {untried} were not tried: the installer stopped early. "
                "Press Install again \u2014 what is already here is skipped."
            )
        for result in run.results:
            if result.outcome == "installed" and result.detail:
                lines.append(f"  {result.identifier}: {result.detail}")
        if missed:
            lines.append(f"  Not installed ({len(missed)}) \u2014 these need doing by hand:")
            for result in missed:
                lines.append(f"  \u26a0 {result.identifier}: {result.detail or 'failed'}")
        if installed and as_another:
            # Over-the-shoulder elevation runs as the administrator account, and
            # a program that installs per user lands in *that* profile.
            lines.append(
                "  If a program is missing from your Start menu, it installed for "
                "the administrator account whose password was typed; install it "
                "again from your own account."
            )
        return lines

    def _install_from_last_page(self) -> None:
        """Install after all, or again.

        Again means the same programs, straight away -- the usual reason is a
        mis-clicked No. After skipping it means choosing first, so it goes to
        the page with the list.
        """
        self._show(Step.SOFTWARE if self.install_result is None else Step.INSTALLING)

    def _install_again_label(self) -> str:
        """What the finished page's install button says, or "" for no button.

        Offered whenever there are programs the restore prepared that are not
        all here: the install was skipped, refused, stopped, could not start,
        or left some out. Not after one that brought everything -- a button
        that would do nothing is a question nobody needs asking.
        """
        report = self.restore_report
        if report is None or getattr(report, "dry_run", False):
            return ""
        if self._software_to_install() is None:
            return ""
        run = self.install_result
        if run is None:
            return "Install my programs now"
        unfinished = (
            run.error
            or run.total > len(run.results)
            or any(not result.present for result in run.results)
        )
        return "Install again \u2014 what is already here is skipped" if unfinished else ""

    def _settled_after_install(self, run: Any) -> list | None:
        """Ask again what the restore asked before the software existed.

        On the install's own thread: it writes registry keys and restarts
        Explorer, waiting for the desktop to come back, and a window that does
        that itself stops answering while it does. Returns the restore's
        settings with the new answers in them, or None when nothing arrived --
        asking again about programs that are still not here reports the same
        skips twice, and restarts Explorer for nothing.
        """
        from .. import afterinstall  # noqa: PLC0415

        report = self.restore_report
        artifacts = getattr(report, "artifacts", None)
        if not run.installed_any or artifacts is None:
            return None
        directory = Path(str(artifacts.directory))
        try:
            return afterinstall.settle(
                directory, directory.parent, getattr(report, "settings_env", None),
                list(getattr(report, "applied", []) or []),
                on_step=lambda title: self.events.put(
                    ("install-settling", f"Putting back {title}\u2026")
                ),
                manifest=getattr(report, "manifest", None), windhawk=False,
            )
        except Exception:  # noqa: BLE001 -- the programs are installed either way
            log.warning("could not settle after the install", exc_info=True)
            return None

    def _restore_windhawk_after_install(self) -> None:
        """Hand the Windhawk backup to Windhawk, now that it is installed.

        In the background: Windhawk reinstalls each mod, which can take a
        minute, and the page says so while it does.
        """
        from .. import apply as apply_mod  # noqa: PLC0415

        report = self.restore_report
        artifacts = getattr(report, "artifacts", None)
        if report is None or artifacts is None or self.windhawk_running:
            return
        archive = apply_mod.windhawk_archive(Path(str(artifacts.directory)))
        if archive is None:
            return
        earlier = [r for r in getattr(report, "applied", []) or [] if r.name == "Windhawk mods"]
        if earlier and earlier[-1].outcome is apply_mod.Outcome.APPLIED:
            return
        self.windhawk_running = True
        log.info("putting the Windhawk mods back")
        threading.Thread(
            target=self._windhawk_worker,
            args=(archive, getattr(report, "settings_env", None)),
            daemon=True,
        ).start()

    def _windhawk_worker(self, archive: Path, env: Any) -> None:
        from .. import apply as apply_mod  # noqa: PLC0415

        try:
            result = apply_mod.apply_windhawk(archive, env=env)
        except Exception as exc:  # noqa: BLE001 -- a line on the page, not a crash
            result = apply_mod.Result(
                "app", "Windhawk mods", apply_mod.Outcome.FAILED, str(exc)
            )
        self.events.put(("windhawk-done", result))

    def _reinstall_lines(self, report: Any) -> list[str]:
        """The software a restore prepared and deliberately did not install.

        Putting files back is what was asked for; installing software changes
        the machine in ways that are slow to undo, can want elevation, and may
        fetch different versions than were on the old one. So it is a separate
        step that shows its work and asks first -- and the command line has
        always said so at the end of a restore.

        The window said nothing at all. It wrote a winget import for 97
        applications, an Office configuration and a by-hand list into a folder
        it never named, and then offered a follow-up list whose only mention of
        software was the 167 it could *not* install. "No apps were installed"
        is not a misreading of that screen; it is the only reading available.
        """
        artifacts = getattr(report, "artifacts", None)
        if artifacts is None:
            return []
        directory = str(getattr(artifacts, "directory", ""))
        counts = []
        if getattr(artifacts, "winget_import", None) and artifacts.reinstallable_count:
            counts.append(f"{artifacts.reinstallable_count} can be reinstalled for you")
        if getattr(artifacts, "manual_count", 0):
            counts.append(f"{artifacts.manual_count} need installing by hand")
        lines = ["", "Software — nothing has been installed yet:"]
        if counts:
            lines.append("  " + ", ".join(counts))
        if getattr(artifacts, "component_count", 0):
            lines.append(
                f"  {artifacts.component_count} runtime(s) and driver(s) are listed for "
                "completeness; they arrive with whatever needs them"
            )
        if getattr(artifacts, "office_configuration", None):
            lines.append(
                "  Office comes from your organisation"
                if getattr(artifacts, "company_managed", False)
                else "  Office is installed with them, in the edition you had"
            )
        lines += self._company_lines(artifacts)
        lines.append(f"  Files: {directory}")
        # Both commands, because they are not the same one: the bare command
        # prints the plan and installs nothing, which is the whole point of it.
        program = self._program_name()
        lines.append(f'  To see the plan:  {program} reinstall "{directory}"')
        lines.append(f'  To install them:  {program} reinstall "{directory}" --apps')
        return lines

    def _company_lines(self, artifacts: Any) -> list[str]:
        """The programs the organisation installed, and who installs them now."""
        count = getattr(artifacts, "company_count", 0)
        if not count:
            return []
        if getattr(artifacts, "company_managed", False):
            return [
                f"  {count} came from your organisation (Company Portal) and are left "
                "to it: the required ones install by themselves, and the button "
                "below lists the rest, each with a link"
            ]
        return [
            f"  {count} came from your organisation (Company Portal). This PC is not "
            "managed by it, so the ones with a public version are reinstalled with "
            "the rest; the button below lists them all"
        ]

    #: More buttons than this and the rest are reached through Default apps.
    MAX_DEFAULT_APP_BUTTONS = 6

    def _defaults_plan(self) -> Any:
        """The old machine's default apps, compared with this one's -- or None."""
        from .. import defaults as defaults_mod  # noqa: PLC0415

        try:
            return defaults_mod.plan_for_report(self.restore_report)
        except Exception:  # noqa: BLE001 -- a report must not take the page down
            log.exception("could not compare default apps")
            return None

    def _render_default_apps(self) -> None:
        """The buttons that open each program's page in Default apps."""
        for button in self.default_app_buttons:
            button.destroy()
        self.default_app_buttons = []
        result = self._defaults_plan()
        self.defaults_plan = result
        if result is None or not result.pending:
            self.defaults_frame.pack_forget()
            return
        log.info(
            "default apps: %d differ (%d program(s)), %d already the same, %d need a "
            "program that is not here", result.pending, len(result.programs),
            result.already, len(result.missing),
        )
        lines = [
            f"Default apps: {result.pending} of your old choices are not set on this PC "
            "yet. Each button opens that program's page in Settings — press “Set default” there, or pick "
            "each file type, then close Settings."
        ]
        if result.missing:
            names = sorted(set(result.missing.values()))
            lines.append(
                f"Not installed here (yet), so not set: {', '.join(names[:5])}"
                + (f" and {len(names) - 5} more" if len(names) > 5 else "")
            )
        self.defaults_label.configure(text=typeset("\n".join(lines)))
        shown = result.programs[: self.MAX_DEFAULT_APP_BUTTONS]
        for program in shown:
            self._add_default_app_button(
                f"Make {program.name} the default for {program.summary()}…", program.link
            )
        if len(result.programs) > len(shown) or not shown:
            from .. import defaults as defaults_mod  # noqa: PLC0415

            self._add_default_app_button("Open Default apps…", defaults_mod.SETTINGS_PAGE)
        from .. import defaults as defaults_mod  # noqa: PLC0415

        count = defaults_mod.settable(result)
        if count:
            self.defaults_take_over_button.configure(
                text=f"Or let Windows set {'it' if count == 1 else f'all {count}'} "
                "for me at the next sign-in…"
            )
            self.defaults_take_over_button.pack(anchor="w", pady=self._px((6, 0)))
        else:
            self.defaults_take_over_button.pack_forget()
        self.defaults_frame.pack(anchor="w", fill="x", pady=self._px((0, 10)), before=self.followup_holder)

    def _add_default_app_button(self, text: str, link: str) -> None:
        button = self.ttk.Button(
            self.defaults_frame, text=text, command=lambda: self._open_default_apps(link)
        )
        button.pack(anchor="w", pady=self._px((0, 4)))
        self.default_app_buttons.append(button)

    def _take_over_defaults(self) -> None:
        """Windows' own policy sets the defaults at the next sign-in -- if asked."""
        from tkinter import messagebox  # noqa: PLC0415

        from .. import defaults as defaults_mod  # noqa: PLC0415

        result = self.defaults_plan
        env = getattr(self.restore_report, "settings_env", None)
        if result is None or env is None:
            return
        count = defaults_mod.settable(result)
        if not elevate.is_elevated():
            self.defaults_result.configure(
                text="This needs administrator rights. Start WinMigrate as administrator "
                "to use it, or use the buttons above."
            )
            return
        question = (
            f"Set {count} default app(s) the way they were on the old PC?\n\n"
            "WinMigrate gives Windows a list of them through Windows' own default-apps "
            "policy, the one organisations use. Windows applies it the next time you "
            "sign in, so sign out and back in afterwards.\n\n"
            "A few minutes after that sign-in the policy removes itself, so you can "
            "change your default apps normally again. Anyone who signs in to this PC "
            "before then gets the same defaults."
        )
        if not messagebox.askyesno("WinMigrate", question):
            log.info("default apps policy: declined")
            return
        outcome = defaults_mod.take_over(result, env)
        log.info("default apps policy: %s", outcome.message)
        self.defaults_result.configure(
            text=("\u2713 " if outcome.ok else "\u26a0 ") + outcome.message
        )
        if outcome.ok:
            self.defaults_take_over_button.configure(state="disabled")

    def _open_default_apps(self, link: str) -> None:
        from .. import defaults as defaults_mod  # noqa: PLC0415

        env = getattr(self.restore_report, "settings_env", None)
        defaults_mod.open_settings(link, env)

    def _open_company_apps(self) -> None:
        artifacts = getattr(self.restore_report, "artifacts", None)
        path = getattr(artifacts, "company_apps", None)
        if path:
            # A web page: Explorer hands it to whichever browser is the default.
            self._open_folder(Path(str(path)))

    def _program_name(self) -> str:
        """What to call this program in an instruction the user has to type.

        Not the running executable. In the window that is WinMigrate.exe, which
        is a windowed binary with no console and cannot run a command at all --
        so this used to print an instruction that opened the backup wizard.
        """
        from .. import reinstall as reinstall_mod  # noqa: PLC0415

        return reinstall_mod.console_command()

    def _open_reinstall_folder(self) -> None:
        artifacts = getattr(self.restore_report, "artifacts", None)
        if artifacts is None:
            return
        self._open_folder(Path(str(artifacts.directory)))

    #: The page is one label above the follow-up list; more than this pushes
    #: that list, and the buttons, off the bottom of the window.
    MAX_FAILURES_SHOWN = 3
    MAX_WARNINGS_SHOWN = 4

    def _render_restore_done(self) -> None:
        report = self.restore_report
        if report is None:
            self.restore_done_text.configure(text="Nothing was restored.")
            return
        verb = "Would have restored" if report.dry_run else "Restored"
        lines = [
            f"{verb} {report.restored_files:,} file(s), "
            f"{humanize.bytes_(report.restored_bytes)}",
            f"Into: {report.destination}",
        ]
        if report.skipped_existing:
            lines.append(f"Already there and identical: {report.skipped_existing:,}")
        if report.kept_existing:
            lines.append(f"Your own version kept: {report.kept_existing:,}")
        if getattr(report, "kept_both", 0):
            # Files OneDrive had not uploaded, where the new machine already had
            # a different file of that name: both are there, side by side.
            lines.append(
                f"Kept both versions, the old PC's beside yours as "
                f"\u201c(from the old PC)\u201d: {report.kept_both:,}"
            )
        if getattr(report, "replaced", 0):
            lines.append(
                f"Replaced: {report.replaced:,} (the old ones are in {report.replaced_dir})"
            )
        for name, folder in sorted((getattr(report, "relocated", None) or {}).items()):
            # Not inside "Into:", so said: otherwise that is where it is looked for.
            lines.append(f"{name} went to: {folder}")
        if report.digest_mismatches:
            lines.append(
                f"⚠ {len(report.digest_mismatches)} item(s) did not match the backup."
            )
        if report.failures:
            lines.append(f"⚠ {len(report.failures)} file(s) could not be written:")
            lines += [
                f"    {path}: {reason}"
                for path, reason in report.failures[: self.MAX_FAILURES_SHOWN]
            ]
            more = len(report.failures) - self.MAX_FAILURES_SHOWN
            if more > 0:
                lines.append(f"    and {more:,} more; the log lists them all")
        # What a restore changed beyond files, in the same place it reports the
        # files. It re-applied Wi-Fi, printers and the rest and then said
        # nothing about it, which is the one thing this tool must not do.
        lines += self._applied_lines(report)
        if self.windhawk_running:
            lines.append("  Windhawk: putting your mods back\u2026 (this can take a minute)")
        lines += self._install_lines()
        lines += self._reinstall_lines(report)
        warnings = [note for note in report.notes if note.severity is Severity.WARNING]
        for note in warnings[: self.MAX_WARNINGS_SHOWN]:
            lines += ["", f"⚠ {note.message}" + (f": {note.detail}" if note.detail else "")]
        if len(warnings) > self.MAX_WARNINGS_SHOWN:
            lines += ["", f"⚠ {len(warnings) - self.MAX_WARNINGS_SHOWN} more warning(s) in the log"]
        if report.dry_run:
            lines += ["", "This was a practice run. Nothing was written."]
        if self.log_path is not None:
            lines += ["", f"Log: {self.log_path}"]
        self.restore_done_text.configure(text=typeset("\n".join(lines)))

        if getattr(report, "artifacts", None) is not None:
            self.reinstall_button.pack(
                anchor="w", pady=self._px((0, 10)), before=self.followup_holder
            )
        else:
            self.reinstall_button.pack_forget()
        if getattr(getattr(report, "artifacts", None), "company_apps", None):
            self.company_apps_button.pack(
                anchor="w", pady=self._px((0, 10)), before=self.followup_holder
            )
        else:
            self.company_apps_button.pack_forget()
        again = self._install_again_label()
        if again:
            self.install_again_button.configure(text=again)
            self.install_again_button.pack(
                anchor="w", pady=self._px((0, 10)), before=self.followup_holder
            )
        else:
            self.install_again_button.pack_forget()
        self._render_default_apps()

        self.followup_box.configure(state="normal")
        self.followup_box.delete("1.0", "end")
        followups = report.followups or []
        if followups:
            self.followup_box.insert(
                "end",
                "These need you rather than the tool — signing in to accounts, "
                "licences, anything the operating system deliberately puts a person "
                "in front of:\n\n",
            )
            # Titles in bold, so the list reads as a list of jobs with the
            # explanation under each, rather than one block to be read in full
            # before anybody can tell how many things there are.
            self.followup_box.tag_configure(
                "title", font=(self.family, theme.BODY_SIZE, "bold")
            )
            self.followup_box.tag_configure("why", foreground=self.palette.ink_soft)
            for number, followup in enumerate(followups, start=1):
                self.followup_box.insert(
                    "end", f"{number}. {typeset(followup.title)}\n", ("title",)
                )
                if followup.why:
                    self.followup_box.insert("end", f"{typeset(followup.why)}\n", ("why",))
                for line in followup.steps:
                    self.followup_box.insert("end", f"   •  {typeset(line)}\n")
                self.followup_box.insert("end", "\n")
        else:
            self.followup_box.insert("end", "Nothing else needs doing.")
        self.followup_box.configure(state="disabled")

    # --- workers -----------------------------------------------------------
    def _config(self) -> ScanConfig:
        root = self.profile_var.get().strip()
        config = ScanConfig(profile_root=Path(root) if root else None)
        config.files_only = self.files_only.get()
        config.include_wifi = self.include_wifi.get()
        config.include_software = self.include_software.get()
        config.include_notepad = self.include_notepad.get()
        return config

    def _environment(self, config: ScanConfig) -> Environment:
        """The machine the window is actually running on.

        This used to hand back ``Environment.fixture()`` whenever the profile
        field held a path -- which it always does, because the window fills it
        in with the signed-in profile. A fixture has an empty registry and
        declares itself not to be Windows: that is what makes developing this
        off Windows possible, and on a real machine it silently switched off
        every registry-backed part of a backup. The installed-software
        inventory, Office detection, OneDrive's account, the display layouts,
        where a browser is installed -- all read nothing and reported nothing
        wrong. The command line's --profile-root really is a development
        switch, documented as one; the window's "Profile to back up" field is
        not, and sharing one helper conflated them.
        """
        root = config.profile_root
        if root is None:
            return Environment.live()
        live = Environment.live()
        if not live.is_windows or os.environ.get("WINMIGRATE_ALLOW_NON_WINDOWS") == "1":
            # A development run against a fake profile tree.
            return Environment.fixture(root)
        # A real machine. The profile's own registry, not this process's: they
        # differ when WinMigrate was started with somebody else's password.
        from .. import accounts  # noqa: PLC0415

        return accounts.for_profile(root)

    def _start_scan(self) -> None:
        config = self._config()
        log.info(
            "scan started: profile=%s files_only=%s wifi=%s software=%s notepad=%s",
            config.profile_root or "the signed-in profile",
            config.files_only,
            config.include_wifi,
            config.include_software,
            config.include_notepad,
        )
        threading.Thread(target=self._scan_worker, args=(config,), daemon=True).start()

    def _scan_worker(self, config: ScanConfig) -> None:
        try:
            env = self._environment(config)
            result = run_scan(config, env, progress=lambda text: self.events.put(("status", text)))
            self._look_up_sign_ins(env)
            self.events.put(("scanned", result))
        except Exception as exc:  # noqa: BLE001 -- surfaced in the window
            self.events.put(("error", (str(exc), traceback.format_exc())))

    def _start_capture(self) -> None:
        # What an earlier attempt's check found says nothing about this one.
        self.verify_report = None
        self.verify_failure = ""
        total_bytes, _files = selection.selected_totals(self.data.rows, self.data.selected)
        self._capture_total = max(total_bytes, 1)
        self._capture_done = 0
        self.capture_bar.configure(value=0)
        self.capture_detail.configure(text="Preparing…")
        options = CaptureOptions(
            output=Path(self.output_var.get()),
            passphrase=self.passphrase.get(),
            use_vss=self.use_vss.get(),
            compression=self.options.get("compression", "auto"),
            overwrite=self.replace_var.get(),
        )
        log.info(
            "capture started: %s items, %s, shadow copy=%s, rights=%s, to %s",
            len(self.data.selected),
            humanize.bytes_(total_bytes),
            "requested" if options.use_vss else "no",
            "administrator" if elevate.is_elevated() else "standard user",
            options.output,
        )
        threading.Thread(
            target=self._capture_worker,
            args=(
                options,
                self._config(),
                set(self.data.selected),
                self.verify_after.get(),
            ),
            daemon=True,
        ).start()

    def _capture_worker(
        self,
        options: CaptureOptions,
        config: ScanConfig,
        chosen: set[str],
        verify_after: bool = False,
    ) -> None:
        try:
            env = self._environment(config)
            plan = selection.apply(self.scan_result, chosen)
            report = capture_mod.capture(
                plan,
                options,
                config,
                env,
                self._worker_progress("bytes"),
                **stoppable(capture_mod.capture, self._stop),
            )
        except Exception as exc:  # noqa: BLE001 -- surfaced in the window
            self._failed(exc)
            return

        if verify_after:
            # Past this point the backup exists. A check that fails, or cannot
            # run at all, is news about the backup -- not a reason to throw the
            # window back to the choosing page as though nothing had been
            # written, which is what a shared try block did.
            from .. import verify as verify_mod  # noqa: PLC0415

            self._verifying = True
            self.events.put(("verifying", str(report.bundle_path)))
            checking = self._worker_progress("checking")
            try:
                # Its own event rather than an attribute on the capture report,
                # which is a slotted dataclass and rightly refuses to grow one.
                self.events.put(
                    (
                        "checked",
                        verify_mod.verify(
                            report.bundle_path,
                            options.passphrase,
                            checking,
                        ),
                    )
                )
            except Stopped:
                self.events.put(("stopped", None))
                return
            except Exception as exc:  # noqa: BLE001 -- reported on the last page
                log.error("the check could not be completed", exc_info=True)
                self.events.put(("check-failed", str(exc)))
            finally:
                self._verifying = False
        self.events.put(("captured", report))

    def _recovery_step(self) -> Step:
        """Where to land after an error: the last page the user could act on.

        Sending them to a page from the other branch, or to one whose data was
        never gathered, turns one failure into a second one.
        """
        from .wizard import as_mode  # noqa: PLC0415

        if as_mode(self.data.mode) is Mode.RESTORE:
            if self.data.bundle_open:
                return Step.RESTORE_CONFIRM
            return Step.SOURCE
        if self.data.scan_done:
            return Step.SELECT
        return Step.WELCOME

    # --- events ------------------------------------------------------------
    def _drain_events(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                try:
                    self._handle(kind, payload)
                except Exception:  # noqa: BLE001 -- see below
                    # Raised out of here, an error also stopped this loop from
                    # being scheduled again: the window kept drawing and never
                    # moved on, with nothing in the log to say why. One event
                    # handled badly is logged and the window carries on.
                    log.exception("handling %r failed", kind)
        except queue.Empty:
            pass
        if not getattr(self, "_destroyed", False):
            self.root.after(80, self._drain_events)

    def _handle(self, kind: str, payload: Any) -> None:
        from tkinter import messagebox  # noqa: PLC0415

        if kind == "stopped":
            self._destroy()
            return
        if self._closing and kind in {"error", "installed", "install-failed"}:
            # The worker is done, one way or another, and the window is only
            # still here for it.
            if kind == "error":
                log.error("%s", payload[1])
            self._destroy()
            return
        if self._closing and kind in {"captured", "restored"}:
            # It finished before it noticed. That is a result, not a wreck.
            log.info("the work finished before it could be stopped")
            self._closing = False
            self._stop.clear()
        if self._closing and kind in {"bytes", "restore-bytes"}:
            return
        if kind == "windhawk-done":
            from .. import apply as apply_mod  # noqa: PLC0415

            self.windhawk_running = False
            log.info("windhawk mods: %s %s", payload.outcome.value, payload.detail)
            if self.restore_report is not None:
                self.restore_report.applied = apply_mod.supersede(
                    getattr(self.restore_report, "applied", []) or [], [payload]
                )
            if self.step is Step.RESTORE_DONE:
                self._render_restore_done()
            return
        if kind == "bundle-checked":
            key, verdict = payload
            self._integrity_running.discard(key)
            self._integrity[key] = verdict
            log.info("integrity check of %s: %s", key[0], verdict[1] or (
                "matches its sidecar" if verdict[0] else "no sidecar to check against"))
            # Only if that file is still the one on the page.
            if self.step is Step.SOURCE and _file_key(Path(self.bundle_var.get().strip())) == key:
                self._describe_bundle()
            return
        if kind == "status":
            if self.step is Step.SCANNING:
                self.scan_status.configure(text=str(payload))
            elif self.step is Step.OPENING:
                self.open_status.configure(text=str(payload))
        elif kind == "opened":
            self.open_bar.stop()
            self.manifest = payload
            self.data.restore_rows = selection.rows_from_manifest(payload)
            self.data.restore_selected = {r.item_id for r in self.data.restore_rows}
            self.data.restore_settings = bool(self._record_ids())
            self.data.bundle_open = True
            self._show(Step.RESTORE_SELECT)
        elif kind == "open-damaged":
            self.open_bar.stop()
            if self._offer_salvage(str(payload)):
                self.open_status.configure(text="Reading what is left of it\u2026")
                self.open_bar.start(14)
                self._start_open()
            else:
                self._show(Step.SOURCE)
        elif kind == "open-failed":
            self.open_bar.stop()
            # Almost always a mistyped passphrase, so it goes back to the field
            # rather than to a dialog that has to be dismissed first.
            messagebox.showerror(
                "WinMigrate",
                f"The backup could not be opened.\n\n{payload}\n\n"
                "The most likely reason is the password.",
            )
            self._show(Step.SOURCE)
        elif kind == "restore-bytes":
            title, size = payload
            self._restore_done_bytes += size
            self.restore_bar.configure(
                value=min(1000, int(self._restore_done_bytes / self._restore_total * 1000))
            )
            self.restore_status.configure(
                text=f"{humanize.bytes_(self._restore_done_bytes)} of "
                f"{humanize.bytes_(self._restore_total)}"
            )
            self.restore_detail.configure(text=str(title))
        elif kind == "restored":
            log.info(
                "restore finished: %s files (%s), %s already the same, %s kept, %s failed, in %s",
                payload.restored_files,
                humanize.bytes_(payload.restored_bytes),
                payload.skipped_existing,
                payload.kept_existing,
                len(payload.failures),
                humanize.duration(payload.duration_seconds),
            )
            self.restore_bar.configure(value=1000)
            self.restore_report = payload
            self.data.restore_done = True
            # Straight past the software page when there is no software: an
            # empty page between the work and the result is a step backwards.
            self._show(
                Step.SOFTWARE if self._software_to_install() else Step.RESTORE_DONE
            )
        elif kind == "install-settling":
            self.install_status.configure(text=str(payload))
        elif kind == "install-settled":
            if self.restore_report is not None:
                self.restore_report.applied = payload
        elif kind == "install-line":
            self._install_line(str(payload))
        elif kind == "install-progress":
            index, total, identifier = payload
            # Once there is a count, the bar is the count and the line under it
            # names the program; winget's own chatter goes to the box below.
            self._install_counting = True
            self.install_bar.stop()
            self.install_bar.configure(mode="determinate", maximum=max(total, 1), value=index)
            self.install_status.configure(
                text=f"Installing {identifier} \u2014 {index + 1} of {total}"
            )
        elif kind == "install-result":
            marks = {"installed": "\u2713", "already": "\u2713"}
            mark = marks.get(payload.outcome, "\u26a0")
            words = {
                "installed": "installed", "already": "already here",
                "not_found": "not in winget", "stopped": "stopped",
            }.get(payload.outcome, "not installed")
            detail = f" \u2014 {payload.detail}" if payload.detail and payload.outcome not in {
                "already", "stopped"} else ""
            self._install_line(f"{mark} {payload.identifier}: {words}{detail}")
        elif kind == "installed":
            self.install_bar.stop()
            self.install_result = payload
            if payload is not None:
                log.info(
                    "install finished: %s of %s tried; %s%s",
                    len(payload.results), payload.total,
                    ", ".join(f"{count} {outcome}" for outcome, count
                              in sorted(payload.counts.items())) or "nothing",
                    f" ({payload.error})" if payload.error else "",
                )
            self._restore_windhawk_after_install()
            self._show(Step.RESTORE_DONE)
        elif kind == "install-failed":
            self.install_bar.stop()
            self.install_result = None
            self._show(Step.RESTORE_DONE)
            self.restore_done_text.configure(
                text=self.restore_done_text.cget("text")
                + f"\n\n\u26a0 The install could not be started: {payload}"
            )
        elif kind == "bytes":
            title, size = payload
            self._capture_done += size
            self.capture_bar.configure(
                value=min(1000, int(self._capture_done / self._capture_total * 1000))
            )
            self.capture_status.configure(
                text=f"{humanize.bytes_(self._capture_done)} of "
                f"{humanize.bytes_(self._capture_total)}"
            )
            self.capture_detail.configure(text=str(title))
        elif kind == "verifying":
            self.capture_bar.configure(value=1000)
            self.capture_status.configure(text="Checking the backup")
            self.capture_detail.configure(
                text="Reading it back and comparing every file against what was recorded."
            )
        elif kind == "checking":
            self.capture_detail.configure(text=f"Checking {Path(str(payload[0])).name}")
        elif kind == "check-failed":
            self.verify_failure = str(payload)
        elif kind == "checked":
            self.verify_report = payload
            log.info(
                "check finished: %s file(s), %s mismatch(es), %s missing",
                payload.files_checked,
                len(payload.mismatches),
                len(payload.missing),
            )
        elif kind == "folder-added":
            self._folder_added(*payload)
        elif kind == "scanned":
            # A new scan is a new plan, and nothing staged against the old one
            # is in it. Chief among them the password exports: keeping those
            # records would have the last page claim they travelled and offer
            # to delete the only plaintext copy of passwords that are not in
            # the bundle at all.
            # The browsers found belong to the profile that was scanned. Looking
            # them up again costs a few file reads and is the difference between
            # a page describing this profile and one describing the last.
            self.password_state_known = False
            self.password_targets = []
            self.password_targets_by_key = {}
            self.password_cloud_accounts = []
            if self.data.passwords_added:
                log.info(
                    "dropping %s staged password export(s): the profile was scanned again",
                    len(self.data.passwords_added),
                )
                self.data.passwords_added.clear()
            totals = payload.totals()
            log.info(
                "scan finished: %s items, %s to capture",
                len(payload.items),
                humanize.bytes_(totals.capture_bytes),
            )
            self.scan_bar.stop()
            self.scan_result = payload
            self.data.rows = selection.rows_for(payload)
            self.data.selected = {r.item_id for r in self.data.rows if r.selected}
            self.data.scan_done = True
            self._show(Step.SELECT)
        elif kind == "captured":
            log.info(
                "capture finished: %s (%s) in %s",
                payload.bundle_path,
                humanize.bytes_(payload.bundle_bytes),
                humanize.duration(payload.duration_seconds),
            )
            self.capture_bar.configure(value=1000)
            self.capture_report = payload
            self.data.capture_done = True
            self._show(Step.DONE)
        elif kind == "error":
            message, detail = payload
            self.scan_bar.stop()
            self.open_bar.stop()
            log.error("%s", detail)
            messagebox.showerror("WinMigrate", message)
            self._show(self._recovery_step())
