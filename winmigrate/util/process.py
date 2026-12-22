"""Running external Windows tools, with failure treated as information.

``winget``, ``powershell`` and ``cscript`` are all optional in practice: a
machine may not have the App Installer, PowerShell may be locked down, Office
may not be installed. None of that is an error -- it just means a smaller
inventory -- so every call here returns a result object describing what
happened rather than raising, and the scan records it as a note.

Commands are always passed as argument lists, never through a shell.
"""

from __future__ import annotations

import logging
import subprocess
import sys
from dataclasses import dataclass

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 120


def no_window_flags() -> int:
    """``creationflags`` that keep a console program from opening a window.

    The window build has no console of its own, so every ``powershell.exe``,
    ``reg.exe`` or ``winget`` it starts is given a brand new one by Windows: a
    black window that flashes up over the wizard, sometimes dozens of them in a
    row while the scan looks for files. The output is captured anyway, so the
    window shows nothing anybody needs. ``CREATE_NO_WINDOW`` starts the program
    with no console window at all; it has no effect on a program that opens a
    window of its own, such as Explorer. Zero off Windows.
    """
    if sys.platform != "win32":
        return 0
    return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


@dataclass(slots=True)
class CommandResult:
    """The outcome of one external command."""

    command: list[str]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    error: str | None = None       # set when the command could not run at all

    @property
    def ok(self) -> bool:
        return self.error is None and self.returncode == 0

    @property
    def unavailable(self) -> bool:
        """True when the tool itself is missing, as opposed to failing."""
        return self.error is not None and "not found" in self.error.lower()

    def summary(self) -> str:
        if self.error:
            return self.error
        if self.returncode:
            first = (self.stderr or self.stdout).strip().splitlines()
            return f"exit {self.returncode}: {first[0] if first else 'no output'}"
        return "ok"


def run(
    command: list[str],
    timeout: int = DEFAULT_TIMEOUT,
    input_text: str | None = None,
) -> CommandResult:
    """Run a command, capturing output. Never raises for the command's sake."""
    log.debug("running: %s", " ".join(command))
    try:
        completed = subprocess.run(  # noqa: S603 -- argument list, no shell
            command,
            capture_output=True,
            timeout=timeout,
            input=input_text.encode("utf-8") if input_text is not None else None,
            check=False,
            creationflags=no_window_flags(),
        )
    except FileNotFoundError:
        return CommandResult(command, None, error=f"{command[0]} not found on this machine")
    except PermissionError as exc:
        return CommandResult(command, None, error=f"{command[0]} could not be run: {exc}")
    except subprocess.TimeoutExpired:
        return CommandResult(command, None, error=f"{command[0]} timed out after {timeout}s")
    except OSError as exc:  # pragma: no cover -- platform-specific launch failures
        return CommandResult(command, None, error=f"{command[0]} could not be run: {exc}")
    return CommandResult(
        command,
        completed.returncode,
        decode(completed.stdout),
        decode(completed.stderr),
    )


#: Tried in order, once UTF-16 has been ruled out. Console tools on Windows are
#: not reliably UTF-8: most write the console's own code page ("oem", which is
#: 850 on a German or French machine), a few the ANSI one.
#:
#: UTF-16 is deliberately not in this list. Almost any text of an even length
#: is *valid* UTF-16, so trying it before the legacy code pages turned "Müller"
#: into three Chinese characters. It announces itself, with a byte order mark
#: or with null bytes, and is only used when it does.
DECODINGS = (
    ("utf-8-sig", "oem", "cp1252") if sys.platform == "win32" else ("utf-8-sig", "cp1252")
)


def decode(data: bytes | str | None) -> str:
    """Decode tool output, trying the encodings Windows actually produces."""
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    if not data:
        return ""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in data[:64]:
        # A byte order mark or interleaved null bytes mean UTF-16; utf-8 would
        # yield mojibake.
        for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
            try:
                return data.decode(encoding)
            except (UnicodeDecodeError, LookupError):
                continue
    for encoding in DECODINGS:
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def use_system_dll_path() -> None:
    """Stop programs started from here inheriting this one's private DLL folder.

    PyInstaller's launcher points the DLL search path at the folder it unpacked
    itself into, and Windows hands that setting on to every child process. An
    installer, a browser or Explorer started from here would look for its DLLs
    among this program's copies first, and could load the wrong version of one.

    So the setting is cleared once, at start, before anything is launched. The
    folder is added back for this process alone: ``add_dll_directory`` is not
    inherited. Does nothing outside a frozen Windows build.
    """
    folder = getattr(sys, "_MEIPASS", None)
    if sys.platform != "win32" or not folder:
        return
    try:  # pragma: no cover -- only in the built executable
        import ctypes  # noqa: PLC0415
        import os  # noqa: PLC0415

        os.add_dll_directory(folder)
        ctypes.windll.kernel32.SetDllDirectoryW(None)
    except Exception:  # noqa: BLE001 -- it worked this way for a long time
        log.debug("could not reset the DLL search path", exc_info=True)


#: Asks PowerShell to write UTF-8. Left to itself it writes the console's code
#: page, and a character that page does not have arrives as a question mark.
UTF8_OUTPUT = "try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }; "


def powershell(script: str, timeout: int = DEFAULT_TIMEOUT) -> CommandResult:
    """Run a PowerShell snippet with profiles and prompts disabled."""
    return run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            UTF8_OUTPUT + script,
        ],
        timeout=timeout,
    )


def spawn(command: list[str]) -> str | None:
    """Start a program and do not wait for it. Returns an error, or None.

    For a program meant to outlive this one: a shell, a browser, a dialog.
    :func:`run` cannot do it, and the way it fails is worth spelling out
    because it looks like nothing at all.

    ``run`` captures output, so the child is given a pipe this process reads
    until end-of-file. End-of-file comes when every handle to the write end is
    closed -- not when the child exits. Start a long-lived program through a
    launcher and the launcher exits immediately while the program it started
    keeps the pipe, so the read never ends. Worse, when the timeout fires,
    ``subprocess.run`` kills the child it started and then waits on that same
    pipe *again*, with no timeout, which is a hang with nothing to end it.

    That is exactly how restarting Explorer stopped a restore dead: taskkill
    returned, ``cmd /c start "" explorer.exe`` returned, Explorer held the
    pipe, and the log simply stopped.

    So: no pipes at all. Nothing to inherit, nothing to read, nothing to wait
    for.
    """
    log.debug("starting: %s", " ".join(command))
    try:
        subprocess.Popen(  # noqa: S603 -- argument list, no shell
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=no_window_flags(),
        )
    except FileNotFoundError:
        return f"{command[0]} not found on this machine"
    except (OSError, ValueError) as exc:
        return f"{command[0]} could not be started: {exc}"
    return None


#: How long after a program exits its output is still waited for. Long enough
#: for the last lines to arrive, short enough not to be noticed.
EXIT_GRACE_SECONDS = 1.0


def run_visible(command: list[str], timeout: int = DEFAULT_TIMEOUT) -> CommandResult:
    """Run a command in this console, showing its output rather than capturing it.

    For a long job somebody is watching -- a ``winget install`` in the
    administrator window. Its progress is the thing they are there to see, and
    there are no pipes: nothing for an installer's children to inherit and
    hold open, which is what makes :func:`run` unsafe for an installer (see
    :func:`spawn`). The exit code is the whole answer.
    """
    log.debug("running in the console: %s", " ".join(command))
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL)  # noqa: S603
    except FileNotFoundError:
        return CommandResult(command, None, error=f"{command[0]} not found on this machine")
    except (PermissionError, OSError) as exc:
        return CommandResult(command, None, error=f"{command[0]} could not be run: {exc}")
    try:
        return CommandResult(command, process.wait(timeout=timeout))
    except subprocess.TimeoutExpired:
        _end(process)
        return CommandResult(command, None, error=f"{command[0]} timed out after {timeout}s")
    except KeyboardInterrupt:
        _end(process)
        raise


def stream(
    command: list[str],
    on_line,
    timeout: int = DEFAULT_TIMEOUT,
    cancelled=None,
) -> CommandResult:
    """Run a command, handing each line of its output over as it arrives.

    :func:`run` captures everything and returns at the end, which is right for
    a tool that answers in under a second and wrong for one that installs
    ninety-seven applications. A window watching that happen needs the output
    while it is happening, or it is a progress bar with nothing behind it.

    ``on_line`` is called for every complete line, and is not allowed to stop
    the run: it goes to a queue the window drains, and an exception there would
    kill the install rather than the label it failed to write. ``cancelled`` is
    asked between reads, so Stop takes effect at the next line rather than at
    the end of a two-hour import.

    Output is decoded incrementally, so a multi-byte character split across two
    reads does not become two replacement characters. Lines are split on CR as
    well as LF: a console progress indicator rewrites one line with carriage
    returns, and waiting for an LF that never comes shows nothing at all.
    """
    import codecs  # noqa: PLC0415
    import time  # noqa: PLC0415

    log.debug("streaming: %s", " ".join(command))
    try:
        process = subprocess.Popen(  # noqa: S603 -- argument list, no shell
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            bufsize=0,
            creationflags=no_window_flags(),
        )
    except FileNotFoundError:
        return CommandResult(command, None, error=f"{command[0]} not found on this machine")
    except (PermissionError, OSError) as exc:
        return CommandResult(command, None, error=f"{command[0]} could not be run: {exc}")

    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    collected: list[str] = []
    pending = ""
    deadline = time.monotonic() + timeout
    stopped = False

    def emit(line: str) -> None:
        text = line.strip()
        if not text:
            return
        collected.append(text)
        try:
            on_line(text)
        except Exception:  # noqa: BLE001 -- a label must never end an install
            log.debug("the output handler raised; continuing", exc_info=True)

    # The read happens on its own thread and the chunks come back through a
    # queue, so that a program which has gone quiet -- or one whose output pipe
    # a grandchild is holding open -- cannot stall this loop. Reading inline
    # blocks in read() until something arrives, which means Stop is not checked,
    # the deadline is not checked, and an installer that outlives the installer
    # that spawned it freezes the page it is reporting to. Same shape as the
    # hang in run(); see spawn().
    import queue  # noqa: PLC0415
    import threading  # noqa: PLC0415

    chunks: queue.Queue = queue.Queue(maxsize=256)

    def read_into_queue() -> None:
        try:
            while True:
                data = process.stdout.read(4096)
                if not data:
                    break
                chunks.put(data)
        except Exception:  # noqa: BLE001 -- the pipe going away is an ending
            pass
        finally:
            chunks.put(None)

    reader = threading.Thread(target=read_into_queue, daemon=True)
    reader.start()

    timed_out = False
    ended = False
    quiet_since_exit: float | None = None
    try:
        while not ended:
            try:
                chunk = chunks.get(timeout=0.2)
            except queue.Empty:
                chunk = b""
            if chunk:
                quiet_since_exit = None
            elif chunk is not None and process.poll() is not None:
                # It has exited and its pipe is still open: something it
                # started -- an installer that launches the program it just
                # installed -- inherited the pipe and is holding it. The
                # program this was asked to run is finished, and waiting for a
                # stranger to close a pipe is how one package cost the full
                # timeout and was then reported as having timed out.
                now = time.monotonic()
                if quiet_since_exit is None:
                    quiet_since_exit = now
                elif now - quiet_since_exit >= EXIT_GRACE_SECONDS:
                    ended = True
            if chunk is None:
                ended = True
            elif chunk:
                pending += decoder.decode(chunk)
                pending = pending.replace("\r\n", "\n").replace("\r", "\n")
                while "\n" in pending:
                    line, pending = pending.split("\n", 1)
                    emit(line)
            # Asked every time round, whether or not anything arrived: that is
            # the whole point of reading on another thread.
            if cancelled is not None and cancelled():
                stopped = True
                break
            if time.monotonic() > deadline:
                timed_out = True
                break
    finally:
        pending += decoder.decode(b"", final=True)
        emit(pending)
        if stopped or timed_out:
            _end(process)
        else:
            # Its output ended, which is not quite the same as it having
            # exited. Waiting is the difference between reading its exit code
            # and killing a program that had finished.
            try:
                process.wait(timeout=30)
            except Exception:  # noqa: BLE001
                _end(process)

    if stopped:
        return CommandResult(command, None, "\n".join(collected), error="stopped")
    if timed_out:
        return CommandResult(
            command, None, "\n".join(collected),
            error=f"{command[0]} timed out after {timeout}s",
        )
    return CommandResult(command, process.poll(), "\n".join(collected))


def _end(process) -> None:
    """Ask the process to stop, then insist. Never raises."""
    for stop in (process.terminate, process.kill):
        try:
            stop()
            process.wait(timeout=5)
            return
        except Exception:  # noqa: BLE001 -- it may already be gone
            continue
