"""Nothing in the test suite may touch the computer it runs on.

Twelve tests used to press the window's Install button and leave the rest to
chance. On the build agent, which is always an administrator, they met a fake.
On an ordinary PC they asked for administrator rights, a dozen times over, and
where somebody said yes they installed real programs.

So this does not depend on each test remembering. Python reports every program
it starts, every registry value it writes and every Windows function it looks up
to an "audit hook", and this one refuses. The refusal is an ``OSError``, which
the program is written to survive; the attempt is recorded, and the test that
made it fails (see ``_leaves_the_computer_alone`` in conftest.py).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


class Refused(PermissionError):
    """A test reached for the real computer."""


#: Programs that change nothing, which the tests of running a program run.
HARMLESS = {"echo", "whoami"}
#: Python's own ``platform`` module asks cmd for the Windows version.
VERSION_QUESTION = "ver"

REGISTRY_WRITES = {
    "winreg.CreateKey", "winreg.DeleteKey", "winreg.DeleteValue",
    "winreg.SetValue", "winreg.LoadKey",
}

#: Functions that raise a prompt, change a setting, start something, or put up a
#: message box that waits for a person who is not there.
WINDOWS_FUNCTIONS = {
    "ShellExecuteW", "ShellExecuteA", "ShellExecuteExW", "ShellExecuteExA",
    "CreateProcessW", "CreateProcessAsUserW", "CreateProcessWithTokenW",
    "CreateProcessWithLogonW", "SystemParametersInfoW", "SetSysColors",
    "SendMessageTimeoutW", "MessageBoxW", "ExitWindowsEx",
}

#: What the running test tried, newest last.
attempts: list[str] = []
_watching = False


def _is_harmless(executable: object, arguments: object) -> bool:
    if isinstance(arguments, (list, tuple)):
        words = [str(word) for word in arguments]
    else:
        words = str(arguments or "").split()
    program = str(executable or (words[0] if words else "")).strip('"')
    name = Path(program.replace("\\", "/")).name.lower().removesuffix(".exe")
    if program == sys.executable or (words and words[0].strip('"') == sys.executable):
        return True
    if name in HARMLESS or name.startswith("python"):
        return True
    if name == "cmd" and words and words[-1].strip('"') == VERSION_QUESTION:
        return True
    # A name nothing answers to, for the tests of a missing program.
    return "not-a-real" in name or "no-such" in name


def _refuse(what: str) -> None:
    attempts.append(what)
    raise Refused(f"the tests may not touch this computer: {what}")


def _hook(event: str, arguments: tuple) -> None:
    if not _watching:
        return
    if event == "subprocess.Popen":
        if not _is_harmless(arguments[0], arguments[1]):
            _refuse(f"start {arguments[1]}")
    elif event in ("os.startfile", "os.startfile/2", "os.system"):
        _refuse(f"{event} {arguments[0]}")
    elif event in REGISTRY_WRITES:
        _refuse(f"{event} {arguments[1:]}")
    elif event == "ctypes.dlsym" and arguments[1] in WINDOWS_FUNCTIONS:
        _refuse(f"call {arguments[1]}")


def watch() -> None:
    """Start refusing. An audit hook cannot be removed, so it is added once."""
    global _watching
    if not _watching:
        _watching = True
        sys.addaudithook(_hook)


def scratch(folder: Path) -> str:
    """A temporary folder of the test's own, for what the program leaves in one."""
    made = folder / "temp"
    made.mkdir(exist_ok=True)
    return os.fspath(made)
