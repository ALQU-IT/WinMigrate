"""Starting a program as the person sitting at the machine.

WinMigrate asks for administrator rights once, at the start, because a shadow
copy needs them -- so by the time the wizard reaches the browser password page
it is usually running elevated. That turns out to matter for one thing: opening
the user's browser.

An elevated process launching ``brave.exe`` does not reach the Brave the user
already has open. Chromium keeps one instance per profile, and the running one
is theirs at medium integrity; the elevated launch cannot hand its command line
across that boundary, cannot take the profile lock either, and the visible
result is a browser window that comes to the front **without going anywhere**.

That was half of "it opens the browser, but it doesn't go to the link". The
other half is not a privilege problem at all and is not solved here: Chromium
refuses to navigate to its own internal pages on another program's say-so, so
the address has to be one it accepts. See
:data:`winmigrate.passwords.LANDING_PAGES`.

The fix is to launch it as the user rather than as the administrator, which is
a step *down* in privilege and the right way round in every sense: the browser
should not be running elevated, and a de-elevated launch talks to the instance
the user already has. Windows has no single call for it; the standard technique
is to borrow the token of the process that owns the desktop -- the shell,
usually explorer.exe -- and start the program with that.

Everything here fails soft. A failure means the caller falls back to launching
normally, and past that to telling the user the address, which is a page they
can reach themselves.
"""

from __future__ import annotations

import logging
import subprocess
import sys
from pathlib import Path

log = logging.getLogger(__name__)

#: DuplicateTokenEx / CreateProcessWithTokenW constants, named rather than
#: spelled as magic numbers at the call site.
_TOKEN_DUPLICATE = 0x0002
_TOKEN_QUERY = 0x0008
_TOKEN_ASSIGN_PRIMARY = 0x0001
_MAXIMUM_ALLOWED = 0x02000000
_SECURITY_IMPERSONATION = 2
_TOKEN_PRIMARY = 1
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_CREATE_NEW_CONSOLE = 0x00000010
_CREATE_NO_WINDOW = 0x08000000
_STARTF_USESHOWWINDOW = 0x00000001
_WAIT_TIMEOUT = 0x00000102


def is_windows() -> bool:
    return sys.platform == "win32"


def is_elevated() -> bool:
    from . import vss  # noqa: PLC0415 -- the same check the capture makes

    return vss.is_elevated()


def quote(argument: str) -> str:
    """Quote one argument for a Windows command line."""
    if not argument:
        return '""'
    if not any(character in argument for character in ' \t"'):
        return argument
    return '"' + argument.replace('"', r"\"") + '"'


def launch(executable: Path, arguments: list[str]) -> bool:
    """Start ``executable``, as the signed-in user when this process is elevated.

    Returns True when a process was started. The de-elevated path is tried first
    and only when it is needed; if it cannot be taken, this falls back to an
    ordinary launch rather than refusing, because an elevated browser that at
    least opens is better than no browser at all.
    """
    if not is_windows():
        return False
    if is_elevated() and launch_as_shell_user(executable, arguments):
        log.info("launched %s as the signed-in user", executable.name)
        return True
    try:
        # No shell and no "start": the program resolves its own arguments, and
        # nothing passes through a command interpreter that could reinterpret
        # them.
        subprocess.Popen(  # noqa: S603 -- a fixed executable, resolved by the caller
            [str(executable), *arguments],
            close_fds=True,
        )
        return True
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("could not launch %s: %s", executable, exc)
        return False


def launch_as_shell_user(executable: Path, arguments: list[str]) -> bool:
    """Start a program with the desktop owner's token. True when it started."""
    user = ShellUser.borrow()
    if user is None:
        return False
    try:
        return user.start(executable, arguments)
    finally:
        user.close()


class ShellUser:
    """The desktop owner's identity, borrowed to start programs with.

    The desktop owner is whoever the shell is running as -- the person at the
    keyboard -- found through the shell window rather than by guessing at a
    session id. Borrowing a token needs SeImpersonatePrivilege, which an
    elevated process has and an ordinary one does not, so this is only ever
    useful in the case it exists for.

    Borrowing and starting are separate because Explorer's own restart needs
    them to be: once Explorer has been stopped there is no shell to ask.
    """

    def __init__(self, token) -> None:
        self._token = token

    @classmethod
    def borrow(cls) -> "ShellUser | None":
        """The desktop owner's token, or None when there is none to be had."""
        if not is_windows():
            return None
        import ctypes  # noqa: PLC0415
        from ctypes import wintypes  # noqa: PLC0415

        kernel32, advapi32 = _libraries()
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetWindowThreadProcessId.argtypes = [
            wintypes.HWND, ctypes.POINTER(wintypes.DWORD)
        ]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD

        shell_pid = _shell_process_id(user32, wintypes)
        if not shell_pid:
            log.info("no shell window, so no user token to borrow")
            return None
        process = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, shell_pid)
        if not process:
            log.info("could not open the shell process: %s", ctypes.get_last_error())
            return None
        token = wintypes.HANDLE()
        try:
            access = _TOKEN_DUPLICATE | _TOKEN_QUERY | _TOKEN_ASSIGN_PRIMARY
            if not advapi32.OpenProcessToken(process, access, ctypes.byref(token)):
                log.info("could not open the shell's token: %s", ctypes.get_last_error())
                return None
            duplicate = wintypes.HANDLE()
            if not advapi32.DuplicateTokenEx(
                token, _MAXIMUM_ALLOWED, None, _SECURITY_IMPERSONATION,
                _TOKEN_PRIMARY, ctypes.byref(duplicate),
            ):
                log.info("could not duplicate the shell's token: %s", ctypes.get_last_error())
                return None
            return cls(duplicate)
        finally:
            if token.value:
                kernel32.CloseHandle(token)
            kernel32.CloseHandle(process)

    def close(self) -> None:
        if self._token is not None:
            _libraries()[0].CloseHandle(self._token)
            self._token = None

    def start(self, executable: Path, arguments: list[str]) -> bool:
        """Start a program and leave it running."""
        started = self._create([str(executable), *arguments], executable, hidden=False)
        if started is None:
            return False
        _libraries()[0].CloseHandle(started[0])
        return True

    def run(
        self, command_line: str, executable: Path, timeout: float, cancelled=None
    ) -> "int | str":
        """Run a program out of sight and wait. Its exit code, or what went wrong."""
        import ctypes  # noqa: PLC0415
        import time  # noqa: PLC0415
        from ctypes import wintypes  # noqa: PLC0415

        started = self._create(command_line, executable, hidden=True)
        if started is None:
            return "could not be started as the signed-in user"
        process, pid = started
        kernel32 = _libraries()[0]
        deadline = time.monotonic() + timeout
        try:
            while kernel32.WaitForSingleObject(process, 250) == _WAIT_TIMEOUT:
                stop = cancelled is not None and cancelled()
                if stop or time.monotonic() > deadline:
                    # The tree, because what is being waited for is a child of it.
                    subprocess.run(  # noqa: S603, S607 -- a process this one started
                        ["taskkill", "/f", "/t", "/pid", str(pid)],
                        capture_output=True, check=False, timeout=30,
                        creationflags=_CREATE_NO_WINDOW,
                    )
                    return "stopped" if stop else f"timed out after {timeout:.0f}s"
            code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(process, ctypes.byref(code)):
                return "its answer could not be read"
            return int(code.value)
        finally:
            kernel32.CloseHandle(process)

    def _create(self, command, executable: Path, hidden: bool):
        """(process handle, process id), or None. The caller closes the handle."""
        import ctypes  # noqa: PLC0415
        from ctypes import wintypes  # noqa: PLC0415

        class STARTUPINFOW(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("lpReserved", wintypes.LPWSTR),
                ("lpDesktop", wintypes.LPWSTR),
                ("lpTitle", wintypes.LPWSTR),
                ("dwX", wintypes.DWORD),
                ("dwY", wintypes.DWORD),
                ("dwXSize", wintypes.DWORD),
                ("dwYSize", wintypes.DWORD),
                ("dwXCountChars", wintypes.DWORD),
                ("dwYCountChars", wintypes.DWORD),
                ("dwFillAttribute", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD),
                ("cbReserved2", wintypes.WORD),
                ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
                ("hStdInput", wintypes.HANDLE),
                ("hStdOutput", wintypes.HANDLE),
                ("hStdError", wintypes.HANDLE),
            ]

        class PROCESS_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("hProcess", wintypes.HANDLE),
                ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD),
                ("dwThreadId", wintypes.DWORD),
            ]

        kernel32, advapi32 = _libraries()
        create = advapi32.CreateProcessWithTokenW
        create.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPWSTR,
            wintypes.DWORD, wintypes.LPVOID, wintypes.LPCWSTR,
            ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
        ]
        create.restype = wintypes.BOOL
        startup = STARTUPINFOW()
        startup.cb = ctypes.sizeof(STARTUPINFOW)
        if hidden:
            startup.dwFlags = _STARTF_USESHOWWINDOW  # and wShowWindow 0: hidden
        information = PROCESS_INFORMATION()
        line = command if isinstance(command, str) else " ".join(quote(p) for p in command)
        try:
            started = create(
                self._token, 0, str(executable), ctypes.create_unicode_buffer(line),
                _CREATE_NEW_CONSOLE, None, str(executable.parent),
                ctypes.byref(startup), ctypes.byref(information),
            )
        except OSError as exc:  # pragma: no cover -- Windows-only failure path
            log.warning("could not start %s as the user: %s", executable.name, exc)
            return None
        if not started:
            log.info("could not start %s as the user: %s", executable.name,
                     ctypes.get_last_error())
            return None
        kernel32.CloseHandle(information.hThread)
        return information.hProcess, int(information.dwProcessId)


def _libraries():
    """kernel32 and advapi32, with the calls :class:`ShellUser` makes declared."""
    import ctypes  # noqa: PLC0415
    from ctypes import wintypes  # noqa: PLC0415

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    # Declared rather than left to ctypes' default int conversion: a handle is
    # pointer-sized, and a 64-bit one passed as a C int is a different handle.
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.DuplicateTokenEx.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, ctypes.c_int,
        ctypes.c_int, ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.DuplicateTokenEx.restype = wintypes.BOOL
    return kernel32, advapi32


def command_script(command: list[str], output: Path) -> str:
    """A batch file that runs ``command`` and sends what it prints to ``output``.

    A batch file has its own rules on top of the program's: ``%`` starts a
    variable, and ``&``, ``|`` and the rest are syntax outside quotes. So every
    argument that is not plain is quoted, and an argument no quoting makes safe
    is refused rather than passed on.
    """
    import re  # noqa: PLC0415

    words = []
    for argument in command:
        if any(character in argument for character in '"\r\n\x00'):
            raise ValueError("an argument holds a character a batch file cannot carry")
        plain = re.fullmatch(r"[\w.:/\\+-]+", argument, re.ASCII)
        # A backslash before the closing quote would escape it.
        tail = "\\" if argument.endswith("\\") and not plain else ""
        words.append((argument if plain else f'"{argument}{tail}"').replace("%", "%%"))
    where = str(output).replace("%", "%%")
    return (
        "@echo off\r\nchcp 65001 >nul\r\n"
        f'{" ".join(words)} >"{where}" 2>&1\r\n'
        "exit /b %errorlevel%\r\n"
    )


def run_as_shell_user(command: list[str], folder: Path, timeout: float, cancelled=None):
    """Run a command as the desktop's owner and wait for it.

    For the few things that go wrong *because* this process is elevated: a
    network drive only the elevated session can see, a package that refuses to
    install as administrator. ``folder`` is somewhere both of them can reach.

    Returns a :class:`~winmigrate.util.process.CommandResult`, or None when it
    could not even be tried.
    """
    import os  # noqa: PLC0415
    import shutil  # noqa: PLC0415
    import uuid  # noqa: PLC0415

    from .util import process  # noqa: PLC0415

    user = ShellUser.borrow()
    if user is None:
        return None
    # Made by hand rather than with tempfile, whose folders are closed to
    # everybody but their creator -- the elevated half of the account.
    work = folder / f"WinMigrate-run-{uuid.uuid4().hex}"
    try:
        work.mkdir(parents=True)
        output = work / "output.txt"
        script = work / "run.cmd"
        script.write_text(command_script(command, output), encoding="utf-8", newline="")
        shell = Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32" / "cmd.exe"
        answer = user.run(f'"{shell}" /d /c ""{script}""', shell, timeout, cancelled)
        printed = process.decode(output.read_bytes()) if output.is_file() else ""
        if isinstance(answer, str):
            return process.CommandResult(command, None, printed, error=answer)
        return process.CommandResult(command, answer, printed)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        log.warning("could not run %s as the signed-in user: %s", command[0], exc)
        return None
    finally:
        user.close()
        shutil.rmtree(work, ignore_errors=True)


def shell_user_profile() -> Path | None:
    """The profile folder of whoever owns the desktop, or None.

    Not the same thing as this process's ``%USERPROFILE%`` once the program is
    running elevated. Elevating through UAC on your own account keeps the
    profile; elevating by typing *somebody else's* administrator credentials
    does not -- the process then runs as that account, and every per-user thing
    this tool reads comes from their profile and their half of the registry
    instead of yours.

    That is a quiet, total failure: browsers, their profiles, per-user
    installed programs and editor sessions all live there, so a backup taken
    that way is a backup of the wrong person, and it looks like a successful
    one. This exists so that can be noticed and said out loud.
    """
    if not is_windows():
        return None
    try:
        import ctypes  # noqa: PLC0415
        from ctypes import wintypes  # noqa: PLC0415
    except ImportError:  # pragma: no cover -- ctypes is in the standard library
        return None

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    userenv = ctypes.WinDLL("userenv", use_last_error=True)

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    user32.GetWindowThreadProcessId.argtypes = [
        wintypes.HWND, ctypes.POINTER(wintypes.DWORD)
    ]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    userenv.GetUserProfileDirectoryW.argtypes = [
        wintypes.HANDLE, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)
    ]
    userenv.GetUserProfileDirectoryW.restype = wintypes.BOOL

    shell_pid = _shell_process_id(user32, wintypes)
    if not shell_pid:
        return None

    process = token = None
    try:
        process = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, shell_pid)
        if not process:
            return None
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(process, _TOKEN_QUERY, ctypes.byref(token)):
            return None
        size = wintypes.DWORD(0)
        userenv.GetUserProfileDirectoryW(token, None, ctypes.byref(size))
        if not size.value:
            return None
        buffer = ctypes.create_unicode_buffer(size.value)
        if not userenv.GetUserProfileDirectoryW(token, buffer, ctypes.byref(size)):
            return None
        return Path(buffer.value)
    except OSError as exc:  # pragma: no cover -- Windows-only failure path
        log.info("could not read the desktop owner's profile: %s", exc)
        return None
    finally:
        if token is not None and getattr(token, "value", None):
            kernel32.CloseHandle(token)
        if process:
            kernel32.CloseHandle(process)


def _shell_process_id(user32, wintypes) -> int:
    """The process that owns the desktop -- explorer.exe, normally.

    Asked of the window rather than assumed, because a machine can be running
    something other than Explorer as its shell, and because this is the process
    whose token is the one sitting in front of the screen.
    """
    import ctypes  # noqa: PLC0415

    user32.GetShellWindow.restype = wintypes.HWND
    window = user32.GetShellWindow()
    if not window:
        return 0
    pid = wintypes.DWORD()
    user32.GetWindowThreadProcessId(window, ctypes.byref(pid))
    return int(pid.value)
