"""Try a build on a real Windows PC, with made-up files only.

Run it through ``check_on_pc.ps1``, which asks for administrator rights once.
Everything here happens inside one new folder (and, when the PC has a second
fixed drive, one new folder there that is removed again). It starts no
installer, writes no registry value, applies no settings and never reads the
real profile. The one thing it does to the machine is ask Windows for shadow
copies, which WinMigrate removes itself; the last backup check proves that. One check
adds a task to Windows' scheduler for a moment, and removes it again.

The checks that need the finished program run the two executables. The ones
that cannot be reached from outside import the package beside this script.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import os
import shutil
import string
import subprocess
import sys
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from winmigrate.util import process  # noqa: E402 -- needs the line above

PASSPHRASE = "made-up passphrase"
#: No inventory, no cloud folders, no settings: only the made-up files.
PLAIN = ["--no-software", "--no-passwords", "--yes"]
HIDDEN = 0x2


class Skipped(Exception):
    """This PC cannot answer the question; not a failure."""


class Check:
    def __init__(self, exes: Path, work: Path) -> None:
        self.cli = exes / "winmigrate-cli.exe"
        self.exes = exes
        self.work = work
        self.lines: list[str] = []
        self.failed = 0
        self.passphrase = work / "passphrase.txt"
        # What Windows PowerShell's "Set-Content -Encoding UTF8" writes.
        self.passphrase.write_bytes(b"\xef\xbb\xbf" + PASSPHRASE.encode() + b"\r\n")
        self.bundle = work / "locked.dat"

    def say(self, text: str) -> None:
        print(text, flush=True)
        self.lines.append(text)
        (self.work / "results.txt").write_text("\n".join(self.lines) + "\n", encoding="utf-8")

    def step(self, title: str, action: Callable[[], str]) -> None:
        started = time.monotonic()
        try:
            detail, verdict = action(), "PASS"
        except Skipped as exc:
            detail, verdict = str(exc), "SKIP"
        except Exception:  # noqa: BLE001 -- one failure must not stop the rest
            detail, verdict = traceback.format_exc(), "FAIL"
            self.failed += 1
        self.say(f"{verdict}  {title} ({time.monotonic() - started:.0f} s)")
        if detail:
            self.say("      " + detail.strip().replace("\n", "\n      "))

    def run(self, *arguments: object, expect: int | None = 0, timeout: int = 600) -> str:
        """The command line tool, as a person would start it."""
        command = [str(self.cli), *map(str, arguments)]
        done = subprocess.run(
            command, capture_output=True, timeout=timeout, check=False,
            stdin=subprocess.DEVNULL,
        )
        said = process.decode(done.stdout) + process.decode(done.stderr)
        if expect is not None and done.returncode != expect:
            raise AssertionError(f"{command} ended with {done.returncode}, not {expect}:\n{said}")
        return said

    def profile(self, name: str) -> Path:
        root = self.work / name
        documents = root / "Documents"
        documents.mkdir(parents=True)
        (documents / "letter.txt").write_text("a made-up letter", encoding="utf-8")
        for number in range(6):
            (documents / f"photo{number}.jpg").write_bytes(os.urandom(2_000_000))
        return root

    # --- the backup -------------------------------------------------------
    def starts(self) -> str:
        version = self.run("--version").strip()
        self.run("presets")
        return version

    def scan(self) -> str:
        said = self.run("scan", "--json", "--no-software", "--profile-root",
                        self.profile("scanned"))
        import json  # noqa: PLC0415

        json.loads(said)
        return ""

    def visual_studio(self) -> str:
        from winmigrate.platform_win import Environment  # noqa: PLC0415
        from winmigrate.scan import visualstudio  # noqa: PLC0415

        found, problem = visualstudio.scan(Environment.live(), [])
        if problem:
            raise AssertionError(problem)
        if not found:
            raise Skipped("Visual Studio is not on this PC")
        for one in found:
            if not any(".Workload." in part for part in one["components"]):
                raise AssertionError(f"no workload among the parts of {one['name']}")
        return "\n".join(
            f"{one['name']} ({one['product_id']}, {one['year']}): {len(one['components'])} parts"
            for one in found
        )

    def locked_file(self) -> str:
        root = self.profile("locked")
        locked = root / "Documents" / "open.pst"
        locked.write_bytes(b"held open by another program" * 1000)
        log = self.work / "locked.log"
        with _held_open(locked):
            self.run("capture", "--log-file", log, "--profile-root", root,
                     "-o", self.bundle, "--passphrase-file", self.passphrase, *PLAIN)
        if "shadow copy ready" not in log.read_text(encoding="utf-8", errors="replace"):
            raise AssertionError("the log does not say the shadow copy was ready")
        back = self.work / "locked-back"
        self.run("restore", self.bundle, "-d", back, "--passphrase-file", self.passphrase)
        found = [path for path in back.rglob("open.pst") if path.read_bytes() == locked.read_bytes()]
        if not found:
            raise AssertionError("the file that was held open is not in the backup")
        return ""

    def verify(self) -> str:
        self.run("inspect", self.bundle)
        self.run("verify", self.bundle, "--passphrase-file", self.passphrase)
        return ""

    def second_drive(self) -> str:
        drive = _other_fixed_drive(self.work)
        if drive is None:
            raise Skipped("no second fixed drive with room")
        extra = drive / f"WinMigrate-Test-{os.getpid()}"
        extra.mkdir()  # new, or not ours to remove
        try:
            (extra / "elsewhere.txt").write_text("on the other drive", encoding="utf-8")
            log = self.work / "two-drives.log"
            bundle = self.work / "two-drives.dat"
            self.run("capture", "--log-file", log, "--profile-root", self.profile("two"),
                     "--add-folder", extra, "-o", bundle,
                     "--passphrase-file", self.passphrase, *PLAIN)
            ready = log.read_text(encoding="utf-8", errors="replace").count("shadow copy ready")
            if ready != 2:
                raise AssertionError(f"{ready} shadow copies for two drives")
            return f"second drive {drive}"
        finally:
            shutil.rmtree(extra, ignore_errors=True)

    def cancel(self) -> str:
        from winmigrate.capture import CaptureOptions, capture  # noqa: PLC0415
        from winmigrate.config import ScanConfig  # noqa: PLC0415
        from winmigrate.errors import CaptureCancelled  # noqa: PLC0415
        from winmigrate.platform_win import Environment  # noqa: PLC0415
        from winmigrate.scan.runner import run_scan  # noqa: PLC0415

        root = self.profile("cancelled")
        config = ScanConfig(profile_root=root, include_software=False)
        env = Environment.fixture(root)
        output = self.work / "cancelled.dat"
        stop = threading.Event()

        def progress(message: str, *_rest: object) -> None:
            if "asking Windows for a shadow copy" in message:
                stop.set()

        before = _shadow_copies()
        try:
            capture(run_scan(config, env), CaptureOptions(output=output, passphrase=PASSPHRASE),
                    config, env, progress, cancel=stop)
        except CaptureCancelled:
            pass
        else:
            raise AssertionError("the backup was not cancelled")
        left = [path.name for path in self.work.glob("cancelled*") if path.is_file()]
        if left:
            raise AssertionError(f"left behind: {left}")
        # Windows may still be making it when the answer is no longer wanted.
        deadline = time.monotonic() + 180
        while True:
            time.sleep(15)
            extra = _shadow_copies() - before
            if time.monotonic() > deadline:
                break
        if extra:
            raise AssertionError(f"shadow copies that were not there before: {sorted(extra)}")
        return ""

    # --- the restore ------------------------------------------------------
    def restore(self) -> str:
        root = self.profile("restored")
        documents = root / "Documents"
        hidden = documents / "hidden.txt"
        hidden.write_text("hidden", encoding="utf-8")
        os.utime(hidden, (1_500_000_000, 1_500_000_000))
        ctypes.windll.kernel32.SetFileAttributesW(str(hidden), HIDDEN)
        born = hidden.stat().st_ctime
        deep = documents
        while len(str(deep)) < 280:
            deep = deep / "a folder with a rather long name"
        os.makedirs(_long(deep))
        (Path(_long(deep)) / "deep.txt").write_text("deep", encoding="utf-8")
        bundle, out = self.work / "restored.dat", self.work / "out"
        self.run("capture", "--profile-root", root, "-o", bundle, "--no-vss",
                 "--passphrase-file", self.passphrase, *PLAIN)
        time.sleep(3)  # so that a creation date of "now" would be a different one
        said = self.run("restore", bundle, "-d", out, "--passphrase-file", self.passphrase)
        if "only files are restored" not in " ".join(said.split()):
            raise AssertionError(f"it does not say that only files are restored:\n{said}")
        back = next(out.rglob("hidden.txt"))
        now = back.stat()
        problems = []
        if abs(now.st_mtime - 1_500_000_000) > 2:
            problems.append("the modified date did not come back")
        if abs(now.st_ctime - born) > 2:
            problems.append("the creation date did not come back")
        if not now.st_file_attributes & HIDDEN:
            problems.append("the hidden flag did not come back")
        relative = deep.relative_to(root) / "deep.txt"
        if not any(os.path.isfile(_long(base / relative)) for base in (out, *out.glob("*"))):
            problems.append("the file with the long path did not come back")
        if problems:
            raise AssertionError("; ".join(problems))

        letter = next(out.rglob("letter.txt"))
        letter.write_text("changed since", encoding="utf-8")
        self.run("restore", bundle, "-d", out, "--overwrite",
                 "--passphrase-file", self.passphrase)
        if letter.read_text(encoding="utf-8") != "a made-up letter":
            raise AssertionError("--overwrite did not put the file back")
        kept = [path for path in out.rglob("letter.txt") if "WinMigrate-Replaced" in path.parts]
        if not kept or kept[0].read_text(encoding="utf-8") != "changed since":
            raise AssertionError("the replaced file was not kept in WinMigrate-Replaced")
        return _tail(said)

    def salvage(self) -> str:
        damaged, out = self.work / "damaged.dat", self.work / "salvaged"
        data = bytearray((self.work / "restored.dat").read_bytes())
        data[len(data) // 2] ^= 0xFF
        damaged.write_bytes(data)
        said = self.run("restore", damaged, "-d", out, "--salvage",
                        "--passphrase-file", self.passphrase, expect=3)
        sound = [path for path in out.rglob("photo*.jpg")]
        if not sound:
            raise AssertionError(f"nothing was salvaged:\n{said}")
        return f"{len(sound)} of 6 photos came back\n{_tail(said)}"

    def shortcuts(self) -> str:
        """Windows' own shortcut object is the judge of ours."""
        import json  # noqa: PLC0415

        from winmigrate import shortcuts  # noqa: PLC0415

        folder = self.work / "shortcuts"
        old, new = folder / "old it's here" / "tool.exe", folder / "new \u6e38" / "tool.exe"
        for program in (old, new):
            program.parent.mkdir(parents=True)
            program.write_bytes(b"MZ")
        link = folder / "Tool.lnk"
        quoted = {name: str(path).replace("'", "''") for name, path in
                  {"link": link, "old": old}.items()}
        made = process.powershell(
            f"$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{quoted['link']}'); "
            f"$s.TargetPath = '{quoted['old']}'; $s.Arguments = '--one \"two three\"'; $s.Save()")
        if not made.ok:
            raise AssertionError(f"no shortcut to test with: {made.summary()}")
        found = shortcuts.read(link)
        if found is None or Path(found.target) != old or found.arguments != '--one "two three"':
            raise AssertionError(f"read as {found}")
        old.unlink()
        answer = process.powershell(shortcuts.retarget_script(link, str(new)))
        found = shortcuts.read(link)
        if not answer.ok or Path(found.target) != new or found.arguments != '--one "two three"':
            raise AssertionError(f"repaired as {found}: {answer.summary()}")

        # And everything in this PC's Start menu, which is only read.
        listed = process.powershell(
            "$w = New-Object -ComObject WScript.Shell; "
            "ConvertTo-Json -Compress @(Get-ChildItem -LiteralPath "
            "\"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\" -Recurse -Filter *.lnk "
            "| ForEach-Object { @{ path = $_.FullName; "
            "target = $w.CreateShortcut($_.FullName).TargetPath } })", timeout=120)
        rows = json.loads(listed.stdout or "[]")
        read = 0
        for row in rows:
            ours = shortcuts.read(Path(row["path"]))
            target = os.path.expandvars(ours.target) if ours is not None else ""
            if target:
                read += 1
                if target.casefold() != (row["target"] or "").casefold():
                    raise AssertionError(f"{row['path']}: {target!r}, Windows: {row['target']!r}")
        return f"{read} of {len(rows)} Start menu shortcuts name a file, all as Windows says"

    def password_files(self) -> str:
        """The clean-up script, run by hand with made-up files and a made-up browser."""
        import json  # noqa: PLC0415

        from winmigrate import passwordcleanup as cleanup  # noqa: PLC0415
        from winmigrate.platform_win import Environment  # noqa: PLC0415
        from winmigrate.util import hashing  # noqa: PLC0415

        env = Environment.fixture(self.work / "passw\u00f6rter it's", {})
        folder = env.profile_root / "WinMigrate-Passwords"
        store = env.appdata_local() / "BraveSoftware/Brave-Browser/User Data/Default/Login Data"
        store.parent.mkdir(parents=True)
        files = []
        for name, browser, rows in (("brave", "brave", 100), ("edge", "edge", 5)):
            path = folder / f"{name}-passwords.csv"
            path.parent.mkdir(exist_ok=True)
            path.write_text("url,username,password\n" + "https://a.example,me,made up\n" * rows, encoding="utf-8")
            files.append({"path": str(path), "sha256": hashing.hash_file(path), "rows": rows,
                          "browser": browser, "label": name.title(), "key": name})
        brave, edge = (Path(file["path"]) for file in files)
        store.write_bytes(b"x" * 40960)

        # First through Windows' own scheduler, as a restore does it.
        done: list[str] = []

        def runner(command: list[str], timeout: int = 60):
            answer = process.run(command, timeout=timeout)
            done.append(f"{command[1]}: {answer.summary() if not answer.ok else 'ok'}")
            return answer

        problem = cleanup.arrange(files, env, runner)
        state_path = env.appdata_local() / "WinMigrate" / cleanup.STATE_NAME
        script = state_path.with_name(cleanup.SCRIPT_NAME)
        state = json.loads(state_path.read_text(encoding="utf-8"))
        process.run(["schtasks", "/delete", "/tn", state["task"], "/f"], timeout=60)
        if not done[0].endswith("ok"):
            raise AssertionError(f"Windows refused the task: {done}")

        def look(**changes) -> dict:
            if changes:
                state_path.write_text(
                    json.dumps(json.loads(state_path.read_text(encoding="utf-8")) | changes),
                    encoding="utf-8")
            answer = process.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-File", str(script)], timeout=120)
            if answer.returncode != 0 or answer.stderr.strip():
                raise AssertionError(f"the script ended with {answer.returncode}: {answer.stderr}")
            return json.loads(state_path.read_text("utf-8")) if state_path.is_file() else {}

        def expect(here: set[Path], when: str) -> None:
            found = set(folder.glob("*.csv")) if folder.is_dir() else set()
            if found != here:
                raise AssertionError(f"{when}: {sorted(path.name for path in found)}")

        look()
        expect({brave, edge}, "nothing imported yet")
        store.write_bytes(b"x" * 45056)  # one password saved by hand
        look()
        look()
        expect({brave, edge}, "one password saved")
        store.write_bytes(b"x" * 71680)
        look()
        expect({brave, edge}, "just imported")
        look()
        expect({edge}, "imported ten minutes ago")
        now = int(time.time())
        warned = look(deadline=now + 3600)
        expect({edge}, "the day before")
        if not warned.get("warned"):
            raise AssertionError("no notice the day before")
        look(deadline=now - 10)
        expect({edge}, "less than a day after the notice")
        look(warned=now - 90000)
        expect(set(), "a day after the notice")
        notice = folder / cleanup.NOTICE_NAME
        if "edge-passwords.csv" not in notice.read_text(encoding="utf-8-sig"):
            raise AssertionError("the note does not name the file")
        if state_path.exists() or script.exists():
            raise AssertionError("it did not remove itself")
        return f"started by Windows: {problem or 'yes'}"

    def as_signed_in_user(self) -> str:
        from winmigrate import winlaunch  # noqa: PLC0415
        from winmigrate.gui import elevate  # noqa: PLC0415

        result = winlaunch.run_as_shell_user(["whoami", "/groups"], self.work, 30)
        if result is None:
            if not ctypes.windll.user32.GetShellWindow():
                raise Skipped("nobody is signed in to a desktop here")
            raise AssertionError("it could not be tried")
        # The level's number, because its name is translated.
        if elevate._elevation_type() == 1 and "S-1-16-12288" in result.stdout:
            raise Skipped("no administrator prompts here: the desktop has the rights itself")
        if result.returncode != 0 or "S-1-16-8192" not in result.stdout:
            raise AssertionError(f"ended with {result.returncode}: {result.stdout}{result.stderr}")
        left = [path.name for path in self.work.glob("WinMigrate-run-*")]
        if left:
            raise AssertionError(f"left behind: {left}")
        return ""

    # --- the window -------------------------------------------------------
    def window(self, *switches: str) -> str:
        done = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
             str(HERE / "check_window.ps1"), "-Folder", str(self.exes), *switches],
            capture_output=True, timeout=300, check=False, stdin=subprocess.DEVNULL,
        )
        said = process.decode(done.stdout) + process.decode(done.stderr)
        if done.returncode != 0:
            raise AssertionError(said)
        wanted = ("rights  ", "display:", "the window", "helper")
        return "\n".join(line for line in said.splitlines() if any(w in line for w in wanted))


def _tail(text: str, lines: int = 12) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def _long(path: Path) -> str:
    return "\\\\?\\" + str(path)


@contextlib.contextmanager
def _held_open(path: Path) -> Iterator[None]:
    """Open the way a program does that shares with nobody."""
    create = ctypes.windll.kernel32.CreateFileW
    create.restype = ctypes.c_void_p
    handle = create(str(path), 0x80000000, 0, None, 3, 0, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        raise OSError("could not hold the file open")
    try:
        with contextlib.suppress(PermissionError):
            path.read_bytes()
            raise AssertionError("the file is not really held open")
        yield
    finally:
        ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))


def _other_fixed_drive(work: Path) -> Path | None:
    for letter in string.ascii_uppercase:
        root = f"{letter}:\\"
        if letter == work.drive[:1].upper() or ctypes.windll.kernel32.GetDriveTypeW(root) != 3:
            continue
        try:
            if shutil.disk_usage(root).free > 2_000_000_000:
                return Path(root)
        except OSError:
            continue
    return None


def _shadow_copies() -> set[str]:
    done = subprocess.run(
        # Only the kind WinMigrate makes. Windows takes restore points whenever a
        # program is being installed, and one of those is not a leftover.
        ["powershell.exe", "-NoProfile", "-Command",
         "Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ClientAccessible } |"
         " ForEach-Object { $_.ID }"],
        capture_output=True, timeout=120, check=True, stdin=subprocess.DEVNULL,
    )
    return set(done.stdout.decode("ascii", errors="replace").split())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--exes", type=Path, required=True, help="the folder with both exes")
    parser.add_argument("--work", type=Path, required=True, help="a new folder for everything")
    options = parser.parse_args()
    if sys.platform != "win32" or not ctypes.windll.shell32.IsUserAnAdmin():
        parser.error("run check_on_pc.ps1, which starts this as administrator")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    work = options.work.resolve()
    work.mkdir(parents=True)  # refuses a folder that already exists
    # WinMigrate tidies its own old folders out of the temporary folder. Those
    # of the person at this PC are not part of a test.
    temporary = work / "temp"
    temporary.mkdir()
    os.environ["TEMP"] = os.environ["TMP"] = str(temporary)

    check = Check(options.exes.resolve(), work)
    windows = sys.getwindowsversion()
    check.say(f"Windows {windows.major}.{windows.minor}.{windows.build}, exes in {check.exes}")
    check.step("the command line tool starts", check.starts)
    check.step("the window opens, closes, and can be its own helper", check.window)
    check.step("the window opens the way a double-click does", lambda: check.window(
        "-AsStarted", "-Picture", str(work / "window.png")))
    check.step("a scan of made-up files prints clean JSON", check.scan)
    check.step("the parts of Visual Studio are found", check.visual_studio)
    check.step("a file another program holds open is backed up", check.locked_file)
    check.step("that backup passes inspect and verify", check.verify)
    check.step("files on a second drive get a shadow copy too", check.second_drive)
    check.step("dates, flags, long paths and replaced files", check.restore)
    check.step("a damaged backup gives back what is sound", check.salvage)
    check.step("shortcuts are read, and repaired, as Windows does it", check.shortcuts)
    check.step("restored password files delete themselves", check.password_files)
    check.step("a command can run as the signed-in user", check.as_signed_in_user)
    check.step("stopping while Windows makes the shadow copy", check.cancel)
    check.say(f"{check.failed} failed" if check.failed else "nothing failed")
    return 1 if check.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
