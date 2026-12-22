"""The command line, given the files and situations people really have."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from winmigrate import cli
from winmigrate.config import ScanConfig
from winmigrate.gui.elevate import quote
from winmigrate.util import paths, process

PASSPHRASE = "correct horse battery staple"


@pytest.fixture
def backup(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("WINMIGRATE_ALLOW_NON_WINDOWS", "1")
    profile = tmp_path / "profile"
    (profile / "Documents").mkdir(parents=True)
    (profile / "Documents" / "a.txt").write_text("hello", encoding="utf-8")

    def make(passphrase_bytes: bytes = PASSPHRASE.encode(), *extra: str) -> Path:
        secret = tmp_path / "made-with.txt"
        secret.write_bytes(passphrase_bytes)
        bundle = tmp_path / "b.dat"
        assert cli.main([
            "capture", "--profile-root", str(profile), "-o", str(bundle), "--yes", "--no-vss",
            "--no-software", "--passphrase-file", str(secret), *extra,
        ]) == 0
        return bundle

    return make


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_a_passphrase_file_means_what_it_says_whoever_saved_it(backup, tmp_path, encoding):
    bundle = backup(PASSPHRASE.encode(encoding))
    typed = tmp_path / "typed.txt"
    typed.write_bytes(PASSPHRASE.encode() + b"\r\n")
    assert cli.main(["verify", str(bundle), "--passphrase-file", str(typed)]) == 0


def test_a_backup_an_earlier_version_locked_with_the_mark_still_opens(
    backup, tmp_path, monkeypatch
):
    with monkeypatch.context() as earlier:
        earlier.setattr(
            cli, "_passphrase_from_file",
            lambda path: (Path(path).read_text(encoding="utf-8"), False),
        )
        bundle = backup(PASSPHRASE.encode("utf-8-sig"))
    same_file = tmp_path / "made-with.txt"
    assert cli.main(["verify", str(bundle), "--passphrase-file", str(same_file)]) == 0


def test_a_missing_passphrase_file_is_a_sentence(backup, tmp_path, capsys):
    bundle = backup()
    capsys.readouterr()
    assert cli.main(["verify", str(bundle), "--passphrase-file", str(tmp_path / "no")]) == 2
    said = capsys.readouterr().err
    assert "error:" in said and "Traceback" not in said


def test_a_wrong_passphrase_is_a_sentence_even_when_quiet(backup, tmp_path, capsys):
    bundle = backup()
    wrong = tmp_path / "wrong.txt"
    wrong.write_text("nope", encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["verify", str(bundle), "-q", "--passphrase-file", str(wrong)]) == 2
    said = capsys.readouterr().err
    assert "passphrase is wrong" in " ".join(said.split())
    assert "Traceback" not in said


def test_a_damaged_backup_is_called_damaged(backup, capsys):
    bundle = backup()
    raw = bytearray(bundle.read_bytes())
    raw[-5] ^= 1
    bundle.write_bytes(raw)
    capsys.readouterr()
    assert cli.main(["inspect", str(bundle)]) == 2
    assert "do not trust this bundle" in " ".join(capsys.readouterr().err.split())


def test_json_output_is_only_json(backup, tmp_path, capsys, monkeypatch):
    bundle = backup()
    capsys.readouterr()
    assert cli.main(["inspect", str(bundle), "--json"]) == 0
    assert "header" in json.loads(capsys.readouterr().out)

    real = cli.run_scan

    def noisy(*args, **kwargs):
        logging.getLogger("winmigrate.test").warning("something odd")
        return real(*args, **kwargs)

    monkeypatch.setattr(cli, "run_scan", noisy)
    assert cli.main([
        "scan", "--profile-root", str(tmp_path / "profile"), "--json", "--no-software",
    ]) == 0
    captured = capsys.readouterr()
    json.loads(captured.out)
    assert "something odd" in captured.err


def test_capture_saves_the_plan_it_was_asked_for(backup, tmp_path):
    plan = tmp_path / "plan.json"
    backup(PASSPHRASE.encode(), "--save-plan", str(plan))
    assert json.loads(plan.read_text(encoding="utf-8"))


def test_ctrl_c_during_a_restore_does_not_claim_nothing_happened(
    backup, tmp_path, monkeypatch, capsys
):
    bundle = backup()

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli.restore_mod, "restore", interrupted)
    capsys.readouterr()
    assert cli.main([
        "restore", str(bundle), "-d", str(tmp_path / "out"),
        "--passphrase-file", str(tmp_path / "made-with.txt"),
    ]) == 130
    said = capsys.readouterr().err
    assert "nothing was written" not in said and "stay where they are" in " ".join(said.split())


@pytest.mark.parametrize("pattern", ["Documents\\Big\\*", "Documents/Big/*"])
def test_a_pattern_works_with_either_slash(pattern):
    config = ScanConfig(extra_excludes=(pattern,))
    assert config.is_excluded("Documents/Big/x.iso", "x.iso")
    assert not config.is_excluded("Documents/Small/x.iso", "x.iso")


def test_an_even_number_of_legacy_bytes_is_not_utf16():
    raw = "Müller".encode(process.DECODINGS[1])
    assert len(raw) % 2 == 0
    assert process.decode(raw) == "Müller"


def test_variable_names_are_matched_whatever_their_case():
    environ = {"LOCALAPPDATA": r"C:\L", "Loop": "%Loop%"}
    assert paths.expand(r"%LocalAppData%\x", environ) == r"C:\L\x"
    assert paths.expand("%Nothing%", environ) == "%Nothing%"
    assert paths.expand("%Loop%", environ) == "%Loop%"


def test_a_trailing_backslash_does_not_swallow_the_closing_quote():
    assert quote("D:\\My Files\\") == '"D:\\My Files\\\\"'


def test_a_backup_does_not_stop_because_its_output_goes_to_a_file(tmp_path):
    """Redirected on Windows, stdout is cp1252, and the plan has a tick mark."""
    import os
    import subprocess
    import sys

    profile = tmp_path / "somebody"
    (profile / "Documents").mkdir(parents=True)
    (profile / "Documents" / "a.txt").write_text("hello", encoding="utf-8")
    secret = tmp_path / "secret.txt"
    secret.write_text(PASSPHRASE, encoding="utf-8")
    bundle = tmp_path / "b.dat"
    done = subprocess.run(
        [sys.executable, "-m", "winmigrate", "capture", "--profile-root", str(profile),
         "-o", str(bundle), "--yes", "--no-vss", "--no-software", "--no-passwords",
         "--passphrase-file", str(secret)],
        capture_output=True, check=False,
        env={**os.environ, "PYTHONIOENCODING": "cp1252", "WINMIGRATE_ALLOW_NON_WINDOWS": "1"},
    )
    assert done.returncode == 0, done.stderr.decode("cp1252")
    assert bundle.is_file()
