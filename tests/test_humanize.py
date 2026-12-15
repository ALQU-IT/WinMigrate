"""Numbers as the person reading them expects to see them."""

from __future__ import annotations

import pytest

from winmigrate.util import humanize


@pytest.mark.parametrize(
    "n, expected",
    [
        (0, "0 B"),
        (1023, "1023 B"),
        (1024, "1.0 KB"),
        (1536, "1.5 KB"),
        (15 * 1024**3 + 200 * 1024**2, "15.2 GB"),
        (2 * 1024**4, "2.0 TB"),
    ],
)
def test_sizes_read_the_way_explorer_shows_them(n, expected):
    """Explorer counts in 1024s and calls the result KB, MB, GB. A folder it
    shows as "15.2 GB" shown here as "15.2 GiB" is correct and reads as a
    different number -- to exactly the person comparing the two to check that
    their photos came across."""
    assert humanize.bytes_(n) == expected


def test_the_largest_unit_does_not_run_out():
    assert humanize.bytes_(5 * 1024**6).endswith(" PB")


def test_a_backup_date_reads_as_a_date_in_local_time(monkeypatch):
    """The header's stamp is UTC with a T and a Z in it; the window shows it as
    a person would say it, in the time zone of the machine looking at it."""
    import time

    if not hasattr(time, "tzset"):
        pytest.skip("needs time.tzset to pin the time zone")
    monkeypatch.setenv("TZ", "CET-1")
    time.tzset()
    try:
        assert humanize.when("2026-12-15T22:34:40Z") == "15 December 2026 at 23:34"
    finally:
        monkeypatch.undo()
        time.tzset()


def test_a_backup_date_that_does_not_parse_is_shown_as_it_came():
    assert humanize.when("sometime") == "sometime"
    assert humanize.when(None) == "at an unknown time"
