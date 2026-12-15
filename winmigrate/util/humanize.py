"""Human-readable formatting for sizes, counts and durations."""

from __future__ import annotations

#: Powers of 1024, labelled the way Windows labels them. Explorer calls 1024
#: bytes a KB and shows a 15 GB folder as "15.2 GB"; the same folder shown here
#: as "15.2 GiB" is correct and reads as a different number, or as a typo, to
#: anybody comparing the two -- which is exactly what somebody checking that
#: their photos all came across will do.
_UNITS = ("B", "KB", "MB", "GB", "TB", "PB")


def bytes_(n: int | float) -> str:
    """Format a byte count the way Explorer does, e.g. ``1.4 GB`` for 1.4 x 2**30."""
    value = float(n)
    if value < 1024:
        return f"{int(value)} B"
    for unit in _UNITS[1:]:
        value /= 1024.0
        if value < 1024 or unit == _UNITS[-1]:
            return f"{value:,.1f} {unit}"
    return f"{value:,.1f} {_UNITS[-1]}"


def count(n: int, singular: str, plural: str | None = None) -> str:
    """Pluralize ``n`` with thousands separators."""
    word = singular if n == 1 else (plural or singular + "s")
    return f"{n:,} {word}"


def duration(seconds: float) -> str:
    """Format a duration compactly, e.g. ``1m 04s``."""
    if seconds < 1:
        return f"{seconds * 1000:.0f}ms"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, secs = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {secs:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


def when(utc_stamp: str | None) -> str:
    """An ISO-8601 UTC stamp as local time, the way a person says it.

    ``2026-12-15T22:34:40Z`` becomes ``15 December 2026 at 23:34`` on a machine
    an hour ahead of UTC. The raw stamp is in UTC and carries a ``T`` and a
    ``Z``, which reads as a code rather than a date -- and on a machine in
    another time zone, as the wrong time. Anything that does not parse is
    handed back as it came, so an odd header is shown rather than hidden.
    """
    from datetime import datetime, timezone  # noqa: PLC0415

    if not utc_stamp:
        return "at an unknown time"
    try:
        moment = datetime.fromisoformat(str(utc_stamp).replace("Z", "+00:00"))
    except ValueError:
        return str(utc_stamp)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    local = moment.astimezone()
    return f"{local.day} {local:%B %Y} at {local:%H:%M}"
