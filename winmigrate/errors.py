"""Exception hierarchy shared by every stage."""

from __future__ import annotations


class WinMigrateError(Exception):
    """Base class for all errors raised deliberately by WinMigrate."""


class PlatformError(WinMigrateError):
    """The tool is running somewhere it cannot do its job."""


class ScanError(WinMigrateError):
    """The scan stage could not produce a usable inventory."""


class CaptureError(WinMigrateError):
    """Capture could not start, or could not finish safely."""


class CaptureCancelled(CaptureError):
    """Somebody asked for the backup to stop. What was written is gone."""


class BundleWriteError(CaptureError):
    """The bundle itself could not be written: a full disk, a drive pulled out.

    Not an ``OSError``, on purpose. The capture records an ``OSError`` as one
    unreadable file and carries on, which is right for the file being read and
    wrong for the bundle being written: nothing after it can succeed either.
    """


class ManifestError(WinMigrateError):
    """A manifest failed to build, serialize, or validate."""


class IntegrityError(WinMigrateError):
    """A hash or authentication tag did not match the recorded value."""


class ConfigError(WinMigrateError):
    """A configuration file or CLI option combination is not usable."""
