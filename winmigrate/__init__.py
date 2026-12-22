"""WinMigrate: owner-run Windows user-profile migration and backup utility.

Design principles that the code is expected to uphold (see docs/ARCHITECTURE.md):

* Owner-run and visible -- every stage reports what it touched.
* No network egress of captured data -- the only output is a local bundle.
* Consent-first restore -- anything the OS gates behind human authentication
  stays human-in-the-loop; the tool prepares and hands off.
* Secrets are encrypted, never logged, and never written to the plaintext
  sidecar manifest.
"""

__version__ = "0.1.0"

try:
    # Written by build_assets.py when an executable is built, and not in the
    # repository. The version changes when somebody bumps it; two downloads a
    # week apart both said 0.1.0 and nothing could tell them apart.
    from ._build import BUILD as __build__
except ImportError:
    __build__ = ""


def version_text() -> str:
    """The version as a person should quote it: ``0.1.0 (build 115)``."""
    return f"{__version__} (build {__build__})" if __build__ else __version__


__all__ = ["__build__", "__version__", "version_text"]
