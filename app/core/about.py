"""Which copy of Marked is running, in words that name no person, computer or folder."""

from __future__ import annotations

import platform
import sys
from pathlib import Path

from app import APP_NAME, __version__

CHANNEL = "Windows beta"
RELEASES = "https://github.com/topgunjelo/marked-beta/releases"


def copy_kind() -> str:
    if not getattr(sys, "frozen", False):
        return "Running from source"
    # The installer leaves its uninstaller beside the program. The portable ZIP has none.
    return "Installed copy" if (Path(sys.executable).parent / "unins000.exe").exists() else "Portable copy"


def version_line() -> str:
    return f"{APP_NAME} {__version__} · {CHANNEL} · {copy_kind()}"


def version_details() -> str:
    """For a bug report. Safe to post anywhere."""
    return f"{version_line()}\nWindows {platform.version()} · {platform.machine()} · Python {platform.python_version()}"
