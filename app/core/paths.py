"""Filesystem locations. Nothing here is hardcoded to a developer machine."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def resource_dir() -> Path:
    """Directory holding bundled assets, both from source and from a PyInstaller build."""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return Path(base) / "app" / "ui" / "assets"
    return Path(__file__).resolve().parent.parent / "ui" / "assets"


def data_location() -> Path:
    override = os.environ.get("MARKED_DATA_DIR")
    if override:
        return Path(override)
    return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "marked"


def data_dir() -> Path:
    """Per-user writable data directory (%LOCALAPPDATA%\\marked). Override with MARKED_DATA_DIR."""
    path = data_location()
    path.mkdir(parents=True, exist_ok=True)
    return path


def default_db_path() -> Path:
    return data_dir() / "marked.db"


def log_dir() -> Path:
    path = data_dir() / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _known_documents() -> str:
    from win32com.shell import shell, shellcon

    return shell.SHGetKnownFolderPath(shellcon.FOLDERID_Documents, 0, None)


def reports_dir() -> Path:
    """Inside the Documents folder that File Explorer shows. OneDrive and company policies move it."""
    try:
        documents = Path(_known_documents())
    except Exception:  # noqa: BLE001 - no Windows, or a folder that is gone
        documents = Path.home() / "Documents"
    return documents / "marked reports"
