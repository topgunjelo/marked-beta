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


def data_dir() -> Path:
    """Per-user writable data directory (%LOCALAPPDATA%\\marked). Override with MARKED_DATA_DIR."""
    override = os.environ.get("MARKED_DATA_DIR")
    if override:
        path = Path(override)
    else:
        root = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        path = Path(root) / "marked"
    path.mkdir(parents=True, exist_ok=True)
    return path


def default_db_path() -> Path:
    return data_dir() / "marked.db"


def log_dir() -> Path:
    path = data_dir() / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def reports_dir() -> Path:
    path = Path.home() / "Documents" / "marked reports"
    return path
