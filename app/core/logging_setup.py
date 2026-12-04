"""Structured, rotating application log. Logs never contain raw event payloads."""

from __future__ import annotations

import logging
import logging.handlers

from app.core.paths import log_dir


def configure_logging(level: int = logging.INFO) -> None:
    root = logging.getLogger()
    if any(getattr(h, "_marked", False) for h in root.handlers):
        return
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    file_handler = logging.handlers.RotatingFileHandler(
        log_dir() / "marked.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8"
    )
    file_handler.setFormatter(fmt)
    file_handler._marked = True  # type: ignore[attr-defined]
    root.addHandler(file_handler)
    root.setLevel(level)
