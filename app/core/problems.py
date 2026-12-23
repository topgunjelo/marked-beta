"""Errors nobody planned for. A windowed program has no console, so without this they would vanish:
the button would simply do nothing, and there would be nothing to report."""

from __future__ import annotations

import faulthandler
import logging
import sys
import threading
import traceback
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import PureWindowsPath

from app.core.about import version_details
from app.core.paths import log_dir

log = logging.getLogger(__name__)

_crash_file = None  # kept open for the whole run: a crash cannot open a file


def _place(filename: str) -> str:
    """Where in Marked, without the folder it is installed in, because that names the account."""
    parts = PureWindowsPath(filename).parts
    return "/".join(parts[parts.index("app"):]) if "app" in parts else parts[-1]


def details(exc: BaseException) -> str:
    """For a problem report. The error's own words are left out: they can hold a path, a name or a record."""
    steps = [f"  {_place(f.filename)}:{f.lineno} {f.name}" for f in traceback.extract_tb(exc.__traceback__)[-8:]]
    return "\n".join([version_details(), type(exc).__name__, *steps])


def watch(tell: Callable[[str], None]) -> None:
    """Write every unexpected error to the log, and tell the person about each different one once."""
    told: set[str] = set()

    def report(exc: BaseException | None) -> None:
        if exc is None or isinstance(exc, (KeyboardInterrupt, SystemExit)):
            return
        log.error("Unexpected error", exc_info=(type(exc), exc, exc.__traceback__))
        text = details(exc)
        if text not in told:
            told.add(text)
            tell(text)

    sys.excepthook = lambda _type, exc, _tb: report(exc)
    threading.excepthook = lambda args: report(args.exc_value)


@contextmanager
def during_windows_hello():
    """The Windows UI thread can receive a handled native exception when Hello is cancelled."""
    owned = _crash_file
    if owned is None or not faulthandler.is_enabled():
        yield
        return
    faulthandler.disable()
    try:
        yield
    finally:
        faulthandler.enable(owned, all_threads=False)


def keep_crash_trace() -> None:
    """A crash inside a library ends the process at once. This leaves the place where it happened."""
    global _crash_file
    try:
        _crash_file = (log_dir() / "crash.log").open("a", encoding="utf-8")
        faulthandler.enable(_crash_file, all_threads=False)
    except OSError:
        log.warning("No crash trace can be kept")
