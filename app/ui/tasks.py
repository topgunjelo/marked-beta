"""Run a function on the thread pool with its own database connection; deliver the result on the UI thread."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path

import shiboken6
from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal

from app.storage.db import open_database
from app.storage.repository import Repository

log = logging.getLogger(__name__)


class _Signals(QObject):
    done = Signal(object)
    failed = Signal(str)
    progress = Signal(str)


class Task(QRunnable):
    def __init__(self, db_path: Path, fn: Callable[[Repository, Callable[[str], None]], object]):
        super().__init__()
        self.db_path, self.fn = db_path, fn
        self.signals = _Signals()
        self.setAutoDelete(True)

    def run(self) -> None:
        conn = None
        try:
            conn = open_database(self.db_path)
            result = self.fn(Repository(conn), self.signals.progress.emit)
            self.signals.done.emit(result)
        except Exception as exc:  # noqa: BLE001 - report every failure to the UI
            log.exception("Background task failed")
            self.signals.failed.emit(str(exc) or type(exc).__name__)
        finally:
            if conn is not None:
                conn.close()


_active: set[Task] = set()


def run_task(owner: QObject, db_path: Path, fn, on_done: Callable[[object], None], on_failed: Callable[[str], None],
             on_progress: Callable[[str], None] | None = None) -> Task:
    """Run fn(repo, progress) in the pool. Results are dropped if `owner` (the screen or dialog that
    asked) has been destroyed meanwhile; the work itself (e.g. a report being written) still completes."""
    task = Task(db_path, fn)
    _active.add(task)  # keep the signal object alive until delivery

    def deliver(callback, value) -> None:
        _active.discard(task)
        if shiboken6.isValid(owner):
            callback(value)
        else:
            log.info("Background task finished after its window closed; result not shown")

    task.signals.done.connect(lambda r: deliver(on_done, r))
    task.signals.failed.connect(lambda m: deliver(on_failed, m))
    if on_progress:
        task.signals.progress.connect(lambda text: shiboken6.isValid(owner) and on_progress(text))
    QThreadPool.globalInstance().start(task)
    return task
