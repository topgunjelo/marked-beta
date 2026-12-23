"""Background monitoring: periodic incremental collection on a worker thread.

The worker owns its own SQLite connection. The UI thread only sends commands and receives results,
so collection never blocks the interface. Monitoring is always visible and user-controlled.
"""

from __future__ import annotations

import logging
from pathlib import Path

from PySide6.QtCore import QObject, QThread, QTimer, Signal, Slot

from app.forensics.collectors.eventlog_wakeups import EventLogWakeups
from app.forensics.sources import SOURCE_BY_KEY
from app.services.collection import CollectionResult, CollectionService, turned_off
from app.storage.db import DatabaseError, open_database
from app.storage.repository import Repository

log = logging.getLogger(__name__)

OFF, RUNNING, PAUSED = "off", "running", "paused"


class _Worker(QObject):
    busy_changed = Signal(bool)
    finished_pass = Signal(object)  # CollectionResult
    failed = Signal(str)

    def __init__(self, db_path: Path, lookback_days: int):
        super().__init__()
        self.db_path = db_path
        self.lookback_days = lookback_days
        self.repo: Repository | None = None
        self.timer: QTimer | None = None
        self.wakeups: EventLogWakeups | None = None
        self.catch_up: QTimer | None = None
        self._cancel = False

    @Slot()
    def setup(self) -> None:
        try:
            self.repo = Repository(open_database(self.db_path))
        except DatabaseError as exc:
            self.failed.emit(str(exc))
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._periodic)
        self.catch_up = QTimer(self, singleShot=True, interval=3000)
        self.catch_up.timeout.connect(self.run_pass)
        self.wakeups = EventLogWakeups(self)
        self.wakeups.changed.connect(self._schedule_catch_up)

    def _schedule_catch_up(self):
        if self.timer.isActive() and not self.catch_up.isActive():
            self.catch_up.start()

    def _listen(self) -> None:
        off = turned_off(self.repo) if self.repo else ()
        self.wakeups.refresh([SOURCE_BY_KEY[key].channel for key in off])

    def _periodic(self):
        self._listen()
        self.run_pass()

    @Slot(int)
    def start_timer(self, interval_s: int) -> None:
        if self.timer:
            self.timer.start(max(15, interval_s) * 1000)
            self._listen()

    @Slot()
    def stop_timer(self) -> None:
        if self.timer:
            self.timer.stop()
            self.catch_up.stop()
            self.wakeups.close()

    @Slot(int)
    def set_lookback(self, days: int) -> None:
        self.lookback_days = days

    def cancel(self) -> None:
        self._cancel = True  # read from the worker thread between batches

    @Slot()
    def run_pass(self) -> None:
        if self.catch_up:
            self.catch_up.stop()
        if self.repo is None:
            self.failed.emit("Activity collection is unavailable because the database could not be opened.")
            return
        self._cancel = False
        self.busy_changed.emit(True)
        try:
            svc = CollectionService(self.repo, lookback_days=self.lookback_days)
            result = svc.collect(cancelled=lambda: self._cancel)
            self.finished_pass.emit(result)
        except Exception as exc:  # noqa: BLE001 - surface every failure to the UI
            log.exception("Collection pass failed")
            self.failed.emit(f"Activity collection was interrupted. Your previously saved evidence is still available. ({exc})")
        finally:
            self.busy_changed.emit(False)

    @Slot()
    def close(self) -> None:
        self.stop_timer()
        if self.repo:
            self.repo.conn.close()
            self.repo = None
        QThread.currentThread().quit()


class MonitorController(QObject):
    state_changed = Signal(str)  # off | running | paused
    busy_changed = Signal(bool)
    pass_finished = Signal(object)
    failed = Signal(str)

    _start = Signal(int)
    _stop = Signal()
    _run = Signal()
    _lookback = Signal(int)
    _close = Signal()

    def __init__(self, db_path: Path, interval_s: int = 60, lookback_days: int = 30):
        super().__init__()
        self.state = OFF
        self.busy = False
        self.interval_s = interval_s
        self.last_result: CollectionResult | None = None
        self.last_error = ""
        self.thread = QThread()
        self.thread.setObjectName("marked-collector")
        self.worker = _Worker(db_path, lookback_days)
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.setup)
        self._start.connect(self.worker.start_timer)
        self._stop.connect(self.worker.stop_timer)
        self._run.connect(self.worker.run_pass)
        self._lookback.connect(self.worker.set_lookback)
        self._close.connect(self.worker.close)
        self.worker.busy_changed.connect(self._on_busy)
        self.worker.finished_pass.connect(self._on_pass)
        self.worker.failed.connect(self._on_failed)
        self.thread.start()

    # --- commands -------------------------------------------------------------------------------

    def start(self) -> None:
        self._set_state(RUNNING)
        self._start.emit(self.interval_s)
        self.collect_now()

    def pause(self) -> None:
        if self.state == RUNNING:
            self._stop.emit()
            self._set_state(PAUSED)

    def resume(self) -> None:
        if self.state == PAUSED:
            self.start()

    def stop(self) -> None:
        self._stop.emit()
        self.worker.cancel()
        self._set_state(OFF)

    def collect_now(self) -> None:
        if not self.busy:
            self._run.emit()

    def set_interval(self, seconds: int) -> None:
        self.interval_s = seconds
        if self.state == RUNNING:
            self._start.emit(seconds)

    def set_lookback(self, days: int) -> None:
        self._lookback.emit(days)

    def shutdown(self) -> None:
        self.worker.cancel()
        self._close.emit()
        self.thread.wait()

    # --- events ---------------------------------------------------------------------------------

    def _set_state(self, state: str) -> None:
        if state != self.state:
            self.state = state
            self.state_changed.emit(state)

    def _on_busy(self, busy: bool) -> None:
        self.busy = busy
        self.busy_changed.emit(busy)

    def _on_pass(self, result: CollectionResult) -> None:
        self.last_result = result
        self.last_error = "; ".join(result.errors)
        self.pass_finished.emit(result)

    def _on_failed(self, message: str) -> None:
        self.last_error = message
        self.failed.emit(message)
