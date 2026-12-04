"""UI-level regression tests for the audit fixes (TEST FIXTURES, temporary databases)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, Qt, QThreadPool
from PySide6.QtWidgets import QWidget

from app.services import monitor as monitor_mod
from app.services.collection import CollectionResult
from app.services.monitor import OFF, PAUSED, RUNNING, MonitorController
from app.ui.context import AppContext
from app.ui.fonts import load_fonts
from app.ui.tasks import run_task
from app.ui.theme import ThemeManager
from tests.fixtures import BASE, failed, lock, logon


class FakeCollection:
    """Stands in for CollectionService inside the monitor thread; counts passes."""

    passes = 0

    def __init__(self, repo, **_kw):
        self.repo = repo

    def collect(self, cancelled=lambda: False):
        FakeCollection.passes += 1
        return CollectionResult(inserted=0)

    def collect_range(self, start, end, cancelled=lambda: False):
        return CollectionResult(inserted=0)


@pytest.fixture
def fake_collection(monkeypatch):
    FakeCollection.passes = 0
    monkeypatch.setattr(monitor_mod, "CollectionService", FakeCollection)
    return FakeCollection


def test_monitor_start_pause_resume_stop(qtbot, repo, db_path, fake_collection):
    m = MonitorController(db_path, interval_s=15)
    try:
        with qtbot.waitSignal(m.pass_finished, timeout=5000):
            m.start()
        assert m.state == RUNNING and fake_collection.passes == 1
        assert m.worker.timer.isActive()
        m.pause()
        qtbot.waitUntil(lambda: not m.worker.timer.isActive(), timeout=2000)
        assert m.state == PAUSED
        with qtbot.waitSignal(m.pass_finished, timeout=5000):
            m.resume()
        assert m.state == RUNNING and m.worker.timer.isActive()
        m.stop()
        qtbot.waitUntil(lambda: not m.worker.timer.isActive(), timeout=2000)
        assert m.state == OFF
    finally:
        m.shutdown()


def test_monitor_reports_failures_instead_of_hiding_them(qtbot, db_path, monkeypatch):
    class Broken(FakeCollection):
        def collect(self, cancelled=lambda: False):
            raise RuntimeError("simulated")

    monkeypatch.setattr(monitor_mod, "CollectionService", Broken)
    m = MonitorController(db_path, interval_s=15)
    try:
        with qtbot.waitSignal(m.failed, timeout=5000) as blocker:
            m.collect_now()
        assert "previously saved evidence is still available" in blocker.args[0]
        assert "simulated" in m.last_error
    finally:
        m.shutdown()


def test_task_result_is_dropped_when_its_window_is_gone(qtbot, db_path, repo):
    owner = QWidget()
    delivered = []
    run_task(owner, db_path, lambda r, _p: 42, delivered.append, delivered.append)
    owner.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    QThreadPool.globalInstance().waitForDone(5000)
    qtbot.wait(100)
    assert delivered == []

    alive = QWidget()
    run_task(alive, db_path, lambda r, _p: 7, delivered.append, delivered.append)
    qtbot.waitUntil(lambda: delivered == [7], timeout=5000)


@pytest.fixture
def window(qtbot, qapp, repo, db_path, fake_collection, monkeypatch):
    load_fonts()
    repo.set_setting("onboarded", True)
    repo.insert_events([lock(0), *[failed(30 + i * 0.5) for i in range(5)], logon(33), lock(120, locked=False)])
    # Investigations collect from the real Event Log first; keep these tests on fixtures only.
    monkeypatch.setattr("app.ui.screens.investigate.CollectionService", FakeCollection)
    theme = ThemeManager(qapp, "light")
    theme.apply()
    ctx = AppContext(repo, db_path, theme)
    from app.ui.main_window import MainWindow

    w = MainWindow(ctx)
    w.show()
    qtbot.waitExposed(w)
    yield w
    w._shutdown()
    w.hide()
    w.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    QThreadPool.globalInstance().waitForDone(10_000)


def test_timeline_offers_new_records_instead_of_jumping(window, qtbot):
    window.ctx.set_detail_level("advanced")  # 0.1.3: this checks the Advanced wording ("records"); Simple says "events"
    window.go("timeline")
    tl = window.screens["timeline"]
    tl.period.setCurrentIndex(0)
    window.ctx.repo.insert_events([logon(500 + i) for i in range(700)])
    tl.refresh()
    tl.table.selectRow(0)
    tl.model.fetchMore()  # the reader has scrolled past the first page
    tl.table.verticalScrollBar().setValue(tl.table.verticalScrollBar().maximum())
    loaded, total = len(tl.model.events), tl.model.total
    window.ctx.repo.insert_events([logon(5000 + i) for i in range(3)])
    window.ctx.data_changed.emit()
    assert len(tl.model.events) == loaded  # list was not reset under the reader
    assert tl.new_btn.isVisible() and "3 new records" in tl.new_btn.text()
    qtbot.mouseClick(tl.new_btn, Qt.MouseButton.LeftButton)
    assert not tl.new_btn.isVisible()
    assert tl.model.total == total + 3
    assert tl.table.verticalScrollBar().value() == 0


def test_timeline_at_top_refreshes_live(window, qtbot):
    window.go("timeline")
    tl = window.screens["timeline"]
    tl.period.setCurrentIndex(0)
    qtbot.waitUntil(lambda: tl.model.total == 8)
    window.ctx.repo.insert_events([logon(200)])
    window.ctx.data_changed.emit()
    assert tl.model.total == 9 and not tl.new_btn.isVisible()


def test_only_time_column_shows_a_sort_arrow(window, qtbot):
    window.go("timeline")
    tl = window.screens["timeline"]
    header = tl.table.horizontalHeader()
    header.sectionClicked.emit(1)
    header.setSortIndicator(1, Qt.SortOrder.AscendingOrder)  # what a click on "Category" does
    assert header.sortIndicatorSection() == 0
    assert tl.model.newest_first


def test_second_investigation_request_is_queued_not_dropped(window, qtbot):
    inv = window.screens["investigate"]
    window.ctx.investigate_range.emit(BASE - timedelta(hours=1), BASE)
    assert inv.running
    window.ctx.investigate_range.emit(BASE - timedelta(minutes=5), BASE + timedelta(hours=2, minutes=5))
    assert inv._queued
    qtbot.waitUntil(lambda: not inv.running and inv.result is not None
                    and inv.result.end == BASE + timedelta(hours=2, minutes=5), timeout=30_000)
    assert "R004" in {f.rule_id for f in inv.result.findings}
