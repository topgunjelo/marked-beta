"""UI regression tests for problems found by the adversarial review (TEST FIXTURES, temporary databases)."""

from __future__ import annotations

import threading
import time
from datetime import timedelta

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, QThreadPool
from PySide6.QtWidgets import QLabel, QWidget

from app.core.timeutil import utc_now
from app.services.investigation import InvestigationService
from app.storage.repository import EventFilter, Repository
from app.ui.context import AppContext
from app.ui.fonts import load_fonts
from app.ui.tasks import run_task
from app.ui.theme import ThemeManager
from tests.fixtures import BASE, cleared, failed, lock, logon
from tests.ui.test_audit_fixes_ui import FakeCollection, fake_collection  # noqa: F401 - fixture reuse


def minutes_ago(m: float) -> float:
    """Fixture offset (minutes after BASE) for a moment `m` minutes before now."""
    return (utc_now() - BASE).total_seconds() / 60 - m


def settle(qtbot, ms: int = 200) -> None:
    QThreadPool.globalInstance().waitForDone(10_000)
    qtbot.wait(ms)


def make_window(qtbot, qapp, repo, db_path, monkeypatch, retention_days: int = 0):
    load_fonts()
    repo.set_setting("onboarded", True)
    repo.set_setting("retention_days", retention_days)
    monkeypatch.setattr("app.ui.screens.investigate.CollectionService", FakeCollection)
    theme = ThemeManager(qapp, "light")
    theme.apply()
    from app.ui.main_window import MainWindow

    w = MainWindow(AppContext(repo, db_path, theme))
    w.show()
    qtbot.waitExposed(w)
    return w


@pytest.fixture
def window(qtbot, qapp, repo, db_path, fake_collection, monkeypatch):  # noqa: F811
    w = make_window(qtbot, qapp, repo, db_path, monkeypatch)
    yield w
    close(w)


def close(w) -> None:
    w._shutdown()
    w.hide()
    w.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    QThreadPool.globalInstance().waitForDone(10_000)


# --- timeline -------------------------------------------------------------------------------------

def _timeline(window, qtbot, n: int):
    window.ctx.repo.insert_events([logon(i) for i in range(n)])
    window.go("timeline")
    tl = window.screens["timeline"]
    tl.period.setCurrentIndex(0)
    tl.refresh()
    return tl


def test_reader_scrolled_within_first_page_is_not_reset(window, qtbot):
    window.ctx.set_detail_level("advanced")  # 0.1.3: this checks the Advanced wording ("records"); Simple says "events"
    tl = _timeline(window, qtbot, 120)
    bar = tl.table.verticalScrollBar()
    assert bar.maximum() > 0
    bar.setValue(bar.maximum() // 2)
    before = [e.event_uid for e in tl.model.events]
    window.ctx.repo.insert_events([logon(5000), logon(5001)])
    window.ctx.data_changed.emit()
    assert [e.event_uid for e in tl.model.events] == before
    assert tl.new_btn.isVisible() and "2 new records" in tl.new_btn.text()


def test_new_record_count_is_correct_when_old_records_were_deleted(window, qtbot):
    tl = _timeline(window, qtbot, 120)
    bar = tl.table.verticalScrollBar()
    bar.setValue(bar.maximum() // 2)
    removed_uids = {e.event_uid for e in tl.model.events if e.timestamp < BASE + timedelta(minutes=40)}
    window.ctx.repo.purge_events_before(BASE + timedelta(minutes=40))
    window.ctx.repo.insert_events([logon(6000 + i) for i in range(3)])
    window.ctx.data_changed.emit()
    shown = {e.event_uid for e in tl.model.events}
    assert not shown & removed_uids  # deleted records disappear
    assert tl.model.total == 120 - 40 + 3


def test_live_refresh_keeps_a_multi_row_selection(window, qtbot):
    tl = _timeline(window, qtbot, 20)
    for row in (1, 3, 5):
        tl.table.selectionModel().select(tl.model.index(row, 0), tl.table.selectionModel().SelectionFlag.Select
                                         | tl.table.selectionModel().SelectionFlag.Rows)
    chosen = {e.event_uid for e in tl.table.selected_events()}
    assert len(chosen) == 3
    window.ctx.repo.insert_events([logon(7000)])
    window.ctx.data_changed.emit()  # at the top: refreshes live
    assert tl.model.total == 21
    assert {e.event_uid for e in tl.table.selected_events()} == chosen


# --- overview and notifications use the newest records ---------------------------------------------

def test_overview_analyses_the_newest_records(window, qtbot, monkeypatch):
    monkeypatch.setattr("app.ui.screens.overview.ANALYSIS_LIMIT", 5)
    repo = window.ctx.repo
    # One write: a load that is already running sees all of it or nothing. The newest record produces a finding.
    repo.insert_events([*(logon(minutes_ago(600 - i)) for i in range(20)), cleared(minutes_ago(1))])
    ov = window.screens["overview"]
    window.go("overview")
    ov._loading = False
    ov.refresh()
    qtbot.waitUntil(lambda: ov.data is not None and ov.data.analysed == 5, timeout=10_000)
    assert "R003" in {f.rule_id for f in ov.data.findings}
    assert "newest 5 of" in ov.figures["review"][1].text()


def test_overview_label_is_plain_when_nothing_was_cut(window, qtbot):
    repo = window.ctx.repo
    repo.insert_events([logon(minutes_ago(10 + i)) for i in range(5)])
    ov = window.screens["overview"]
    window.go("overview")
    ov._loading = False
    ov.refresh()
    qtbot.waitUntil(lambda: ov.data is not None and ov.data.week == 5, timeout=10_000)
    assert "last 7 days" in ov.figures["review"][1].text()


def test_notifications_consider_the_newest_records(window, monkeypatch):
    monkeypatch.setattr("app.ui.main_window.NOTIFY_LIMIT", 3)
    repo = window.ctx.repo
    repo.insert_events([logon(minutes_ago(50 - i)) for i in range(10)])
    repo.insert_events([cleared(minutes_ago(1))])
    found = window.review_findings_since(utc_now() - timedelta(hours=2))
    assert "R003" in {f.rule_id for f in found}


# --- retention -------------------------------------------------------------------------------------

def test_retention_runs_in_the_background_and_once_a_day(qtbot, qapp, repo, db_path, fake_collection, monkeypatch):  # noqa: F811
    repo.insert_events([failed(i) for i in range(10)])  # far older than 30 days
    calls = []
    original = Repository.purge_events_before

    def counting(self, cutoff):
        calls.append(threading.current_thread() is threading.main_thread())
        return original(self, cutoff)

    monkeypatch.setattr(Repository, "purge_events_before", counting)
    w = make_window(qtbot, qapp, repo, db_path, monkeypatch, retention_days=30)
    try:
        settle(qtbot)
        assert repo.count_events(EventFilter()) == 0
        assert calls == [False]  # ran once, and not on the UI thread
        assert w._last_retention is not None
        w._apply_retention()
        settle(qtbot)
        assert len(calls) == 1  # not again within 24 hours
    finally:
        close(w)


def test_failed_retention_is_retried(qtbot, qapp, repo, db_path, fake_collection, monkeypatch):  # noqa: F811
    repo.insert_events([failed(i) for i in range(10)])
    attempts = []
    original = Repository.purge_events_before

    def flaky(self, cutoff):
        attempts.append(cutoff)
        if len(attempts) == 1:
            raise RuntimeError("database is locked")
        return original(self, cutoff)

    monkeypatch.setattr(Repository, "purge_events_before", flaky)
    w = make_window(qtbot, qapp, repo, db_path, monkeypatch, retention_days=30)
    try:
        settle(qtbot)
        assert w._last_retention is None and not w._retention_running
        w._apply_retention()  # e.g. after the next monitoring pass
        settle(qtbot)
        assert len(attempts) == 2 and repo.count_events(EventFilter()) == 0
    finally:
        close(w)


def test_pending_scrub_is_retried_by_the_heartbeat(window, qtbot):
    settings = window.screens["settings"]
    window.ctx.repo.set_setting("scrub_pending", True)
    settings.refresh_disk_status()
    assert not settings.disk_status.isHidden()
    window._heartbeat_tick()
    settle(qtbot)
    assert not window.ctx.repo.scrub_pending()
    assert settings.disk_status.isHidden()


def test_failed_session_registration_records_no_tracking_time(qtbot, qapp, repo, db_path, fake_collection, monkeypatch):  # noqa: F811
    monkeypatch.setattr("app.ui.main_window.session_observer.register", lambda _hwnd: False)
    w = make_window(qtbot, qapp, repo, db_path, monkeypatch)
    try:
        w._heartbeat_tick()
        labels = w.screens["settings"].findChildren(QLabel)
        assert any("Session tracking unavailable" in label.text() for label in labels)
    finally:
        close(w)
    assert repo.conn.execute("SELECT count(*) FROM observer_spans").fetchone()[0] == 0


def test_session_tracking_switch_applies_immediately_and_starts_a_new_span(qtbot, qapp, repo, db_path, fake_collection, monkeypatch):  # noqa: F811
    monkeypatch.setattr("app.ui.main_window.session_observer.register", lambda _hwnd: True)
    monkeypatch.setattr("app.ui.main_window.session_observer.unregister", lambda _hwnd: None)
    w = make_window(qtbot, qapp, repo, db_path, monkeypatch)
    try:
        field = w.screens["settings"].track_sessions
        field.setChecked(False)
        assert not w.ctx.observer_active and repo.get_setting("session_tracking") is False
        assert "Session tracking is off" in w.tray_status.text()
        before = repo.conn.execute("SELECT end_utc FROM observer_spans").fetchone()[0]
        w._heartbeat_tick()
        assert repo.conn.execute("SELECT end_utc FROM observer_spans").fetchone()[0] == before
        field.setChecked(True)
        assert w.ctx.observer_active and repo.conn.execute("SELECT count(*) FROM observer_spans").fetchone()[0] == 2
    finally:
        close(w)


# --- investigate queue after a failure -------------------------------------------------------------

def test_queued_request_runs_after_a_failed_investigation(window, qtbot, monkeypatch):
    window.ctx.repo.insert_events([lock(0), *[failed(30 + i * 0.5) for i in range(5)], logon(33), lock(120, locked=False)])
    original = InvestigationService.investigate
    calls = []

    def fail_first(self, start, end, notes=None):
        calls.append(start)
        if len(calls) == 1:
            time.sleep(0.3)  # still running when the second request arrives
            raise RuntimeError("simulated failure")
        return original(self, start, end, notes)

    monkeypatch.setattr(InvestigationService, "investigate", fail_first)
    inv = window.screens["investigate"]
    window.ctx.investigate_range.emit(BASE - timedelta(hours=1), BASE)
    window.ctx.investigate_range.emit(BASE - timedelta(minutes=5), BASE + timedelta(hours=2, minutes=5))
    qtbot.waitUntil(lambda: inv.result is not None, timeout=30_000)
    assert len(calls) == 2
    assert inv.result.end == BASE + timedelta(hours=2, minutes=5)


# --- task progress after the window closed ---------------------------------------------------------

def test_progress_for_a_closed_window_is_dropped(qtbot, db_path, repo):
    owner = QWidget()
    status = QLabel(owner)
    seen = []

    def fn(_repo, progress):
        time.sleep(0.2)
        progress("halfway")
        return 1

    run_task(owner, db_path, fn, seen.append, seen.append, lambda text: (status.setText(text), seen.append(text)))
    owner.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    QThreadPool.globalInstance().waitForDone(5000)
    qtbot.wait(100)
    assert seen == []
