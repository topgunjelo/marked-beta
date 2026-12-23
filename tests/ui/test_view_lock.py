"""Synthetic viewing-lock checks. No Windows prompts, session registration or real tray."""

from datetime import timedelta

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, QSignalBlocker, Qt, QThreadPool, QTimer
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QLineEdit, QSystemTrayIcon

from app.core.timeutil import utc_now
from app.forensics.collectors import session_observer
from app.forensics.sources import OBSERVER
from app.services import windows_verification
from app.services.windows_verification import Verification
from app.storage.repository import EventFilter
from app.ui.context import AppContext
from app.ui.main_window import MainWindow
from app.ui.startup import Startup
from app.ui.theme import ThemeManager
from app.ui.view_lock import is_locked, settings_panel


@pytest.fixture
def profile(repo, monkeypatch):
    repo.set_setting("session_tracking", False)
    repo.set_setting("onboarded", True)
    repo.set_setting("view_lock_enabled", True)
    repo.set_setting("recent_case_ids", [repo.create_case("Private title")])
    monkeypatch.setattr(session_observer, "register", lambda hwnd: True)
    monkeypatch.setattr(session_observer, "unregister", lambda hwnd: None)
    monkeypatch.setattr(QSystemTrayIcon, "isSystemTrayAvailable", lambda: False)
    monkeypatch.setattr(windows_verification, "verify", lambda *_: Verification.CANCELLED)
    return repo


def dispose(w):
    w._shutdown()
    w.hide()
    w.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    QThreadPool.globalInstance().waitForDone(10_000)


@pytest.fixture
def window(profile, qapp, db_path):
    w = MainWindow(AppContext(profile, db_path, ThemeManager(qapp, "light")))
    w.show()
    yield w
    dispose(w)


def allow(monkeypatch):
    monkeypatch.setattr(windows_verification, "verify", lambda *_: Verification.VERIFIED)


def test_startup_waits_for_first_success(qapp, qtbot, profile, db_path, monkeypatch):
    ready = []
    startup = Startup(qapp, db_path, reduced=True)
    startup.ready.connect(ready.append)
    startup.start()
    qtbot.waitUntil(lambda: startup.window is not None, timeout=10_000)
    w = startup.window
    try:
        assert is_locked(w.ctx) and w.isVisible() and not w.pages.isVisible()
        w.view_lock.unlock_button.click()
        assert not ready and not w.sidebar.isVisible()
        allow(monkeypatch)
        w.view_lock.unlock_button.click()
        assert ready == [w] and w.sidebar.isVisible()
        w.view_lock.lock()
        w.view_lock.unlock_button.click()
        assert ready == [w]
    finally:
        dispose(w)


def test_tray_reopen_denial_hides_content_and_preserves_draft(window, monkeypatch, qtbot):
    w = window
    allow(monkeypatch)
    w.view_lock.unlock_button.click()
    w.go("cases")
    cases = w.screens["cases"]
    cases.select_case(w.ctx.prefs.get("recent_case_ids")[0])
    cases.notes.setPlainText("Unsaved notes")
    cases._save_timer.stop()
    w.flash("Private title")
    monkeypatch.setattr(QSystemTrayIcon, "isSystemTrayAvailable", lambda: True)
    monkeypatch.setattr(w.tray, "showMessage", lambda *_: pytest.fail("Notification leaked"))
    w.close()
    assert not w.isVisible() and is_locked(w.ctx)
    w.bring_to_front()
    w.go("settings")
    w.flash("Private title")
    w._notify_new_findings()
    qtbot.keyClick(w, Qt.Key.Key_5, Qt.KeyboardModifier.ControlModifier)
    monkeypatch.setattr(windows_verification, "verify", lambda *_: Verification.TIMEOUT)
    w.view_lock.unlock_button.click()
    assert is_locked(w.ctx) and not w.pages.isVisible() and not w.sidebar.isVisible()
    assert not w.status.isVisible() and not w.tray_investigate.isEnabled()
    assert not w.tray_toggle.isEnabled() and "locked" in w.tray.toolTip().lower()
    assert all("Private title" not in x.text() for x in w.findChildren(QLabel) if x.isVisible())
    allow(monkeypatch)
    w.view_lock.unlock_button.click()
    assert cases.isVisible() and cases.notes.toPlainText() == "Unsaved notes"
    assert w.tray_toggle.isEnabled()


def test_idle_and_session_without_recording(window, monkeypatch):
    w = window
    allow(monkeypatch)
    w.view_lock.unlock_button.click()
    assert not w.ctx.observer_active and w._session_registered
    assert w.view_lock.timer.isActive()
    w.view_lock.timer.timeout.emit()
    assert is_locked(w.ctx)
    w.view_lock.unlock_button.click()
    w._session_change(8, 123)
    assert is_locked(w.ctx)
    assert not w.ctx.repo.conn.execute("SELECT 1 FROM observer_spans").fetchone()

    def interrupted(*_):
        w._session_change(7, 123)
        return Verification.VERIFIED

    monkeypatch.setattr(windows_verification, "verify", interrupted)
    w.view_lock.unlock_button.click()
    assert is_locked(w.ctx)


def test_lock_preserves_running_modal_and_blocks_late_dialog(window, monkeypatch):
    w = window
    allow(monkeypatch)
    w.view_lock.unlock_button.click()
    dialog = QDialog(w)
    dialog.setWindowTitle("Private case")
    draft = QLineEdit("Private draft", dialog)
    late = QDialog(w)
    preview = QLabel("Private preview", late)
    checks = []

    def conceal():
        w.view_lock.lock()
        late.show()
        checks.append(not draft.isVisible() and dialog.windowTitle() == "Marked is locked")
        QTimer.singleShot(0, restore)

    def restore():
        checks.append(not preview.isVisible() and QApplication.activeModalWidget() is dialog)
        w.view_lock.dialogs[dialog][0].unlock_button.click()
        checks.append(draft.isVisible() and draft.text() == "Private draft" and dialog.windowTitle() == "Private case")
        late.close()
        dialog.accept()

    QTimer.singleShot(0, conceal)
    QTimer.singleShot(2000, dialog, dialog.reject)
    assert dialog.exec() == QDialog.DialogCode.Accepted, checks
    assert checks == [True, True, True]


def test_toggle_checks_windows_each_time(window, monkeypatch):
    w = window
    answers = iter([Verification.VERIFIED, Verification.CANCELLED, Verification.VERIFIED,
                    Verification.NOT_ENROLLED, Verification.VERIFIED])
    monkeypatch.setattr(windows_verification, "verify", lambda *_: next(answers))
    w.view_lock.unlock_button.click()
    panel = settings_panel(w.ctx)
    panel.toggle.click()
    assert w.ctx.prefs.get("view_lock_enabled")
    panel.toggle.click()
    assert not w.ctx.prefs.get("view_lock_enabled") and not w.view_lock.timer.isActive()
    panel.toggle.click()
    assert not w.ctx.prefs.get("view_lock_enabled")
    panel.toggle.click()
    assert w.ctx.prefs.get("view_lock_enabled") and w.view_lock.timer.isActive()


@pytest.fixture
def exits(monkeypatch):
    seen = []
    monkeypatch.setattr(QApplication.instance(), "quit", lambda: seen.append(True))
    return seen


def own(repo):
    return [e for e in repo.load_events(EventFilter(channels={OBSERVER}), limit=50) if e.event_id > 100]


def ways_to_quit(w):
    quit_in_tray = next(a for a in w._tray_menu.actions() if a.text() == "Quit Marked")
    return w.view_lock.quit_button.click, quit_in_tray.trigger, w.quit, w.close


def test_nobody_quits_marked_without_windows_verification(window, exits, monkeypatch):
    w = window
    for n, attempt in enumerate(ways_to_quit(w), 1):
        for hidden in (False, True):
            if hidden and n in (1, 4):
                continue  # those two need a visible window
            w.setHidden(hidden)
            attempt()
            assert not exits and not getattr(w, "_shut", False) and is_locked(w.ctx) and w.isVisible()
    assert "still open" in w.view_lock.cover.notice.text() and w.view_lock.quit_button.isEnabled()
    notice = w.view_lock.cover.notice
    for result in Verification:  # the longest reason too can be read in full
        notice.setText(f"Marked is still open. {result.value}")
        QApplication.processEvents()
        assert notice.height() >= notice.heightForWidth(notice.width()), result
    tries = own(w.ctx.repo)
    assert len(tries) == 6 and {e.event_id for e in tries} == {session_observer.QUIT_REFUSED}
    assert w.ctx.repo.get_setting("sensitive_action_history")[-1]["action"] == "quit_marked"

    allow(monkeypatch)
    w.view_lock.quit_button.click()
    assert exits and w._shut


def test_an_unlocked_window_locks_before_it_asks_to_quit(window, exits, monkeypatch):
    allow(monkeypatch)
    window.view_lock.unlock_button.click()
    seen = []

    def ask(*_):
        seen.append(is_locked(window.ctx))
        window.quit()  # a second click while Windows is asking changes nothing
        return Verification.CANCELLED

    monkeypatch.setattr(windows_verification, "verify", ask)
    window.quit()
    assert seen == [True] and is_locked(window.ctx) and not exits


def test_windows_and_updates_close_marked_without_a_question(window, exits, monkeypatch):
    monkeypatch.setattr(windows_verification, "verify", lambda *_: pytest.fail("nobody is there to answer"))
    window._end_now()
    assert exits and window._shut


def test_a_close_that_never_reaches_the_window_is_still_written_down(repo, qapp, db_path, monkeypatch):
    monkeypatch.setattr(session_observer, "register", lambda hwnd: True)
    monkeypatch.setattr(session_observer, "unregister", lambda hwnd: None)
    monkeypatch.setattr(QSystemTrayIcon, "isSystemTrayAvailable", lambda: False)
    repo.set_collector_state("system", 1, utc_now(), "")
    w = MainWindow(AppContext(repo, db_path, ThemeManager(qapp, "light")))
    try:
        qapp.aboutToQuit.emit()
        assert w._shut and [e.event_id for e in own(repo)] == [session_observer.ENDED_BY_WINDOWS]
        assert repo.get_setting("open_run") is None
    finally:
        dispose(w)


def test_unsaved_words_are_shown_to_the_verified_owner(window, exits, monkeypatch):
    allow(monkeypatch)
    monkeypatch.setattr(window, "_save_work", lambda: False)
    shown = []
    monkeypatch.setattr(window, "_may_quit", lambda: shown.append(is_locked(window.ctx)) or False)
    window.quit()
    assert shown == [False] and not exits  # unlocked, so the reason can be read


def test_settings_that_end_the_record_need_the_owner(window, monkeypatch):
    field = window.screens["settings"].track_sessions
    window.ctx.prefs.set("session_tracking", True)
    with QSignalBlocker(field):
        field.setChecked(True)
    monkeypatch.setattr(windows_verification, "verify", lambda *_: Verification.CANCELLED)
    field.setChecked(False)
    assert field.isChecked() and window.ctx.prefs.get("session_tracking")
    allow(monkeypatch)
    window.view_lock.unlock_button.click()
    field.setChecked(False)
    assert not field.isChecked() and not window.ctx.prefs.get("session_tracking")


def test_without_the_viewing_lock_quit_asks_nothing(window, exits, monkeypatch):
    allow(monkeypatch)
    window.view_lock.unlock_button.click()
    window.ctx.prefs.set("view_lock_enabled", False)
    monkeypatch.setattr(windows_verification, "verify", lambda *_: pytest.fail("not asked for"))
    window.quit()
    assert exits and window._shut


# --- opened by Windows at sign-in ------------------------------------------------------------------

@pytest.mark.parametrize("protected", [False, True])
def test_a_start_at_sign_in_stays_out_of_sight_until_asked_for(qapp, qtbot, profile, db_path, monkeypatch, protected):
    profile.set_setting("view_lock_enabled", protected)
    ready, waiting = [], []
    startup = Startup(qapp, db_path, hidden=True)
    startup.ready.connect(ready.append)
    startup.waiting.connect(waiting.append)
    startup.start()
    qtbot.waitUntil(lambda: bool(waiting), timeout=20_000)
    w = startup.window
    try:
        assert not w.isVisible() and not startup.splash.isVisible() and not ready
        startup.bring_to_front()
        assert w.isVisible() and is_locked(w.ctx) is protected
        if protected:
            qtbot.wait(20)
            assert not ready
            allow(monkeypatch)
            w.view_lock.unlock_button.click()
        qtbot.waitUntil(lambda: ready == [w], timeout=5_000)
    finally:
        dispose(w)


def test_a_failed_start_at_sign_in_is_shown(qapp, qtbot, tmp_path):
    def broken(_path):
        raise OSError("FIXTURE")

    startup = Startup(qapp, tmp_path / "x.db", hidden=True, prepare=broken, window_factory=lambda _ctx: None)
    startup.start()
    qtbot.waitUntil(lambda: startup.splash.isVisible(), timeout=10_000)
    error = startup.splash.error
    assert "FIXTURE" in error.text() and startup.splash.actions.isVisible()
    startup.splash.show_error("Marked could not start. " * 12)
    QApplication.processEvents()
    assert error.height() >= error.heightForWidth(error.width())
    startup.splash.finish()


# --- what Overview says about the time Marked was closed -------------------------------------------

def test_overview_says_when_and_how_marked_was_closed(window, monkeypatch):
    allow(monkeypatch)
    window.view_lock.unlock_button.click()
    page, now = window.screens["overview"], utc_now()
    opened = session_observer.own_event(session_observer.OPENED, now)
    for code, context, words in ((session_observer.QUIT, {"verified": "yes"}, "Windows verified the person"),
                                 (session_observer.QUIT, {"verified": "no"}, "viewing lock in Settings"),
                                 (session_observer.ENDED_BY_WINDOWS, {}, "shut down or updated"),
                                 (session_observer.STOPPED, {}, "It was cut off.")):
        page._render_closed((session_observer.own_event(code, now - timedelta(hours=2, minutes=5), **context), opened))
        assert words in page.closed_line.text() and "(2 h 5 min)" in page.closed_line.text()
    assert page.closed_line.property("role") == "warning" and not page.closed_line.isHidden()
    page._render_closed(None)
    assert page.closed_line.isHidden()
