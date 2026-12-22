"""Synthetic viewing-lock checks. No Windows prompts, session registration or real tray."""

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, Qt, QThreadPool, QTimer
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QLineEdit, QSystemTrayIcon

from app.forensics.collectors import session_observer
from app.services import windows_verification
from app.services.windows_verification import Verification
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


def test_quit_available_without_verification(window, monkeypatch):
    exits = []
    monkeypatch.setattr(QApplication.instance(), "quit", lambda: exits.append(True))
    window.view_lock.quit_button.click()
    assert exits and window._shut
