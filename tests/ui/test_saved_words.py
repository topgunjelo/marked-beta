"""Whatever closes, hides or locks Marked, the owner's own words are already saved."""

from __future__ import annotations

import sqlite3

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, QThreadPool
from PySide6.QtWidgets import QApplication, QMessageBox, QSystemTrayIcon

from app.ui.context import AppContext
from app.ui.fonts import load_fonts
from app.ui.main_window import MainWindow
from app.ui.screens import cases as cases_module
from app.ui.theme import ThemeManager
from tests.fixtures import lock


@pytest.fixture
def window(qtbot, qapp, repo, db_path, monkeypatch):
    load_fonts()
    repo.set_setting("onboarded", True)
    repo.set_setting("session_tracking", False)
    repo.insert_events([lock(0), lock(20, locked=False)])
    monkeypatch.setattr(qapp, "quit", lambda: None)
    w = MainWindow(AppContext(repo, db_path, ThemeManager(qapp, "light")))
    w.show()
    qtbot.waitExposed(w)
    w.go("cases")
    w.screens["cases"].select_case(w.ctx.repo.create_case("Hotel stay"))
    w.screens["cases"].reload()
    screen = w.screens["cases"]
    screen.list.setCurrentRow(0)
    assert screen.case is not None
    yield w
    w._shutdown()
    w.hide()
    w.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    QThreadPool.globalInstance().waitForDone(10_000)


def stored(window):
    return window.ctx.repo.get_case(window.screens["cases"].case.case_id)


ROUTES = {
    "quit": lambda w: w.quit(),
    "tray menu": lambda w: w._tray_menu.actions()[-1].trigger(),
    "close": lambda w: w.close(),
    "Windows signs out": lambda w: w._before_session_ends(),  # the signal needs a real session manager
    "application ends": lambda w: QApplication.instance().aboutToQuit.emit(),
    "lock": lambda w: (w.ctx.prefs.set("view_lock_enabled", True), w.view_lock.configure(), w.view_lock.lock()),
    "leaving the page": lambda w: w.go("overview"),
}


@pytest.mark.parametrize("route", ROUTES, ids=str)
def test_quit_keeps_the_last_words_typed(window, route):
    screen = window.screens["cases"]
    screen.title.setText("Hotel stay, second night")
    screen.notes.setPlainText("The lid was open when I came back. 王小明 saw it too.")
    ROUTES[route](window)
    case = stored(window)
    assert case.notes == "The lid was open when I came back. 王小明 saw it too."
    assert case.title == "Hotel stay, second night"


def test_closing_to_the_tray_saves_first(window, monkeypatch):
    monkeypatch.setattr(QSystemTrayIcon, "isSystemTrayAvailable", staticmethod(lambda: True))
    window.screens["cases"].notes.setPlainText("still open")
    window.close()
    assert not window.isVisible() and stored(window).notes == "still open"


def test_a_hundred_quits_keep_every_character(window):
    screen = window.screens["cases"]
    for n in range(100):
        window._shut = False
        screen.notes.setPlainText(f"{n}: " + "x" * n)
        window._shutdown()
        assert stored(window).notes == f"{n}: " + "x" * n


def test_typing_without_a_pause_is_still_saved(window, qtbot, monkeypatch):
    monkeypatch.setattr(cases_module, "SAVE_WITHIN_MS", 900)
    screen = window.screens["cases"]
    for n in range(12):  # a key every 100 ms never lets the 600 ms pause pass
        screen.notes.insertPlainText(str(n % 10))
        qtbot.wait(100)
    assert stored(window).notes


def test_a_failed_save_is_never_silent(window, monkeypatch):
    """The disk can be full. Quitting then has to be the owner's decision."""
    asked = []

    def refuse(*_a, **_k):
        raise sqlite3.OperationalError("database or disk is full")

    def answer(box):
        asked.append(box.informativeText())
        return QMessageBox.StandardButton.Cancel

    screen = window.screens["cases"]
    screen.notes.setPlainText("words that cannot be written")
    with monkeypatch.context() as m:
        m.setattr(window.ctx.repo, "update_case", refuse)
        m.setattr(QMessageBox, "exec", answer)
        window.quit()
        assert asked and "disk is full" in asked[0]
        assert not getattr(window, "_shut", False) and not window.quitting
        assert screen.notes.toPlainText() == "words that cannot be written"
        assert "not saved" in screen.saved.text().lower()
    window.quit()
    assert stored(window).notes == "words that cannot be written"
