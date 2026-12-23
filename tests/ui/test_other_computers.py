"""What a stranger's computer does differently: another language, a moved Documents folder, a small screen,
a slow disk, a second copy, an installer at work, a damaged file, and errors nobody planned for."""

from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import sys
import threading
from ctypes import wintypes
from pathlib import Path

import pytest
from PySide6.QtCore import QCoreApplication, QEventLoop, QLocale, QRect, QThreadPool
from PySide6.QtWidgets import QDialog, QPushButton
from shiboken6 import VoidPtr

from app import __version__
from app import main as main_module
from app.core import paths, problems
from app.core.language import use_english
from app.storage.db import DatabaseError, open_database, set_aside
from app.ui import fonts, single
from app.ui.components.widgets import DateTimeBox
from app.ui.main_window import WM_ENDSESSION
from tests.fixtures import BASE
from tests.ui.test_saved_words import stored, window  # noqa: F401
from tests.ui.test_version_visibility import answer

ON_WINDOWS = pytest.mark.skipif(os.name != "nt", reason="Windows only")


# --- an error nobody planned for ----------------------------------------------------------------

@pytest.fixture
def watched(qapp, monkeypatch, caplog):
    """The hooks a real launch installs, and what they told the person."""
    told = []
    before = sys.excepthook, threading.excepthook
    problems.watch(told.append)
    caplog.set_level(logging.ERROR)
    yield told
    sys.excepthook, threading.excepthook = before


def test_an_error_inside_a_button_is_written_down_and_told_once(watched, caplog):
    button = QPushButton()
    secret = r"C:\Users\Private Person\notes.txt"

    def fail():
        raise RuntimeError(secret)

    button.clicked.connect(fail)
    hook = sys.excepthook
    for _ in range(3):  # a paint or timer error repeats many times a second
        try:
            fail()
        except RuntimeError:
            hook(*sys.exc_info())
    assert caplog.text.count("Traceback") == 3
    assert len(watched) == 1
    assert "RuntimeError" in watched[0] and "test_other_computers.py" in watched[0] and __version__ in watched[0]
    assert "Private" not in watched[0] and "\\" not in watched[0] and Path.home().name not in watched[0]


def test_an_error_on_another_thread_is_told_too(watched, caplog):
    thread = threading.Thread(target=lambda: 1 / 0)
    thread.start()
    thread.join()
    assert len(watched) == 1 and "ZeroDivisionError" in watched[0] and "Traceback" in caplog.text


def test_the_message_offers_details_that_are_safe_to_post(qapp, monkeypatch):
    from app.ui.dialogs.help import show_problem

    asked = answer(monkeypatch, "Copy details")
    show_problem(None, "Marked 9.9.9\nKeyError in app/x.py:3")
    assert "could not finish" in asked[0] and "no names" in asked[0]
    assert qapp.clipboard().text() == "Marked 9.9.9\nKeyError in app/x.py:3"


# --- fonts, language, folders ---------------------------------------------------------------------

@ON_WINDOWS
def test_reading_the_fonts_lets_the_pen_move(qapp):
    """Qt reads every installed font on first use. That takes seconds on a busy computer, and it must not
    hold the interpreter meanwhile: the logo is being written."""
    assert fonts.warm_up() is True


def test_a_qt_without_that_entry_point_still_starts(qapp, monkeypatch):
    monkeypatch.setattr(fonts, "_FIRST_USE", "?no_such_function@@")
    assert fonts.warm_up() is False


@pytest.mark.parametrize("system", ["ar_EG", "fa_IR", "ja_JP", "de_DE", "th_TH", "my_MM"])
def test_dates_read_the_same_in_every_windows_language(qapp, system):
    before = QLocale()
    try:
        QLocale.setDefault(QLocale(system))
        use_english()
        box = DateTimeBox(BASE.replace(month=9, day=5, hour=14, minute=7))
        assert box.text().isascii()
        assert box.text() == f"{BASE.replace(month=9, day=5, hour=14, minute=7).astimezone():%d %b %Y  %H:%M}"
    finally:
        QLocale.setDefault(before)


@ON_WINDOWS
def test_reports_go_to_the_documents_folder_windows_uses(monkeypatch, tmp_path):
    """OneDrive moves Documents. The old place then does not show up in File Explorer."""
    moved = tmp_path / "OneDrive" / "Dokumente"
    monkeypatch.setattr(paths, "_known_documents", lambda: str(moved))
    assert paths.reports_dir() == moved / "marked reports"

    def broken():
        raise OSError

    monkeypatch.setattr(paths, "_known_documents", broken)
    assert paths.reports_dir() == Path.home() / "Documents" / "marked reports"


# --- a small screen ---------------------------------------------------------------------------------

def test_no_dialog_opens_larger_than_a_small_laptop(qapp, monkeypatch):
    from app.ui.components import widgets

    monkeypatch.setattr(widgets, "_available", lambda _w: QRect(0, 0, 1092, 566))  # 1366 x 768 at 125 %
    for wanted in ((600, 700), (980, 630), (820, 570)):
        dialog = QDialog()
        widgets.open_size(dialog, *wanted)
        assert dialog.width() <= 1092 - 16 and dialog.height() <= 566 - 40
    monkeypatch.setattr(widgets, "_available", lambda _w: QRect(0, 0, 1920, 1040))
    dialog = QDialog()
    widgets.open_size(dialog, 980, 630)
    assert (dialog.width(), dialog.height()) == (980, 630)


def test_every_dialog_uses_that_size():
    folder = Path(main_module.__file__).parent / "ui"
    direct = [f"{p.name}: {line.strip()}" for p in folder.rglob("*.py") for line in p.read_text(encoding="utf-8").splitlines()
              if ".resize(" in line and p.parent.name == "dialogs"]
    assert direct == []


def test_recent_cases_give_way_on_a_low_window(window, qtbot):  # noqa: F811
    side = window.sidebar
    side.set_recent_cases([("a", "One"), ("b", "Two"), ("c", "Three")])
    window.setMinimumSize(880, 480)
    for height, shown in ((700, True), (500, False), (700, True)):
        window.resize(1092, height)
        qtbot.wait(20)
        assert side.recent.isVisible() == shown
        rows = [side.header, *(side.nav[k] for k in ("overview", "timeline", "investigate", "cases", "reports")),
                *([side.recent] if shown else []), side.status_block, side.nav["settings"], side.help_btn]
        assert all(a.geometry().bottom() < b.geometry().top() for a, b in zip(rows, rows[1:], strict=False))
        assert side.help_btn.geometry().bottom() < side.height()


# --- the installer and a second copy ------------------------------------------------------------------

class _Msg(ctypes.Structure):
    _fields_ = [("hwnd", ctypes.c_void_p), ("message", ctypes.c_uint), ("wParam", ctypes.c_size_t),
                ("lParam", ctypes.c_ssize_t), ("time", wintypes.DWORD), ("pt", wintypes.POINT)]


def end_session(w, really: bool) -> None:
    message = _Msg(message=WM_ENDSESSION, wParam=int(really), lParam=1)
    w.nativeEvent(b"windows_generic_MSG", VoidPtr(ctypes.addressof(message)))
    QCoreApplication.processEvents()


def test_marked_closes_when_windows_or_an_installer_ends_it(window, qapp, monkeypatch):  # noqa: F811
    ended = []
    monkeypatch.setattr(qapp, "quit", lambda: ended.append(True))
    screen = window.screens["cases"]
    screen.notes.setPlainText("typed just before the update")
    end_session(window, False)  # another program refused, so nothing ends
    assert not ended and not getattr(window, "_shut", False)
    end_session(window, True)
    assert ended and window._shut
    assert stored(window).notes == "typed just before the update"


def test_words_that_cannot_be_saved_hold_the_session_open(window, monkeypatch):  # noqa: F811
    class Manager:
        cancelled = False

        def cancel(self):
            self.cancelled = True

    manager = Manager()
    monkeypatch.setattr(window, "_save_work", lambda: False)
    window._before_session_ends(manager)
    assert manager.cancelled


@pytest.fixture
def server_name():
    return f"marked-test-{os.getpid()}-{threading.get_ident()}"


@pytest.mark.parametrize("show", [True, False])
def test_a_second_start_wakes_the_first_and_leaves(qapp, server_name, show):
    woken = []
    server = single.listen(server_name, lambda: woken.append(True))
    code = ("import sys\nfrom PySide6.QtCore import QCoreApplication\nfrom app.ui import single\n"
            "app = QCoreApplication([])\nprint(single.running_copy(sys.argv[1], show=sys.argv[2]=='True'))")
    child = subprocess.Popen([sys.executable, "-c", code, server_name, str(show)], stdout=subprocess.PIPE, text=True,
                             cwd=Path(main_module.__file__).parents[1])
    while child.poll() is None:
        QCoreApplication.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
    assert child.stdout.read().strip() == __version__
    assert woken == ([True] if show else [])
    server.close()


def test_a_copy_that_does_not_answer_is_explained(qapp, server_name, monkeypatch):
    """Without this, starting Marked again does nothing at all."""
    from PySide6.QtNetwork import QLocalServer

    silent = QLocalServer()
    assert silent.listen(server_name)
    monkeypatch.setattr(single, "ANSWER_MS", 200)
    assert single.running_copy(server_name) == ""  # somebody is there, and says nothing
    assert "Quit Marked" in single.explain("") and "Ctrl" in single.explain("")
    assert "0.1.6" in single.explain("0.1.6") and __version__ in single.explain("0.1.6")
    assert single.explain(__version__) is None
    silent.close()
    assert single.running_copy(server_name) is None  # nobody there: this start goes on


# --- a folder or file that cannot be used ------------------------------------------------------------

def test_an_unusable_data_folder_is_said_in_words(monkeypatch, tmp_path):
    in_the_way = tmp_path / "marked"
    in_the_way.write_text("a file where the folder should be")
    monkeypatch.setenv("MARKED_DATA_DIR", str(in_the_way))
    told = []
    monkeypatch.setattr(main_module, "tell", lambda title, text: told.append(text))
    assert main_module.main([]) == 1
    assert len(told) == 1 and str(in_the_way) in told[0] and "Traceback" not in told[0]


def damaged(tmp_path) -> Path:
    path = tmp_path / "marked.db"
    path.write_bytes(b"this is not a database " * 400)
    return path


def test_a_damaged_history_is_set_aside_and_never_deleted(tmp_path):
    path = damaged(tmp_path)
    content = path.read_bytes()
    with pytest.raises(DatabaseError) as failure:
        open_database(path)
    assert failure.value.damaged
    path.with_name("marked.db-wal").write_bytes(b"left over")  # belongs to the damaged file, never to the new one
    kept = set_aside(path)
    assert kept.read_bytes() == content and "damaged" in kept.name and kept.parent == tmp_path
    assert kept.with_name(kept.name + "-wal").read_bytes() == b"left over"
    open_database(path).close()  # a new, empty history
    second = damaged(tmp_path)
    assert set_aside(second) != kept and kept.exists()


def test_only_real_damage_offers_a_fresh_start(qapp, qtbot, tmp_path):
    from app.ui.startup import Startup

    offered = {}
    for name, error in {"damaged": DatabaseError("looks damaged", damaged=True),
                        "newer": DatabaseError("created by a newer version")}.items():
        def prepare(_path, error=error):
            raise error

        s = Startup(qapp, tmp_path / "marked.db", window_factory=lambda _c: None, prepare=prepare, reduced=True)
        s.start()
        qtbot.waitUntil(s.splash.actions.isVisible)
        offered[name] = s.splash.fresh_btn.isVisible()
        s.splash.hide()
    assert offered == {"damaged": True, "newer": False}


def test_a_fresh_start_after_damage_works(qapp, qtbot, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QWidget

    from app.ui.startup import Startup

    path = damaged(tmp_path)
    opened = []

    class Window(QWidget):
        def __init__(self, ctx):
            super().__init__()
            self.ctx = ctx
            opened.append(ctx.repo.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    answer(monkeypatch, "Start fresh")
    s = Startup(qapp, path, window_factory=Window, reduced=True)
    s.start()
    qtbot.waitUntil(s.splash.actions.isVisible)
    s.splash.fresh_btn.click()
    qtbot.waitUntil(lambda: opened == [0] or "renamed" in s.splash.error.text())
    assert opened == [0], s.splash.error.text()
    assert len(list(tmp_path.glob("marked.damaged-*.db"))) == 1
    s.window.ctx.repo.conn.close()
    s.window.close()
    QThreadPool.globalInstance().waitForDone(5000)


# --- help --------------------------------------------------------------------------------------------

def test_help_is_one_key_away_and_answers_offline(window, qapp, monkeypatch):  # noqa: F811
    shown = []
    monkeypatch.setattr(QDialog, "exec", lambda dialog: shown.append(dialog) or 0)
    window.help_shortcut.activated.emit()
    window.screens["settings"].help_btn.click()
    assert len(shown) == 2
    from PySide6.QtWidgets import QLabel

    text = "\n".join(w.text() for w in shown[0].findChildren(QLabel))
    for topic in ("Check for new activity", "sign-ins", "does not prove", "Settings", "uninstall", "Quit Marked"):
        assert topic.lower() in text.lower(), topic
    assert "http" not in text


def test_reporting_a_problem_shows_the_address_first(window, qapp, monkeypatch):  # noqa: F811
    from app.ui.dialogs import help as help_module

    opened = []
    monkeypatch.setattr(help_module.QDesktopServices, "openUrl", lambda url: opened.append(url.toString()) or True)
    asked = answer(monkeypatch, "Cancel")
    help_module.report_a_problem(window)
    assert not opened and help_module.ISSUES in asked[0] and "Do not attach" in asked[0]
    answer(monkeypatch, "Copy details and open")
    help_module.report_a_problem(window)
    assert opened == [help_module.ISSUES] and __version__ in qapp.clipboard().text()
