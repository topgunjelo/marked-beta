"""The launch intro: what it may cost, what it may show, and that it always gets out of the way."""

from __future__ import annotations

import subprocess
import sys
import time

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, QObject, QPoint, QRect, Qt, QThreadPool
from PySide6.QtGui import QImage
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QWidget

from app.core.timeutil import utc_now
from app.storage.db import open_database
from app.storage.repository import Repository
from app.ui import startup as startup_module
from app.ui.components.brand import _scaled, written_wordmark
from app.ui.components.intro import REVEAL_MS, WRITE_MS, Reveal
from app.ui.context import AppContext
from app.ui.fonts import load_fonts
from app.ui.main_window import MainWindow
from app.ui.startup import Startup, launch_geometry
from app.ui.theme import ThemeManager
from tests.fixtures import failed, lock, usb


class FakeWindow(QWidget):
    def bring_to_front(self):
        self.show()


@pytest.fixture
def profile(qapp, db_path):
    load_fonts()
    repo = Repository(open_database(db_path))
    repo.insert_events([lock(0), failed(5), usb(9), lock(12, locked=False)])
    repo.set_setting("onboarded", True)
    repo.set_setting("session_tracking", False)
    yield repo
    repo.conn.close()
    for widget in QApplication.topLevelWidgets():
        if isinstance(widget, MainWindow):
            widget._shutdown()
        if isinstance(widget, (MainWindow, FakeWindow, startup_module.SplashScreen)):
            widget.hide()
            widget.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    QThreadPool.globalInstance().waitForDone(10_000)


def launch(qapp, db_path, **options) -> Startup:
    options.setdefault("reduced", False)
    options.setdefault("prepare", lambda _path: None)
    return Startup(qapp, db_path, **options)


def reveal_of(window) -> Reveal | None:
    return next(iter(window.findChildren(Reveal)), None)


def ink(image: QImage, left: float = 0, right: float = 1) -> int:
    width = image.width()
    return sum(image.pixelColor(x, y).alpha() > 128
               for x in range(int(width * left), int(width * right), 2) for y in range(0, image.height(), 2))


def differing(a: QImage, b: QImage) -> list[tuple[int, int]]:
    """Pixels an eye could tell apart. One millisecond before the end the fade may still be a grey level short."""
    assert a.size() == b.size()
    one, two = bytes(a.constBits()), bytes(b.constBits())
    width = a.width() * 4
    return [((i % width) // 4, i // width) for i, (x, y) in enumerate(zip(one, two, strict=True))
            if i % 4 != 3 and abs(x - y) > 2][:20]


# --- the drawing ----------------------------------------------------------------------------------

@pytest.mark.parametrize("dark", [True, False], ids=["dark", "light"])
def test_the_pen_ends_on_the_approved_artwork_itself(qapp, dark):
    assert written_wordmark(dark, 320, 1.0) == _scaled("wordmark", dark, 320)
    assert ink(written_wordmark(dark, 320, 0.0)) == 0


def test_the_m_is_written_before_the_letters_and_ink_never_disappears(qapp):
    amounts = [ink(written_wordmark(True, 320, step / 20)) for step in range(21)]
    assert amounts == sorted(amounts)
    half = written_wordmark(True, 320, 0.5)
    whole = written_wordmark(True, 320, 1.0)
    assert ink(half, 0, 0.18) > 0.85 * ink(whole, 0, 0.18) and ink(half, 0.3) == 0


# --- order and time -------------------------------------------------------------------------------

def test_the_window_is_only_built_while_nothing_moves(qapp, qtbot, db_path, profile):
    seen = []

    def factory(_ctx):
        seen.append((s.splash.is_written, s.splash.writing.state() == s.splash.writing.State.Running))
        return FakeWindow()

    s = launch(qapp, db_path, window_factory=factory)
    s.start()
    qtbot.waitUntil(lambda: s.window is not None, timeout=8000)
    assert seen == [(True, False)]


@pytest.mark.parametrize("skip", ["key", "click"])
def test_any_input_skips_the_writing(qapp, qtbot, db_path, profile, skip):
    s = launch(qapp, db_path, window_factory=lambda _ctx: FakeWindow())
    s.start()
    qtbot.waitUntil(lambda: s.splash.logo.progress > 0, timeout=8000)
    if skip == "key":
        qtbot.keyClick(s.splash, Qt.Key.Key_Space)
    else:
        qtbot.mouseClick(s.splash, Qt.MouseButton.LeftButton, pos=QPoint(20, 20))
    assert s.splash.is_written
    qtbot.waitUntil(lambda: s.window is not None, timeout=8000)


def test_a_busy_computer_drops_frames_instead_of_playing_longer(qapp, qtbot, db_path, profile):
    s = launch(qapp, db_path, window_factory=lambda _ctx: FakeWindow())
    s.start()
    qtbot.waitUntil(lambda: s.splash.logo.progress > 0, timeout=8000)
    time.sleep(WRITE_MS / 1000)
    qtbot.waitUntil(lambda: s.splash.is_written, timeout=WRITE_MS // 2)


def test_ready_comes_once_and_only_after_the_reveal(qapp, qtbot, db_path, profile):
    order = []
    s = launch(qapp, db_path)
    s.ready.connect(lambda w: order.append(reveal_of(w) is None or reveal_of(w).done))
    s.start()
    qtbot.waitUntil(lambda: bool(order), timeout=15_000)
    qtbot.wait(100)
    assert order == [True]


# --- the hand-over --------------------------------------------------------------------------------

@pytest.mark.parametrize(("theme", "collapsed", "size"),
                         [("dark", False, (1320, 776)), ("light", True, (1320, 776)), ("dark", False, (900, 600))],
                         ids=["expanded", "collapsed", "narrow"])
def test_first_frame_is_the_canvas_and_last_frame_is_the_window(qapp, qtbot, db_path, profile, monkeypatch,
                                                                theme, collapsed, size):
    profile.set_setting("theme", theme)
    profile.set_setting("sidebar_collapsed", collapsed)
    monkeypatch.setattr(startup_module, "launch_geometry", lambda _available: QRect(0, 0, *size))
    monkeypatch.setattr(startup_module, "SETTLE_MS", 8000)  # on a busy computer too, both pictures show the figures
    canvas = {}
    finish = startup_module.SplashScreen.finish
    monkeypatch.setattr(startup_module.SplashScreen, "finish",
                        lambda self: (canvas.setdefault("picture", self.grab().toImage()), finish(self))[1])
    s = launch(qapp, db_path)
    s.start()
    qtbot.waitUntil(lambda: s.window is not None, timeout=10_000)
    reveal = reveal_of(s.window)
    rgb = QImage.Format.Format_RGB32
    assert reveal.grab().toImage().convertToFormat(rgb) == canvas["picture"].convertToFormat(rgb)
    qtbot.waitUntil(lambda: reveal.begun, timeout=8000)
    reveal.clock.pause()
    reveal.clock.setCurrentTime(REVEAL_MS - 1)
    last = reveal.grab().toImage().convertToFormat(rgb)
    reveal.finish()
    qtbot.wait(50)
    assert differing(last, s.window.grab().toImage().convertToFormat(rgb)) == []


def test_a_click_during_the_reveal_reaches_the_control(qapp, qtbot, db_path, profile):
    s = launch(qapp, db_path)
    s.start()
    qtbot.waitUntil(lambda: s.window is not None and reveal_of(s.window) and reveal_of(s.window).begun, timeout=10_000)
    reveal, target = reveal_of(s.window), s.window.nav["timeline"]
    assert not reveal.done
    QTest.mouseClick(s.window.windowHandle(), Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                     target.mapTo(s.window, target.rect().center()))
    assert reveal.done and s.window.pages.currentWidget() is s.window.screens["timeline"]


def test_a_locked_launch_reveals_only_the_lock_screen(qapp, qtbot, db_path, profile):
    profile.set_setting("view_lock_enabled", True)
    ready = []
    s = launch(qapp, db_path)
    s.ready.connect(ready.append)
    s.start()
    qtbot.waitUntil(lambda: s.window is not None and reveal_of(s.window) and reveal_of(s.window).begun, timeout=10_000)
    reveal = reveal_of(s.window)
    assert reveal.locked and len(reveal.layers) == 1 and reveal.end_box is None
    qtbot.waitUntil(lambda: reveal.done, timeout=8000)
    qtbot.wait(50)
    assert s.window.view_lock.unlock_button.isVisible() and not ready


def test_locking_during_the_reveal_takes_the_picture_away(qapp, qtbot, db_path, profile):
    s = launch(qapp, db_path)
    s.start()
    qtbot.waitUntil(lambda: s.window is not None and reveal_of(s.window) and reveal_of(s.window).begun, timeout=10_000)
    reveal = reveal_of(s.window)
    reveal.clock.pause()
    s.window.view_lock.enabled = True
    s.window.view_lock.lock()
    reveal.clock.resume()
    qtbot.waitUntil(lambda: reveal.done, timeout=200)
    s.window.view_lock.enabled = False


# --- leaving early --------------------------------------------------------------------------------

def test_closing_the_canvas_lets_a_migration_finish_before_the_app_quits(qapp, qtbot, db_path, profile, monkeypatch):
    quits, steps = [], []
    monkeypatch.setattr(qapp, "quit", lambda: quits.append(len(steps)))

    def migrate(_path):
        time.sleep(0.4)
        steps.append("done")

    s = launch(qapp, db_path, prepare=migrate, window_factory=lambda _ctx: FakeWindow())
    s.start()
    s.splash.close()
    assert not s.splash.isVisible() and quits == []
    qtbot.waitUntil(lambda: bool(quits), timeout=8000)
    assert quits == [1] and s.window is None


def test_opening_marked_again_cancels_the_pending_quit(qapp, qtbot, db_path, profile, monkeypatch):
    quits = []
    monkeypatch.setattr(qapp, "quit", lambda: quits.append(1))
    s = launch(qapp, db_path, prepare=lambda _path: time.sleep(0.4), window_factory=lambda _ctx: FakeWindow())
    s.start()
    s.splash.close()
    s.bring_to_front()
    assert s.splash.isVisible()
    qtbot.waitUntil(lambda: s.window is not None, timeout=8000)
    assert not quits


# --- fast enough to deserve an intro --------------------------------------------------------------

@pytest.mark.parametrize("available", [QRect(0, 0, 1536, 816), QRect(0, 0, 1920, 1040), QRect(1280, 40, 1280, 680)],
                         ids=["1080p-125%", "1080p", "second-screen"])
def test_the_window_opens_inside_the_screen(available):
    box = launch_geometry(available)
    with_title_bar = box.adjusted(0, -startup_module.TITLE_BAR, 0, 0)
    assert available.contains(with_title_bar) and box.width() <= 1320 and box.height() <= 840


def test_building_the_window_opens_no_stray_windows(qapp, db_path, profile):
    class Watch(QObject):
        def __init__(self):
            super().__init__()
            self.shown = []

        def eventFilter(self, obj, event):  # noqa: N802
            if event.type() == QEvent.Type.Show and isinstance(obj, QWidget) and obj.isWindow():
                self.shown.append(type(obj).__name__)
            return False

    watch = Watch()
    qapp.installEventFilter(watch)
    try:
        MainWindow(AppContext(profile, db_path, ThemeManager(qapp, "dark")))
    finally:
        qapp.removeEventFilter(watch)
    assert watch.shown == []


def test_styling_once_gives_the_same_pages(qapp, qtbot, db_path, profile, monkeypatch):
    now = utc_now()  # the suggested periods show the time, and a new minute can start between the two windows
    for module in ("app.ui.screens.investigate", "app.ui.dialogs.report_dialog"):
        monkeypatch.setattr(f"{module}.utc_now", lambda: now)
    theme = ThemeManager(qapp, "dark")
    theme.apply()
    pictures = []
    for once in (False, True):
        ctx = AppContext(profile, db_path, theme)
        if once:
            with theme.styled_once():
                window = MainWindow(ctx)
        else:
            window = MainWindow(ctx)
        window.show()
        pages = {}
        for page in window.screens:
            window.go(page)
            qtbot.wait(150)
            QThreadPool.globalInstance().waitForDone(5000)
            qtbot.wait(50)
            pages[page] = window.grab().toImage()
        pictures.append(pages)
        window.hide()
    assert [page for page in pictures[0] if pictures[0][page] != pictures[1][page]] == []


def test_opening_the_app_does_not_load_the_pdf_library():
    code = "import sys, app.ui.main_window; sys.exit('reportlab' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], timeout=60).returncode == 0
