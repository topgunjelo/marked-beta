"""Launch sequence: the app window opens at once and a pen writes the wordmark, the database is
prepared off the UI thread, then the finished main window takes over in the same place.

One rule decides the order. Building the main window blocks the UI thread, so it only happens while
nothing moves: after the last stroke (WRITE_MS at most, and any click or key skips it) and before the
logo travels to the sidebar. With reduced motion the logo simply stands there and the window replaces
it. If anything fails, the canvas shows the error with "Try again" and "Quit", so it can never strand
the user.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import (
    QEvent,
    QObject,
    QPoint,
    QPropertyAnimation,
    QRect,
    Qt,
    QTimer,
    QVariantAnimation,
    Signal,
)
from PySide6.QtWidgets import (
    QApplication,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QMessageBox,
    QVBoxLayout,
    QWidget,
)

from app.core.paths import data_location
from app.services.elevation import remove_copies
from app.storage.db import open_database, set_aside
from app.storage.repository import Repository
from app.storage.search import prepare_index
from app.storage.upgrade_copy import drop_expired
from app.ui.components.intro import EASE_OUT, PEN, WRITE_MS, Reveal, WrittenWordmark
from app.ui.components.widgets import app_icon, button, label
from app.ui.context import AppContext
from app.ui.fonts import warm_up
from app.ui.theme import ThemeManager, current, reduced_motion, set_title_bar_dark, set_window_transitions

log = logging.getLogger(__name__)

SLOW_HINT_MS = 900  # after the logo stands: only explain the wait if there actually is one
SETTLE_MS = 250  # longest wait for the first page's figures before the reveal starts without them
WINDOW_SIZE = (1320, 840)
TITLE_BAR = 32


def saved_theme(db_path: Path) -> str:
    """Read the theme preference without migrating or locking anything, so the splash is themed right."""
    try:
        path = Path(db_path)
        if not path.exists():
            return "system"
        conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)
        try:
            row = conn.execute("SELECT value FROM settings WHERE key = 'theme'").fetchone()
        finally:
            conn.close()
        mode = json.loads(row[0]) if row else "system"
        return mode if mode in ("system", "light", "dark") else "system"
    except (sqlite3.Error, ValueError, OSError):
        return "system"


def launch_geometry(available: QRect) -> QRect:
    """The usual window size, or as much of it as the screen has room for, centred with its title bar."""
    width = min(WINDOW_SIZE[0], available.width())
    height = min(WINDOW_SIZE[1], available.height() - TITLE_BAR - 8)
    return QRect(available.x() + (available.width() - width) // 2,
                 available.y() + (available.height() - height + TITLE_BAR) // 2, width, height)


class SplashScreen(QWidget):
    """The opening canvas. It has the frame, size and colour of the main window that will replace it."""

    retry_requested = Signal()
    quit_requested = Signal()
    fresh_requested = Signal()  # the history is damaged: keep the file and begin an empty one
    written = Signal()  # the wordmark is complete, nothing is moving

    def __init__(self, reduced: bool):
        super().__init__(None, Qt.WindowType.Window)
        self.setObjectName("Splash")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setWindowTitle("Marked")
        self.setWindowIcon(app_icon())
        self.reduced = reduced
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 24, 24, 24)
        lay.setSpacing(0)
        lay.addStretch(47)  # the optical centre sits a little above the measured one
        self.logo = WrittenWordmark(72)
        lay.addWidget(self.logo, 0, Qt.AlignmentFlag.AlignHCenter)
        below = QWidget()  # takes the messages, so the logo stays where it was written
        lay.addWidget(below, 53)
        column = QVBoxLayout(below)
        column.setContentsMargins(0, 26, 0, 0)
        column.setSpacing(16)
        self.status = label("Preparing your workspace…", "secondary")
        self.status.setVisible(False)
        dim = QGraphicsOpacityEffect(self.status)
        self.status.setGraphicsEffect(dim)
        self.status_fade = QPropertyAnimation(dim, b"opacity", self)
        self.status_fade.setDuration(240)
        self.status_fade.setStartValue(0.0)
        self.status_fade.setEndValue(1.0)
        self.status_fade.setEasingCurve(EASE_OUT)
        column.addWidget(self.status, 0, Qt.AlignmentFlag.AlignHCenter)
        self.error = label("", "body", wrap=True)
        self.error.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.error.setFixedWidth(460)
        self.error.setVisible(False)
        column.addWidget(self.error, 0, Qt.AlignmentFlag.AlignHCenter)
        self.actions = QWidget()
        row = QHBoxLayout(self.actions)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)
        self.quit_btn = button("Quit")
        self.quit_btn.clicked.connect(self.quit_requested.emit)
        self.retry_btn = button("Try again", primary=True)
        self.retry_btn.clicked.connect(self.retry_requested.emit)
        self.fresh_btn = button("Start fresh…")
        self.fresh_btn.clicked.connect(self.fresh_requested.emit)
        row.addWidget(self.quit_btn)
        row.addWidget(self.fresh_btn)
        row.addWidget(self.retry_btn)
        self.actions.setVisible(False)
        column.addWidget(self.actions, 0, Qt.AlignmentFlag.AlignHCenter)
        column.addStretch(1)

        self.writing = QVariantAnimation(self)
        self.writing.setDuration(WRITE_MS)
        self.writing.setStartValue(0.0)
        self.writing.setEndValue(1.0)
        self.writing.setEasingCurve(PEN)
        self.writing.valueChanged.connect(self.logo.write)
        self.writing.finished.connect(self._written)
        self.text_ready = lambda: True  # drawing the first text waits until every installed font is read
        self._hint = QTimer(self, singleShot=True)
        self._hint.timeout.connect(self._show_slow_hint)

    @property
    def is_written(self) -> bool:
        return self.logo.progress >= 1

    def present(self) -> None:
        self.setGeometry(launch_geometry(QApplication.primaryScreen().availableGeometry()))
        self.logo.write(1.0 if self.reduced else 0.0)
        set_title_bar_dark(self, current().name == "dark")
        self.show()
        if not self.reduced:
            QTimer.singleShot(0, self.writing.start)  # the empty canvas is painted first

    def _written(self) -> None:
        self.logo.write(1.0)
        self.logo.repaint()  # now: the window build that follows blocks the next paint
        if not self.actions.isVisible():
            self._hint.start(SLOW_HINT_MS)
        self.written.emit()

    def skip(self) -> None:
        if not self.is_written:
            self.writing.stop()
            self._written()

    def mousePressEvent(self, event) -> None:  # noqa: N802
        self.skip()
        super().mousePressEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802
        self.skip()
        super().keyPressEvent(event)

    def show_loading(self) -> None:
        self.error.setVisible(False)
        self.actions.setVisible(False)
        self.status.setVisible(False)
        if self.is_written:  # a retry; the first time the wait starts with the last stroke
            self._hint.start(SLOW_HINT_MS)

    def hold(self) -> None:
        """Preparation is over: no hint may pop up any more."""
        self._hint.stop()

    def _show_slow_hint(self) -> None:
        if not self.text_ready():
            self._hint.start(100)
            return
        self.status_fade.stop()
        self.status.graphicsEffect().setOpacity(1.0 if self.reduced else 0.0)
        self.status.setVisible(True)
        if not self.reduced:
            self.status_fade.start()

    def show_error(self, message: str, damaged: bool = False) -> None:
        self.fresh_btn.setVisible(damaged)
        self.skip()
        self.hold()
        self.status.setVisible(False)
        self.error.setText(message)
        self.error.setVisible(True)
        self.actions.setVisible(True)
        self.retry_btn.setFocus(Qt.FocusReason.OtherFocusReason)

    def finish(self) -> None:
        self.hold()
        self.writing.stop()
        set_window_transitions(self, False)  # it is replaced, it does not leave
        self.hide()  # not close(): Qt ignores that inside a closeEvent

    def closeEvent(self, event) -> None:  # noqa: N802
        if self.isVisible():  # the window's own close button, or Alt+F4
            event.ignore()
            self.quit_requested.emit()


class _Bridge(QObject):
    prepared = Signal()
    failed = Signal(str, bool)


class Startup(QObject):
    """Owns the launch: splash, preparation, window creation, retry."""

    ready = Signal(object)  # the main window
    waiting = Signal(object)  # the main window, built and out of sight beside the clock

    def __init__(self, app: QApplication, db_path: Path,
                 window_factory: Callable[[AppContext], QWidget] | None = None,
                 prepare: Callable[[Path], None] | None = None,
                 reduced: bool | None = None, hidden: bool = False):
        super().__init__()
        self.hidden = hidden  # opened by Windows at sign-in: nothing is shown until somebody asks for it
        self.app, self.db_path = app, Path(db_path)
        self.window_factory = window_factory
        self.prepare = prepare or self._prepare_database
        self.theme = ThemeManager(app, saved_theme(self.db_path))
        self.theme.apply()  # before the splash exists, so it never flashes the wrong theme
        self.splash = SplashScreen(reduced_motion() if reduced is None else reduced)
        self.window: QWidget | None = None
        self.attempts = 0
        self._working = self._prepared = self._quitting = False
        self._bridge = _Bridge()
        self._bridge.prepared.connect(self._on_prepared)
        self._bridge.failed.connect(self._on_failed)
        self.splash.written.connect(self._build_when_still)
        self.splash.retry_requested.connect(self._begin)
        self.splash.fresh_requested.connect(self._start_fresh)
        self.splash.quit_requested.connect(self._quit)

    @staticmethod
    def _prepare_database(path: Path) -> None:
        """Migrations and any one-time clean-up can take a while; they run here, off the UI thread."""
        conn = open_database(path)
        try:
            prepare_index(conn)
        finally:
            conn.close()
        drop_expired(path)
        remove_copies()

    def start(self) -> None:
        self._t0 = time.perf_counter()
        if self.hidden:
            self.splash.logo.write(1.0)
        else:
            self.splash.present()
        self._begin()

    def _begin(self) -> None:
        self.attempts += 1
        self._working = True
        self.splash.show_loading()
        threading.Thread(target=self._prepare_in_background, name="marked-startup", daemon=True).start()

    def _prepare_in_background(self) -> None:
        fonts = threading.Thread(target=warm_up, name="marked-fonts", daemon=True)
        try:
            if self.window_factory is None:
                self.splash.text_ready = lambda: not fonts.is_alive()
                fonts.start()
            self.prepare(self.db_path)
            if self.window_factory is None:
                import app.ui.main_window  # noqa: F401 - load the screens' code while the pen writes

                fonts.join()
        except Exception as exc:  # noqa: BLE001 - every failure must reach the splash, never hang it
            log.exception("Startup preparation failed")
            self._bridge.failed.emit(str(exc) or type(exc).__name__, getattr(exc, "damaged", False))
            return
        self._bridge.prepared.emit()

    def _on_prepared(self) -> None:
        self._working = False
        if self._quitting:
            self.app.quit()
            return
        self._prepared = True
        self._build_when_still()

    def _on_failed(self, message: str, damaged: bool) -> None:
        self._working = False
        if self._quitting:
            self.app.quit()
            return
        self._fail(message, damaged)

    def _build_when_still(self) -> None:
        if self._prepared and self.splash.is_written:
            self._prepared = False
            self._build_window()

    def _build_window(self) -> None:
        self.splash.hold()
        try:
            repo = Repository(open_database(self.db_path))  # fast: already migrated by the worker
            ctx = AppContext(repo, self.db_path, self.theme)
            if self.window_factory is None:
                from app.ui.main_window import MainWindow

                with self.theme.styled_once():
                    window = MainWindow(ctx)
            else:
                window = self.window_factory(ctx)
        except Exception as exc:  # noqa: BLE001
            log.exception("Building the main window failed")
            self._fail(str(exc) or type(exc).__name__)
            return
        self.window = window
        if self.hidden:
            self._stay_hidden(window)
        else:
            self._hand_over(window)
        log.info("Main window ready %.0f ms after launch (attempt %d)", (time.perf_counter() - self._t0) * 1000,
                 self.attempts)

    def _stay_hidden(self, window: QWidget) -> None:
        window.setGeometry(launch_geometry(QApplication.primaryScreen().availableGeometry()))
        window.installEventFilter(self)
        self.waiting.emit(window)

    def eventFilter(self, window, event) -> bool:  # noqa: N802
        if event.type() == QEvent.Type.Show and window is self.window:  # what a normal start does, now that it is seen
            window.removeEventFilter(self)
            QTimer.singleShot(0, self, self._arrived)
        return False

    def _hand_over(self, window: QWidget) -> None:
        """Put the main window exactly where the canvas is, then let the logo and the page move in."""
        splash = self.splash
        special = splash.windowState() & ~Qt.WindowState.WindowActive  # minimised, maximised or full screen
        window.setGeometry(splash.normalGeometry() if special else splash.geometry())
        if special:
            window.setWindowState(special)
        if splash.reduced or splash.isMinimized():
            window.show()
            splash.finish()
            self._arrived()
            return
        note, spot = None, QPoint()
        if splash.status.isVisible():
            spot = splash.status.mapTo(splash, QPoint(0, 0))
            note = splash.grab(QRect(spot, splash.status.size()))
        reveal = Reveal(window, splash.logo.geometry(), note, spot)
        reveal.finished.connect(self._revealed)
        set_window_transitions(window, False)
        window.show()
        splash.finish()
        page = getattr(window, "screens", {}).get("overview")
        if page is not None and page.isVisible() and page.data is None:
            page.loaded.connect(reveal.begin, Qt.ConnectionType.SingleShotConnection)
            QTimer.singleShot(SETTLE_MS, reveal, reveal.begin)
        else:
            QTimer.singleShot(0, reveal, reveal.begin)

    def _revealed(self) -> None:
        set_window_transitions(self.window, True)
        QTimer.singleShot(0, self, self._arrived)  # dialogs may follow, and must not run inside the animation's timer

    def _arrived(self) -> None:
        # Startup consumers can open recovery and onboarding dialogs. Wait for the first unlock.
        guard = getattr(self.window, "view_lock", None)
        if guard and guard.locked:
            guard.unlocked.connect(self._first_unlock, Qt.ConnectionType.SingleShotConnection)
        else:
            self.ready.emit(self.window)

    def _first_unlock(self) -> None:
        self.ready.emit(self.window)

    def _fail(self, message: str, damaged: bool = False) -> None:
        if self.hidden:  # a history that cannot be opened is worth a window
            self.hidden = False
            self.splash.present()
        self.splash.show_error(
            f"Marked could not start: {message}\n\nYour collected evidence has not been changed. "
            f"Details are in the log folder: {data_location() / 'logs'}", damaged)

    def _start_fresh(self) -> None:
        box = QMessageBox(self.splash)
        box.setWindowTitle("Start fresh")
        box.setText("Keep the damaged file and start with an empty history?")
        box.setInformativeText("Marked gives the damaged file another name in the same folder and does not delete it. "
                               "Cases and notes in it will not be shown. Marked can then read again what Windows still has.")
        go = box.addButton("Start fresh", QMessageBox.ButtonRole.AcceptRole)
        cancel = box.addButton(QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(cancel)
        box.exec()
        if box.clickedButton() is not go:
            return
        try:
            log.info("Damaged history kept as %s", set_aside(self.db_path).name)
        except OSError as exc:
            self._fail(f"the damaged file could not be renamed. {exc.strerror or exc}", True)
            return
        self._begin()

    def bring_to_front(self) -> None:
        """Marked was started a second time."""
        if self.window is not None:
            self.window.bring_to_front()
            return
        self._quitting = False
        if self.hidden:
            self.hidden = False
            self.splash.present()
        self.splash.show()
        self.splash.raise_()
        self.splash.activateWindow()

    def _quit(self) -> None:
        self.splash.finish()
        if self._working:
            self._quitting = True  # a migration is never cut short; the app ends when it is done
        else:
            self.app.quit()
