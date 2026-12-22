"""Launch sequence: themed splash first, database preparation off the UI thread, then the main window.

The splash never waits on a timer. It disappears as soon as the window is built, even if the logo's
240 ms fade has not finished. With reduced motion the logo simply appears. If anything fails, the
splash turns into an error with "Try again" and "Quit", so it can never strand the user.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QEasingCurve, QObject, QPointF, QPropertyAnimation, Qt, QTimer, Signal
from PySide6.QtWidgets import QApplication, QGraphicsOpacityEffect, QHBoxLayout, QVBoxLayout, QWidget

from app.core.paths import log_dir
from app.storage.db import open_database
from app.storage.repository import Repository
from app.storage.search import prepare_index
from app.ui.components.brand import Wordmark
from app.ui.components.widgets import button, label
from app.ui.context import AppContext
from app.ui.theme import ThemeManager, reduced_motion

log = logging.getLogger(__name__)

FADE_MS = 240  # within the 200-300 ms brief; strong ease-out from the motion guidance
SLOW_HINT_MS = 1200  # only explain the wait if there actually is one


def ease_out_curve() -> QEasingCurve:
    """cubic-bezier(0.23, 1, 0.32, 1): the strong ease-out used for entrances."""
    curve = QEasingCurve(QEasingCurve.Type.BezierSpline)
    curve.addCubicBezierSegment(QPointF(0.23, 1.0), QPointF(0.32, 1.0), QPointF(1.0, 1.0))
    return curve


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


class SplashScreen(QWidget):
    retry_requested = Signal()
    quit_requested = Signal()

    def __init__(self, reduced: bool):
        super().__init__(None, Qt.WindowType.FramelessWindowHint | Qt.WindowType.Window)
        self.setObjectName("Splash")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setWindowTitle("Marked")
        self.setFixedWidth(440)
        self.setMinimumHeight(280)  # grows for a long error message instead of clipping it
        self.reduced = reduced
        lay = QVBoxLayout(self)
        lay.setContentsMargins(32, 28, 32, 28)
        lay.setSpacing(10)
        lay.addStretch(3)
        self.logo = Wordmark(44)
        lay.addWidget(self.logo, 0, Qt.AlignmentFlag.AlignHCenter)
        lay.addSpacing(6)
        self.status = label("", "secondary")
        self.status.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.status.setVisible(False)
        lay.addWidget(self.status)
        self.error = label("", "body", wrap=True)
        self.error.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.error.setVisible(False)
        lay.addWidget(self.error)
        self.actions = QWidget()
        row = QHBoxLayout(self.actions)
        row.setContentsMargins(0, 6, 0, 0)
        row.addStretch(1)
        self.quit_btn = button("Quit")
        self.quit_btn.clicked.connect(self.quit_requested.emit)
        self.retry_btn = button("Try again", primary=True)
        self.retry_btn.clicked.connect(self.retry_requested.emit)
        row.addWidget(self.quit_btn)
        row.addWidget(self.retry_btn)
        row.addStretch(1)
        self.actions.setVisible(False)
        lay.addWidget(self.actions)
        lay.addStretch(4)

        self.opacity = QGraphicsOpacityEffect(self.logo)
        self.logo.setGraphicsEffect(self.opacity)
        self.fade = QPropertyAnimation(self.opacity, b"opacity", self)
        self.fade.setDuration(FADE_MS)
        self.fade.setStartValue(0.0)
        self.fade.setEndValue(1.0)
        self.fade.setEasingCurve(ease_out_curve())
        self._hint = QTimer(self, singleShot=True, interval=SLOW_HINT_MS)
        self._hint.timeout.connect(self._show_slow_hint)

    def present(self) -> None:
        screen = QApplication.primaryScreen().availableGeometry()
        self.move(screen.center() - self.rect().center())
        if self.reduced:
            self.opacity.setOpacity(1.0)  # reduced motion: the logo appears without a fade
        else:
            self.opacity.setOpacity(0.0)
        self.show()
        if not self.reduced:
            self.fade.start()

    def show_loading(self) -> None:
        self.error.setVisible(False)
        self.actions.setVisible(False)
        self.status.setVisible(False)
        self._hint.start()

    def _show_slow_hint(self) -> None:
        self.status.setText("Preparing your evidence database…")
        self.status.setVisible(True)

    def show_error(self, message: str) -> None:
        self._hint.stop()
        self.status.setVisible(False)
        self.opacity.setOpacity(1.0)
        self.fade.stop()
        self.error.setText(message)
        self.error.setVisible(True)
        self.actions.setVisible(True)
        self.adjustSize()
        self.retry_btn.setFocus(Qt.FocusReason.OtherFocusReason)

    def finish(self) -> None:
        self._hint.stop()
        self.fade.stop()
        self.close()


class _Bridge(QObject):
    prepared = Signal()
    failed = Signal(str)


class Startup(QObject):
    """Owns the launch: splash, preparation, window creation, retry."""

    ready = Signal(object)  # the main window

    def __init__(self, app: QApplication, db_path: Path,
                 window_factory: Callable[[AppContext], QWidget] | None = None,
                 prepare: Callable[[Path], None] | None = None,
                 reduced: bool | None = None):
        super().__init__()
        self.app, self.db_path = app, Path(db_path)
        self.window_factory = window_factory
        self.prepare = prepare or self._prepare_database
        self.theme = ThemeManager(app, saved_theme(self.db_path))
        self.theme.apply()  # before the splash exists, so it never flashes the wrong theme
        self.splash = SplashScreen(reduced_motion() if reduced is None else reduced)
        self.window: QWidget | None = None
        self.attempts = 0
        self._bridge = _Bridge()
        self._bridge.prepared.connect(self._build_window)
        self._bridge.failed.connect(self._fail)
        self.splash.retry_requested.connect(self._begin)
        self.splash.quit_requested.connect(self._quit)

    @staticmethod
    def _prepare_database(path: Path) -> None:
        """Migrations and any one-time clean-up can take a while; they run here, off the UI thread."""
        conn = open_database(path)
        try:
            prepare_index(conn)
        finally:
            conn.close()

    def start(self) -> None:
        self._t0 = time.perf_counter()
        self.splash.present()
        self._begin()

    def _begin(self) -> None:
        self.attempts += 1
        self.splash.show_loading()
        threading.Thread(target=self._prepare_in_background, name="marked-startup", daemon=True).start()

    def _prepare_in_background(self) -> None:
        try:
            self.prepare(self.db_path)
            if self.window_factory is None:
                import app.ui.main_window  # noqa: F401 - load the screens' code while the splash is up
        except Exception as exc:  # noqa: BLE001 - every failure must reach the splash, never hang it
            log.exception("Startup preparation failed")
            self._bridge.failed.emit(str(exc) or type(exc).__name__)
            return
        self._bridge.prepared.emit()

    def _build_window(self) -> None:
        try:
            repo = Repository(open_database(self.db_path))  # fast: already migrated by the worker
            ctx = AppContext(repo, self.db_path, self.theme)
            if self.window_factory is None:
                from app.ui.main_window import MainWindow

                window = MainWindow(ctx)
            else:
                window = self.window_factory(ctx)
        except Exception as exc:  # noqa: BLE001
            log.exception("Building the main window failed")
            self._fail(str(exc) or type(exc).__name__)
            return
        self.window = window
        window.show()
        self.splash.finish()
        log.info("Main window ready %.0f ms after launch (attempt %d)", (time.perf_counter() - self._t0) * 1000,
                 self.attempts)
        # Startup consumers can open recovery and onboarding dialogs. Wait for the first unlock.
        guard = getattr(window, "view_lock", None)
        if guard and guard.locked:
            guard.unlocked.connect(self._first_unlock, Qt.ConnectionType.SingleShotConnection)
        else:
            self.ready.emit(window)

    def _first_unlock(self) -> None:
        self.ready.emit(self.window)

    def _fail(self, message: str) -> None:
        self.splash.show_error(
            f"Marked could not start: {message}\n\nYour collected evidence has not been changed. "
            f"Details are in the log folder: {log_dir()}"
        )

    def _quit(self) -> None:
        self.splash.close()
        self.app.quit()
