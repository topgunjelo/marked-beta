"""Application shell: sidebar navigation, pages, system tray, session observer."""

from __future__ import annotations

import ctypes
import logging
from datetime import timedelta

from PySide6.QtCore import QEvent, Qt, QTimer
from PySide6.QtGui import QAction, QGuiApplication, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QMainWindow,
    QMenu,
    QMessageBox,
    QStackedWidget,
    QStatusBar,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from app.core.timeutil import format_local, to_utc_iso, utc_now
from app.forensics import plain_language as plain
from app.forensics.collectors import session_observer
from app.forensics.rules import engine
from app.services.collection import CollectionResult
from app.services.monitor import PAUSED, RUNNING, MonitorController
from app.storage.repository import EventFilter
from app.ui.components.sidebar import Sidebar
from app.ui.components.widgets import StatusDot, app_icon, button, label
from app.ui.context import AppContext
from app.ui.screens.cases import CasesScreen
from app.ui.screens.investigate import InvestigateScreen
from app.ui.screens.overview import OverviewScreen
from app.ui.screens.reports import ReportsScreen
from app.ui.screens.settings import SettingsScreen
from app.ui.screens.timeline import TimelineScreen
from app.ui.tasks import run_task
from app.ui.theme import set_title_bar_dark
from app.ui.view_lock import ViewLock

log = logging.getLogger(__name__)

def every(seconds: int) -> str:
    """'every minute', 'every 90 seconds', 'every 2 minutes' (Simple mode monitor line)."""
    if seconds % 3600 == 0:
        h = seconds // 3600
        return "every hour" if h == 1 else f"every {h} hours"
    if seconds % 60 == 0:
        m = seconds // 60
        return "every minute" if m == 1 else f"every {m} minutes"
    return f"every {seconds} seconds"


NOTIFY_LIMIT = 20_000  # records analysed for tray notifications, newest first

PAGES = [("overview", "Overview"), ("timeline", "Timeline"), ("investigate", "Investigate"), ("cases", "Cases"),
         ("reports", "Reports")]
NARROW_WIDTH = 1000  # below this the sidebar collapses on its own; it reopens above WIDE_WIDTH
WIDE_WIDTH = 1080
WM_ENDSESSION = 0x0016


class MSG(ctypes.Structure):
    _fields_ = [("hwnd", ctypes.c_void_p), ("message", ctypes.c_uint), ("wParam", ctypes.c_size_t),
                ("lParam", ctypes.c_ssize_t), ("time", ctypes.c_uint), ("pt_x", ctypes.c_long), ("pt_y", ctypes.c_long)]


class MainWindow(QMainWindow):
    def __init__(self, ctx: AppContext):
        super().__init__()
        self._observer_on = False  # nativeEvent can fire before the observer is registered
        self._session_registered = False
        self.ctx = ctx
        self.quitting = False
        self.setWindowTitle("Marked")
        self.setWindowIcon(app_icon())
        screen = QGuiApplication.primaryScreen()
        avail = screen.availableGeometry().height() if screen else 800
        self.setMinimumSize(880, max(480, min(600, avail - 40)))  # small or heavily scaled screens still fit
        self.resize(1320, 840)

        monitor = MonitorController(ctx.db_path, int(ctx.prefs.get("monitor_interval_seconds")), int(ctx.prefs.get("lookback_days")))
        ctx.monitor = monitor

        root = QWidget()
        root.setObjectName("Root")
        h = QHBoxLayout(root)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)
        self.sidebar = self._sidebar()
        self.nav = self.sidebar.nav
        h.addWidget(self.sidebar)
        self.pages = QStackedWidget()
        self.pages.setObjectName("Pages")
        self.screens = {
            "overview": OverviewScreen(ctx),
            "timeline": TimelineScreen(ctx),
            "investigate": InvestigateScreen(ctx),
            "cases": CasesScreen(ctx),
            "reports": ReportsScreen(ctx),
            "settings": SettingsScreen(ctx),
        }
        for screen in self.screens.values():
            self.pages.addWidget(screen)
        h.addWidget(self.pages, 1)
        self.status = QStatusBar()
        self.status.setSizeGripEnabled(False)
        self.setStatusBar(self.status)
        self.status.setVisible(False)
        self.view_lock = ViewLock(self, root)
        ctx.status_message.connect(self.flash)

        ctx.navigate.connect(self.go)
        ctx.view_signins.connect(self._show_signins)
        ctx.preference_changed.connect(self._preference_changed)
        ctx.open_case.connect(lambda _id: self.go("cases"))
        self.sidebar.open_recent.connect(self._open_recent)
        self.screens["cases"].case_renamed.connect(self._refresh_recent)
        ctx.cases_changed.connect(self._refresh_recent)
        self._refresh_recent()
        monitor.state_changed.connect(self._monitor_state)
        monitor.busy_changed.connect(self._monitor_state)
        monitor.pass_finished.connect(self._pass_finished)
        monitor.failed.connect(self._monitor_failed)
        ctx.detail_changed.connect(lambda _s: self._monitor_state())
        ctx.theme.changed.connect(lambda t: (self._monitor_state(), set_title_bar_dark(self, t.name == "dark"),
                                             self.sidebar.update()))

        self._tray()
        self._shortcuts()
        # Windows ends the session, or anything else ends the application, without a close event.
        QGuiApplication.instance().commitDataRequest.connect(self._before_session_ends)
        # Qt answers WM_ENDSESSION at the first window it reaches, and that is not always this one.
        QGuiApplication.instance().aboutToQuit.connect(self._closed_from_outside)
        self._notified: set[tuple] = set()
        self._last_pass = utc_now()

        # first-party session observer + "was Marked running" coverage heartbeat
        self._apply_session_tracking()
        self._heartbeat = QTimer(self, interval=60_000)
        self._heartbeat.timeout.connect(self._heartbeat_tick)
        self._scrubbing = False
        self._heartbeat.start()

        self._last_retention = None
        self._retention_running = False
        self._apply_retention()
        # Startup owns the first show. go() also raises a hidden tray window.
        self.sidebar.set_current("overview")
        self._monitor_state()

    # --- layout ---------------------------------------------------------------------------------

    def _sidebar(self) -> Sidebar:
        status = QWidget()
        sl = QVBoxLayout(status)
        sl.setContentsMargins(10, 10, 4, 10)
        sl.setSpacing(6)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.dot = StatusDot()
        self.monitor_label = label("Monitoring off", "body")
        row.addWidget(self.dot)
        row.addWidget(self.monitor_label, 1)
        sl.addLayout(row)
        self.monitor_detail = label("", "caption", wrap=True)
        sl.addWidget(self.monitor_detail)
        brow = QHBoxLayout()
        brow.setSpacing(6)
        self.monitor_btn = button("Start", compact=True)
        self.monitor_btn.clicked.connect(self._toggle_monitor)
        self.stop_btn = button("Stop", compact=True)
        self.stop_btn.clicked.connect(lambda: self.ctx.monitor.stop())
        brow.addWidget(self.monitor_btn)
        brow.addWidget(self.stop_btn)
        brow.addStretch(1)
        sl.addLayout(brow)
        pages = [(key, text, key, f"Ctrl+{i + 1}") for i, (key, text) in enumerate(PAGES)]
        side = Sidebar(pages, [("settings", "Settings", "settings", "Ctrl+,")], status)
        side.navigate.connect(self.go)
        side.help_btn.clicked.connect(self.show_help)
        side.collapsed_changed.connect(self._sidebar_toggled)
        self._auto_collapsed = False
        side.set_collapsed(bool(self.ctx.prefs.get("sidebar_collapsed")))
        return side

    def _sidebar_toggled(self, collapsed: bool) -> None:
        """A user choice (not an automatic narrow-window collapse) is remembered for next launch."""
        if not self._auto_collapsing:
            self._auto_collapsed = False
            self.ctx.prefs.set("sidebar_collapsed", collapsed)

    def toggle_sidebar(self) -> None:
        self.sidebar.toggle(Qt.FocusReason.ShortcutFocusReason)

    _auto_collapsing = False

    def resizeEvent(self, e) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(e)
        width = e.size().width()
        if width < NARROW_WIDTH and not self.sidebar.collapsed:
            self._auto_collapsing = True
            self.sidebar.set_collapsed(True)
            self._auto_collapsing = False
            self._auto_collapsed = True
        elif width >= WIDE_WIDTH and self._auto_collapsed:
            self._auto_collapsing = True
            self.sidebar.set_collapsed(False)
            self._auto_collapsing = False
            self._auto_collapsed = False

    def go(self, key: str) -> None:
        if self.view_lock.locked or key not in self.screens:
            return
        self.pages.setCurrentWidget(self.screens[key])
        self.sidebar.set_current(key)
        if self.isHidden():
            self.bring_to_front()

    def flash(self, message: str) -> None:
        if self.view_lock.locked:
            return
        self.status.setVisible(True)
        self.status.showMessage(message, 3500)
        QTimer.singleShot(3600, self.status, lambda: self.status.setVisible(bool(self.status.currentMessage())))

    def _show_signins(self) -> None:
        self.go("timeline")
        self.screens["timeline"].show_security_events()

    def _preference_changed(self, key: str) -> None:
        if key in ("show_recent_cases", "recent_case_ids"):
            self._refresh_recent()
        elif key in ("session_tracking", "view_lock_enabled"):
            if key == "view_lock_enabled":
                self.view_lock.configure()
            self._apply_session_tracking()
            self._monitor_state()
            self.screens["overview"].refresh()
        elif key == "monitor_interval_seconds":
            self.ctx.monitor.set_interval(int(self.ctx.prefs.get(key)))
            self._monitor_state()
        elif key == "lookback_days":
            self.ctx.monitor.set_lookback(int(self.ctx.prefs.get(key)))
        elif key == "retention_days":
            self._last_retention = None
            self._apply_retention()
        elif key == "rules":
            self.screens["overview"].refresh()
            self.screens["investigate"].mark_stale("Rules changed")

    def _refresh_recent(self) -> None:
        ids = self.ctx.prefs.get("recent_case_ids")
        cases = self.ctx.repo.recent_case_titles(ids)
        surviving = [cid for cid, _title in cases]
        if ids != surviving:
            self.ctx.prefs.set("recent_case_ids", surviving)
            return
        self.sidebar.set_recent_cases(cases if self.ctx.prefs.get("show_recent_cases") else [])

    def _open_recent(self, case_id: str) -> None:
        self.ctx.open_case.emit(case_id)
        self.screens["cases"].list.setFocus(Qt.FocusReason.ShortcutFocusReason)

    # --- monitoring -----------------------------------------------------------------------------

    def _apply_session_tracking(self) -> None:
        tracking = self.ctx.prefs.get("session_tracking")
        # Share WTS registration. Lock-only notifications must never create evidence or coverage.
        if tracking or self.view_lock.enabled:
            if not self._session_registered:
                self._session_registered = session_observer.register(int(self.winId()))
        elif self._session_registered:
            session_observer.unregister(int(self.winId()))
            self._session_registered = False
        if tracking and not self._observer_on:
            self._observer_on = self._session_registered
            if self._observer_on:
                session_observer.open_run(self.ctx.repo, launch=not hasattr(self, "_heartbeat"))
                session_observer.start_coverage(self.ctx.repo)
            else:
                now = utc_now()
                self.ctx.repo.observe("observer", "registration", "unavailable", now, now,
                                      "Windows declined session notification registration.")
        elif not tracking and self._observer_on:
            self._observer_on = False
            session_observer.extend_coverage(self.ctx.repo)
            session_observer.close_run(self.ctx.repo, session_observer.TRACKING_OFF)
        self.ctx.observer_active = self._observer_on
        self.screens["settings"].render_sources()

    def _toggle_monitor(self) -> None:
        m = self.ctx.monitor
        if m.state == RUNNING:
            m.pause()
        elif m.state == PAUSED:
            m.resume()
        else:
            m.start()

    def _monitor_state(self, *_):
        m = self.ctx.monitor
        t = self.ctx.theme.tokens
        simple = self.ctx.simple
        if m.busy:
            dot, text = "collecting", "Checking…" if simple else "Collecting…"
        elif m.state == RUNNING:
            dot, text = ("warning" if m.last_error else "running"), "Monitoring"
        elif m.state == PAUSED:
            dot, text = "paused", "Monitoring paused"
        else:
            dot, text = ("error" if m.last_error else "off"), "Imports off"
        self.dot.set_state(dot, t)
        self.monitor_label.setText(text)
        self.monitor_btn.setText({RUNNING: "Pause", PAUSED: "Resume"}.get(m.state, "Start"))
        self.stop_btn.setVisible(m.state != "off")
        detail = ""
        if m.last_error:
            detail = "Couldn't check. See Overview." if simple else "Collection problem. See Overview."
        elif m.state == RUNNING:
            detail = f"Checks {every(m.interval_s)}" if simple else f"Checks every {m.interval_s} s"
        elif self.ctx.observer_active:
            detail = self.ctx.observer_status
        self.monitor_detail.setText(detail)
        self.monitor_detail.setVisible(bool(detail))
        self._update_tray()
        self.screens["overview"].update_status_line()

    def _pass_finished(self, result: CollectionResult) -> None:
        self._monitor_state()
        if self.ctx.repo.get_setting("first_check") is None:
            self.ctx.repo.set_setting("first_check", {
                "count": result.inserted, "finished": to_utc_iso(result.finished_at or utc_now()),
                "signins_unavailable": "security" in result.unavailable, "partial": bool(result.errors),
            })
        self._apply_retention()
        if result.inserted:
            self.ctx.data_changed.emit()
            self._notify_new_findings()
        elif self.pages.currentWidget() is self.screens["overview"]:
            self.screens["overview"].refresh()
        if result.errors:
            self.flash(result.errors[0])
        self._last_pass = utc_now()

    def _apply_retention(self) -> None:
        """Delete records past the retention period: at start-up, then at most once a day, off the UI thread."""
        days = int(self.ctx.prefs.get("retention_days") or 0)
        settings = self.screens["settings"]
        if not days:
            settings.cleanup_status.setText("Automatic cleanup is off.")
            return
        now = utc_now()
        if self._retention_running or (
                self._last_retention and now - self._last_retention < timedelta(hours=24)):
            return
        self._retention_running = True
        settings.retention.setEnabled(False)
        settings.cleanup_status.setText("Checking for activity past the retention period…")
        cutoff = now - timedelta(days=days)

        def done(n: int) -> None:
            self._retention_running = False
            settings.refresh_disk_status()
            self._last_retention = now  # only a completed purge starts the 24-hour wait
            settings.retention.setEnabled(True)
            settings.cleanup_status.setText(f"Last cleanup: {format_local(utc_now())}. Removed {n:,} older "
                                            f"{'event' if n == 1 else 'events'}.")
            if n:
                self.ctx.data_changed.emit()
            if self.ctx.prefs.get("retention_days") != days:
                self._last_retention = None
                self._apply_retention()

        def failed(message: str) -> None:
            self._retention_running = False  # retried after the next monitoring pass
            settings.retention.setEnabled(True)
            settings.cleanup_status.setText("Cleanup could not finish. Marked will retry on the next minute check.")
            log.warning("Retention clean-up failed: %s", message)

        run_task(self, self.ctx.db_path, lambda repo, _p: repo.purge_events_before(cutoff), done, failed)

    def _heartbeat_tick(self) -> None:
        if self._observer_on:
            session_observer.extend_coverage(self.ctx.repo)
        self._apply_retention()
        self.screens["settings"].sync_import()
        self._retry_scrub()

    def _retry_scrub(self) -> None:
        """Finish a deletion's disk clean-up that was blocked by a busy database earlier."""
        if self._scrubbing or not self.ctx.repo.scrub_pending():
            return
        self._scrubbing = True

        def finish(_result) -> None:
            self._scrubbing = False
            self.screens["settings"].refresh_disk_status()

        def failed(message: str) -> None:
            self._scrubbing = False
            log.warning("Scrub retry failed: %s", message)

        run_task(self, self.ctx.db_path, lambda repo, _p: repo.scrub(), finish, failed)

    def _monitor_failed(self, message: str) -> None:
        self._monitor_state()
        self.flash(message)

    def _notify_new_findings(self) -> None:
        """Tray notification for new review-level findings while monitoring. Never for informational ones."""
        if self.view_lock.locked or self.ctx.monitor.state != RUNNING or not QSystemTrayIcon.isSystemTrayAvailable():
            return
        for f in self.review_findings_since(self._last_pass - timedelta(hours=1)):
            key = (f.rule_id, f.first_seen.isoformat())
            if key not in self._notified:
                self._notified.add(key)
                # Windows may keep an unlocked toast in notification history after Marked locks.
                title = "Open Marked to review activity." if self.view_lock.enabled else (
                    plain.finding_title(f) if self.ctx.simple else f.title)
                self.tray.showMessage("Marked", title, QSystemTrayIcon.MessageIcon.Information, 8000)

    def review_findings_since(self, since):
        """Review-level findings among the newest records since `since` (capped at NOTIFY_LIMIT records)."""
        events = self.ctx.repo.load_events(EventFilter(start=since), limit=NOTIFY_LIMIT, newest=True)
        return [f for f in engine.evaluate(events, self.ctx.prefs.rule_config()) if f.severity.rank >= 2]

    # --- tray -----------------------------------------------------------------------------------

    def _tray(self) -> None:
        self.tray = QSystemTrayIcon(app_icon(), self)
        menu = QMenu()
        menu.addAction("Open Marked", self.bring_to_front)
        self.tray_status = QAction("Monitoring off", menu)
        self.tray_status.setEnabled(False)
        menu.addAction(self.tray_status)
        self.tray_toggle = menu.addAction("Start monitoring", self._toggle_monitor)
        self.tray_investigate = menu.addAction("Investigate activity…", lambda: (self.bring_to_front(), self.go("investigate")))
        menu.addSeparator()
        menu.addAction("Quit Marked", self.quit)
        self.tray.setContextMenu(menu)
        self._tray_menu = menu
        self.tray.activated.connect(lambda reason: reason == QSystemTrayIcon.ActivationReason.Trigger and self.bring_to_front())
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray.show()

    def keep_tray(self, tries: int = 30) -> None:
        """At sign-in Marked can be ready before the taskbar is. Without an icon it could not be reached, so show it."""
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray.show()
        elif tries:
            QTimer.singleShot(2000, self, lambda: self.keep_tray(tries - 1))
        else:
            self.showMinimized()

    def _update_tray(self) -> None:
        if not hasattr(self, "tray"):
            return
        locked = self.view_lock.locked
        for action in (self.tray_toggle, self.tray_investigate):
            action.setEnabled(not locked)
            action.setVisible(not locked)
        if locked:
            self.tray_status.setText("Marked is locked")
            self.tray.setToolTip("Marked is locked")
            return
        m = self.ctx.monitor
        label_text = {RUNNING: "Imports are on", PAUSED: "Imports are paused"}.get(m.state, "Imports are off")
        self.tray_status.setText(f"{label_text} · {self.ctx.observer_status}")
        self.tray_toggle.setText({RUNNING: "Pause monitoring", PAUSED: "Resume monitoring"}.get(m.state, "Start monitoring"))
        self.tray_investigate.setText("Look back at a period…" if self.ctx.simple else "Investigate activity…")
        self.tray.setToolTip(f"Marked: {label_text.lower()} · {self.ctx.observer_status.lower()}")

    def bring_to_front(self) -> None:
        if self.isHidden() or self.isMinimized():
            self.view_lock.lock()
        self.showNormal()
        self.raise_()
        self.activateWindow()

    # --- shortcuts ------------------------------------------------------------------------------

    def _shortcuts(self) -> None:
        for i, (key, _text) in enumerate(PAGES):
            QShortcut(QKeySequence(f"Ctrl+{i + 1}"), self, activated=lambda k=key: self.go(k))
        QShortcut(QKeySequence("Ctrl+,"), self, activated=lambda: self.go("settings"))
        self.help_shortcut = QShortcut(QKeySequence("F1"), self, activated=self.show_help)
        QShortcut(QKeySequence("Ctrl+I"), self, activated=lambda: self.go("investigate"))
        QShortcut(QKeySequence("F5"), self, activated=lambda: self.ctx.monitor.collect_now())
        QShortcut(QKeySequence("Ctrl+Q"), self, activated=self.quit)
        QShortcut(QKeySequence("Ctrl+\\"), self, activated=self.toggle_sidebar)

    # --- window lifecycle -----------------------------------------------------------------------

    def showEvent(self, e) -> None:
        super().showEvent(e)
        set_title_bar_dark(self, self.ctx.theme.tokens.name == "dark")

    def changeEvent(self, e) -> None:
        if e.type() == QEvent.Type.WindowStateChange and self.isMinimized() and hasattr(self, "view_lock"):
            self.view_lock.lock()
        super().changeEvent(e)

    def nativeEvent(self, event_type, message):
        if event_type == b"windows_generic_MSG":
            msg = MSG.from_address(int(message))
            if msg.message == WM_ENDSESSION and msg.wParam:
                self._end_now()
            elif self._session_registered and msg.message == session_observer.WM_WTSSESSION_CHANGE:
                self._session_change(int(msg.wParam), int(msg.lParam))
        return super().nativeEvent(event_type, message)

    def _session_change(self, code: int, session_id: int) -> None:
        if code in session_observer.WTS_EVENTS:
            self.view_lock.lock()
        if self._observer_on:
            try:
                session_observer.extend_coverage(self.ctx.repo)
                evt = session_observer.build_event(code, session_id, tracking_span=self.ctx.repo.tracking_span_id)
                if evt is not None:
                    self.ctx.repo.insert_events([evt])
                    self.ctx.data_changed.emit()
            except Exception:  # noqa: BLE001 - never let observation break the window
                log.exception("Could not record a session notification")

    def _before_session_ends(self, manager=None) -> None:
        """Windows, or an installer, asks whether Marked may be closed. Words that cannot be saved are a reason not to."""
        if not self._save_work() and manager is not None:
            manager.cancel()

    def _closed_from_outside(self) -> None:
        self._shutdown(session_observer.ENDED_BY_WINDOWS)  # nothing left to do after a normal Quit

    def _end_now(self) -> None:
        """It is decided: the session ends, or an update is about to replace the program. The tray is no place to stay."""
        self.quitting = True
        self._shutdown(session_observer.ENDED_BY_WINDOWS)
        QApplication.instance().quit()

    def show_help(self) -> None:
        if self.view_lock.locked:
            return
        from app.ui.dialogs.help import HelpDialog

        HelpDialog(self).exec()

    def _save_work(self) -> bool:
        return "cases" not in self.screens or self.screens["cases"]._save_text()

    def _may_quit(self) -> bool:
        """Unsaved words are only given up when the owner says so."""
        while not self._save_work():
            box = QMessageBox(QMessageBox.Icon.Warning, "Your notes are not saved", "Marked could not save your case notes.",
                              QMessageBox.StandardButton.Retry | QMessageBox.StandardButton.Discard
                              | QMessageBox.StandardButton.Cancel, self)
            box.setInformativeText(f"Reason: {self.screens['cases'].save_error}\n\nCancel to go back and copy them first.")
            box.button(QMessageBox.StandardButton.Discard).setText("Quit without saving")
            box.setDefaultButton(QMessageBox.StandardButton.Retry)
            answer = box.exec()
            if answer == QMessageBox.StandardButton.Discard:
                return True
            if answer != QMessageBox.StandardButton.Retry:
                return False
        return True

    def _owner_quits(self) -> bool:
        if not self.view_lock.may_quit():
            return False
        if self._save_work():
            return True
        self.view_lock.reveal()  # the owner was just verified, and has to see which words are not saved
        return self._may_quit()

    def closeEvent(self, e) -> None:
        if not self.quitting and self.ctx.prefs.get("close_to_tray") and QSystemTrayIcon.isSystemTrayAvailable():
            e.ignore()
            self.view_lock.lock()
            self.hide()
            if not self.view_lock.locked and not self.ctx.prefs.get("tray_notice_shown"):
                self.ctx.prefs.set("tray_notice_shown", True)
                state = "Monitoring continues" if self.ctx.monitor.state == RUNNING else "Monitoring is not running"
                self.tray.showMessage("Marked is still running",
                                      f"{state}. Right-click the tray icon and choose Quit Marked to exit completely.",
                                      QSystemTrayIcon.MessageIcon.Information, 10_000)
            return
        if not self.quitting:
            if not self._owner_quits():
                e.ignore()
                return
            self.quitting = True
            self._shutdown()
        e.accept()
        QApplication.instance().quit()

    def quit(self) -> None:
        if self.quitting or not self._owner_quits():
            return
        self.quitting = True
        self._shutdown()
        QApplication.instance().quit()

    def _shutdown(self, how: int = session_observer.QUIT) -> None:
        if getattr(self, "_shut", False):
            return
        self._shut = True
        self._save_work()
        if self._observer_on:
            session_observer.extend_coverage(self.ctx.repo)
            verified = {"verified": "yes" if self.view_lock.enabled else "no"} if how == session_observer.QUIT else {}
            session_observer.close_run(self.ctx.repo, how, **verified)
        self.view_lock.stop()
        if self._session_registered:
            session_observer.unregister(int(self.winId()))
            self._session_registered = False
        self.ctx.monitor.shutdown()
        self.tray.hide()
