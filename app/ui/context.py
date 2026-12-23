"""Shared application state and the signals screens use to talk to each other."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, Signal

from app.services import windows_verification
from app.services.preferences import Preferences
from app.storage.repository import Repository
from app.ui.theme import ThemeManager


class AppContext(QObject):
    data_changed = Signal()  # new evidence stored
    cases_changed = Signal()
    bookmarks_changed = Signal()
    navigate = Signal(str)  # page key
    investigate_range = Signal(object, object)  # start, end (aware datetimes)
    investigate_finding = Signal(object)  # a Finding: open its own period and lead with it
    open_case = Signal(str)
    restore_case_view = Signal(str)
    status_message = Signal(str)
    preference_changed = Signal(str)
    view_signins = Signal()
    import_finished = Signal()  # a one-time import may have changed an investigation's evidence
    detail_changed = Signal(bool)  # True = Simple mode (plain language), False = Advanced

    def __init__(self, repo: Repository, db_path: Path, theme: ThemeManager):
        super().__init__()
        self.repo = repo
        self.db_path = db_path
        self.prefs = Preferences(repo, self.preference_changed.emit)
        self.theme = theme
        self.monitor = None  # set by main window (MonitorController)
        self.observer_active = False
        self._simple = self.prefs.get("detail_level") != "advanced"

    _verifying = False

    def approve(self, widget, action: str, message: str) -> bool:
        """Each Windows consent applies only to the operation currently awaiting it."""
        if self._verifying:
            self.status_message.emit("Another Windows verification is in progress. Try again when it finishes.")
            return False
        guard = getattr(self, "view_lock", None)
        if guard and guard.locked:
            return False
        generation = guard.generation if guard else 0
        self._verifying = True
        try:
            from app.services.recovery import backup_status

            result = windows_verification.verify(int(widget.window().winId()), message + " " + backup_status(self.repo))
            if guard and (guard.locked or guard.generation != generation):
                self.repo.record_action(action, "session_changed")
                self.status_message.emit("The session changed. Review this action again.")
                return False
            self.repo.record_action(action, result.name.lower())
            if result is windows_verification.Verification.VERIFIED:
                return True
            self.status_message.emit(result.value)
            return False
        finally:
            self._verifying = False

    @property
    def observer_status(self) -> str:
        if self.observer_active:
            return "Session tracking is on"
        return "Session tracking unavailable this launch" if self.prefs.get("session_tracking") else "Session tracking is off"

    @property
    def simple(self) -> bool:
        """Simple mode shows plain language and hides technical evidence behind a toggle. Presentation only."""
        return self._simple

    def set_detail_level(self, level: str) -> None:
        if level not in ("simple", "advanced"):
            raise ValueError(f"unknown detail level {level!r}")
        self.prefs.set("detail_level", level)
        simple = level == "simple"
        if simple != self._simple:
            self._simple = simple
            self.detail_changed.emit(simple)
