"""First run: one screen, one button, and the first answer comes from what Windows already saved."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QHBoxLayout, QVBoxLayout, QWidget

from app.core.paths import data_dir
from app.forensics import plain_language as plain
from app.forensics.sources import EVIDENCE_SOURCES, OBSERVER
from app.models.source import SourceState
from app.services.collection import CollectionService
from app.ui.components.brand import Wordmark
from app.ui.components.widgets import button, divider, label, open_size, scroll_page
from app.ui.context import AppContext
from app.ui.tasks import run_task


class OnboardingDialog(QDialog):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self.setWindowTitle("Welcome to Marked")
        self.setMinimumSize(600, 440)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(36, 30, 36, 24)
        lay.setSpacing(14)
        lay.addWidget(Wordmark(30))
        lay.addSpacing(6)
        lay.addWidget(label("See what happened on this computer while you were away", "title", wrap=True))
        lay.addWidget(label(
            "Windows already keeps records of things like sign-ins, restarts and connected devices. Marked puts them "
            "in order, explains them in plain words and tells you what they cannot show.", "body", wrap=True))
        lay.addWidget(label(
            "Everything stays on this computer. There is no account and nothing is sent anywhere. Marked does not "
            "watch your screen or your typing, and never asks for a password.", "body", wrap=True))

        self.more = button("What it reads and where it keeps a copy", compact=True)
        self.more.setCheckable(True)
        self.more.toggled.connect(self._show_more)
        lay.addWidget(self.more, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(self._details(), 1)
        self.room = QWidget()
        lay.addWidget(self.room, 1)

        lay.addWidget(divider())
        nav = QHBoxLayout()
        nav.setSpacing(8)
        self.note = label("This reads once. Nothing keeps running unless you turn it on.", "caption", wrap=True)
        nav.addWidget(self.note, 1)
        self.later = button("Not now")
        self.later.clicked.connect(lambda: self._finish(False))
        self.check = button("Check this computer", primary=True)
        self.check.setDefault(True)
        self.check.clicked.connect(lambda: self._finish(True))
        nav.addWidget(self.later)
        nav.addWidget(self.check)
        lay.addLayout(nav)
        self.check.setFocus()

    def _details(self) -> QWidget:
        body = QWidget()
        lay = QVBoxLayout(body)
        lay.setContentsMargins(0, 0, 12, 0)
        lay.setSpacing(8)
        self.sources_body = QVBoxLayout()
        self.sources_body.setSpacing(6)
        lay.addLayout(self.sources_body)
        self.sources_note = label("Checking what your account can read…", "secondary", wrap=True)
        lay.addWidget(self.sources_note)
        for text in (
            f"The first check looks back {self.ctx.prefs.get('lookback_days')} days, as far as Windows still has records.",
            "While Marked is open it also notes when this computer is locked and unlocked. You can turn that off in "
            "Settings. Marked never changes Windows settings on its own.",
            f"The copy is kept in your own Windows profile. It is not encrypted, and you can delete it in Settings.\n{data_dir()}",
        ):
            lay.addWidget(label(text, "secondary", wrap=True, selectable="\\" in text))
        lay.addStretch(1)
        self.details = scroll_page(body)
        self.details.hide()
        return self.details

    def _show_more(self, shown: bool) -> None:
        self.details.setVisible(shown)
        self.room.setVisible(not shown)
        if shown:
            open_size(self, self.width(), max(self.height(), 700))
            if self.sources_body.count() == 0:
                run_task(self, self.ctx.db_path, lambda repo, _p: CollectionService(repo).probe_sources(), self._show_sources,
                         lambda m: self.sources_note.setText(f"Marked could not check what it can read: {m}"))

    def _show_sources(self, statuses: dict) -> None:
        limited = security_denied = False
        simple = self.ctx.simple
        for src in EVIDENCE_SOURCES:
            if src.channel == OBSERVER:
                continue
            st = statuses.get(src.key)
            state = st.state if st else SourceState.UNKNOWN
            row = QHBoxLayout()
            row.addWidget(label(plain.source_name(src.key, src.name, simple), "body", wrap=True), 1)
            role = "warning" if state == SourceState.ACCESS_DENIED else "caption"
            state_text = plain.SOURCE_STATE[state.value] if simple else state.label
            row.addWidget(label(state_text + (" (optional)" if src.optional and state == SourceState.NOT_INSTALLED else ""),
                                role), 0, Qt.AlignmentFlag.AlignRight)
            self.sources_body.addLayout(row)
            if src.key == "security":
                security_denied = state == SourceState.ACCESS_DENIED
            limited |= not src.optional and state not in (SourceState.AVAILABLE, SourceState.EMPTY)
        if simple:
            note = ("Your account can't read sign-in history. Everything else still works, and Settings shows your "
                    "options." if security_denied else "Some of these can't be read right now. Settings shows why."
                    if limited else "Marked can read the main sources.")
        else:
            note = ("The Windows Security log needs extra permission. Without it, failed sign-ins, lock and unlock and "
                    "program starts from that log are missing. Settings explains how to grant access; Marked also records "
                    "lock and unlock itself while it runs.") if security_denied else ("Some core sources could not be read." if limited else "All core sources are readable.")
        self.sources_note.setText(note)

    def _finish(self, check: bool) -> None:
        self.ctx.prefs.set("onboarded", True)
        if check and self.ctx.monitor:
            self.ctx.monitor.collect_now()
        self.accept()
