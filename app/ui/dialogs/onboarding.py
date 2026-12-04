"""First-run introduction: what Marked does, what it reads and stores, and how to start and stop it."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QDialog, QHBoxLayout, QStackedWidget, QVBoxLayout, QWidget

from app.core.paths import data_dir
from app.forensics import plain_language as plain
from app.forensics.sources import EVIDENCE_SOURCES, OBSERVER
from app.models.source import SourceState
from app.services.collection import CollectionService
from app.ui.components.brand import Wordmark
from app.ui.components.widgets import button, divider, label
from app.ui.context import AppContext
from app.ui.tasks import run_task


class OnboardingDialog(QDialog):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self.setWindowTitle("Welcome to Marked")
        self.setMinimumSize(620, 520)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(32, 28, 32, 22)
        lay.setSpacing(16)
        lay.addWidget(Wordmark(30))
        self.pages = QStackedWidget()
        lay.addWidget(self.pages, 1)

        self.pages.addWidget(self._page(
            "What happened on this computer, and what evidence supports it?",
            [
                "Marked reads the activity records Windows already keeps: sign-ins, locking and unlocking, startups and "
                "shutdowns, sleep and wake, USB devices, new background programs and, where enabled, programs started.",
                "It puts them on one timeline, explains each record in plain words, and lets you investigate a specific "
                "period, such as the two hours your laptop was left unattended.",
                "Every finding links to the original records and says what it cannot prove. Missing records are reported, "
                "never treated as proof that nothing happened.",
                "Marked uses everyday words by default. If you want event IDs, log names and other technical details, "
                "switch to Advanced in Settings > How much detail.",
            ],
        ))
        self.pages.addWidget(self._page(
            "What Marked stores, and where",
            [
                f"Copies of the records it reads are stored in a database in your user profile:\n{data_dir()}",
                "Nothing leaves this computer. There is no account, no cloud service and no telemetry.",
                "Marked does not record keystrokes, screens, audio, video or passwords, and it never changes Windows "
                "settings or audit policy on its own.",
                "You can delete collected history and cases at any time from Settings.",
            ],
        ))
        self.sources_page = QWidget()
        sp = QVBoxLayout(self.sources_page)
        sp.setContentsMargins(0, 0, 0, 0)
        sp.setSpacing(10)
        sp.addWidget(label("What Marked can read on this computer", "section", wrap=True))
        self.sources_body = QVBoxLayout()
        self.sources_body.setSpacing(8)
        sp.addLayout(self.sources_body)
        self.sources_note = label("Checking evidence sources…", "secondary", wrap=True)
        sp.addWidget(self.sources_note)
        sp.addStretch(1)
        self.pages.addWidget(self.sources_page)

        start = QWidget()
        st = QVBoxLayout(start)
        st.setContentsMargins(0, 0, 0, 0)
        st.setSpacing(10)
        st.addWidget(label("Starting and stopping", "section"))
        for text in (
            "Monitoring listens for new records and also checks regularly. Its status appears in the sidebar and tray.",
            "Pause or stop it from the sidebar or the tray icon. Closing the window keeps Marked in the tray if you "
            "choose; quit from the tray menu to stop it completely.",
            f"The first check for a new source looks back {ctx.prefs.get('lookback_days')} days. "
            "After the check, choose Review the last hour on Overview.",
        ):
            st.addWidget(label(text, "body", wrap=True))
        st.addSpacing(6)
        self.start_now = QCheckBox("Start monitoring now")
        self.start_now.setChecked(not ctx.prefs.get("onboarded"))
        self.on_launch = QCheckBox("Start monitoring whenever Marked opens")
        self.on_launch.setChecked(bool(ctx.prefs.get("monitor_on_launch")))
        st.addWidget(self.start_now)
        st.addWidget(self.on_launch)
        st.addStretch(1)
        self.pages.addWidget(start)

        lay.addWidget(divider())
        nav = QHBoxLayout()
        self.step = label("", "caption")
        nav.addWidget(self.step)
        nav.addStretch(1)
        self.back = button("Back")
        self.back.clicked.connect(lambda: self._go(-1))
        self.next = button("Continue", primary=True)
        self.next.setDefault(True)
        self.next.clicked.connect(lambda: self._go(1))
        nav.addWidget(self.back)
        nav.addWidget(self.next)
        lay.addLayout(nav)
        self._go(0)

    def _page(self, title: str, paragraphs: list[str]) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        lay.addWidget(label(title, "section", wrap=True))
        for p in paragraphs:
            lay.addWidget(label(p, "body", wrap=True, selectable="\\" in p))
        lay.addStretch(1)
        return w

    def _go(self, delta: int) -> None:
        i = self.pages.currentIndex() + delta
        if i >= self.pages.count():
            self._finish()
            return
        self.pages.setCurrentIndex(max(0, i))
        i = self.pages.currentIndex()
        self.back.setVisible(i > 0)
        self.next.setText("Finish" if i == self.pages.count() - 1 else "Continue")
        self.step.setText(f"{i + 1} of {self.pages.count()}")
        if self.pages.currentWidget() is self.sources_page and self.sources_body.count() == 0:
            run_task(self, self.ctx.db_path, lambda repo, _p: CollectionService(repo).probe_sources(), self._show_sources,
                     lambda m: self.sources_note.setText(f"Sources could not be checked: {m}"))

    def _show_sources(self, statuses: dict) -> None:
        limited = False
        security_denied = False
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
            if src.key == 'security':
                security_denied = state == SourceState.ACCESS_DENIED
            limited |= not src.optional and state not in (SourceState.AVAILABLE, SourceState.EMPTY)
        if simple:
            note = ("Marked can't see sign-in attempts on this PC yet. Without them, wrong passwords, locking and "
                    "unlocking and programs started are missing. You can allow this in Settings; Marked also keeps track "
                    "of locking and unlocking itself while it's open.") if security_denied else ("Some activity sources are unavailable. See Settings for details." if limited
                                             else "The main activity sources are readable.")
        else:
            note = ("The Windows Security log needs extra permission. Without it, failed sign-ins, lock and unlock and "
                    "program starts from that log are missing. Settings explains how to grant access; Marked also records "
                    "lock and unlock itself while it runs.") if security_denied else ("Some core sources could not be read." if limited else "All core sources are readable.")
        self.sources_note.setText(note)

    def _finish(self) -> None:
        p = self.ctx.prefs
        p.set("onboarded", True)
        p.set("monitor_on_launch", self.on_launch.isChecked())
        if self.start_now.isChecked() and self.ctx.monitor:
            self.ctx.monitor.start()
        self.accept()
