"""Overview: honest status, real counts, recent findings and evidence coverage. No invented metrics."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QStackedWidget, QVBoxLayout, QWidget

from app.core.timeutil import format_local, utc_now
from app.forensics import plain_language as plain
from app.forensics.collectors import session_observer
from app.forensics.collectors.usb_registry import RecognisedDevice, recognised_usb_storage
from app.forensics.rules import engine
from app.forensics.sources import EVIDENCE_SOURCES, OBSERVER
from app.models.event import Event
from app.models.finding import Finding
from app.models.source import SourceState
from app.services.investigation import AwayPeriod, InvestigationService
from app.storage.repository import EventFilter
from app.ui.components.away import AwayChoices, length, when
from app.ui.components.widgets import (
    EmptyState,
    PageHeader,
    button,
    clear_layout,
    divider,
    label,
    panel,
    scroll_page,
)
from app.ui.context import AppContext
from app.ui.tasks import run_task

WINDOW = timedelta(days=7)
ANALYSIS_LIMIT = 50_000


@dataclass(slots=True)
class OverviewData:
    total: int
    week: int
    week_notable: int
    findings: list[Finding]
    statuses: dict
    last_collection: datetime | None
    bounds: tuple[datetime | None, datetime | None]
    devices: list[RecognisedDevice]
    device_error: str
    analysed: int = 0  # records the rules actually saw (capped at ANALYSIS_LIMIT, newest first)
    origin_warning: str = ""
    away: list[AwayPeriod] = field(default_factory=list)
    closed: tuple[Event, Event] | None = None  # what ended the previous run of Marked, and the start of this one


def relative(dt: datetime | None) -> str:
    if dt is None:
        return "never"
    seconds = (utc_now() - dt).total_seconds()
    if seconds < 90:
        return "just now"
    if seconds < 3600:
        minutes = int(seconds // 60)
        return f"{minutes} minute{'s' if minutes != 1 else ''} ago"
    if seconds < 86400:
        h = int(seconds // 3600)
        return f"{h} hour{'s' if h != 1 else ''} ago"
    return format_local(dt, False)


def device_dates(device: RecognisedDevice, simple: bool) -> str:
    """The dates Windows kept for one drive, each named for what it means. Missing ones are left out."""
    named = [("last plugged in" if simple else "last arrival", device.last_arrival),
             ("last removed" if simple else "last removal", None if device.connected_now else device.last_removal),
             ("first set up", device.first_installed)]
    # A line may break between two dates, never inside one.
    text = "  ·  ".join(f"{name} {format_local(when, seconds=False)}".replace(" ", " ") for name, when in named if when)
    return text[:1].upper() + text[1:]


class OverviewScreen(QWidget):
    loaded = Signal()  # the figures, or the reason there are none, are on screen

    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self.data: OverviewData | None = None
        self._loading = False
        self._refresh_pending = False
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.stack = QStackedWidget()
        outer.addWidget(self.stack)

        start = button("Start monitoring")
        start.clicked.connect(lambda: ctx.monitor.start())
        self.collect_once = button("Collect once", primary=True)
        self.collect_once.clicked.connect(lambda: ctx.monitor.collect_now())
        self.empty = EmptyState("", "", [start, self.collect_once])
        self.stack.addWidget(self.empty)

        body = QWidget()
        self.lay = QVBoxLayout(body)
        self.lay.setContentsMargins(28, 24, 28, 28)
        self.lay.setSpacing(18)
        header = PageHeader("Overview")
        self.status_line = header.subtitle
        self.closed_line = label("", "secondary", wrap=True)
        self.closed_line.hide()
        self.status_line.setVisible(True)
        self.collect_btn = button("Collect now", shortcut_hint="F5")
        self.collect_btn.clicked.connect(lambda: ctx.monitor.collect_now())
        self.investigate_btn = button("Investigate activity", shortcut_hint="Ctrl+I")
        self.investigate_btn.clicked.connect(lambda: ctx.navigate.emit("investigate"))
        header.add_action(self.collect_btn)
        header.add_action(self.investigate_btn)
        self.lay.addWidget(header)
        self.away_btn = button("While I was away", primary=True)
        self.away_btn.clicked.connect(self._while_away)
        self.away_choices = AwayChoices("Choose another time")
        self.away_choices.chosen.connect(ctx.investigate_range.emit)
        self.away_note = label("", "secondary", wrap=True)
        away = QHBoxLayout()
        away.setSpacing(8)
        away.addWidget(self.away_btn)
        away.addWidget(self.away_choices)
        away.addSpacing(6)
        away.addWidget(self.away_note, 1)
        self.lay.addLayout(away)
        self.lay.addWidget(self.closed_line)
        self.first_review, guide = panel(margins=(16, 12, 16, 12), spacing=6)
        self.import_note = label("", "body", wrap=True)
        guide.addWidget(self.import_note)
        self.access_btn = button("See what Marked can't read")
        self.access_btn.clicked.connect(lambda: ctx.navigate.emit("settings"))
        guide.addWidget(self.access_btn, 0, Qt.AlignmentFlag.AlignLeft)
        self.first_review.hide()
        self.lay.addWidget(self.first_review)

        # Watching from now on is a separate decision. It is offered once, after the first review.
        self.keep_checking, offer = panel(QHBoxLayout, margins=(16, 12, 16, 12), spacing=8)
        words = QVBoxLayout()
        words.setSpacing(2)
        words.addWidget(label("Keep checking while Marked is open?", "subsection", wrap=True))
        words.addWidget(label("Windows removes its oldest records when a log is full. Regular checks save new ones before "
                              "that happens. You can stop at any time in the sidebar.", "secondary", wrap=True))
        offer.addLayout(words, 1)
        for text, yes in (("Not now", False), ("Keep checking", True)):
            b = button(text)
            b.clicked.connect(lambda _=False, y=yes: self._answer_offer(y))
            offer.addWidget(b)
        self.keep_checking.hide()
        self.lay.addWidget(self.keep_checking)

        # figures strip: one quiet panel, hairline separators, no cards
        strip, sl = panel(QHBoxLayout, margins=(20, 16, 20, 16), spacing=0)
        self.figures: dict[str, tuple] = {}
        for i, key in enumerate(("week", "notable", "review", "sources")):
            if i:
                sl.addSpacing(20)
                sl.addWidget(divider(vertical=True))
                sl.addSpacing(20)
            col = QVBoxLayout()
            col.setSpacing(2)
            value = label("—", "figure")
            cap = label("", "caption", wrap=True)
            col.addWidget(value)
            col.addWidget(cap)
            sl.addLayout(col, 1)
            self.figures[key] = (value, cap)
        self.lay.addWidget(strip)

        cols = QHBoxLayout()
        cols.setSpacing(18)
        left = QVBoxLayout()
        left.setSpacing(10)
        self.findings_heading = label("", "section")
        left.addWidget(self.findings_heading)
        self.findings_box = QVBoxLayout()
        self.findings_box.setSpacing(0)
        fpanel, fl = panel(margins=(4, 4, 4, 4), spacing=0)
        fl.addLayout(self.findings_box)
        left.addWidget(fpanel)
        cols.addLayout(left, 3)

        right = QVBoxLayout()
        right.setSpacing(10)
        self.sources_heading = label("", "section")
        right.addWidget(self.sources_heading)
        spanel, spl = panel(margins=(16, 12, 16, 12), spacing=6)
        self.sources_grid = QGridLayout()
        self.sources_grid.setHorizontalSpacing(12)
        self.sources_grid.setVerticalSpacing(7)
        self.sources_grid.setColumnStretch(0, 3)  # in a narrow window the names keep the room, the states wrap
        self.sources_grid.setColumnStretch(1, 2)
        spl.addLayout(self.sources_grid)
        self.details_btn = button("Source details and permissions")
        self.details_btn.clicked.connect(lambda: ctx.navigate.emit("settings"))
        spl.addSpacing(6)
        spl.addWidget(self.details_btn, 0, Qt.AlignmentFlag.AlignLeft)
        right.addWidget(spanel)

        self.devices = QWidget()  # under the shorter column, see _balance
        dl = QVBoxLayout(self.devices)
        dl.setContentsMargins(0, 8, 0, 0)
        dl.setSpacing(10)
        self.devices_heading = label("", "section", wrap=True)
        dl.addWidget(self.devices_heading)
        dpanel, self.devices_box = panel(margins=(16, 12, 16, 12), spacing=6)
        dl.addWidget(dpanel)
        left.addWidget(self.devices)
        left.addStretch(1)
        right.addStretch(1)
        cols.addLayout(right, 2)
        self.columns = left, right
        self.lay.addLayout(cols)
        self.lay.addStretch(1)
        self.stack.addWidget(scroll_page(body))

        ctx.data_changed.connect(self.refresh)
        ctx.cases_changed.connect(self.refresh)
        ctx.detail_changed.connect(self._detail_changed)
        self._apply_wording()

    # --- Simple / Advanced ----------------------------------------------------------------------

    def _apply_wording(self) -> None:
        simple = self.ctx.simple
        self.empty.title.setText("Nothing checked yet" if simple else "No evidence collected yet")
        self.empty.body.setText(
            "Marked reads the activity Windows already keeps and saves a copy on this computer. Check once to bring in "
            "the last few days, or start monitoring to keep checking in the background." if simple else
            "Marked reads the Windows logs your account can access and keeps a copy on this computer. Collect once to "
            "import the last days of records, or start monitoring to keep collecting in the background.")
        self.collect_once.setText("Check once" if simple else "Collect once")
        self.collect_btn.setText("Check for new activity" if simple else "Collect now")
        self.investigate_btn.setText("Look back at a period" if simple else "Investigate activity")
        captions = {
            "week": "Events in the last 7 days" if simple else "Records in the last 7 days",
            "notable": "Not counting routine Windows activity" if simple else "Excluding background activity",
            "review": "Worth checking, last 7 days" if simple else "Findings to review, last 7 days",
            "sources": "Parts of Windows Marked can read" if simple else "Evidence sources available",
        }
        for key, text in captions.items():
            self.figures[key][1].setText(text)
        self.findings_heading.setText("What Marked noticed" if simple else "Recent findings")
        self.sources_heading.setText("What Marked can see" if simple else "Evidence sources")
        self.details_btn.setText("Details and permissions" if simple else "Source details and permissions")
        self.devices_heading.setText("USB drives this PC has seen" if simple else "USB storage Windows has recognised")

    def _detail_changed(self, _simple: bool) -> None:
        self._apply_wording()
        if self.data is not None:
            self._render(self.data)  # same data, new wording; nothing is reloaded

    def showEvent(self, e) -> None:
        super().showEvent(e)
        self.refresh()

    def refresh(self) -> None:
        if self._loading:
            self._refresh_pending = True
            return
        if not self.isVisible():
            return
        self._loading = True
        rules = self.ctx.prefs.rule_config()

        def work(repo, _progress):
            now = utc_now()
            week = EventFilter(start=now - WINDOW)
            events = repo.load_events(week, limit=ANALYSIS_LIMIT, newest=True)
            devices, err = recognised_usb_storage()
            return OverviewData(
                total=repo.count_events(EventFilter()),
                week=repo.count_events(week),
                week_notable=repo.count_events(EventFilter(start=now - WINDOW, include_background=False)),
                findings=engine.evaluate(events, rules),
                statuses=repo.source_statuses(),
                last_collection=repo.last_collection_time(),
                bounds=repo.time_bounds(),
                devices=devices,
                device_error=err,
                analysed=len(events),
                origin_warning=repo.legacy_restore_warning(now - WINDOW, now),
                away=InvestigationService(repo).away_periods(),
                closed=session_observer.last_closed(repo),
            )

        run_task(self, self.ctx.db_path, work, self._loaded, self._failed)

    def _failed(self, message: str) -> None:
        self._loading = False
        self.status_line.setText(f"The overview could not be loaded: {message}")
        self.loaded.emit()

    def _loaded(self, d: OverviewData) -> None:
        self._loading = False
        if self._refresh_pending:
            self._refresh_pending = False
            self.refresh()
            return
        self._render(d)
        self.loaded.emit()

    def _while_away(self) -> None:
        """The latest lock and unlock. Without one, the person chooses: Marked never guesses a period."""
        periods = self.data.away if self.data else []
        if periods and not any(p.kind == "locked" for p in periods):
            self.away_choices.show_choices()
        else:
            self.ctx.investigate_range.emit(None, None)

    def _answer_offer(self, yes: bool) -> None:
        self.ctx.prefs.set("monitoring_asked", True)
        self.keep_checking.hide()
        if yes:
            self.ctx.monitor.start()

    def _render_away(self, periods: list[AwayPeriod]) -> None:
        self.away_choices.set_periods(periods)
        lock = next((p for p in periods if p.kind == "locked"), None)
        if lock:
            text = f"Last locked {when(lock)}."
        elif periods:
            text = "No lock and unlock is saved yet. Choose a time this computer was asleep or off."
        else:
            text = "Review the last matching lock and unlock, or choose the times yourself."
        self.away_note.setText(text)

    def _render(self, d: OverviewData) -> None:
        self.data = d
        first = self.ctx.repo.get_setting("first_check")
        if d.total == 0 and d.last_collection is None and not first:
            self.stack.setCurrentIndex(0)
            return
        self.stack.setCurrentIndex(1)
        reviewed = bool(self.ctx.repo.get_setting("guided_review_opened"))
        self.first_review.setVisible(bool(first) and not reviewed)
        prefs = self.ctx.prefs
        self.keep_checking.setVisible(bool(first) and reviewed and not prefs.get("monitoring_asked")
                                      and not prefs.get("monitor_on_launch") and self.ctx.monitor.state == "off")
        self._render_away(d.away)
        self._render_closed(d.closed)
        if first:
            n = first["count"]
            note = f"Your first check saved {n:,} {'event' if n == 1 else 'events'}."
            receipt = self.ctx.repo.get_setting("last_admin_import")
            security = d.statuses.get("security")
            readable_now = security and security["state"] in ("available", "empty")
            if receipt:
                n = receipt["new_signins"]
                note += f" Latest one-time check saved {n:,} new sign-in {'record' if n == 1 else 'records'}."
                if receipt.get("partial") or receipt.get("security_error"):
                    note += " That check was incomplete. See Settings for details."
                if security and not readable_now:
                    note += " Background checks still lack access."
            elif first["signins_unavailable"] and not readable_now:
                note += " Windows sign-ins were unavailable. Open Settings to check access."
            if first["partial"]:
                note += " The first check was incomplete."
            note += " Choose “While I was away” to see what they show."
            self.access_btn.setVisible(bool(first["signins_unavailable"] and not readable_now))
            self.import_note.setText(note)
        self.update_status_line()
        review = [f for f in d.findings if f.severity.rank >= 2]
        readable = sum(self.ctx.observer_active if s.channel == OBSERVER else
                       (d.statuses.get(s.key) or {"state": ""})["state"] in ("available", "empty") for s in EVIDENCE_SOURCES)
        checked = len(EVIDENCE_SOURCES)  # the same sources as in the list beside it
        self.figures["week"][0].setText(f"{d.week:,}")
        self.figures["notable"][0].setText(f"{d.week_notable:,}")
        self.figures["review"][0].setText(f"{len(review)}")
        capped = d.analysed >= ANALYSIS_LIMIT and d.week > d.analysed  # only when the cap really cut records
        simple = self.ctx.simple
        noun = "events" if simple else "records"
        scope = f"newest {d.analysed:,} of {d.week:,} {noun}" if capped else "last 7 days"
        lead = "Worth checking" if simple else "Findings to review"
        self.figures["review"][1].setText(f"{lead}, {scope} ({len(d.findings)} in total)")
        self.figures["sources"][0].setText(f"{readable} of {checked}")

        clear_layout(self.findings_box)
        if d.origin_warning:
            self.findings_box.addWidget(self._pad(label(d.origin_warning, "warning", wrap=True)))
        if not d.findings:
            empty = ("Marked didn't notice anything worth checking in the last 7 days. Review the available sources."
                     if simple else "No rule produced a finding in the reviewed records. Check evidence sources.")
            if capped:
                empty = f"No findings in the {scope}. Older activity was not reviewed. Investigate a shorter period."
            self.findings_box.addWidget(self._pad(label(
                empty, "secondary", wrap=True)))
        for f in d.findings[:7]:
            self.findings_box.addWidget(self._finding_row(f))
        self._balance(few=len(d.findings) < 7)

        clear_layout(self.sources_grid)
        for i, src in enumerate(EVIDENCE_SOURCES):
            if src.channel == OBSERVER:
                state_text = self.ctx.observer_status
                role = "warning" if not self.ctx.observer_active and self.ctx.prefs.get("session_tracking") else "caption"
            else:
                row = d.statuses.get(src.key)
                state = SourceState(row["state"]) if row else SourceState.UNKNOWN
                state_text = plain.SOURCE_STATE[state.value] if simple else state.label
                state_text += " (optional)" if src.optional and state == SourceState.NOT_INSTALLED and not simple else ""
                role = "warning" if state in (SourceState.ACCESS_DENIED, SourceState.ERROR) else "caption"
            name = label(plain.source_name(src.key, src.name, simple), "body", wrap=True)
            name.setToolTip(plain.SOURCE_COVERS[src.key] if simple else src.covers)
            self.sources_grid.addWidget(name, i, 0)
            self.sources_grid.addWidget(label(state_text, role, wrap=True), i, 1)

        clear_layout(self.devices_box)
        if d.device_error:
            self.devices_box.addWidget(label(d.device_error, "warning", wrap=True))
        elif not d.devices:
            self.devices_box.addWidget(label("Windows has no record of USB drives." if simple
                                             else "Windows has no record of USB storage devices.", "secondary", wrap=True))
        for dev in d.devices[:8]:
            entry = QVBoxLayout()  # the dates sit close to their own drive
            entry.setSpacing(1)
            entry.setContentsMargins(0, 0, 0, 6)
            row = QHBoxLayout()
            row.addWidget(label(dev.friendly_name, "body", wrap=True), 1)
            row.addWidget(label("Connected now" if dev.connected_now else "Previously recognised", "caption"))
            entry.addLayout(row)
            if dates := device_dates(dev, simple):
                entry.addWidget(label(dates, "caption", wrap=True))
            self.devices_box.addLayout(entry)
        if d.devices:
            self.devices_box.addWidget(label(
                "Windows keeps only the latest dates. Starting the computer with a drive plugged in counts too."
                if simple else "From the USBSTOR registry key and Windows' device properties. Each date is the first or the "
                "latest of its kind, not a list of connections. Starting Windows with the drive attached counts as an arrival, "
                "and a changed clock changes the dates.", "caption", wrap=True))

    def _balance(self, few: bool) -> None:
        """A short list of findings leaves room under it. A long one would push the drives out of sight."""
        left, right = self.columns
        target = left if few else right
        if target.indexOf(self.devices) < 0:
            (right if few else left).removeWidget(self.devices)
            target.insertWidget(2, self.devices)

    def _render_closed(self, closed: tuple[Event, Event] | None) -> None:
        """While Marked is closed it records nothing itself. Say when that was, and how it came to be closed."""
        self.closed_line.setVisible(bool(closed) and utc_now() - closed[1].timestamp < WINDOW)
        if not closed:
            return
        end, start = closed
        cut_off = end.event_id == session_observer.STOPPED
        reason = {
            session_observer.QUIT: "Windows verified the person who quit it." if end.fields.get("verified") == "yes" else
            "It was closed with Quit. The viewing lock in Settings can ask for your Windows PIN before that.",
            session_observer.ENDED_BY_WINDOWS: "Windows signed out, shut down or updated it.",
            session_observer.STOPPED: "It was cut off. Task Manager, a crash or a power cut can do that.",
        }[end.event_id]
        period = when(AwayPeriod("closed", end.timestamp, start.timestamp, ""))
        self.closed_line.setText(f"Marked was last closed from {period} ({length(start.timestamp - end.timestamp)}). {reason}")
        self.closed_line.setProperty("role", "warning" if cut_off else "secondary")
        self.closed_line.style().polish(self.closed_line)

    def update_status_line(self) -> None:
        if self.data is None or self.ctx.monitor is None:
            return
        m = self.ctx.monitor
        state = {"running": "Scheduled imports are on", "paused": "Scheduled imports are paused", "off": "Scheduled imports are off"}[m.state]
        simple = self.ctx.simple
        parts = [state, f"{'last checked' if simple else 'last collection'} {relative(self.data.last_collection)}"]
        if self.data.bounds[0]:
            since = format_local(self.data.bounds[0], False)
            parts.append(f"activity from {since} onwards" if simple else f"records from {since}")
        text = ". ".join(p[0].upper() + p[1:] for p in parts) + "."
        if m.last_error:
            text += f"  {m.last_error}"
        self.status_line.setProperty("role", "warning" if m.last_error else "secondary")
        self.status_line.style().polish(self.status_line)
        self.status_line.setText(text)

    def _finding_row(self, f: Finding) -> QWidget:
        w = QWidget()
        lay = QHBoxLayout(w)
        lay.setContentsMargins(12, 9, 8, 9)
        lay.setSpacing(12)
        text = QVBoxLayout()
        text.setSpacing(1)
        simple = self.ctx.simple
        text.addWidget(label(plain.finding_title(f) if simple else f.title, "body", wrap=True))
        text.addWidget(label(f"{plain.severity_label(f.severity, simple)}     {format_local(f.first_seen, False)}", "caption"))
        lay.addLayout(text, 1)
        go = button("Investigate", compact=True)
        go.setAccessibleName(f"Investigate: {plain.finding_title(f) if simple else f.title}")
        go.clicked.connect(lambda: self.ctx.investigate_finding.emit(f))
        lay.addWidget(go, 0, Qt.AlignmentFlag.AlignVCenter)
        return w

    @staticmethod
    def _pad(w: QWidget) -> QWidget:
        w.setContentsMargins(12, 10, 12, 10)
        return w
