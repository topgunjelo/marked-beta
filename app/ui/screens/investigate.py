"""Investigate: pick a period, reconstruct it from the available evidence, review findings."""

from __future__ import annotations

from datetime import datetime, timedelta

from PySide6.QtCore import QDateTime, Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QPlainTextEdit,
    QProgressBar,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from app.core.timeutil import format_local, utc_now
from app.forensics import plain_language as plain
from app.forensics.chrome_history import case_sources
from app.models.finding import Finding
from app.services.collection import CollectionService
from app.services.investigation import InvestigationResult, InvestigationService, preset_range
from app.ui.components.app_starts import AppStarts, is_start
from app.ui.components.event_table import EventListModel, EventTable
from app.ui.components.inspector import Inspector, add_events_to_case
from app.ui.components.widgets import (
    DateTimeBox,
    EmptyState,
    FlowLayout,
    PageHeader,
    button,
    clear_layout,
    divider,
    label,
    panel,
    scroll_page,
)
from app.ui.context import AppContext
from app.ui.dialogs.browser_preview import preview_visits
from app.ui.dialogs.recovery import preserve_copy
from app.ui.tasks import run_task

PRESETS = (("Last hour", "hour"), ("Today", "today"), ("Last 24 hours", "day"), ("Last 7 days", "week"))


def to_qdt(dt: datetime) -> QDateTime:
    return QDateTime.fromSecsSinceEpoch(int(dt.timestamp()))


def from_qdt(q: QDateTime) -> datetime:
    return q.toPython().astimezone()


def _period(f: Finding) -> str:
    return format_local(f.first_seen, False) + (f" to {format_local(f.last_seen, False)}" if f.last_seen != f.first_seen else "")


class FindingRow(QFrame):
    def __init__(self, f: Finding, on_show, tokens, simple: bool = False, parent=None):
        super().__init__(parent)
        self.setProperty("panel", True)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(4)
        top = QHBoxLayout()
        top.setSpacing(8)
        sev = label(plain.severity_label(f.severity, simple),
                    "warning" if f.severity.rank == 2 else "error" if f.severity.rank == 3 else "caption")
        sev.setToolTip("How much attention this deserves. It isn't a measure of how likely something bad happened."
                       if simple else "Severity indicates how much attention the record merits, not a probability of harm.")
        top.addWidget(label(plain.finding_title(f) if simple else f.title, "subsection", wrap=True), 1)
        top.addWidget(sev, 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(top)
        if simple:
            lay.addWidget(label(_period(f), "caption", wrap=True))
            lay.addWidget(label(plain.finding_explanation(f), "body", wrap=True))
            lay.addWidget(label("What it can't prove: " + plain.finding_limits(f), "secondary", wrap=True))
            review = plain.finding_review(f)
            if review:
                lay.addWidget(label("What you can do: " + review, "secondary", wrap=True))
        else:
            lay.addWidget(label(f"{f.rule_id}  {f.rule_name}     {_period(f)}", "monomuted", wrap=True))
            lay.addWidget(label(f.explanation, "body", wrap=True))
            if f.limitations:
                lay.addWidget(label("Limits: " + f.limitations, "secondary", wrap=True))
            if f.review:
                lay.addWidget(label("Review: " + f.review, "secondary", wrap=True))
        row = QHBoxLayout()
        n = len(f.event_uids)
        text = (f"Show the {n} event{'s' if n != 1 else ''} behind this" if simple
                else f"Show {n} supporting record{'s' if n != 1 else ''}")
        show = button(text, compact=True)
        show.clicked.connect(lambda: on_show(f))
        row.addWidget(show)
        row.addStretch(1)
        lay.addLayout(row)


class InvestigateScreen(QWidget):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self.result: InvestigationResult | None = None
        self.running = False
        self._queued = False  # a newer request arrived while one was running
        self._lock_period: tuple[datetime, datetime] | None = None
        self._period_revision = 0
        self._sources_expanded = False
        self._summary_expanded = False
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 24, 28, 20)
        lay.setSpacing(12)

        self.header = PageHeader("Investigate", "")
        self.save_btn = button("Save as case")
        self.save_btn.clicked.connect(self._save_case)
        self.report_btn = button("Create report…")
        self.report_btn.clicked.connect(self._report)
        for b in (self.save_btn, self.report_btn):
            b.setEnabled(False)
            self.header.add_action(b)
        lay.addWidget(self.header)

        # period: dates and the primary action on one line, quick presets on the next (fits the narrowest window)
        controls = QHBoxLayout()
        controls.setSpacing(8)
        now = utc_now()
        self.start = DateTimeBox(to_qdt(now - timedelta(hours=2)))
        self.end = DateTimeBox(to_qdt(now))
        for w in (self.start, self.end):
            w.setDisplayFormat("dd MMM yyyy  HH:mm")
            w.setCalendarPopup(True)
        self.start.setAccessibleName("Start of period")
        self.end.setAccessibleName("End of period")
        controls.addWidget(label("From", "secondary"))
        controls.addWidget(self.start)
        controls.addWidget(label("to", "secondary"))
        controls.addWidget(self.end)
        controls.addStretch(1)
        self.go = button("Investigate", primary=True, shortcut_hint="Ctrl+Enter")
        self.go.setShortcut("Ctrl+Return")
        self.go.clicked.connect(self.run)
        controls.addWidget(self.go)
        lay.addLayout(controls)
        presets = FlowLayout(h_spacing=6, v_spacing=4)
        self.presets_label = label("", "secondary")
        presets.addWidget(self.presets_label)
        self.lock_preset = button("Last lock to unlock", compact=True)
        self.lock_preset.setToolTip("Use a saved lock and unlock from the same account and session")
        self.lock_preset.clicked.connect(self._choose_lock)
        presets.addWidget(self.lock_preset)
        self.preset_buttons = []
        for text, key in PRESETS:
            b = button(text, compact=True)
            b.setToolTip(f"Set the period to: {text.lower()}")
            b.clicked.connect(lambda _=False, k=key: self._preset(k))
            presets.addWidget(b)
            self.preset_buttons.append(b)
        preset_bar = QWidget()
        preset_bar.setLayout(presets)
        lay.addWidget(preset_bar)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setVisible(False)
        self.status = label("", "secondary", wrap=True)
        lay.addWidget(self.progress)
        lay.addWidget(self.status)

        self.empty = EmptyState("", "")
        lay.addWidget(self.empty, 1)

        # results
        self.results = QSplitter(Qt.Orientation.Horizontal)
        self.results.setChildrenCollapsible(False)
        report = QWidget()
        self.report_lay = QVBoxLayout(report)
        self.report_lay.setContentsMargins(0, 0, 10, 10)
        self.report_lay.setSpacing(12)
        self.report_scroll = scroll_page(report)
        self.report_scroll.setMinimumWidth(300)
        self.results.addWidget(self.report_scroll)

        right = QSplitter(Qt.Orientation.Vertical)
        right.setChildrenCollapsible(False)
        table_box = QWidget()
        tl = QVBoxLayout(table_box)
        tl.setContentsMargins(0, 0, 0, 0)
        tl.setSpacing(6)
        tbar = FlowLayout(h_spacing=8, v_spacing=6)
        self.records_label = label("", "subsection")
        tbar.addWidget(self.records_label)
        self.show_all = button("", compact=True)
        self.show_all.clicked.connect(lambda: self._show_records(None))
        self.include_bg = QCheckBox()
        self.include_bg.toggled.connect(lambda _: self._show_records(self._focus))
        self.add_btn = button("Add selection to case…", compact=True)
        self.add_btn.clicked.connect(lambda: add_events_to_case(self.ctx, self.table.selected_events(), self))
        tbar.addWidget(self.include_bg)
        tbar.addWidget(self.show_all)
        tbar.addWidget(self.add_btn)
        bar = QWidget()
        bar.setLayout(tbar)
        tl.addWidget(bar)
        self.model = EventListModel(self)
        self.table = EventTable(self.model, compact=True)
        tl.addWidget(self.table)
        right.addWidget(table_box)
        self.inspector = Inspector(ctx)
        right.addWidget(self.inspector)
        right.setSizes([360, 360])
        self.table.event_selected.connect(self.inspector.show_event)
        self.results.addWidget(right)
        self.results.setSizes([460, 640])
        self.results.setVisible(False)
        lay.addWidget(self.results, 1)
        self._focus: Finding | None = None
        self._shown = 0
        self.start.dateTimeChanged.connect(self._period_edited)
        self.end.dateTimeChanged.connect(self._period_edited)

        ctx.investigate_range.connect(self.investigate_range)
        ctx.import_finished.connect(lambda: self.mark_stale("New import available"))
        ctx.theme.changed.connect(self.model.set_tokens)
        ctx.detail_changed.connect(self._detail_changed)
        self.model.set_tokens(ctx.theme.tokens)
        self._apply_wording()
        self.table.set_simple(ctx.simple)

    # --- Simple / Advanced ----------------------------------------------------------------------

    def _apply_wording(self) -> None:
        simple = self.ctx.simple
        self.header.subtitle.setText(
            "What happened while you were away? Choose a period and Marked shows what Windows noticed, and what it "
            "can't tell you." if simple else
            "Choose a period. Marked collects any new records, then reconstructs what the available evidence shows "
            "and what it cannot show.")
        self.header.subtitle.setVisible(True)
        self.presets_label.setText("Quick periods:" if simple else "Presets:")
        self.empty.title.setText("Start with a recorded lock" if simple else "Choose the investigation period")
        self.empty.body.setText(
            "Choose Last lock to unlock if you don't remember the times. You can also enter the period yourself. "
            "Select Investigate to review activity and gaps in the records."
            if simple else
            "For example: you locked your laptop at 14:00 and came back at 16:00. Choose that period and Marked shows "
            "the sign-ins, power changes, devices and other records Windows kept for it, with every gap stated.")
        self.include_bg.setText("Routine Windows activity" if simple else "Background activity")
        self.show_all.setText("Show all events" if simple else "Show all records")
        self._records_title()

    def _detail_changed(self, simple: bool) -> None:
        """Same investigation, new wording. The report pane, table selection and inspector keep their place."""
        self._apply_wording()
        self.table.set_simple(simple)
        if self.result is not None:
            if not self.running and self.status.text().startswith(("Showing ", "Investigated ")):
                self._show_period(self.result)
            bar = self.report_scroll.verticalScrollBar()
            pos = bar.value()
            self._render_report()
            self.report_scroll.sync()
            bar.setValue(pos)

    def _records_title(self) -> None:
        simple = self.ctx.simple
        if self._focus is not None:
            self.records_label.setText("Events behind this" if simple else f"Records supporting {self._focus.rule_id}")
        else:
            n = getattr(self, "_shown", 0)
            self.records_label.setText(f"{'Events' if simple else 'Records'} ({n:,})")

    # --- running --------------------------------------------------------------------------------

    def _preset(self, key: str) -> None:
        self._period_edited()
        s, e = preset_range(key)
        self.start.setDateTime(to_qdt(s))
        self.end.setDateTime(to_qdt(e))

    def _period_edited(self) -> None:
        self._period_revision += 1
        self._lock_period = None
        if self.result is not None:
            self.save_btn.setEnabled(False)
            self.report_btn.setEnabled(False)
            self.status.setText("Period changed. Select Investigate to review it.")

    def _choose_lock(self) -> None:
        revision = self._period_revision
        self.lock_preset.setEnabled(False)

        def ready(pair):
            self.lock_preset.setEnabled(True)
            if revision != self._period_revision or self.running:
                return
            if pair is None:
                self.status.setText("No matching lock and unlock in recent saved activity. Choose the times manually.")
                return
            start, end = (event.timestamp for event in pair)
            self._period_edited()
            self.start.setDateTime(to_qdt(start))
            self.end.setDateTime(to_qdt(end))
            self._lock_period = start, end
            self.status.setText(f"{pair[0].source} recorded both ends. Select Investigate to review this period.")

        def failed(message):
            self.lock_preset.setEnabled(True)
            self.ctx.status_message.emit(f"Could not check saved locks. {message}")

        run_task(self, self.ctx.db_path, lambda repo, _: InvestigationService(repo).last_recorded_lock(), ready, failed)

    def investigate_range(self, start: datetime, end: datetime) -> None:
        self._period_edited()
        self.start.setDateTime(to_qdt(start))
        self.end.setDateTime(to_qdt(min(end, utc_now())))
        self.ctx.navigate.emit("investigate")
        self.run()

    def mark_stale(self, reason: str) -> None:
        if self.running:
            self._queued = True
        if self.running or self.result is not None:
            self.status.setText(f"{reason}. Run the investigation again to update these findings.")
            self.save_btn.setEnabled(False)
            self.report_btn.setEnabled(False)

    def run(self) -> None:
        simple = self.ctx.simple
        if self.running:
            # Never drop a request: the newest period runs as soon as the current one finishes.
            self._queued = True
            self.status.setText("Finishing the current one. The new period runs next." if simple
                                else "Finishing the current investigation. The new period runs next.")
            return
        start, end = self._lock_period or (from_qdt(self.start.dateTime()), from_qdt(self.end.dateTime()))
        if end <= start:
            self.status.setProperty("role", "error")
            self.status.setText("The end of the period must be after the start.")
            self.status.style().polish(self.status)
            return
        self.running = True
        self._period_revision += 1
        self.save_btn.setEnabled(False)
        self.report_btn.setEnabled(False)
        self.go.setEnabled(False)
        self.progress.setVisible(True)
        self.status.setProperty("role", "secondary")
        self.status.style().polish(self.status)
        self.status.setText("Checking for new activity…" if simple else "Collecting new records…")
        rules = self.ctx.prefs.rule_config()

        def work(repo, progress):
            progress("Reviewing activity for this period…" if simple else "Reading the selected period…")
            return InvestigationService(repo, rules).investigate_period(start, end, CollectionService(repo))

        run_task(self, self.ctx.db_path, work, self._done, self._failed, self.status.setText)

    def _failed(self, message: str) -> None:
        self.running = False
        self.go.setEnabled(True)
        self.progress.setVisible(False)
        self.status.setProperty("role", "error")
        self.status.style().polish(self.status)
        self.status.setText(f"The investigation could not be completed: {message}")
        self._run_queued()

    def _run_queued(self) -> None:
        if self._queued:
            self._queued = False
            self.run()

    def _show_period(self, result: InvestigationResult) -> None:
        period = f"{format_local(result.start, False)} to {format_local(result.end, False)}"
        self.status.setText(f"Showing {period}." if self.ctx.simple else f"Investigated {period}.")

    def _done(self, result: InvestigationResult) -> None:
        self.running = False
        self.go.setEnabled(True)
        self.progress.setVisible(False)
        if self._queued:
            self._run_queued()
            return
        self.result = result
        self.ctx.data_changed.emit()
        self._show_period(result)
        self.empty.setVisible(False)
        self.results.setVisible(True)
        self.save_btn.setEnabled(True)
        self.report_btn.setEnabled(True)
        self._render()
        selected = self._lock_period or (from_qdt(self.start.dateTime()), from_qdt(self.end.dateTime()))
        if selected != (result.start, result.end):
            self.mark_stale("Period changed")
        self._run_queued()

    # --- rendering ------------------------------------------------------------------------------

    def _render(self) -> None:
        if self.result is None:
            return
        self._render_report()
        self._show_records(None)

    def _render_report(self) -> None:
        r = self.result
        if r is None:
            return
        simple = self.ctx.simple
        clear_layout(self.report_lay)
        self.report_lay.addWidget(label("What happened" if simple else "Summary", "section"))
        if simple and r.summary:
            self.report_lay.addWidget(label(plain.plain_text(r.summary[0]), "body", wrap=True, selectable=True))
            if len(r.summary) > 1:
                narrative = QWidget()
                lines = QVBoxLayout(narrative)
                lines.setContentsMargins(0, 0, 0, 0)
                for line in r.summary[1:]:
                    lines.addWidget(label(plain.plain_text(line), "body", wrap=True, selectable=True))
                toggle = button("Activity summary", compact=True)
                toggle.setCheckable(True)
                toggle.setChecked(self._summary_expanded)
                toggle.toggled.connect(self._expand_summary)
                toggle.toggled.connect(narrative.setVisible)
                narrative.setVisible(self._summary_expanded)
                self.report_lay.addWidget(toggle, 0, Qt.AlignmentFlag.AlignLeft)
                self.report_lay.addWidget(narrative)
        else:
            for line in r.summary:
                self.report_lay.addWidget(label(line, "body", wrap=True, selectable=True))

        box, bl = panel(spacing=6)
        top = FlowLayout(h_spacing=10, v_spacing=2)
        top.addWidget(label("How complete is this picture" if simple else "Evidence coverage", "subsection"))
        level = plain.coverage(r.coverage_level) if simple else r.coverage_level
        top.addWidget(label(level, "warning" if r.coverage_level == "Limited" else "caption"))
        holder = QWidget()
        holder.setLayout(top)
        bl.addWidget(holder)
        if simple and r.gaps:
            bl.addWidget(label(plain.plain_text(r.gaps[0]), "body", wrap=True, selectable=True))
        details = QWidget()
        dl = QVBoxLayout(details)
        dl.setContentsMargins(0, 0, 0, 0)
        dl.setSpacing(6)
        if simple:
            toggle = button(f"Source details ({len(r.coverage)})", compact=True)
            toggle.setCheckable(True)
            toggle.setChecked(self._sources_expanded)
            toggle.toggled.connect(self._expand_sources)
            toggle.toggled.connect(details.setVisible)
            bl.addWidget(toggle, 0, Qt.AlignmentFlag.AlignLeft)
            details.setVisible(self._sources_expanded)
        bl.addWidget(details)
        for c in r.coverage:
            row = FlowLayout(h_spacing=10, v_spacing=2)
            row.addWidget(label(plain.source_name(c.source_key, c.name, simple), "body"))
            one, many = ("event", "events") if simple else ("record", "records")
            noun = one if c.event_count == 1 else many
            state = plain.SOURCE_STATE.get(c.state.value, c.state.label) if simple else c.state.label
            row.addWidget(label(state + (f", {c.event_count} {noun}" if c.event_count else ""), "caption"))
            holder = QWidget()
            holder.setLayout(row)
            dl.addWidget(holder)
            note = plain.plain_note(c.note, c.state.value) if simple else c.note
            if note:
                dl.addWidget(label(note, "secondary", wrap=True))
        gaps = r.gaps[1:] if simple else r.gaps
        if gaps:
            dl.addWidget(divider())
            dl.addWidget(label("Other gaps in this period" if simple else "What this investigation cannot show",
                               "subsection", wrap=True))
            for g in gaps:
                dl.addWidget(label(plain.plain_text(g) if simple else g, "secondary", wrap=True))
        for n in r.collection_notes:
            bl.addWidget(label(plain.plain_text(n) if simple else n, "warning", wrap=True))
        self.report_lay.addWidget(box)

        heading = f"Worth checking ({len(r.findings)})" if simple else f"Findings ({len(r.findings)})"
        self.report_lay.addWidget(label(heading, "section"))
        if not r.findings:
            self.report_lay.addWidget(label(
                "Marked didn't find anything that needs a closer look. Check how complete the picture is before "
                "deciding nothing happened." if simple else
                "No rule produced a finding for the available evidence. Review the coverage notes before drawing "
                "conclusions.", "secondary", wrap=True))
        for f in r.findings:
            self.report_lay.addWidget(FindingRow(f, self._show_records, self.ctx.theme.tokens, simple))
        browser = button("Preview browser history…", compact=True)
        browser.clicked.connect(lambda: preview_visits(self, r) if self.save_btn.isEnabled() else
                               self.ctx.status_message.emit("Review the period before previewing browser history."))
        self.report_lay.addWidget(browser)
        if r.browser_visits:
            self.report_lay.addWidget(label(f"Selected browser visits ({len(r.browser_visits)})", "subsection"))
            from app.forensics.correlation.timeline import lock_boundaries

            boundaries = [(e.timestamp, f"{e.timestamp_utc}  {e.description}  ·  {e.source}")
                          for e in [*lock_boundaries(r.events), *(e for e in r.events if is_start(e))]]
            ordered = sorted(boundaries + [(v.timestamp, v.display()) for v in r.browser_visits])
            review = QPlainTextEdit()
            review.setReadOnly(True)
            review.setAccessibleName("Selected visits and recorded activity")
            review.setPlainText("\n".join(line for _, line in ordered))
            self.report_lay.addWidget(review)
        self.report_lay.addWidget(AppStarts(r, self._app_group))
        preserve = button("Preserve this period…")
        preserve.clicked.connect(lambda: self._preserve_period(r))
        self.report_lay.addWidget(preserve)
        self.report_lay.addStretch(1)

    def _preserve_period(self, result):
        if self.result is result and self.save_btn.isEnabled():
            preserve_copy(self, investigation=result)
        else:
            self.ctx.status_message.emit("Review the selected period again before preserving it.")

    def _app_group(self, events):
        self._focus = None
        self.model.set_events(events)
        self.records_label.setText(f"App start records ({len(events):,})")
        self.show_all.show()
        if events:
            self.table.selectRow(0)

    def _expand_sources(self, expanded: bool) -> None:
        self._sources_expanded = expanded

    def _expand_summary(self, expanded: bool) -> None:
        self._summary_expanded = expanded

    def _show_records(self, finding: Finding | None) -> None:
        if self.result is None:
            return
        self._focus = finding
        if finding is not None:
            uids = set(finding.event_uids)
            events = [e for e in self.result.events if e.event_uid in uids]
        else:
            events = self.result.events if self.include_bg.isChecked() else self.result.notable_events
        self._shown = len(events)
        self._records_title()
        self.show_all.setVisible(finding is not None)
        self.model.set_events(events)
        if events:
            self.table.selectRow(0)

    # --- outputs --------------------------------------------------------------------------------

    def _save_case(self) -> None:
        r = self.result
        if r is None:
            return
        title, ok = QInputDialog.getText(self, "Save as case", f"Keep {len(r.events):,} reviewed events in this local case.\nCase title",
                                         text=f"Activity {format_local(r.start, False)} to {format_local(r.end, False)}")
        if not ok:
            return
        self.save_btn.setEnabled(False)

        def save(repo, _progress):
            return repo.create_case(title, r.start, r.end, "\n".join(r.summary), r.findings,
                                    case_sources(r.evidence_sources(), r.browser_visits), coverage_gaps=r.gaps,
                                    event_uids=[event.event_uid for event in r.events])

        def saved(case_id):
            self.ctx.cases_changed.emit()
            self.ctx.status_message.emit(f"Saved {len(r.events):,} reviewed events in case {case_id}.")
            if self.result is r:
                self.save_btn.setEnabled(self.report_btn.isEnabled())
                if self.isVisible():
                    self.ctx.open_case.emit(case_id)

        def failed(message):
            if self.result is r:
                self.save_btn.setEnabled(self.report_btn.isEnabled())
            self.ctx.status_message.emit(f"Case could not be saved. {message}")

        run_task(self, self.ctx.db_path, save, saved, failed)

    def _report(self) -> None:
        if self.result is None:
            return
        from app.ui.dialogs.report_dialog import ReportDialog

        ReportDialog(self.ctx, investigation=self.result, parent=self).exec()
