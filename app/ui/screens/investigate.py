"""Investigate: pick a period, reconstruct it from the available evidence, review findings."""

from __future__ import annotations

from datetime import datetime, timedelta

from PySide6.QtCore import QItemSelectionModel, Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QProgressBar,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from app.core.timeutil import format_local, format_period, utc_now
from app.forensics import plain_language as plain
from app.forensics.chrome_history import case_sources
from app.models.finding import Finding
from app.services.collection import CollectionService
from app.services.guided_review import Gap, compare_history, coverage_details, lead_observation, replay_limits
from app.services.investigation import InvestigationResult, InvestigationService, preset_range
from app.ui.components.app_starts import AppStarts
from app.ui.components.away import AwayChoices
from app.ui.components.event_table import EventListModel, EventTable
from app.ui.components.inspector import Inspector, add_events_to_case
from app.ui.components.widgets import (
    ChoiceBox,
    DateTimeBox,
    EmptyState,
    FlowLayout,
    PageHeader,
    button,
    choose_row,
    clear_layout,
    divider,
    label,
    panel,
    scroll_page,
)
from app.ui.context import AppContext
from app.ui.dialogs.browser_preview import preview_visits
from app.ui.dialogs.investigation_replay import ReplayDialog
from app.ui.dialogs.recovery import preserve_copy
from app.ui.tasks import run_task

PRESETS = (("Last hour", "hour"), ("Today", "today"), ("Last 24 hours", "day"), ("Last 7 days", "week"))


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
        self.review_btn = None
        self.running = False
        self._queued = False  # a newer request arrived while one was running
        self._lock_period: tuple[datetime, datetime] | None = None
        self._period_revision = 0
        self._away_pending = False
        self._wanted: Finding | None = None  # the finding this review was opened for
        self._lead: Finding | None = None  # the same finding as this review found it
        self._gaps: list[Gap] = []
        self._gap_chosen = 0
        self._comparison = ""
        self._pilot_revision = 0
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
        self.preserve_btn = button("Preserve this period…")
        self.preserve_btn.clicked.connect(self._preserve_period)
        self.outputs = self.preserve_btn, self.save_btn, self.report_btn
        for b in self.outputs:
            b.setEnabled(False)
            self.header.add_action(b)
        lay.addWidget(self.header)

        # period: dates and the primary action on one line, quick presets on the next (fits the narrowest window)
        controls = QHBoxLayout()
        controls.setSpacing(8)
        now = utc_now().replace(second=0, microsecond=0)  # a suggestion in whole minutes, shown and used alike
        self.start = DateTimeBox(now - timedelta(hours=2))
        self.end = DateTimeBox(now)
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
        self.away_choices = AwayChoices("Other times away", compact=True)
        self.away_choices.chosen.connect(self.investigate_range)
        presets.addWidget(self.away_choices)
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
        self.include_bg.toggled.connect(self._background_toggled)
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
        self._subset: tuple[list, str] | None = None  # a named group of records, such as those behind the answer
        self._shown = 0
        self.start.dateTimeChanged.connect(self._period_edited)
        self.end.dateTimeChanged.connect(self._period_edited)

        ctx.investigate_range.connect(self.investigate_range)
        ctx.investigate_finding.connect(self.investigate_finding)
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
            "Choose a period to see what Windows noticed, and what it can't tell you." if simple else
            "Choose a period. Marked shows what the records support and what they cannot show.")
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
        if self._subset is not None:
            self.records_label.setText(f"{self._subset[1]} ({self._shown:,})")
        elif self._focus is not None:
            self.records_label.setText("Events behind this" if simple else f"Records supporting {self._focus.rule_id}")
        else:
            n = getattr(self, "_shown", 0)
            self.records_label.setText(f"{'Events' if simple else 'Records'} ({n:,})")

    def showEvent(self, e) -> None:  # noqa: N802 - Qt override
        super().showEvent(e)
        run_task(self, self.ctx.db_path, lambda repo, _: InvestigationService(repo).away_periods(),
                 self.away_choices.set_periods, lambda _: None)

    # --- running --------------------------------------------------------------------------------

    def _preset(self, key: str) -> None:
        self._period_edited()
        s, e = preset_range(key)
        self.start.set_moment(s)
        self.end.set_moment(e)

    def _period_edited(self) -> None:
        self._period_revision += 1
        self._lock_period = None
        self._away_pending = False
        self._wanted = None
        if self.result is not None:
            self._set_outputs(False)
            self.status.setText("Period changed. Select Investigate to review it.")

    def _choose_lock(self, *, guided=False) -> None:
        revision = self._period_revision
        self.lock_preset.setEnabled(False)

        def ready(pair):
            self.lock_preset.setEnabled(True)
            if revision != self._period_revision or self.running:
                return
            if pair is None or pair[1].timestamp > utc_now():
                self.start.setFocus()
                self.status.setText("No matching lock and unlock in recent saved activity. Choose the times manually.")
                return
            start, end = (event.timestamp for event in pair)
            self._period_edited()
            self.start.set_moment(start)
            self.end.set_moment(end)
            self._lock_period = start, end
            if guided:
                self.run()
                return
            self.status.setText(f"{pair[0].source} recorded both ends. Select Investigate to review this period.")

        def failed(message):
            self.lock_preset.setEnabled(True)
            if revision == self._period_revision:
                self.status.setText(f"Could not check saved locks. Choose times manually. {message}")

        run_task(self, self.ctx.db_path, lambda repo, _: InvestigationService(repo).last_recorded_lock(), ready, failed)

    def investigate_range(self, start: datetime | None, end: datetime | None) -> None:
        self._period_edited()
        # Overview passes two empty boundaries to request the latest compatible saved pair.
        if start is None or end is None:
            self.ctx.navigate.emit("investigate")
            if self.running:
                self._away_pending = True
                self._queued = True
            else:
                self.status.setText("Checking saved lock and unlock times…")
                self._choose_lock(guided=True)
            return
        self.start.set_moment(start)
        self.end.set_moment(min(end, utc_now()))
        self.ctx.navigate.emit("investigate")
        self.run()

    def investigate_finding(self, finding: Finding) -> None:
        """Review the period of one finding and lead with it. Its records can reach further than its own times:
        activity during a locked night still needs the lock and the unlock."""
        first, last = self.ctx.repo.event_span(finding.event_uids) or (finding.first_seen, finding.last_seen)
        self._period_edited()
        margin = timedelta(minutes=30)
        self.start.set_moment(min(first, finding.first_seen) - margin)
        self.end.set_moment(min(max(last, finding.last_seen) + margin, utc_now()))
        self._wanted = finding
        self.ctx.navigate.emit("investigate")
        self.run()

    def _found_again(self, result: InvestigationResult) -> Finding | None:
        if self._wanted is None:
            return None
        cited = set(self._wanted.event_uids)
        same = [f for f in result.findings if f.rule_id == self._wanted.rule_id and cited & set(f.event_uids)]
        return max(same, key=lambda f: len(cited & set(f.event_uids)), default=None)

    def mark_stale(self, reason: str) -> None:
        if self.running:
            self._queued = True
        if self.running or self.result is not None:
            self.status.setText(f"{reason}. Run the investigation again to update these findings.")
            self._set_outputs(False)

    def run(self) -> None:
        simple = self.ctx.simple
        if self.running:
            # Never drop a request: the newest period runs as soon as the current one finishes.
            self._queued = True
            self.status.setText("Finishing the current one. The new period runs next." if simple
                                else "Finishing the current investigation. The new period runs next.")
            return
        start, end = self.start.moment(), self.end.moment(latest=True)
        if end <= start:
            self.status.setProperty("role", "error")
            self.status.setText("The end of the period must be after the start.")
            self.status.style().polish(self.status)
            return
        self.running = True
        self._period_revision += 1
        self._set_outputs(False)
        self.go.setEnabled(False)
        self.progress.setVisible(True)
        self.status.setProperty("role", "secondary")
        self.status.style().polish(self.status)
        self.status.setText("Checking for new activity…" if simple else "Collecting new records…")
        rules = self.ctx.prefs.rule_config()

        def work(repo, progress):
            progress("Reviewing activity for this period…" if simple else "Reading the selected period…")
            review = InvestigationService(repo, rules).investigate_period(start, end, CollectionService(repo))
            review.summary.append(replay_limits(review))
            return review, coverage_details(repo, review)

        def ready(payload):
            result, self._gaps = payload
            self._gap_chosen = 0
            self._done(result)

        run_task(self, self.ctx.db_path, work, ready, self._failed, self.status.setText)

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
            if self._away_pending:
                self.investigate_range(None, None)
            else:
                self.run()

    def _show_period(self, result: InvestigationResult) -> None:
        period = format_period(result.start, result.end)
        message = f"Showing {period}." if self.ctx.simple else f"Investigated {period}."
        if self._lock_period == (result.start, result.end):
            if any(iv.start == result.start and iv.end == result.end for iv in result.locked):
                message += " Latest saved lock and unlock for the same session."
            else:
                message += " The new check could not confirm the saved pair. Review the gaps."
        if self._wanted is not None and self._lead is None:
            message += " The finding you opened no longer appears in the saved activity. This is everything found instead."
        if any(box.happened_twice() for box in (self.start, self.end)):
            message += " The clock went back during this period, so one of these times happened twice. Both are included."
        self.status.setText(message)

    def _done(self, result: InvestigationResult) -> None:
        self.running = False
        self.go.setEnabled(True)
        self.progress.setVisible(False)
        if self._queued:
            self._run_queued()
            return
        self.result = result
        if not self.ctx.repo.get_setting("guided_review_opened"):
            self.ctx.repo.set_setting("guided_review_opened", True)
        self._lead = self._found_again(result)
        self._comparison = ""
        self.ctx.data_changed.emit()
        self._show_period(result)
        self.empty.setVisible(False)
        self.results.setVisible(True)
        self._set_outputs(True)
        self._render()
        self.report_scroll.verticalScrollBar().setValue(0)
        if self.pilot.isChecked():
            self._compare()
        if (self.start.moment(), self.end.moment(latest=True)) != (result.start, result.end):
            self.mark_stale("Period changed")
        self._run_queued()

    # --- rendering ------------------------------------------------------------------------------

    def _render(self) -> None:
        if self.result is None:
            return
        self._render_report()
        self._show_records(self._lead)

    def _render_report(self) -> None:
        r = self.result
        if r is None:
            return
        simple = self.ctx.simple
        clear_layout(self.report_lay)
        self.report_lay.addWidget(label("What happened" if simple else "Summary", "section"))
        if self._lead is not None:
            f = self._lead
            title, fact, gap = ((plain.finding_title(f), plain.finding_explanation(f), "What it can't prove: " + plain.finding_limits(f))
                                if simple else (f.title, f.explanation, "Limits: " + f.limitations))
            self.report_lay.addWidget(label(title, "subsection", wrap=True, selectable=True))
            cited = set(f.event_uids)
            selected = [e for e in r.events if e.event_uid in cited]
        else:
            fact, gap, selected = lead_observation(r)
        self.lead = label(fact, "body", wrap=True, selectable=True)
        self.limit = label(gap, "warning", wrap=True, selectable=True)
        self.report_lay.addWidget(self.lead)
        self.report_lay.addWidget(self.limit)
        if self._lead is not None:
            step = plain.finding_review(self._lead) if simple else self._lead.review
            if step:
                self.report_lay.addWidget(label(("What you can do: " if simple else "Review: ") + step, "secondary", wrap=True))
        actions = FlowLayout(h_spacing=6, v_spacing=4)
        self.review_btn = None
        if selected:
            self.review_btn = button(f"Review {len(selected):,} " + ("event" if len(selected) == 1 else "events"),
                                     compact=True)
            self.review_btn.clicked.connect(lambda: self._selected_records(selected, "Supporting events"))
            actions.addWidget(self.review_btn)
        self.replay_btn = button("Replay activity", compact=True)
        self.replay_btn.clicked.connect(self._replay)
        actions.addWidget(self.replay_btn)
        self.report_lay.addLayout(actions)
        if simple:
            if r.summary:
                narrative = QWidget()
                lines = QVBoxLayout(narrative)
                lines.setContentsMargins(0, 0, 0, 0)
                for line in r.summary:
                    lines.addWidget(label(plain.plain_text(line), "body", wrap=True, selectable=True))
                toggle = button("Activity summary", compact=True)
                toggle.setCheckable(True)
                toggle.setChecked(self._summary_expanded)
                toggle.toggled.connect(self._expand_summary)
                toggle.toggled.connect(narrative.setVisible)
                narrative.setVisible(self._summary_expanded)
                actions.addWidget(toggle)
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
        if self._gaps:
            bl.addWidget(label("Review a gap", "subsection"))
            self.gap_picker = ChoiceBox()
            self.gap_picker.setAccessibleName("Coverage gaps by activity and time")
            self.gap_picker.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
            self.gap_picker.addItems([g.title for g in self._gaps])
            chosen = self._gap_chosen if self._gap_chosen < len(self._gaps) else 0
            self.gap_picker.setCurrentIndex(chosen)
            self.gap_detail = label(self._gaps[chosen].detail, "secondary", wrap=True, selectable=True)
            self.gap_picker.currentIndexChanged.connect(self._gap_changed)
            bl.addWidget(self.gap_picker)
            bl.addWidget(self.gap_detail)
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
        for name, status in r.activity.items():
            dl.addWidget(label(f"{name} · {status}", "body", wrap=True))
        visits = f"{len(r.browser_visits):,} selected" if r.browser_visits else "No visits imported"
        dl.addWidget(label(f"Browser history · {visits}", "body", wrap=True))
        dl.addWidget(label("Counts describe saved events in this review. A missing entry cannot rule out activity.",
                           "secondary", wrap=True))
        dl.addWidget(divider())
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
        gaps = r.gaps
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
        self.report_lay.addWidget(label("More ways to check" if simple else "Further checks", "section"))
        self.pilot = QCheckBox("Compare with local history (pilot)")
        self.pilot.setChecked(self.ctx.repo.get_setting("history_pilot") is True)
        self.pilot.toggled.connect(self._pilot_changed)
        self.report_lay.addWidget(self.pilot)
        self.comparison = label(self._comparison, "secondary", wrap=True, selectable=True)
        self.comparison.setVisible(self.pilot.isChecked())
        self.report_lay.addWidget(self.comparison)
        browser = button("Preview browser history…", compact=True)
        browser.clicked.connect(lambda: preview_visits(self, r) if self.save_btn.isEnabled() else
                               self.ctx.status_message.emit("Review the period before previewing browser history."))
        self.report_lay.addWidget(browser)
        if r.browser_visits:
            self.report_lay.addWidget(label(f"Selected browser visits ({len(r.browser_visits)})", "subsection"))
            self.report_lay.addWidget(label("Open Replay activity to compare visits with saved events. "
                                            "Synced visits may come from another device.", "secondary", wrap=True))
        self.report_lay.addWidget(AppStarts(r, self._app_group))
        self.report_lay.addStretch(1)
        self._point_to_next_step()

    def _set_outputs(self, on: bool) -> None:
        """Copies, cases and reports are made from a finished review of the period on screen, never from an old one."""
        for b in self.outputs:
            b.setEnabled(on)
        self._point_to_next_step()

    def _point_to_next_step(self) -> None:
        """One filled button at a time: first the review, then the records behind its answer."""
        answered = self.review_btn is not None and self.report_btn.isEnabled()
        self.go.set_primary(not answered)
        if self.review_btn is not None:
            self.review_btn.set_primary(answered)

    def _gap_changed(self, index):
        if 0 <= index < len(self._gaps):
            self._gap_chosen = index
            self.gap_detail.setText(self._gaps[index].detail)

    def _replay(self):
        self.replay = ReplayDialog(self, self.result, self._gaps, self.inspector.current)
        self.replay.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.replay.open()

    def _pilot_changed(self, enabled):
        self.ctx.repo.set_setting("history_pilot", enabled)
        self.comparison.setVisible(enabled)
        if enabled:
            self._compare()
        else:
            self._pilot_revision += 1
            self._comparison = ""
            self.comparison.clear()

    def _compare(self):
        result = self.result
        self._pilot_revision += 1
        revision = self._pilot_revision

        def ready(text):
            if self.result is result and revision == self._pilot_revision:
                self._comparison = text
                self.comparison.setText(text)

        ready("Checking earlier local records…")
        run_task(self, self.ctx.db_path, lambda repo, _: compare_history(repo, result), ready,
                 lambda _: ready("Comparison skipped. Local history could not be checked."))

    def _preserve_period(self):
        preserve_copy(self, investigation=self.result)

    def _app_group(self, events):
        self._selected_records(events, "App start records")

    def _selected_records(self, events, title):
        self._focus = None
        self._subset = events, title
        self._shown = len(events)
        self._records_title()
        self.show_all.show()
        self._list(events)

    def _background_toggled(self) -> None:
        if self._subset is None:
            self._show_records(self._focus)

    def _list(self, events) -> None:
        """A different list keeps the record that was open, when it is still in it."""
        current = self.inspector.current.event_uid if self.inspector.current else None
        chosen = {e.event_uid for e in self.table.selected_events()}
        self.model.set_events(events)
        if not events:
            return
        choose_row(self.table, next((i for i, e in enumerate(events) if e.event_uid == current), 0))
        flags = QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows
        for i, event in enumerate(events):
            if len(chosen) > 1 and event.event_uid in chosen:
                self.table.selectionModel().select(self.model.index(i, 0), flags)

    def _expand_sources(self, expanded: bool) -> None:
        self._sources_expanded = expanded

    def _expand_summary(self, expanded: bool) -> None:
        self._summary_expanded = expanded

    def _show_records(self, finding: Finding | None) -> None:
        if self.result is None:
            return
        self._focus, self._subset = finding, None
        if finding is not None:
            uids = set(finding.event_uids)
            events = [e for e in self.result.events if e.event_uid in uids]
        else:
            events = self.result.events if self.include_bg.isChecked() else self.result.notable_events
        self._shown = len(events)
        self._records_title()
        self.show_all.setVisible(finding is not None)
        self._list(events)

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
