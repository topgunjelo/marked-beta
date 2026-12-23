"""Timeline: every stored record, filterable, with the evidence inspector beside it."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, replace
from datetime import timedelta

from PySide6.QtCore import QItemSelectionModel, QSignalBlocker, Qt, QTimer
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QInputDialog,
    QLineEdit,
    QMenu,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from app.core.timeutil import format_local, from_utc_iso, to_utc_iso, utc_now
from app.forensics import plain_language as plain
from app.forensics.sources import EVIDENCE_SOURCES, SECURITY
from app.models.event import Category, Severity
from app.storage.repository import EventFilter
from app.ui.components.event_table import PAGE, EventTable, PagedEventModel
from app.ui.components.inspector import Inspector, add_events_to_case
from app.ui.components.widgets import EmptyState, FilterCombo, FlowLayout, PageHeader, button, label
from app.ui.context import AppContext
from app.ui.dialogs.compare_records import CompareRecordsDialog, record_identity
from app.ui.tasks import run_task

PERIODS = [("All time", None), ("Last hour", timedelta(hours=1)), ("Last 24 hours", timedelta(days=1)),
           ("Last 7 days", timedelta(days=7)), ("Last 30 days", timedelta(days=30))]


@dataclass
class TablePosition:
    selected: set[str]
    current: str | None
    loaded: int = 0
    scroll: int = 0


@dataclass
class ResultsView:
    scope: EventFilter
    caption: str
    position: TablePosition
    search: str
    combos: tuple[int, ...]
    background: bool
    bookmarked: bool
    newest_first: bool


class TimelineScreen(QWidget):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self._scope = EventFilter()
        self._period_as_of = utc_now()
        self._scope_caption = ""
        self._history: list[ResultsView] = []
        self._restore_on_reset: TablePosition | None = None
        self._pinned_uid: str | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 24, 28, 20)
        lay.setSpacing(14)

        self.header = PageHeader("Timeline", "")
        self.new_btn = button("")
        self.new_btn.setVisible(False)
        self.new_btn.clicked.connect(self._show_new)
        self.header.add_action(self.new_btn)
        lay.addWidget(self.header)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.search = QLineEdit()
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(120)
        self.period = FilterCombo()
        for text, delta in PERIODS:
            self.period.addItem(text, delta)
        self.period.setCurrentIndex(3)
        self.category = FilterCombo()
        self.category.addItem("", None)
        for c in Category:
            self.category.addItem("", c.value)
        self.severity = FilterCombo()
        for value in (None, "low", "medium", "high"):
            self.severity.addItem("", value)
        self.source = FilterCombo()
        self.source.addItem("", None)
        for src in EVIDENCE_SOURCES:
            self.source.addItem("", src.channel)
        self.background = QCheckBox()
        self.background.setChecked(not ctx.prefs.get("hide_background"))
        self.bookmarked = QCheckBox("Bookmarked")
        bar.addWidget(self.search, 1)
        self.filters = QWidget()
        fl = FlowLayout(self.filters, h_spacing=8, v_spacing=8)  # wraps when even its own line is too narrow
        for w, name in ((self.period, "Period"), (self.category, "Type"), (self.severity, "Importance"),
                        (self.source, "Source")):
            w.setAccessibleName(name)
            fl.addWidget(w)
        bar.addWidget(self.filters)
        lay.addLayout(bar)
        # in narrow windows the filters move to their own line so every option stays readable
        self.bar, self.filters_below = bar, QHBoxLayout()
        self.filters_below.setContentsMargins(0, 0, 0, 0)
        lay.addLayout(self.filters_below)
        self.scope_row = QWidget()
        scope_layout = QHBoxLayout(self.scope_row)
        scope_layout.setContentsMargins(0, 0, 0, 0)
        self.breadcrumb = label("", "secondary", wrap=True)
        self.breadcrumb.setTextFormat(Qt.TextFormat.PlainText)
        scope_layout.addWidget(self.breadcrumb, 1)
        self.back_btn = button("Back to results", compact=True)
        self.back_btn.clicked.connect(self._leave_scope)
        scope_layout.addWidget(self.back_btn)
        self.scope_row.hide()
        lay.addWidget(self.scope_row)
        toggles = FlowLayout(h_spacing=10)
        toggles.addWidget(self.background)
        toggles.addWidget(self.bookmarked)
        self.add_case_btn = button("Add selection to case…")
        self.add_case_btn.clicked.connect(self._add_selection_to_case)
        self.compare_btn = button("Compare records…")
        self.compare_btn.setToolTip("Select two rows, or pin record A in the inspector and select a different record.")
        self.compare_btn.clicked.connect(self._compare)
        toggles.addWidget(self.compare_btn)
        toggles.addWidget(self.add_case_btn)
        self.save_view_btn = button("Bookmark view for case…")
        self.save_view_btn.clicked.connect(self._choose_bookmark_case)
        toggles.addWidget(self.save_view_btn)
        self.tools = button("Tools")
        self.tools.setAccessibleName("Investigator tools")
        tools_menu = QMenu(self.tools)
        tools_menu.aboutToShow.connect(self._build_tools)
        self.tools.setMenu(tools_menu)
        toggles.addWidget(self.tools)
        lay.addLayout(toggles)
        self.pin_row = QWidget()
        pin_layout = QHBoxLayout(self.pin_row)
        pin_layout.setContentsMargins(0, 0, 0, 0)
        self.pin_label = label("", "secondary", wrap=True)
        self.pin_label.setTextFormat(Qt.TextFormat.PlainText)
        pin_layout.addWidget(self.pin_label, 1)
        self.unpin_btn = button("Unpin A", compact=True)
        self.unpin_btn.clicked.connect(self._unpin)
        pin_layout.addWidget(self.unpin_btn)
        self.pin_row.hide()
        lay.addWidget(self.pin_row)

        self.model = PagedEventModel(ctx.repo, self)
        self.table = EventTable(self.model, sortable=True)
        self.table.selectionModel().selectionChanged.connect(self._compare_state)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        self.inspector = Inspector(ctx, timeline=True)
        self.table.event_selected.connect(self.inspector.show_event)
        self.inspector.related_requested.connect(self._find_related)
        self.inspector.pin_requested.connect(self._pin_current)
        self.model.modelAboutToBeReset.connect(self._remember_selection)
        self.model.modelReset.connect(self._restore_selection)

        self.reveal_btn = button("")
        self.reveal_btn.clicked.connect(self._reveal)
        self.empty = EmptyState("", "", [self.reveal_btn])
        self.empty.setVisible(False)
        split = QSplitter(Qt.Orientation.Horizontal)
        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.addWidget(self.table)
        ll.addWidget(self.empty)
        split.addWidget(left)
        split.addWidget(self.inspector)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        split.setSizes([760, 380])
        split.setChildrenCollapsible(False)
        lay.addWidget(split, 1)

        self._debounce = QTimer(self, singleShot=True, interval=220)
        self._debounce.timeout.connect(self.refresh)
        self.search.textChanged.connect(lambda _: self._debounce.start())
        for combo in (self.period, self.category, self.severity, self.source):
            combo.currentIndexChanged.connect(lambda _: self.refresh())
        self.background.toggled.connect(self._background_toggled)
        self.bookmarked.toggled.connect(lambda _: self.refresh())
        self.model.total_changed.connect(self._total_changed)
        ctx.data_changed.connect(self._on_new_data)
        ctx.bookmarks_changed.connect(self._refresh_if_bookmark_filter)
        ctx.restore_case_view.connect(self._restore_case_view)
        ctx.theme.changed.connect(self.model.set_tokens)
        self.model.set_tokens(ctx.theme.tokens)
        self._new_count = 0
        self._apply_wording(ctx.simple)
        self.table.set_simple(ctx.simple)
        ctx.detail_changed.connect(self._detail_changed)

        QShortcut(QKeySequence("Ctrl+F"), self, activated=lambda: (self.search.setFocus(), self.search.selectAll()))
        QShortcut(QKeySequence("Ctrl+B"), self, activated=self.inspector.toggle_bookmark)
        self._stale = True

    # --- Simple / Advanced ----------------------------------------------------------------------

    def _apply_wording(self, simple: bool) -> None:
        self.tools.setVisible(not simple)
        self.save_view_btn.setVisible(simple)  # in Advanced it is the first of the tools, so one line holds everything
        self.compare_btn.setVisible(not simple)
        self.pin_row.setVisible(not simple and self._pinned_uid is not None)
        self._compare_state()
        self.search.setPlaceholderText("Search names, words or IDs")
        self.search.setAccessibleName("Search activity" if simple else "Search records")
        self.category.setItemText(0, "All types" if simple else "All categories")
        for i, c in enumerate(Category, start=1):
            self.category.setItemText(i, plain.category_label(c, simple))
        texts = (("Any importance", "Worth a look or higher", "Check this or higher", "Important only") if simple
                 else ("Any severity", "Low and above", "Review and above", "Important only"))
        for i, text in enumerate(texts):
            self.severity.setItemText(i, text)
        self.source.setItemText(0, "All sources")
        for i, src in enumerate(EVIDENCE_SOURCES, start=1):
            self.source.setItemText(i, plain.source_name(src.key, src.name, simple))
        for combo in (self.period, self.category, self.severity, self.source):
            for i in range(combo.count()):
                combo.setItemData(i, combo.itemText(i), Qt.ItemDataRole.ToolTipRole)
        self._fit_filters()
        self.background.setText("Show routine Windows activity" if simple else "Show background activity")
        self.background.setToolTip(
            "Things Windows does by itself, like its own services signing in and startup markers" if simple
            else "Service sign-ins, boot markers and other routine operating-system records")
        self.empty.title.setText("Nothing matches" if simple else "No matching records")
        tip = ("Finds words in descriptions, accounts, programs, folders, devices and every other recorded detail. "
               "A number finds an event ID, record number or process ID. Fingerprints work from their first 8 characters.")
        self.search.setToolTip(tip)
        self._set_new_text()
        if not self.header.subtitle.isHidden():
            self._total_changed(self.model.total)

    def _detail_changed(self, simple: bool) -> None:
        """Wording and columns change in place: the list, its scroll position and the selection stay."""
        self._apply_wording(simple)
        self.table.set_simple(simple)

    def _set_new_text(self) -> None:
        n = self._new_count
        word = ("event" if n == 1 else "events") if self.ctx.simple else ("record" if n == 1 else "records")
        self.new_btn.setText(f"Show {n:,} new {word}")

    SEARCH_MIN = 210  # the search field never gets narrower than this beside the filters

    def resizeEvent(self, e) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(e)
        self._place_filters()

    def _fit_filters(self) -> None:
        for combo in (self.period, self.category, self.severity, self.source):
            combo.setToolTip(combo.currentText())
            combo.updateGeometry()
        self.filters.layout().invalidate()
        self.filters.updateGeometry()
        self._place_filters()

    def _place_filters(self) -> None:
        m = self.layout().contentsMargins()
        room = self.width() - m.left() - m.right()
        below = room < self.SEARCH_MIN + self.bar.spacing() + self.filters.sizeHint().width()
        if below and self.bar.indexOf(self.filters) >= 0:
            self.bar.removeWidget(self.filters)
            self.filters_below.addWidget(self.filters)
            self.filters_below.addStretch(1)
        elif not below and self.filters_below.indexOf(self.filters) >= 0:
            while self.filters_below.count():
                self.filters_below.takeAt(0)
            self.bar.addWidget(self.filters)

    def showEvent(self, e) -> None:
        super().showEvent(e)
        if self._stale:
            self.refresh()

    def _refresh_if_visible(self) -> None:
        if self.isVisible():
            self.refresh()
        else:
            self._stale = True

    def _on_new_data(self) -> None:
        """New records arrived. Never yank the list away from someone reading it."""
        if not self.isVisible():
            self._stale = True
            return
        new, removed = self.model.changes()
        if removed:
            # records the list shows were deleted (retention, delete history): reload, keeping place and selection
            self.refresh(keep_position=True)
            return
        at_top = self.table.verticalScrollBar().value() == 0 and len(self.model.events) <= PAGE
        if new and at_top and self.model.newest_first:
            self.refresh()  # keeps the selected records selected
            return
        self._new_count = new
        self._set_new_text()
        self.new_btn.setVisible(new > 0)

    def _show_new(self) -> None:
        self.refresh()
        self.table.scrollToTop()

    def _refresh_if_bookmark_filter(self) -> None:
        if self.bookmarked.isChecked():
            self._refresh_if_visible()

    def _background_toggled(self, on: bool) -> None:
        self.ctx.prefs.set("hide_background", not on)
        self.refresh()

    def _set_controls(self, search="", combos=(0, 0, 0, 0), background=True, bookmarked=False) -> None:
        """Change the displayed filters together, without changing the user's background preference."""
        self._debounce.stop()
        filters = (self.period, self.category, self.severity, self.source)
        with ExitStack() as stack:
            for control in (*filters, self.search, self.background, self.bookmarked):
                stack.enter_context(QSignalBlocker(control))
            self.search.setText(search)
            for combo, index in zip(filters, combos, strict=True):
                combo.setCurrentIndex(index)
            self.background.setChecked(background)
            self.bookmarked.setChecked(bookmarked)

    def _show_scope(self, scope: EventFilter, caption: str) -> None:
        if self._scope.case_id != scope.case_id:
            self._unpin()
        self.inspector.case_id = scope.case_id
        self._scope, self._scope_caption = scope, caption
        trail = ["Timeline", *(v.caption for v in self._history if v.caption), caption]
        self.breadcrumb.setText("  ›  ".join(trail))
        self.back_btn.setText("Back to results" if self._history else
                              "Clear sign-in filter" if scope.event_ids else "Clear related filter")
        self.scope_row.setVisible(bool(caption))

    def show_security_events(self) -> None:
        """Open all saved Security sign-in attempts, including service and failed sign-ins."""
        self._history.clear()
        self._set_controls(combos=(0, 0, 0, self.source.findData(SECURITY)))
        self._show_scope(EventFilter(event_ids=(4624, 4625)), "Saved sign-ins")
        self.refresh()

    def _build_tools(self):
        menu = self.tools.menu()
        menu.clear()
        menu.addAction("Bookmark view for case…", self._choose_bookmark_case)
        menu.addAction("Save current search…", self._save_query)
        queries = self.ctx.repo.get_setting("timeline_queries", {})
        saved = menu.addMenu("Saved searches")
        saved.setEnabled(bool(queries))
        for name in queries:
            entry = saved.addMenu(name.replace("&", "&&"))
            entry.addAction("Run search", lambda _checked=False, name=name: self._run_query(name))
            entry.addAction("Forget search", lambda _checked=False, name=name: self._forget_query(name))
        menu.addAction("Browse a case…", self._browse_case)
        menu.addAction("Compare two periods…", self._compare_periods)
        menu.addSeparator()
        current = self.inspector.current
        for text, kind, enabled in (
            ("Account history", "account", current and current.account),
            ("Device history", "device", current and current.fields.get("DeviceInstanceId")),
            ("Parent and child starts", "family", current and current.process_id),
            ("Collection history", "origin", current),
        ):
            action = menu.addAction(text, lambda _checked=False, kind=kind: self._find_related(kind))
            action.setEnabled(bool(enabled))

    def _save_query(self):
        name, ok = QInputDialog.getText(self, "Save search", "Name for these filters on this PC")
        name = name.strip()
        if not ok or not name:
            return
        queries = self.ctx.repo.get_setting("timeline_queries", {})
        if name in queries or len(name) > 64 or len(queries) >= 30 or self._scope.uids is not None:
            self.ctx.status_message.emit("Use a unique name of up to 64 characters. Save up to 30 searches outside process links.")
            return
        view = self._bookmark_view()
        view.update(selected=[], current=None, pinned=None)
        view["relative"] = self.period.currentIndex() if isinstance(self.period.currentData(), timedelta) else None
        queries[name] = view
        self.ctx.repo.set_setting("timeline_queries", queries)
        self.ctx.status_message.emit("Saved in Tools → Saved searches.")

    def _run_query(self, name):
        view = self.ctx.repo.get_setting("timeline_queries", {}).get(name)
        if view:
            self._apply_view(view)

    def _forget_query(self, name):
        repo = self.ctx.repo
        queries = repo.get_setting("timeline_queries", {})
        queries.pop(name, None)
        repo.set_setting("timeline_queries", queries)
        repo.mark_scrub_pending()

    def _browse_case(self):
        cases = {f"{c.case_id} · {c.title[:60]}": c.case_id for c in self.ctx.repo.list_cases()}
        if not cases:
            self.ctx.status_message.emit("Save a case first to browse its evidence.")
            return
        name, ok = QInputDialog.getItem(self, "Browse case evidence", "Limit results to this case", list(cases), 0, False)
        if ok:
            self._open_scope(EventFilter(case_id=cases[name]), f"Case {cases[name]}")

    def _compare_periods(self):
        from app.ui.dialogs.period_comparison import PeriodComparison
        PeriodComparison(self, self.current_filter()).exec()

    def _family(self, event):
        from app.services.research import lineage
        cid = self._scope.case_id
        def done(links):
            if self._scope.case_id != cid or self.inspector.current is not event:
                return
            if not links.uids:
                self.ctx.status_message.emit(links.note)
                return
            self._open_scope(EventFilter(case_id=cid, uids=links.uids), links.note)
        run_task(self, self.ctx.db_path, lambda repo, _: lineage(repo, event, cid), done, self.ctx.status_message.emit)

    def _find_related(self, kind: str) -> None:
        event = self.inspector.current
        if event is None:
            return
        if kind == "origin":
            from app.ui.dialogs.period_comparison import show_origins
            show_origins(self, event)
            return
        if kind == "family":
            self._family(event)
            return
        if kind == "device" and (device := event.fields.get("DeviceInstanceId")):
            scope, caption = EventFilter(device_id=device), f"Device · {device}"
        elif kind == "account" and event.account:
            scope, caption = EventFilter(account=event.account), f"Account · {event.account}"
        elif kind == "process" and event.process_name:
            scope, caption = EventFilter(process_name=event.process_name), f"Process · {event.process_name}"
        elif kind == "time":
            delta = timedelta(minutes=30)
            scope = EventFilter(start=event.timestamp - delta, end=event.timestamp + delta)
            caption = f"Within 30 minutes of {format_local(event.timestamp)}"
        else:
            return
        scope.computer = event.computer
        scope.case_id = self._scope.case_id
        prefix = f"Case {scope.case_id}" if scope.case_id else "Local"
        self._open_scope(scope, f"{prefix} · {event.computer} · {caption}")

    def _open_scope(self, scope, caption):
        self._history.append(ResultsView(
            self._scope, self._scope_caption, self._position(keep_position=True), self.search.text(),
            tuple(c.currentIndex() for c in (self.period, self.category, self.severity, self.source)),
            self.background.isChecked(), self.bookmarked.isChecked(), self.model.newest_first,
        ))
        self._set_controls()
        self._show_scope(scope, caption)
        self.refresh()

    def _leave_scope(self) -> None:
        if self._history:
            view = self._history.pop()
            self._set_controls(view.search, view.combos, view.background, view.bookmarked)
            self._show_scope(view.scope, view.caption)
            self._restore_on_reset = view.position
            self.model.newest_first = view.newest_first
            self.table.horizontalHeader().setSortIndicator(
                0, Qt.SortOrder.DescendingOrder if view.newest_first else Qt.SortOrder.AscendingOrder)
        else:
            if self._scope.event_ids:
                with QSignalBlocker(self.source):
                    self.source.setCurrentIndex(0)
            self._show_scope(EventFilter(), "")
        self.refresh()

    def current_filter(self) -> EventFilter:
        period = self.period.currentData()
        sev = self.severity.currentData()
        sevs = {s.value for s in Severity if sev and s.rank >= Severity(sev).rank} if sev else set()
        end = self._scope.end
        if isinstance(period, list):  # absolute bounds from a case bookmark
            start, period_end = map(from_utc_iso, period)
            end = min(end, period_end) if end else period_end
        else:
            start = self._period_as_of - period if period else None
        if self._scope.start is not None:
            start = max(start, self._scope.start) if start else self._scope.start
        return replace(
            self._scope, start=start, end=end, local_only=self._scope.case_id is None,
            categories={self.category.currentData()} if self.category.currentData() else set(),
            severities=sevs,
            channels={self.source.currentData()} if self.source.currentData() else set(),
            text=self.search.text(),
            text_alternatives=tuple(plain.search_terms(self.search.text())),
            include_background=self.background.isChecked(),
            bookmarked_only=self.bookmarked.isChecked(),
        )

    def refresh(self, keep_position: bool = False) -> None:
        self._debounce.stop()
        self._fit_filters()
        self._stale = False
        self.new_btn.setVisible(False)
        if keep_position:
            self._restore_on_reset = self._position(keep_position=True)
        self._period_as_of = utc_now()
        self.model.refresh(self.current_filter())

    def _position(self, keep_position=False) -> TablePosition:
        return TablePosition(
            {e.event_uid for e in self.table.selected_events()},
            self.inspector.current.event_uid if self.inspector.current else None,
            len(self.model.events) if keep_position else 0,
            self.table.verticalScrollBar().value() if keep_position else 0,
        )

    def _remember_selection(self) -> None:
        if self._restore_on_reset is None:
            self._restore_on_reset = self._position()

    def _restore_selection(self) -> None:
        """Restore by identity even when a surviving row has moved past the first page."""
        position = self._restore_on_reset
        self._restore_on_reset = None
        wanted = position.selected.copy()
        if position.current:
            wanted.add(position.current)
        outstanding = wanted.difference(e.event_uid for e in self.model.events)
        remaining = 0
        if outstanding and self.model.canFetchMore():
            ids = list(outstanding)
            for start in range(0, len(ids), 500):
                remaining += self.ctx.repo.count_events(replace(self.model.filter, uids=ids[start:start + 500]))
        while self.model.canFetchMore() and (remaining > 0 or len(self.model.events) < position.loaded):
            offset = len(self.model.events)
            self.model.fetchMore()
            remaining -= sum(e.event_uid in outstanding for e in self.model.events[offset:])
        sm = self.table.selectionModel()
        flags = QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows
        self.inspector.show_event(None)
        for row, e in enumerate(self.model.events):
            if e.event_uid in position.selected:
                sm.select(self.model.index(row, 0), flags)
            if e.event_uid == position.current:
                sm.setCurrentIndex(self.model.index(row, 0), QItemSelectionModel.SelectionFlag.NoUpdate)
        if position.loaded:
            self.table.verticalScrollBar().setValue(position.scroll)
        self._compare_state()

    def _choose_bookmark_case(self) -> None:
        cases = {f"{c.title}   {c.case_id}": c.case_id for c in self.ctx.repo.list_cases()}
        if not cases:
            self.ctx.status_message.emit("Create a case in Cases to bookmark this Timeline view.")
            return
        if self._debounce.isActive():
            self.refresh()
        view = self._bookmark_view()
        choice, accepted = QInputDialog.getItem(
            self, "Bookmark Timeline view", "Choose a case. Saving replaces its previous Timeline bookmark.",
            list(cases), 0, False)
        if not accepted:
            return
        case_id = cases[choice]
        if self.ctx.repo.save_case_view(case_id, view):
            self.ctx.cases_changed.emit()
            self.ctx.status_message.emit(f"Timeline view bookmarked for {case_id}.")
        else:
            self.ctx.status_message.emit("The chosen case is no longer available.")

    def _bookmark_view(self) -> dict:
        period = self.period.currentData()
        if isinstance(period, timedelta):
            period = [to_utc_iso(self._period_as_of - period), to_utc_iso(self._period_as_of)]
        scope = self._scope
        return {
            "version": 1, "period": period, "search": self.search.text(),
            "category": self.category.currentData(), "severity": self.severity.currentData(),
            "source": self.source.currentData(), "background": self.background.isChecked(),
            "bookmarked": self.bookmarked.isChecked(), "newest_first": self.model.newest_first,
            "scope": {"start": to_utc_iso(scope.start) if scope.start else None,
                      "end": to_utc_iso(scope.end) if scope.end else None, "account": scope.account,
                      "process_name": scope.process_name, "event_ids": scope.event_ids,
                      "case_id": scope.case_id, "computer": scope.computer, "device_id": scope.device_id,
                      "uids": scope.uids},
            "caption": self._scope_caption, "selected": [e.event_uid for e in self.table.selected_events()],
            "current": self.inspector.current.event_uid if self.inspector.current else None,
            "pinned": self._pinned_uid,
        }

    def _restore_case_view(self, case_id: str) -> None:
        view = self.ctx.repo.case_view(case_id)
        if not isinstance(view, dict) or view.get("version") != 1:
            self.ctx.status_message.emit("This case’s Timeline bookmark is unavailable.")
            return
        self._apply_view(view)

    def _apply_view(self, view):
        saved = view["scope"]
        if saved.get("case_id") and not self.ctx.repo.get_case(saved["case_id"]):
            self.ctx.status_message.emit("The case for this search is unavailable.")
            return
        scope = EventFilter(account=saved["account"], process_name=saved["process_name"],
                            case_id=saved.get("case_id"), computer=saved.get("computer"), device_id=saved.get("device_id"),
                            uids=saved.get("uids"),
                            event_ids=tuple(saved["event_ids"]),
                            start=from_utc_iso(saved["start"]) if saved["start"] else None,
                            end=from_utc_iso(saved["end"]) if saved["end"] else None)
        self._history.clear()
        with QSignalBlocker(self.period):
            if self.period.count() > len(PERIODS):
                self.period.removeItem(len(PERIODS))
            bounds = None if view.get("relative") else view["period"]
            if bounds:
                self.period.addItem("Bookmarked period", bounds)
                self.period.setItemData(len(PERIODS), " to ".join(format_local(from_utc_iso(t)) for t in bounds),
                                        Qt.ItemDataRole.ToolTipRole)
        combos = (len(PERIODS) if bounds else view.get("relative") or 0, self.category.findData(view["category"]),
                  self.severity.findData(view["severity"]), self.source.findData(view["source"]))
        self._set_controls(view["search"], combos, view["background"], view["bookmarked"])
        self._show_scope(scope, view["caption"])
        self._unpin()
        pinned = self.ctx.repo.get_event(view["pinned"], case_id=scope.case_id) if view["pinned"] else None
        if pinned:
            self._set_pin(pinned)
        selected = view["selected"]
        if pinned and selected and not self.ctx.repo.count_events(replace(self.current_filter(), uids=selected)):
            self._restore_on_reset = TablePosition({pinned.event_uid}, pinned.event_uid)
        else:
            self._restore_on_reset = TablePosition(set(selected), view["current"])
        self.model.newest_first = view["newest_first"]
        self.table.horizontalHeader().setSortIndicator(
            0, Qt.SortOrder.DescendingOrder if self.model.newest_first else Qt.SortOrder.AscendingOrder)
        self.refresh()
        self.ctx.navigate.emit("timeline")
        surviving = self.table.selected_events()
        if not self.inspector.current and surviving:
            self.table.selectionModel().setCurrentIndex(self.table.selectionModel().selectedRows()[0],
                                                       QItemSelectionModel.SelectionFlag.NoUpdate)
        self.table.scrollTo(self.table.currentIndex())
        self._report_bookmark_gaps(view, pinned, surviving)

    def _report_bookmark_gaps(self, view, pinned, surviving) -> None:
        selected = view["selected"]
        messages = []
        if view["pinned"] and not pinned:
            messages.append("Pinned record A is no longer available.")
        missing = set(selected).difference(e.event_uid for e in surviving)
        if missing:
            if len(selected) == 1 and view["pinned"] and selected[0] != view["pinned"]:
                who = "Comparison record B"
            elif len(selected) == 2 and not view["pinned"]:
                who = "Comparison pair (A and B)" if len(missing) == 2 else (
                    "Comparison record A" if selected[0] in missing else "Comparison record B")
            else:
                who = f"Saved selection ({len(missing)} records)" if len(missing) > 1 else "Selected record"
            count = self.ctx.repo.count_events(EventFilter(uids=list(missing)))
            if not count:
                messages.append(f"{who} is no longer in local history.")
            elif count == len(missing):
                messages.append(f"{who} is outside these filters.")
            else:
                messages.append(f"{who} includes records outside these filters and records missing from history.")
            if pinned and not self.inspector.current:
                # A may belong to a different search. Keep the saved filters and show its evidence.
                self.inspector.show_event(pinned)
                messages.append("Showing pinned record A.")
        if messages:
            self.ctx.status_message.emit(" ".join(messages))

    def _total_changed(self, total: int) -> None:
        self.header.subtitle.setVisible(True)
        simple = self.ctx.simple
        hidden = ", routine Windows activity hidden" if simple else ", background activity hidden"
        bg = "" if self.background.isChecked() else hidden
        noun = ("event" if total == 1 else "events") if simple else ("record" if total == 1 else "records")
        self.header.subtitle.setText(f"{total:,} {noun} match{'es' if total == 1 else ''}{bg}")
        self.table.setVisible(total > 0)
        self.empty.setVisible(total == 0)
        if total == 0:
            self._explain_empty()

    def _explain_empty(self) -> None:
        """Say what was looked at, and whether a filter is what hides the answer."""
        flt = self.model.filter
        simple = self.ctx.simple
        repo = self.ctx.repo
        where = " in this case" if flt.case_id else ""
        typed = self.search.text().strip()
        self._hidden_by = ""

        def many(n: int) -> str:
            noun = "event" if simple else "record"
            return f"{n:,} matching {noun}{'' if n == 1 else 's'}{where} {'is' if n == 1 else 'are'}"

        if not flt.include_background and (n := repo.count_events(replace(flt, include_background=True))):
            self._hidden_by = "routine"
            text = f"{many(n)} hidden because Windows records {'it' if n == 1 else 'them'} as a matter of routine."
        elif n := repo.count_events(replace(self._scope, text=flt.text, text_alternatives=flt.text_alternatives,
                                            local_only=flt.local_only)):
            self._hidden_by = "filters"
            text = f"{many(n)} outside the filters you chose."
        elif typed:
            text = (f"Nothing saved{where} contains “{typed}”. Marked looked in descriptions, accounts, programs, computer names, "
                    "every recorded detail, IDs and fingerprints. This does not prove that it never happened.")
        else:
            text = f"Nothing is saved{where} yet." if where else (
                "Nothing is saved yet. Check for new activity on Overview." if simple else
                "Nothing is saved yet. Collect records on Overview.")
        self.empty.body.setText(text)
        self.reveal_btn.setText({"routine": "Show routine activity", "filters": "Clear the filters"}.get(self._hidden_by, ""))
        self.reveal_btn.setVisible(bool(self._hidden_by))

    def _reveal(self) -> None:
        if self._hidden_by == "routine":
            self.background.setChecked(True)
        elif self._hidden_by == "filters":
            self._set_controls(search=self.search.text())
            self.refresh()

    def _compare_state(self, *_args) -> None:
        selected = self.table.selectionModel().selectedRows()
        if self._pinned_uid:
            ready = len(selected) == 1 and self.model.event_at(selected[0].row()).event_uid != self._pinned_uid
        else:
            ready = len(selected) == 2
        self.compare_btn.setEnabled(not self.ctx.simple and ready)

    def _pin_current(self) -> None:
        event = self.inspector.current
        if self.ctx.simple or event is None:
            return
        self._set_pin(event)

    def _set_pin(self, event) -> None:
        self._pinned_uid = event.event_uid
        self.pin_label.setText(f"Pinned A · {record_identity(event)}")
        self.pin_row.setVisible(not self.ctx.simple)
        self._compare_state()

    def _unpin(self) -> None:
        self._pinned_uid = None
        self.pin_label.clear()
        self.pin_row.hide()
        self._compare_state()

    def _compare(self) -> None:
        if self.ctx.simple:
            return
        uids = [event.event_uid for event in self.table.selected_events()]
        if self._pinned_uid:
            uids.insert(0, self._pinned_uid)
        if len(uids) != 2 or uids[0] == uids[1]:
            return
        a, b = (self.ctx.repo.get_event(uid, case_id=self._scope.case_id) for uid in uids)
        if a is None or b is None:
            if a is None and self._pinned_uid:
                self._unpin()
            self.ctx.status_message.emit("A selected record is no longer available.")
            self.refresh(keep_position=True)
            return
        CompareRecordsDialog(a, b, self).exec()

    def _add_selection_to_case(self) -> None:
        events = self.table.selected_events()
        if not events:
            self.ctx.status_message.emit("Select one or more events first" if self.ctx.simple else "Select one or more records first")
            return
        add_events_to_case(self.ctx, events, self)

    def _context_menu(self, pos) -> None:
        events = self.table.selected_events()
        if not events:
            return
        menu = QMenu(self)
        menu.addAction(f"Add {len(events)} to case…", self._add_selection_to_case)
        menu.addAction("Bookmark", lambda: self._bookmark(events, True))
        menu.addAction("Remove bookmark", lambda: self._bookmark(events, False))
        first = events[0]
        menu.addSeparator()
        menu.addAction("See what happened in the hour around this" if self.ctx.simple else "Investigate the hour around this record",
                       lambda: self.ctx.investigate_range.emit(first.timestamp - timedelta(minutes=30),
                                                               first.timestamp + timedelta(minutes=30)))
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _bookmark(self, events, on: bool) -> None:
        for e in events:
            self.ctx.repo.set_bookmark(e.event_uid, on)
        self.inspector.show_event(self.inspector.current)
        self.ctx.bookmarks_changed.emit()
