"""Evidence inspector: everything Marked knows about one record, original data included.

Simple mode leads with a plain summary and keeps the technical evidence one click away behind
"Show technical details". Advanced mode shows the technical inspector directly. The record itself is
the same in both modes.
"""

from __future__ import annotations

import json
import xml.dom.minidom

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QMenu, QPlainTextEdit, QVBoxLayout, QWidget

from app.core.timeutil import format_local
from app.forensics import plain_language as plain
from app.forensics.explanations import explain
from app.models.event import Event, sha256_text
from app.ui.components.widgets import EmptyState, FlowLayout, button, divider, label, scroll_page
from app.ui.context import AppContext
from app.ui.dialogs.add_to_case import AddToCaseDialog
from app.ui.theme import repolish

LONG_VALUE = 1500


def _shortened(value: str) -> str:
    """A script can fill hundreds of lines. The original data below keeps all of it."""
    if len(value) <= LONG_VALUE:
        return value
    return f"{value[:LONG_VALUE]}\n… {len(value) - LONG_VALUE:,} more characters. The full text is under Original event data."


def compare_source_fields(event: Event) -> tuple[bool, str]:
    """Check fields copied directly from XML. Resolved account names can change over time."""
    from app.forensics.parsers.event_xml import EventParseError, parse_event_xml

    if not event.raw_event.lstrip().startswith("<"):
        return True, "This record has no Windows XML for a field comparison."
    try:
        original = parse_event_xml(event.raw_event)
    except EventParseError:
        return False, "The original Windows record could not be read for comparison."
    fields = {"computer": original.computer, "channel": original.channel, "provider": original.provider,
              "event_id": original.event_id, "record_id": original.record_id,
              "timestamp": original.time_created, "fields": original.data}
    changed = [name for name, value in fields.items() if getattr(event, name) != value]
    if changed:
        return False, "Saved fields differ from the Windows XML: " + ", ".join(changed) + "."
    return True, "The saved identifiers, time and parsed fields match the Windows XML."


def pretty_raw(raw: str) -> str:
    if not raw:
        return "Original data is not available for this record."
    text = raw.strip()
    try:
        if text.startswith("{"):
            return json.dumps(json.loads(text), indent=2)
        return xml.dom.minidom.parseString(text).toprettyxml(indent="  ").split("\n", 1)[1].strip()
    except Exception:  # noqa: BLE001 - show the original text if it cannot be pretty-printed
        return text


def plain_when(e: Event) -> str:
    return e.timestamp.astimezone().strftime("%A %d %B %Y, %H:%M:%S")


class Inspector(QWidget):
    bookmark_toggled = Signal(str, bool)
    related_requested = Signal(str)
    pin_requested = Signal()

    def __init__(self, ctx: AppContext, parent=None, *, timeline: bool = False):
        super().__init__(parent)
        self.ctx = ctx
        self.current: Event | None = None
        self.case_id: str | None = None
        self.simple = ctx.simple
        self.timeline = timeline
        self._rows: list[tuple[str, str]] = []
        self.setMinimumWidth(320)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        self.empty = EmptyState("Nothing selected", "")
        outer.addWidget(self.empty)

        body = QWidget()
        lay = QVBoxLayout(body)
        lay.setContentsMargins(4, 2, 8, 16)
        lay.setSpacing(10)
        self.title = label("", "section", wrap=True, selectable=True)
        self.when = label("", "monomuted", wrap=True, selectable=True)
        lay.addWidget(self.title)
        lay.addWidget(self.when)

        actions = FlowLayout()
        self.bookmark_btn = button("Bookmark", compact=True, shortcut_hint="Ctrl+B")
        self.bookmark_btn.setCheckable(True)
        self.bookmark_btn.clicked.connect(self._toggle_bookmark)
        self.case_btn = button("Add to case…", compact=True)
        self.case_btn.clicked.connect(self._add_to_case)
        self.copy_btn = button("Copy details", compact=True, shortcut_hint="Copies the details below as text")
        self.copy_btn.clicked.connect(self._copy)
        actions.addWidget(self.bookmark_btn)
        actions.addWidget(self.case_btn)
        actions.addWidget(self.copy_btn)
        if timeline:
            self.related_btn = button("Find related events", compact=True)
            menu = QMenu(self.related_btn)
            self.related_actions = {}
            for kind, title in (("account", "Same account"), ("process", "Same process"),
                                ("time", "Within 30 minutes")):
                action = menu.addAction(title)
                action.triggered.connect(lambda _checked=False, key=kind: self.related_requested.emit(key))
                self.related_actions[kind] = action
            self.related_btn.setMenu(menu)
            actions.addWidget(self.related_btn)
            self.pin_btn = button("Pin as record A", compact=True)
            self.pin_btn.clicked.connect(self.pin_requested)
            actions.addWidget(self.pin_btn)
        lay.addLayout(actions)
        lay.addWidget(divider())

        # --- plain summary (Simple mode) -------------------------------------------------------------
        self.plain_box = QWidget()
        pl = QVBoxLayout(self.plain_box)
        pl.setContentsMargins(0, 0, 0, 0)
        pl.setSpacing(4)
        self.plain_values: dict[str, object] = {}
        for key, heading in (("what", "What happened"), ("when", "When"), ("who", "Which account"),
                             ("meaning", "What this means"), ("limits", "What it can't tell you")):
            pl.addWidget(label(heading, "subsection"))
            value = label("", "body" if key != "limits" else "secondary", wrap=True, selectable=key in ("what", "when", "who"))
            self.plain_values[key] = value
            pl.addWidget(value)
            pl.addSpacing(6)
        lay.addWidget(self.plain_box)

        self.details_btn = button("Show technical details", compact=True)
        self.details_btn.setCheckable(True)
        self.details_btn.setAccessibleName("Show technical details")
        self.details_btn.toggled.connect(self._details_toggled)
        details_row = QHBoxLayout()
        details_row.addWidget(self.details_btn)
        details_row.addStretch(1)
        self.details_row = QWidget()
        self.details_row.setLayout(details_row)
        details_row.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.details_row)

        # --- technical evidence (Advanced mode, or Simple with the toggle on) ---------------------
        self.tech_box = QWidget()
        tl = QVBoxLayout(self.tech_box)
        tl.setContentsMargins(0, 0, 0, 0)
        tl.setSpacing(10)
        self.tech_top = divider()
        tl.addWidget(self.tech_top)
        tl.addWidget(label("What this record means", "subsection"))
        self.meaning = label("", "body", wrap=True)
        self.limits = label("", "secondary", wrap=True)
        tl.addWidget(self.meaning)
        tl.addWidget(self.limits)
        tl.addWidget(divider())

        tl.addWidget(label("Evidence", "subsection"))
        self.grid = QGridLayout()
        self.grid.setHorizontalSpacing(14)
        self.grid.setVerticalSpacing(5)
        self.grid.setColumnStretch(1, 1)
        tl.addLayout(self.grid)
        self.integrity = label("", "caption", wrap=True)
        tl.addWidget(self.integrity)

        tl.addWidget(divider())
        tl.addWidget(label("Parsed fields", "subsection"))
        self.fields_grid = QGridLayout()
        self.fields_grid.setHorizontalSpacing(14)
        self.fields_grid.setVerticalSpacing(4)
        self.fields_grid.setColumnStretch(1, 1)
        tl.addLayout(self.fields_grid)

        tl.addWidget(divider())
        tl.addWidget(label("Original event data", "subsection"))
        self.raw = QPlainTextEdit()
        self.raw.setProperty("role", "code")
        self.raw.setReadOnly(True)
        self.raw.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.raw.setMinimumHeight(220)
        self.raw.setAccessibleName("Original event data")
        tl.addWidget(self.raw)
        lay.addWidget(self.tech_box)
        lay.addStretch(1)

        self.scroll = scroll_page(body)
        self.scroll.setVisible(False)
        outer.addWidget(self.scroll)
        self._apply_mode()
        ctx.detail_changed.connect(self.set_simple)

    # --- mode -----------------------------------------------------------------------------------

    def set_simple(self, simple: bool) -> None:
        if simple == self.simple:
            return
        self.simple = simple
        pos = self.scroll.verticalScrollBar().value()
        self._apply_mode()
        if self.current is not None:
            self.show_event(self.current)
        self.scroll.sync()
        self.scroll.verticalScrollBar().setValue(pos)

    def _apply_mode(self) -> None:
        simple = self.simple
        self.empty.title.setText("Nothing selected" if simple else "No record selected")
        self.empty.body.setText(
            "Choose something in the list to see what happened, when, and what it can't tell you."
            if simple else "Select a record to see its original evidence, what it means and what it cannot tell you.")
        self.plain_box.setVisible(simple)
        self.details_row.setVisible(simple)
        self.tech_top.setVisible(simple)
        self.tech_box.setVisible(not simple or self.details_btn.isChecked())
        if self.timeline:
            self.pin_btn.setVisible(not simple)
        self.when.setProperty("role", "caption" if simple else "monomuted")
        repolish(self.when)

    def _details_toggled(self, on: bool) -> None:
        self.details_btn.setText("Hide technical details" if on else "Show technical details")
        self.details_btn.setAccessibleName(self.details_btn.text())
        self.tech_box.setVisible(not self.simple or on)

    # --- rendering ------------------------------------------------------------------------------

    def show_event(self, event: Event | None) -> None:
        if event is not None and not event.raw_event:
            event = self.ctx.repo.get_event(event.event_uid, case_id=self.case_id) or event
        self.current = event
        self.empty.setVisible(event is None)
        self.scroll.setVisible(event is not None)
        if event is None:
            return
        e = event
        if self.timeline:
            self.related_actions["account"].setEnabled(bool(e.account))
            self.related_actions["process"].setEnabled(bool(e.process_name))
        self.title.setText(plain.describe(e) if self.simple else e.description)
        if self.simple:
            self.when.setText(f"{plain.category_label(e.category, True)}  ·  {plain.severity_label(e.severity, True)}"
                              + ("  ·  Routine Windows activity" if e.background else ""))
        else:
            self.when.setText(f"{format_local(e.timestamp)}     {e.category.label}     {e.severity.label}"
                              + ("     background" if e.background else ""))
        self.bookmark_btn.setChecked(self.ctx.repo.is_bookmarked(e.event_uid))
        self.bookmark_btn.setText("Bookmarked" if self.bookmark_btn.isChecked() else "Bookmark")

        meaning_plain, limits_plain = plain.explain(e)
        routine = " This is routine Windows activity." if e.background else ""
        self.plain_values["what"].setText(plain.describe(e))
        self.plain_values["when"].setText(plain_when(e))
        self.plain_values["who"].setText(plain.person(e.account) if e.account else "Not recorded")
        self.plain_values["meaning"].setText(meaning_plain + routine)
        self.plain_values["limits"].setText(limits_plain)

        meaning, limits = explain(e.provider, e.event_id, e.channel)
        self.meaning.setText(meaning)
        self.limits.setText("Limits: " + limits)

        self._rows = [
            ("Event ID", str(e.event_id)),
            ("Provider", e.provider),
            ("Log channel", e.channel),
            ("Record ID", str(e.record_id) if e.record_id is not None else "none (observed by Marked)"),
            ("Computer", e.computer or "not recorded"),
            ("Account", e.account or "not recorded"),
            ("Process", e.process_name or "not recorded"),
            ("Process ID", str(e.process_id) if e.process_id is not None else "not recorded"),
            ("Time (UTC)", e.timestamp_utc),
            ("Time (local)", e.timestamp_local),
            ("Collected", e.collected_at.astimezone().isoformat(timespec="seconds") if e.collected_at else "unknown"),
            ("Collector", e.collector_version or "unknown"),
            ("Event UID", e.event_uid),
            ("SHA-256", e.raw_event_hash),
        ]
        self._fill(self.grid, self._rows)
        if e.raw_event:
            ok = sha256_text(e.raw_event) == e.raw_event_hash
            fields_match, comparison = compare_source_fields(e)
            self.integrity.setProperty("role", "caption" if ok and fields_match else "error")
            self.integrity.setText(
                "The saved original data matches its local SHA-256 checksum."
                if ok else "The saved original data and its local SHA-256 checksum disagree. Review before relying on this record."
            )
            self.integrity.setText(self.integrity.text() + " " + comparison)
            self.integrity.style().unpolish(self.integrity)
            self.integrity.style().polish(self.integrity)
        else:
            self.integrity.setText("")
        self._fill(self.fields_grid, [(k, _shortened(v)) for k, v in sorted(e.fields.items())] or [("", "No parsed fields.")])
        self.raw.setPlainText(pretty_raw(e.raw_event))

    def _fill(self, grid: QGridLayout, rows) -> None:
        while grid.count():
            item = grid.takeAt(0)
            if item.widget():
                item.widget().hide()
                item.widget().deleteLater()
        for i, (k, v) in enumerate(rows):
            key = label(k, "caption", wrap=True)
            key.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
            # hashes, GUIDs and paths break every 16 characters so the narrowest inspector never clips them
            val = label(str(v) if v not in (None, "") else "—", "mono", wrap=True, selectable=True)
            grid.addWidget(key, i, 0)
            grid.addWidget(val, i, 1)

    # --- actions --------------------------------------------------------------------------------

    def _toggle_bookmark(self) -> None:
        if not self.current:
            return
        on = self.bookmark_btn.isChecked()
        self.ctx.repo.set_bookmark(self.current.event_uid, on)
        self.bookmark_btn.setText("Bookmarked" if on else "Bookmark")
        self.ctx.bookmarks_changed.emit()

    def toggle_bookmark(self) -> None:
        if self.current:
            self.bookmark_btn.setChecked(not self.bookmark_btn.isChecked())
            self._toggle_bookmark()

    def _add_to_case(self) -> None:
        if self.current:
            add_events_to_case(self.ctx, [self.current], self)

    def _copy(self) -> None:
        """Copies exact values (never the display break marks), with the plain summary first in Simple mode."""
        if not self.current:
            return
        e = self.current
        lines = [e.description, ""]
        if self.simple:
            lines = [plain.describe(e), plain_when(e), "", e.description, ""]
        lines += [f"{k}: {v}" for k, v in self._rows]
        lines += ["", *[f"{k}: {v}" for k, v in sorted(e.fields.items())]]
        QGuiApplication.clipboard().setText("\n".join(lines))
        self.ctx.status_message.emit("Details copied" if self.simple else "Record details copied")


def add_events_to_case(ctx: AppContext, events: list[Event], parent) -> str | None:
    if not events:
        return None
    dlg = AddToCaseDialog(ctx.repo, events, parent, simple=ctx.simple)
    if dlg.exec() and dlg.case_id:
        ctx.cases_changed.emit()
        ctx.status_message.emit(f"Added to case {dlg.case_id}")
        return dlg.case_id
    return None
