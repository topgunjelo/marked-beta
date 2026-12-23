"""Read-only comparison of two retained Timeline records."""
from __future__ import annotations

from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QPlainTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from app.core.text import visible
from app.core.timeutil import format_local
from app.models.event import Event
from app.ui.components.widgets import button, choose_row, label, open_size


def record_identity(event: Event) -> str:
    return f"{format_local(event.timestamp)} · {event.channel} · record {event.record_id}"


def comparison_rows(a: Event, b: Event):
    """Compare original values. An absent field differs from a recorded empty string."""
    for name, attr in (("UTC time", "timestamp_utc"), ("Event UID", "event_uid"), ("Computer", "computer"),
                       ("Channel", "channel"), ("Provider", "provider"), ("Event ID", "event_id"),
                       ("Record ID", "record_id"), ("Account", "account"), ("Process", "process_name"),
                       ("PID", "process_id"), ("Raw SHA-256", "raw_event_hash")):
        yield name, getattr(a, attr), getattr(b, attr)
    for key in sorted(a.fields.keys() | b.fields.keys(), key=str.casefold):
        yield f"Data / {key}", a.fields.get(key), b.fields.get(key)


def display_value(value) -> str:
    if value is None:
        return "(not recorded)"
    return str(value) if value != "" else "(empty)"


class CompareRecordsDialog(QDialog):
    def __init__(self, a: Event, b: Event, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Compare records")
        open_size(self, 820, 570)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(10)
        layout.addWidget(label("Compare records", "section"))
        for side, event in (("A", a), ("B", b)):
            layout.addWidget(label(f"{side} · {record_identity(event)}", "secondary", wrap=True, selectable=True))
        self.rows = list(comparison_rows(a, b))
        count = sum(left != right for _, left, right in self.rows)
        layout.addWidget(label(f"{count} of {len(self.rows)} fields differ. Select a field to read its full values.",
                               "secondary", wrap=True))
        self.differences = QCheckBox("Show differences only")
        self.differences.setChecked(True)
        layout.addWidget(self.differences)
        self.table = QTableWidget(len(self.rows), 3)
        self.table.setAccessibleName("Record comparison")
        self.table.setHorizontalHeaderLabels(["Field", f"A · Event {a.event_id}", f"B · Event {b.event_id}"])
        self.table.verticalHeader().hide()
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setWordWrap(False)
        for i, row in enumerate(self.rows):
            for j, value in enumerate(row):
                self.table.setItem(i, j, QTableWidgetItem(visible(display_value(value))))
        layout.addWidget(self.table, 3)
        self.values = QPlainTextEdit()
        self.values.setReadOnly(True)
        self.values.setAccessibleName("Full values for the selected field")
        layout.addWidget(self.values, 1)
        footer = QHBoxLayout()
        footer.addStretch()
        close = button("Close")
        close.clicked.connect(self.accept)
        footer.addWidget(close)
        layout.addLayout(footer)
        self.table.currentCellChanged.connect(self._read_values)
        self.differences.toggled.connect(self._filter)
        self._filter(True)

    def _filter(self, differences: bool) -> None:
        first = None
        for i, (_, a, b) in enumerate(self.rows):
            hidden = differences and a == b
            self.table.setRowHidden(i, hidden)
            if first is None and not hidden:
                first = i
        current = self.table.currentRow()
        if first is None:
            self.values.clear()
        elif current < 0 or self.table.isRowHidden(current):
            choose_row(self.table, first)

    def _read_values(self, row: int, *_args) -> None:
        if row >= 0:
            name, a, b = self.rows[row]
            self.values.setPlainText(visible(f"{name} · A\n{display_value(a)}\n\n{name} · B\n{display_value(b)}"))
