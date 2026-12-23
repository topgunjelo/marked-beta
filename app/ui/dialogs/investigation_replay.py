"""Chronological inspection of one review, including selected visits and coverage gaps."""
from __future__ import annotations

from PySide6.QtCore import QAbstractListModel, QModelIndex, Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QListView,
    QSplitter,
    QVBoxLayout,
)

from app.core.timeutil import format_local
from app.forensics import plain_language as plain
from app.forensics.chrome_history import Visit
from app.models.event import Category, Event
from app.services.guided_review import Gap, replay_limits
from app.ui.components.inspector import Inspector
from app.ui.components.widgets import button, choose_row, label, open_size


class ReplayModel(QAbstractListModel):
    def __init__(self, parent):
        super().__init__(parent)
        self.rows: list[Event | Visit | Gap] = []

    def rowCount(self, parent=QModelIndex()):  # noqa: N802
        return 0 if parent.isValid() else len(self.rows)

    def description(self, row):
        if isinstance(row, Visit):
            return f"Browser · {row.domain} ({row.origin})"
        if isinstance(row, Gap):
            return f"Coverage · {row.title}"
        prefix = "Background · " if row.background else "Device · " if row.category == Category.DEVICE else ""
        return prefix + plain.describe(row)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if index.isValid() and role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.AccessibleTextRole):
            row = self.rows[index.row()]
            return f"{format_local(row.timestamp)}  ·  {self.description(row)}"


def related_to(event: Event, anchor: Event) -> bool:
    if event.computer != anchor.computer:
        return False
    device = anchor.fields.get("DeviceInstanceId")
    return bool((device and device == event.fields.get("DeviceInstanceId"))
                or (anchor.account and anchor.account == event.account)
                or (anchor.process_name and anchor.process_name == event.process_name))


class ReplayDialog(QDialog):
    def __init__(self, parent, result, gaps, selected):
        super().__init__(parent)
        self.setWindowTitle("Replay recorded activity")
        open_size(self, 980, 630)
        layout = QVBoxLayout(self)
        layout.addWidget(label(replay_limits(result) + " Gaps appear at the start of the affected range. "
                               "Synced visits may come from another device.", "secondary", wrap=True))
        controls = QHBoxLayout()
        self.background = QCheckBox("Include background tasks")
        self.background.setChecked(parent.include_bg.isChecked() or bool(selected and selected.background))
        controls.addWidget(self.background)
        self.related = button("Related events", compact=True)
        self.related.setToolTip("Same computer and a matching account, program name or device ID")
        self.related.setCheckable(True)
        controls.addWidget(self.related)
        controls.addStretch()
        close = button("Close", compact=True)
        close.clicked.connect(self.accept)
        controls.addWidget(close)
        layout.addLayout(controls)
        split = QSplitter()
        self.listing = QListView()
        self.listing.setAccessibleName("Recorded activity, earliest first")
        self.listing.setUniformItemSizes(True)
        self.model = ReplayModel(self)
        self.listing.setModel(self.model)
        split.addWidget(self.listing)
        self.inspector = Inspector(parent.ctx)
        split.addWidget(self.inspector)
        self.detail = label("", "body", wrap=True, selectable=True)
        split.addWidget(self.detail)
        split.setSizes([490, 450, 450])
        layout.addWidget(split)
        self.rows = sorted([*result.events, *result.browser_visits, *gaps], key=lambda row: row.timestamp)
        self.anchor = None
        self.listing.selectionModel().currentChanged.connect(self._inspect)
        self.related.toggled.connect(self._related)
        self.background.toggled.connect(lambda: self._load(self.current()))
        self._load(selected)

    def current(self):
        index = self.listing.currentIndex()
        return self.model.rows[index.row()] if index.isValid() else None

    def _related(self, on):
        original = self.current() if on else self.anchor
        self.anchor = original if on else None
        self.related.setText("Back to replay" if on else "Related events")
        self._load(original)

    def _load(self, selected):
        self.model.beginResetModel()
        self.model.rows = [
            row for row in self.rows
            if (not isinstance(row, Event) or self.background.isChecked() or not row.background)
            and (self.anchor is None or isinstance(row, Event) and related_to(row, self.anchor))
        ]
        self.model.endResetModel()
        uid = selected.event_uid if isinstance(selected, Event) else None
        pos = next((i for i, row in enumerate(self.model.rows)
                    if row is selected or (isinstance(row, Event) and uid == row.event_uid)), 0)
        if self.model.rows:
            choose_row(self.listing, pos)
        self._inspect()

    def _inspect(self):
        row = self.current()
        event = row if isinstance(row, Event) else None
        self.inspector.setVisible(event is not None)
        self.detail.setVisible(event is None)
        self.related.setEnabled(bool(self.anchor or (event and related_to(event, event))))
        if event:
            self.inspector.show_event(event)
        elif isinstance(row, Gap):
            self.detail.setText(row.detail)
        elif isinstance(row, Visit):
            self.detail.setText(row.display() + "\nA visit may be synced or automatic. It cannot identify a person.")
        else:
            self.detail.setText("No matching records.")
