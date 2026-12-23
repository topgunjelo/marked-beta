from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QDialog, QHBoxLayout, QLineEdit, QVBoxLayout

from app.models.event import Event
from app.storage.repository import Repository
from app.ui.components.widgets import ChoiceBox, button, label, literal_auto_text

NEW = "__new__"


class AddToCaseDialog(QDialog):
    """Attach evidence to a new or existing case, with an optional investigator note."""

    def __init__(self, repo: Repository, events: list[Event], parent=None, simple: bool = False):
        super().__init__(parent)
        self.repo, self.events = repo, events
        self.case_id: str | None = None
        self.setWindowTitle("Add to case")
        self.setMinimumWidth(440)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 18)
        lay.setSpacing(10)
        n = len(events)
        noun = ("event" if n == 1 else "events") if simple else ("record" if n == 1 else "records")
        lay.addWidget(label(f"Add {n} {noun} to a case", "section"))
        lay.addWidget(label(f"The original {'events' if simple else 'records'} stay unchanged. Your note is stored separately.",
                            "secondary", wrap=True))
        lay.addSpacing(4)
        lay.addWidget(label("Case", "caption"))
        self.combo = ChoiceBox()
        self.combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.combo.setMinimumContentsLength(30)
        self.combo.setAccessibleName("Case")
        self.combo.addItem("New case…", NEW)
        for c in repo.list_cases():
            self.combo.addItem(f"{c.title}   {c.case_id}", c.case_id)
            self.combo.setItemData(self.combo.count() - 1, literal_auto_text(f"{c.title}   {c.case_id}"), Qt.ItemDataRole.ToolTipRole)
        if self.combo.count() > 1:
            self.combo.setCurrentIndex(1)
        lay.addWidget(self.combo)
        self.title_label = label("New case title", "caption")
        self.title = QLineEdit()
        self.title.setPlaceholderText("For example: Laptop left unattended on Friday")
        lay.addWidget(self.title_label)
        lay.addWidget(self.title)
        lay.addWidget(label("Note (optional)", "caption"))
        self.note = QLineEdit()
        self.note.setPlaceholderText("Why this event matters" if simple else "Why this record matters")
        self.note.setAccessibleName("Note")
        self.title.setAccessibleName("New case title")
        lay.addWidget(self.note)
        self.combo.currentIndexChanged.connect(self._toggle)
        self._toggle()
        lay.addSpacing(6)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Cancel")
        cancel.clicked.connect(self.reject)
        ok = button("Add to case", primary=True)
        ok.setDefault(True)
        ok.clicked.connect(self._accept)
        row.addWidget(cancel)
        row.addWidget(ok)
        lay.addLayout(row)

    def _toggle(self) -> None:
        new = self.combo.currentData() == NEW
        self.title.setVisible(new)
        self.title_label.setVisible(new)
        if new:
            self.title.setFocus()

    def _accept(self) -> None:
        case_id = self.combo.currentData()
        if case_id == NEW:
            title = self.title.text().strip()
            if not title:
                self.title.setPlaceholderText("Enter a title for the new case")
                self.title.setFocus()
                return
            times = [e.timestamp for e in self.events]
            case_id = self.repo.create_case(title, min(times) if times else None, max(times) if times else None)
        self.repo.add_case_events(case_id, [e.event_uid for e in self.events], self.note.text().strip())
        self.case_id = case_id
        self.accept()
