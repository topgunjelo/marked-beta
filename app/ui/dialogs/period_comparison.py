"""Explicitly scoped Advanced Timeline views."""
from datetime import UTC, datetime, timedelta

from PySide6.QtCore import QDateTime, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QGridLayout,
    QHeaderView,
    QPlainTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from app.core.timeutil import utc_now
from app.models.event import Category
from app.services.research import compare_periods
from app.ui.components.widgets import DateTimeBox, button, label
from app.ui.tasks import run_task


class PeriodComparison(QDialog):
    def __init__(self, parent, scope):
        super().__init__(parent)
        self.setWindowTitle("Compare periods")
        self.resize(570, 500)
        self.scope = scope
        self.ctx = parent.ctx
        layout = QVBoxLayout(self)
        title = f"Case {scope.case_id}" if scope.case_id else "Local activity"
        layout.addWidget(label(title, "section"))
        layout.addWidget(label("Keep the current search and filters. Replace the time range with two local periods. "
                               "Counts include both endpoints. Missing records may reflect gaps in coverage.",
                               "secondary", wrap=True))
        form = QGridLayout()
        self.bounds = []
        anchor = (scope.end or utc_now()).replace(microsecond=0)
        for i, name in enumerate(("A", "B")):
            form.addWidget(label(name), i, 0)
            end = anchor - timedelta(days=1-i)
            for j, (role, dt) in enumerate((("Start", end - timedelta(days=1) + timedelta(seconds=1)), ("End", end))):
                box = DateTimeBox(QDateTime.fromSecsSinceEpoch(int(dt.timestamp())))
                box.setDisplayFormat("dd MMM yyyy HH:mm:ss")
                box.setAccessibleName(f"{role} of period {name}")
                box.dateTimeChanged.connect(self._edited)
                self.bounds.append(box)
                form.addWidget(box, i, j+1)
        layout.addLayout(form)
        self.compare = button("Compare periods", primary=True)
        self.compare.clicked.connect(self._run)
        layout.addWidget(self.compare, 0, Qt.AlignmentFlag.AlignLeft)
        self.message = label("", "secondary", wrap=True)
        layout.addWidget(self.message)
        self.table = QTableWidget(0, 4)
        self.table.setAccessibleName("Event counts for both periods")
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setHorizontalHeaderLabels(["Category", "A", "B", "B − A"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().hide()
        layout.addWidget(self.table)
        close = button("Close")
        close.clicked.connect(self.reject)
        layout.addWidget(close, 0, Qt.AlignmentFlag.AlignRight)
        self._run()

    def _edited(self):
        self.table.setRowCount(0)
        self.message.setText("Compare again to update the counts.")

    def _run(self):
        times = [datetime.fromtimestamp(b.dateTime().toSecsSinceEpoch(), UTC) for b in self.bounds]
        self.table.setRowCount(0)
        for w in [*self.bounds, self.compare]:
            w.setEnabled(False)
        self.message.setText("Counting saved records…")
        scope = self.scope
        run_task(self, self.ctx.db_path, lambda repo, _: compare_periods(repo, scope, [times[:2], times[2:]]),
                 self._done, self._finish)

    def _finish(self, message):
        self.message.setText(message)
        for w in [*self.bounds, self.compare]:
            w.setEnabled(True)

    def _done(self, results):
        first, second = results
        for category in Category:
            a, b = first.get(category.value, 0), second.get(category.value, 0)
            if a or b:
                row = self.table.rowCount()
                self.table.insertRow(row)
                for col, value in enumerate((category.label, f"{a:,}", f"{b:,}", f"{b-a:+,}")):
                    self.table.setItem(row, col, QTableWidgetItem(value))
        self._finish(f"Saved records · A {sum(first.values()):,}   B {sum(second.values()):,}")


def show_origins(parent, event):
    dialog = QDialog(parent)
    dialog.setWindowTitle("Collection history")
    dialog.resize(550, 380)
    layout = QVBoxLayout(dialog)
    layout.addWidget(label("Acquisitions for this event", "section"))
    db = parent.ctx.repo.conn
    uid = event.event_uid
    rows = db.execute(
        "SELECT 'Local',collected_at,collector_version,timestamp_local FROM events WHERE event_uid=? AND restored_only=0 "
        "UNION ALL SELECT case_id,collected_at,collector_version,timestamp_local FROM case_acquisitions "
        "WHERE event_uid=? ORDER BY 2", (uid, uid))
    details = QPlainTextEdit()
    details.setReadOnly(True)
    details.setAccessibleName("Original computer, event and collection times")
    text = [f"Computer  {event.computer}", f"Event  {uid}", f"SHA-256  {event.raw_event_hash}"]
    for origin, captured, version, local in rows:
        text.append(f"\n{origin} · {version or 'Unknown collector'}\nCollected  {captured or 'Unknown'}\nLocal event time  {local}")
    details.setPlainText("\n".join(text))
    layout.addWidget(details)
    layout.addWidget(label("Older restored records can lack origin information. Matching IDs alone cannot establish who "
                           "created an event.", "secondary", wrap=True))
    close = button("Close")
    close.clicked.connect(dialog.accept)
    layout.addWidget(close, 0, Qt.AlignmentFlag.AlignRight)
    dialog.exec()
