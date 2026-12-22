"""Visible, session-only schedule for one explicitly selected case."""
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QFileDialog, QInputDialog, QLineEdit, QMessageBox, QVBoxLayout, QWidget

from app.core.timeutil import format_local, utc_now
from app.services.scheduled_copies import CopyPlan
from app.ui.components.widgets import FlowLayout, button, label
from app.ui.tasks import run_task


class CopySchedule(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self.plan = None
        self.timer = QTimer(self, interval=3_600_000, singleShot=True)
        self.timer.timeout.connect(self._write)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(label("Scheduled case copies", "body"))
        layout.addWidget(label(
            "Save one encrypted version now and then hourly while Marked runs. Stops after seven new copies "
            "or when you quit. Older files stay where you saved them. Keep your key separately.",
            "secondary", wrap=True))
        self.status = label("Off. Start with a saved case and its verified recovery copy.", "secondary", wrap=True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status)
        actions = FlowLayout(h_spacing=8, v_spacing=6)
        self.choose = button("Choose case copy…")
        self.pause = button("Pause copies")
        self.stop = button("Stop and forget key")
        self.choose.clicked.connect(self._configure)
        self.pause.clicked.connect(self._toggle)
        self.stop.clicked.connect(self._stop)
        for b in (self.choose, self.pause, self.stop):
            actions.addWidget(b)
        layout.addLayout(actions)
        self._controls()

    def _controls(self, busy=False):
        self.choose.setVisible(self.plan is None)
        self.choose.setEnabled(not busy)
        self.pause.setText("Pause copies" if self.timer.isActive() else "Resume now")
        for b in (self.pause, self.stop):
            b.setVisible(self.plan is not None)
            b.setEnabled(not busy)

    def _configure(self):
        source, _ = QFileDialog.getOpenFileName(self, "Verify an existing case copy", "", "Marked (*.markedcopy)")
        if not source:
            return
        target = QFileDialog.getExistingDirectory(self, "Choose separate storage for new versions")
        if not target:
            return
        key, ok = QInputDialog.getText(self, "Verify your key", "Recovery key", QLineEdit.EchoMode.Password)
        if not ok or not key.strip():
            return
        self.status.setText("Checking the saved copy and destination…")
        self._controls(True)
        run_task(self, self.ctx.db_path, lambda repo, _: CopyPlan.prepare(
            repo, Path(source), key.strip(), Path(target)), self._confirm, self._failed)

    def _confirm(self, plan):
        from app.ui.view_lock import is_locked
        if is_locked(self.ctx):
            self._stop()
            return
        box = QMessageBox(self)
        box.setWindowTitle("Start scheduled copies?")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(f"Save case {plan.case_id} to {plan.destination}?")
        box.setInformativeText(
            "Includes saved revisions, notes, original evidence and approved browser visits. "
            "This session reuses the verified key in memory. Someone with access to that drive can delete copies.")
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(QMessageBox.StandardButton.Cancel)
        if box.exec() != QMessageBox.StandardButton.Yes or is_locked(self.ctx):
            self._stop()
            return
        self.plan = plan
        self._write()

    def _write(self):
        plan = self.plan
        if plan is None:
            return
        self._controls(True)
        self.status.setText(f"Saving version {plan.count + 1} of {plan.limit} for {plan.case_id}…")
        run_task(self, self.ctx.db_path, lambda repo, _: plan.write(repo), self._saved, self._failed)

    def _saved(self, path):
        plan = self.plan
        info = f"Verified {plan.count} of {plan.limit} at {format_local(utc_now())} for {plan.case_id} in {path.parent}."
        if plan.count >= plan.limit:
            self.plan = None
            info += " Schedule complete. All versions were kept."
        else:
            self.timer.start()
            info += " Next copy in one hour."
        self.status.setText(info)
        self._controls()
        self.ctx.data_changed.emit()

    def _failed(self, reason):
        self.timer.stop()
        state = "Paused." if self.plan else "Off."
        self.status.setText(f"{state} {reason}")
        self.ctx.status_message.emit("Case copy unavailable. Review scheduled copies in Settings.")
        self._controls()

    def _toggle(self):
        if self.timer.isActive():
            self.timer.stop()
            self.status.setText(f"Paused for {self.plan.case_id}. Destination {self.plan.destination}")
            self._controls()
        else:
            self._write()

    def _stop(self):
        self.timer.stop()
        self.plan = None
        self.status.setText("Off. Previously saved copies remain on the destination drive.")
        self._controls()
