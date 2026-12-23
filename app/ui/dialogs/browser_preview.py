"""Preview one owner-selected Chrome history file in a reviewed time range."""
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QVBoxLayout,
)

from app.forensics.chrome_history import EMPTY, read_preview
from app.ui.components.widgets import label, open_size
from app.ui.tasks import run_task


def preview_visits(owner, result):
    name, _ = QFileDialog.getOpenFileName(owner, "Select the History file from one closed Chrome profile")
    if not name:
        return
    confirm = QMessageBox(owner)
    confirm.setWindowTitle("Preview this history file?")
    confirm.setTextFormat(Qt.TextFormat.PlainText)
    confirm.setText(f"{name}\n{result.start:%Y-%m-%d %H:%M %Z} to {result.end:%Y-%m-%d %H:%M %Z}\n\n"
                    "Preview visit times and domains in memory. Select the entries to keep.")
    confirm.setStandardButtons(QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel)
    confirm.setDefaultButton(QMessageBox.StandardButton.Cancel)
    if confirm.exec() != QMessageBox.StandardButton.Ok:
        return

    def ready(visits):
        if owner.result is not result or not owner.save_btn.isEnabled():
            return
        dialog = QDialog(owner)
        dialog.setWindowTitle("Preview browser history")
        layout = QVBoxLayout(dialog)
        layout.addWidget(label(f"{result.start:%Y-%m-%d %H:%M %Z} to {result.end:%Y-%m-%d %H:%M %Z}. "
                               "Select visits to include in this review and its saved case. "
                               "Reports ask separately before sharing.", "secondary", wrap=True))
        choices = QListWidget()
        choices.setAccessibleName("Visits to include")
        for visit in visits:
            item = QListWidgetItem(visit.display(), choices)
            item.setCheckState(Qt.CheckState.Unchecked)
        layout.addWidget(choices)
        if not visits:
            layout.addWidget(label(EMPTY, "secondary"))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        open_size(dialog, 650, 420)
        if dialog.exec() and owner.result is result:
            result.browser_visits = [v for i, v in enumerate(visits)
                                     if choices.item(i).checkState() == Qt.CheckState.Checked]
            owner._render_report()
    run_task(owner, owner.ctx.db_path, lambda _repo, _: read_preview(Path(name), result.start, result.end),
             ready, owner.ctx.status_message.emit)
