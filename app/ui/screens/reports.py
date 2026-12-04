"""Reports: create a report and review previously written ones (with checksum re-verification)."""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.timeutil import format_local, from_utc_iso
from app.reporting.exports import verify_manifest
from app.ui.components.widgets import PageHeader, button, column_page, label, literal_auto_text, panel
from app.ui.context import AppContext
from app.ui.dialogs.report_dialog import ReportForm, open_folder
from app.ui.fonts import mono_font
from app.ui.tasks import run_task


class ReportsScreen(QWidget):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        page, lay = column_page(1100)
        self.header = PageHeader("Reports", "")
        lay.addWidget(self.header)

        box, bl = panel(margins=(18, 16, 18, 16))
        bl.addWidget(label("Create a report", "section"))
        self.form = ReportForm(ctx)
        self.form.created.connect(lambda _: self.reload())
        bl.addWidget(self.form)
        lay.addWidget(box)

        lay.addWidget(label("Recent reports", "section"))
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Created", "Title", "Report", "Files"])
        self.table.verticalHeader().hide()
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setDefaultSectionSize(30)
        h = self.table.horizontalHeader()
        h.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        h.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 190)
        self.table.setColumnWidth(2, 150)
        self.table.setColumnWidth(3, 110)
        self.table.setAccessibleName("Recent reports")
        self.table.setMinimumHeight(220)
        lay.addWidget(self.table)
        row = QHBoxLayout()
        self.verify_label = label("", "secondary", wrap=True)
        self.table.itemSelectionChanged.connect(self.verify_label.clear)
        open_btn = button("Open folder")
        open_btn.clicked.connect(self._open)
        self.verify_btn = button("Verify checksums")
        self.verify_btn.clicked.connect(self._verify)
        row.addWidget(self.verify_label, 1)
        row.addWidget(self.verify_btn)
        row.addWidget(open_btn)
        lay.addLayout(row)
        lay.addStretch(1)
        outer.addWidget(page)
        ctx.detail_changed.connect(lambda _s: self._apply_wording())
        self._apply_wording()
        self.reload()

    def _apply_wording(self) -> None:
        simple = self.ctx.simple
        self.header.subtitle.setText(
            "Preview a report before sharing it. For new exports, Marked keeps a fingerprint here so you can check the files later."
            if simple else
            "Print-ready PDF, CSV and JSON exports with SHA-256 checksums.")
        self.header.subtitle.setVisible(True)
        self.verify_btn.setText("Check file fingerprints" if simple else "Verify checksums")
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 3)
            names = item.data(Qt.ItemDataRole.UserRole + 1)
            item.setText(f"{len(names)} files" if simple else ", ".join(names))
        self.verify_btn.setToolTip(
            "Check the report files and, when available, the fingerprint saved in Marked" if simple
            else "Compare file hashes and the manifest's SHA-256 against the local export receipt when available")

    def showEvent(self, e) -> None:
        super().showEvent(e)
        self.reload()  # reports created from Investigate or Cases dialogs appear here too

    def reload(self) -> None:
        rows = self.ctx.repo.list_reports()
        self.table.setRowCount(len(rows))
        mono = mono_font(9)
        for i, r in enumerate(rows):
            entries = json.loads(r["files_json"] or "[]")
            names = [f["name"] for f in entries]
            digest = next((f.get("sha256") for f in entries if f["name"] == "SHA256SUMS.txt"), None)
            files = f"{len(names)} file{'s' if len(names) != 1 else ''}"
            values = [format_local(from_utc_iso(r["created_at"])), r["title"], r["report_id"], files if self.ctx.simple else ", ".join(names)]
            for j, v in enumerate(values):
                item = QTableWidgetItem(v)
                item.setToolTip(literal_auto_text(", ".join(names) if j == 3 else v))
                if j in (0, 2):
                    item.setFont(mono)
                item.setData(Qt.ItemDataRole.UserRole, r["folder"])
                if j == 3:
                    item.setData(Qt.ItemDataRole.UserRole + 1, names)
                    item.setData(Qt.ItemDataRole.UserRole + 2, digest)
                self.table.setItem(i, j, item)
        if not rows:
            self.verify_label.setText("No reports yet.")

    def _folder(self) -> Path | None:
        item = self.table.item(self.table.currentRow(), 0)
        return Path(item.data(Qt.ItemDataRole.UserRole)) if item else None

    def _open(self) -> None:
        folder = self._folder()
        if folder:
            self.verify_label.setText(open_folder(folder))

    def _verify(self) -> None:
        folder = self._folder()
        if not folder:
            self.verify_label.setText("Select a report first.")
            return
        manifest = folder / "SHA256SUMS.txt"
        item = self.table.item(self.table.currentRow(), 3)
        names = set(item.data(Qt.ItemDataRole.UserRole + 1)) - {manifest.name}
        digest = item.data(Qt.ItemDataRole.UserRole + 2)
        self.verify_btn.setEnabled(False)
        self.verify_label.setText("Checking files…")

        def finish(text, error=False):
            self.verify_btn.setEnabled(True)
            if self._folder() == folder:
                self.verify_label.setProperty("role", "error" if error else "secondary")
                self.verify_label.style().polish(self.verify_label)
                self.verify_label.setText(text)

        def done(bad):
            if bad:
                finish(f"Could not verify {', '.join(bad)}. Check for missing or changed files.", True)
            elif digest:
                finish("Files match the fingerprints saved in Marked at export.")
            else:
                finish("Files match the list in this folder. This older report has no fingerprint saved in Marked.")

        run_task(self, self.ctx.db_path, lambda _repo, _p: verify_manifest(manifest, names, saved_digest=digest),
                 done, lambda message: finish(f"Verification failed. {message}", True))
