"""Report creation form (embedded in the Reports page and used as a dialog elsewhere)."""

from __future__ import annotations

import os
from copy import deepcopy
from datetime import timedelta
from pathlib import Path

from PySide6.QtCore import QSignalBlocker, Qt, Signal
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from app.core.paths import reports_dir
from app.core.timeutil import format_local, utc_now
from app.forensics import plain_language as plain
from app.reporting.model import MAX_TIMELINE_ROWS, ReportData
from app.reporting.privacy import leave_out_computers
from app.services.collection import CollectionService
from app.services.investigation import InvestigationResult, InvestigationService
from app.services.reports import (
    ReportOutput,
    data_from_case,
    data_from_investigation,
    report_folder_name,
    write_report,
)
from app.ui.components.widgets import ChoiceBox, DateTimeBox, button, label, literal_auto_text
from app.ui.context import AppContext
from app.ui.tasks import run_task


def open_folder(path: Path) -> str:
    """Use Explorer's folder action and surface missing or unavailable destinations."""
    try:
        if not path.is_absolute() or not path.is_dir():
            return "That folder is missing or unavailable."
        os.startfile(str(path), "explore")  # noqa: S606 - explicit folder verb
    except (AttributeError, OSError):
        return "File Explorer could not open that folder."
    return ""


class ReportForm(QWidget):
    created = Signal(object)  # ReportOutput

    def __init__(self, ctx: AppContext, investigation: InvestigationResult | None = None, case_id: str | None = None, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self.investigation = investigation
        self.fixed_case = case_id
        self.folder = Path(ctx.prefs.get("report_folder") or reports_dir())
        self._folder_chosen = False
        self._privacy_chosen = False
        self._revision = 0
        self._preview: ReportData | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)

        self.source_box = QWidget()
        sl = QVBoxLayout(self.source_box)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(6)
        sl.addWidget(label("Report on", "caption"))
        self.mode_case = QRadioButton("A case")
        self.mode_period = QRadioButton("A period of time")
        group = QButtonGroup(self)
        group.addButton(self.mode_case)
        group.addButton(self.mode_period)
        self.case_combo = ChoiceBox()
        self.case_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.case_combo.setMinimumContentsLength(24)
        self.case_combo.setAccessibleName("Case")
        row = QHBoxLayout()
        row.addWidget(self.mode_case)
        row.addWidget(self.case_combo, 1)
        sl.addLayout(row)
        prow = QHBoxLayout()
        prow.addWidget(self.mode_period)
        now = utc_now().replace(second=0, microsecond=0)
        self.start = DateTimeBox(now - timedelta(days=1))
        self.end = DateTimeBox(now)
        self.start.setAccessibleName("Start of report period")
        self.end.setAccessibleName("End of report period")
        prow.addWidget(self.start)
        prow.addWidget(label("to", "secondary"))
        prow.addWidget(self.end)
        prow.addStretch(1)
        sl.addLayout(prow)
        lay.addWidget(self.source_box)
        self.source_box.setVisible(investigation is None and case_id is None)

        lay.addWidget(label("Title", "caption"))
        self.title = QLineEdit()
        if investigation is not None:
            self.title.setText(f"Activity {format_local(investigation.start, False)} to {format_local(investigation.end, False)}")
        elif case_id:
            case = ctx.repo.get_case(case_id)
            self.title.setText(case.title if case else "")
        self.title.setPlaceholderText("Report title")
        lay.addWidget(self.title)

        lay.addWidget(label("Formats", "caption"))
        frow = QHBoxLayout()
        self.pdf = QCheckBox("PDF report")
        self.csv = QCheckBox("CSV spreadsheet" if ctx.simple else "CSV records")
        self.json = QCheckBox("JSON report")
        for c in (self.pdf, self.csv, self.json):
            c.setChecked(True)
            frow.addWidget(c)
        frow.addStretch(1)
        lay.addLayout(frow)
        self.include_computer = QCheckBox("Include computer names")
        self.include_computer.setChecked(bool(ctx.prefs.get("report_include_computer")))
        self.include_computer.setToolTip("When off, [computer] replaces the name in accounts, descriptions and notes too.")
        lay.addWidget(self.include_computer)
        self.include_visits = QCheckBox("Include selected browser domains, times, source and origin")
        lay.addWidget(self.include_visits)
        self.include_visits.toggled.connect(self._invalidate)

        lay.addWidget(label("Save to", "caption"))
        drow = QHBoxLayout()
        self.folder_label = label(str(self.folder), "monomuted", wrap=True)
        change = button("Change…")
        change.setAccessibleName("Change the folder reports are saved to")
        change.clicked.connect(self._pick_folder)
        drow.addWidget(self.folder_label, 1)
        drow.addWidget(change)
        lay.addLayout(drow)

        self.preview = QPlainTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setAccessibleName("Report preview")
        self.preview.setMaximumHeight(170)
        self.preview.hide()
        lay.addWidget(self.preview)

        arow = QHBoxLayout()
        self.status = label("", "secondary", wrap=True)
        self.open_btn = button("Open folder")
        self.open_btn.setVisible(False)
        self.create_btn = button("Preview report", primary=True)
        self.create_btn.clicked.connect(self.create)
        self.export_btn = button("Export report", primary=True)
        self.export_btn.clicked.connect(self._export)
        self.export_btn.hide()
        arow.addWidget(self.status, 1)
        arow.addWidget(self.open_btn)
        arow.addWidget(self.create_btn)
        arow.addWidget(self.export_btn)
        lay.addSpacing(4)
        lay.addLayout(arow)
        self.last: ReportOutput | None = None
        self.open_btn.clicked.connect(lambda: self.last and self.status.setText(open_folder(self.last.folder)))
        self.reload_cases()
        self.include_computer.toggled.connect(self._choose_privacy)
        for control in (self.pdf, self.csv, self.json):
            control.toggled.connect(self._invalidate)
        self.mode_case.toggled.connect(self._source_changed)
        self.case_combo.currentIndexChanged.connect(self._source_changed)
        self._source_changed()
        self.title.textChanged.connect(self._invalidate)
        self.start.dateTimeChanged.connect(self._invalidate)
        self.end.dateTimeChanged.connect(self._invalidate)
        ctx.detail_changed.connect(self._detail_changed)
        ctx.preference_changed.connect(self._preference_changed)
        ctx.cases_changed.connect(self.reload_cases)

    def _detail_changed(self, simple: bool) -> None:
        self.csv.setText("CSV spreadsheet" if simple else "CSV records")
        self._invalidate()

    def _choose_privacy(self) -> None:
        self._privacy_chosen = True
        self._invalidate()

    def _source_changed(self) -> None:
        # A fresh period has no approved visits. Consent never follows a case switch.
        self.include_visits.setChecked(False)
        self.include_visits.setEnabled(bool(self.fixed_case or self.mode_case.isChecked()
                                            or (self.investigation and self.investigation.browser_visits)))
        self._invalidate()

    def _preference_changed(self, key: str) -> None:
        if key == "report_include_computer" and not self._privacy_chosen:
            include = bool(self.ctx.prefs.get(key))
            if include != self.include_computer.isChecked():
                with QSignalBlocker(self.include_computer):
                    self.include_computer.setChecked(include)
                self._invalidate()
        elif key == "report_folder" and not self._folder_chosen:
            self._set_folder(Path(self.ctx.prefs.get(key) or reports_dir()))
        elif key == "rules" and self.investigation is None and not self.fixed_case and self.mode_period.isChecked():
            self._invalidate()

    def _invalidate(self) -> None:
        self._revision += 1
        if self._preview is not None:
            self._preview = None
            self.preview.clear()
            self.preview.hide()
            self.export_btn.hide()
            self.create_btn.show()
            self.status.clear()

    def reload_cases(self) -> None:
        if self.investigation is not None or self.fixed_case is not None:
            return
        current = self.case_combo.currentData()
        blocker = QSignalBlocker(self.case_combo)
        self.case_combo.clear()
        for c in self.ctx.repo.list_cases():
            self.case_combo.addItem(f"{c.title}   {c.case_id}", c.case_id)
            self.case_combo.setItemData(self.case_combo.count() - 1, literal_auto_text(f"{c.title}   {c.case_id}"),
                                       Qt.ItemDataRole.ToolTipRole)
        if current:
            i = self.case_combo.findData(current)
            if i >= 0:
                self.case_combo.setCurrentIndex(i)
        has = self.case_combo.count() > 0
        self.mode_case.setEnabled(has)
        self.case_combo.setEnabled(has)
        (self.mode_case if has and not self.mode_period.isChecked() else self.mode_period).setChecked(True)
        blocker.unblock()
        if self.mode_case.isChecked() and self.case_combo.currentData() != current:
            self._source_changed()

    def _set_folder(self, folder: Path) -> None:
        if folder != self.folder:
            self.folder = folder
            self.folder_label.setText(str(folder))
            self._invalidate()

    def _pick_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Save reports to", str(self.folder))
        if folder:
            self._folder_chosen = True
            self._set_folder(Path(folder))

    def create(self) -> None:
        if not self.create_btn.isEnabled() or self._preview is not None:
            return
        if not any(c.isChecked() for c in (self.pdf, self.csv, self.json)):
            self._error("Choose at least one format.")
            return
        title = self.title.text().strip() or "Marked report"
        include = self.include_computer.isChecked()
        visits = self.include_visits.isChecked()
        investigation, case_id = self.investigation, self.fixed_case
        start = end = None
        rules = self.ctx.prefs.rule_config()
        simple = self.ctx.simple
        if investigation is None and case_id is None:
            if self.mode_case.isChecked():
                case_id = self.case_combo.currentData()
            else:
                start, end = self.start.moment(), self.end.moment(latest=True)
                if end <= start:
                    self._error("The end of the period must be after the start.")
                    return

        def work(repo, progress):
            if case_id:
                data = data_from_case(repo, case_id, include, include_visits=visits)
            else:
                result = investigation
                if result is None:
                    progress("Checking activity for this period…" if simple else "Collecting and analysing…")
                    result = InvestigationService(repo, rules).investigate_period(start, end, CollectionService(repo))
                data = data_from_investigation(result, title, include, include_visits=visits)
                if investigation is not None:
                    # The open investigation retains references to its events, findings and gaps.
                    data = deepcopy(data)
            data.title = title
            if simple:  # a plain-language block at the top of the PDF; every technical section stays
                data.plain_summary = plain.report_summary(data.summary, data.findings)
            return data if include else leave_out_computers(data)

        revision = self._revision
        self.create_btn.setEnabled(False)
        self.open_btn.setVisible(False)
        self.status.setProperty("role", "secondary")
        self.status.style().polish(self.status)
        self.status.setText("Preparing preview…")

        def ready(data: ReportData) -> None:
            self.create_btn.setEnabled(True)
            if revision != self._revision:
                self.status.setText("The draft changed. Preview it again to export.")
                return
            self._preview = data
            start = format_local(data.start) if data.start else "unspecified start"
            end = format_local(data.end) if data.end else "unspecified end"
            period = f"{start} to {end}" if data.start or data.end else "No period set for this case"
            files = [name for box, name in ((self.pdf, "report.pdf"), (self.csv, "events.csv"),
                                            (self.json, "report.json")) if box.isChecked()]
            lines = [
                "Computer name: included." if include else
                "Computer name: excluded everywhere. [computer] stands in its place in records, sentences and notes.",
                "Browser visits: excluded." if not visits else
                f"Selected browser visits: {len(data.browser_visits):,} (domain, time, source and origin).",
                "Account names and IDs, device names, file paths, websites and other identifiers can still appear in "
                "Windows records and notes.",
                f"The title is used in the folder name: {report_folder_name(data)}",
                f"Files: {', '.join([*files, 'SHA256SUMS.txt'])}",
                f"Period (local time): {period}", f"Records: {len(data.events):,}",
            ]
            if self.pdf.isChecked() or self.json.isChecked():
                notes = "included" if data.notes.strip() else "none"
                lines.append(f"Report title, findings and coverage included. Case notes: {notes}.")
                if data.case_id:
                    lines.append(f"Case ID: {data.case_id}")
            if self.json.isChecked():
                lines.append("JSON includes parsed event fields, which can contain command lines. Raw XML is excluded.")
            if self.csv.isChecked():
                lines.append("CSV contains event rows" + (" and selected visits" if data.browser_visits else "") +
                             ". It omits the title, case notes, findings and coverage.")
            shown = data.events if self.csv.isChecked() or self.json.isChecked() else data.events[:MAX_TIMELINE_ROWS]
            count = sum(bool(data.event_notes.get(event.event_uid)) for event in shown)
            lines.append(f"Event notes included: {count:,}. Records include IDs and fingerprints.")
            if data.scope_note:
                lines.append(data.scope_note)
            if missing := data.missing_references():
                lines.append(f"Missing supporting records ({len(missing):,}): " + ", ".join(missing))
            if data.browser_visits:
                lines.extend(f"{v['timestamp_utc']}  {v['domain']}  {v['source']} ({v['origin']})" for v in data.browser_visits)
            if self.pdf.isChecked() and len(data.events) > MAX_TIMELINE_ROWS:
                lines.append(f"Records shown in the PDF: {MAX_TIMELINE_ROWS:,}")
            lines.append("Coverage gaps:")
            lines.extend(data.gaps or ["No gaps listed."])
            self.preview.setPlainText("\n".join(lines))
            self.preview.show()
            self.create_btn.hide()
            self.export_btn.show()
            self.status.setText("Review the preview before exporting.")

        run_task(self, self.ctx.db_path, work, ready, self._error, self.status.setText)

    def _export(self) -> None:
        data = self._preview
        if data is None:
            return
        formats = {f for f, c in (("pdf", self.pdf), ("csv", self.csv), ("json", self.json)) if c.isChecked()}
        folder = self.folder
        include = self.include_computer.isChecked()
        self._invalidate()
        self.include_visits.setChecked(False)
        revision = self._revision

        def write(repo, progress):
            out = write_report(data, folder, formats, include)
            files = []
            for p in out.files:
                entry = {"name": p.name, "size": p.stat().st_size}
                if p.name == "SHA256SUMS.txt":
                    entry["sha256"] = out.manifest_digest
                files.append(entry)
            repo.record_report(out.report_id, data.title, str(out.folder), files, data.case_id, data.start, data.end)
            return out

        def done(out: ReportOutput) -> None:
            if revision == self._revision:
                self._privacy_chosen = self._folder_chosen = False
                self._preference_changed("report_include_computer")
                self._preference_changed("report_folder")
            self._done(out)

        self.create_btn.setEnabled(False)
        self.status.setText("Writing files…")
        run_task(self, self.ctx.db_path, write, done, self._error)

    def _done(self, out: ReportOutput) -> None:
        self.last = out
        self.create_btn.setEnabled(True)
        self.open_btn.setVisible(True)
        self.status.setText(f"Report {out.report_id} created and verified. Save a separate receipt in Reports.")
        self.created.emit(out)

    def _error(self, message: str) -> None:
        self.create_btn.setEnabled(True)
        self.status.setProperty("role", "error")
        self.status.style().polish(self.status)
        self.status.setText(message)


class ReportDialog(QDialog):
    def __init__(self, ctx: AppContext, investigation: InvestigationResult | None = None, case_id: str | None = None, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Create report")
        self.setMinimumWidth(560)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 18)
        lay.setSpacing(10)
        lay.addWidget(label("Create report", "section"))
        lay.addWidget(label(
            "PDF and JSON include the report title, findings and case notes. CSV lists records. "
            "Check the preview for identifying details before sharing.", "secondary", wrap=True))
        self.form = ReportForm(ctx, investigation, case_id, self)
        lay.addWidget(self.form)
        close = button("Close")
        close.clicked.connect(self.accept)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(close)
        lay.addLayout(row)
