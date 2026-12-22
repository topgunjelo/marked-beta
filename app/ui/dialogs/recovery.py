"""Owner-controlled recovery packages for a reviewed period or saved case."""
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFileDialog, QInputDialog, QLineEdit, QMessageBox

from app.reporting.exports import write_receipt
from app.services import recovery
from app.ui.components.widgets import literal_auto_text
from app.ui.tasks import run_task


def confirm_key(owner, key):
    box = QMessageBox(owner)
    box.setWindowTitle("Save your recovery key")
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(f"Save this key separately from your copy. Marked cannot replace a lost key.\n\n{key}")
    box.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse |
                                Qt.TextInteractionFlag.TextSelectableByKeyboard)
    box.setInformativeText("Next, enter the key from where you saved it.")
    box.setStandardButtons(QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel)
    if box.exec() != QMessageBox.StandardButton.Ok:
        return False
    entered, ok = QInputDialog.getText(owner, "Check your saved key", "Enter or paste your saved recovery key.",
                                       QLineEdit.EchoMode.Password)
    if ok and entered != key:
        QMessageBox.information(owner, "Keys do not match", "No copy was made. Start again and save the new key.")
    return ok and entered == key


def save_report_receipt(owner, case_id):
    receipts = recovery.report_receipts(owner.ctx.repo, case_id)
    if not receipts:
        QMessageBox.information(owner, "No receipt available",
                                "Create a new report for this case to save its fingerprint separately.")
        return
    report, ok = QInputDialog.getItem(owner, "Save a report receipt",
                                      "Choose a report. Keep its receipt apart from the report files.\n"
                                      "A checksum cannot restore a missing file or prove who created it.",
                                      list(receipts), 0, False)
    if not ok:
        return
    name, _ = QFileDialog.getSaveFileName(owner, "Save receipt separately", f"{report}-receipt.txt", "Text (*.txt)")
    if not name:
        return
    path = Path(name)
    if not path.suffix:
        path = path.with_suffix(".txt")

    def write(_repo, _progress):
        digest, folder = receipts[report]
        if path.resolve().is_relative_to(folder.resolve()):
            raise ValueError("Choose a location outside the report folder.")
        write_receipt(path, digest)

    run_task(owner, owner.ctx.db_path, write,
             lambda _: QMessageBox.information(owner, "Receipt saved", f"Saved the export fingerprint for {report}."),
             lambda m: QMessageBox.warning(owner, "Could not save receipt", literal_auto_text(m)))


def preserve_copy(owner, *, case_id=None, investigation=None):
    name, _ = QFileDialog.getSaveFileName(owner, "Preserve a copy on independent storage", "", "Marked recovery (*.markedcopy)")
    if not name:
        return
    path = Path(name)
    if not path.suffix:
        path = path.with_suffix(recovery.SUFFIX)
    case = owner.ctx.repo.get_case(case_id) if case_id else None
    if investigation is None and case is None:
        return
    visits = (len(investigation.browser_visits) if investigation is not None else
              sum(len(s.get("visits", [])) for s in case.evidence_sources if s.get("key") == "approved_chrome_visits_v1"))
    count = len(investigation.events) if investigation is not None else case.event_count
    if QMessageBox.question(owner, "Preserve this evidence?",
                            f"Include {count:,} reviewed or linked records, supporting records, original data, "
                            f"case notes, findings, coverage and {visits:,} approved browser visits? "
                            "Keep the copy on separate storage and the recovery key separately.",
                            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                            QMessageBox.StandardButton.Cancel) != QMessageBox.StandardButton.Yes:
        return
    key = recovery.new_key()
    if not confirm_key(owner, key):
        return

    def work(repo, _):
        try:
            saved = recovery.snapshot(repo, case_id=case_id, investigation=investigation)
        except Exception:
            recovery.record_copy_failure(repo, case_id)
            raise
        recovery.preserve(repo, saved, path, key)
        return len(saved.records)

    def done(count):
        owner.ctx.data_changed.emit()
        QMessageBox.information(owner, "Copy verified", f"Records in the encrypted copy: {count:,}.\n"
                                "To rehearse recovery, open Cases on another PC with a fresh profile. "
                                "Choose Verify or restore and use the separately saved key. "
                                "You can review the copy without restoring it.")

    def failed(message):
        owner.ctx.data_changed.emit()
        QMessageBox.warning(owner, "Could not preserve evidence", literal_auto_text(message))

    run_task(owner, owner.ctx.db_path, work, done, failed)


def verify_copy(owner):
    name, _ = QFileDialog.getOpenFileName(owner, "Verify or restore a copy", "", "Marked recovery (*.markedcopy)")
    if not name:
        return
    key, ok = QInputDialog.getText(owner, "Recovery key", "Enter your separately saved key. A lost key cannot be replaced.",
                                   QLineEdit.EchoMode.Password)
    if not ok or not key:
        return

    def compare(repo, _):
        saved = recovery.verify(Path(name), key)
        return saved, recovery.compare(repo, saved)

    def preview(result):
        saved, comparison = result
        m = saved.manifest
        lines = [
            m["title"],
            f"{m['start'] or 'Unspecified start'} to {m['end'] or 'unspecified end'}",
            f"Verified records: {len(saved.records):,} · Exact matches here: {comparison.exact:,}",
            f"Missing from this profile: {len(comparison.missing):,}",
        ]
        if comparison.case_unavailable:
            lines.append("No matching case here to compare notes and links.")
        else:
            scope = "case" if m["case_id"] else "period"
            lines.append(f"Additional records in this {scope}: {comparison.additional:,}")
            if m["case_id"]:
                lines.append(f"Changed notes: {comparison.note_changes:,} · Missing case links: {comparison.missing_links:,}")
        if comparison.recollected:
            lines.append(f"{len(comparison.recollected):,} match the evidence but have different collection details. "
                         "Each case keeps its original details.")
        box = QMessageBox(owner)
        box.setWindowTitle("Verified recovery copy")
        if comparison.conflicts:
            lines.append(f"Restore stopped. {len(comparison.conflicts):,} records have the same ID but different "
                         "evidence. Keep both copies and restore in a clean profile. Nothing has changed.")
            box.setStandardButtons(QMessageBox.StandardButton.Close)
        else:
            lines.append("Restore into a separate case? Newly restored records stay out of this PC's activity "
                         "until collected locally.")
            box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
            box.setDefaultButton(QMessageBox.StandardButton.Cancel)
        box.setText(literal_auto_text("\n".join(lines)))
        if comparison.details:
            box.setDetailedText("\n".join(comparison.details))
        if box.exec() == QMessageBox.StandardButton.Yes:
            def done(cid):
                owner.ctx.data_changed.emit()
                owner.ctx.cases_changed.emit()
                owner.ctx.open_case.emit(cid)
            run_task(owner, owner.ctx.db_path, lambda repo, _: recovery.restore(repo, saved), done, failed)

    def failed(message):
        QMessageBox.warning(owner, "Recovery unavailable", literal_auto_text(message))

    run_task(owner, owner.ctx.db_path, compare, preview, failed)
