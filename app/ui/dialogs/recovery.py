"""Owner-controlled recovery packages for a reviewed period or saved case."""
import json
from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QInputDialog, QLineEdit, QMessageBox

from app.services import recovery
from app.ui.components.widgets import literal_auto_text
from app.ui.tasks import run_task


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
    entered, ok = QInputDialog.getText(owner, "Keep your recovery key",
                                       "Save this generated key separately, then confirm to create the encrypted copy.",
                                       text=key)
    if not ok:
        return
    if entered != key:
        QMessageBox.information(owner, "Recovery key changed", "Start again and keep the generated key as shown.")
        return

    def work(repo, _):
        saved = recovery.snapshot(repo, case_id=case_id, investigation=investigation)
        recovery.preserve(repo, saved, path, key)
        return len(saved.records)

    def done(count):
        owner.ctx.data_changed.emit()
        QMessageBox.information(owner, "Copy verified", f"The encrypted copy contains {count:,} records.")

    run_task(owner, owner.ctx.db_path, work, done,
             lambda m: QMessageBox.warning(owner, "Could not preserve evidence", literal_auto_text(m)))


def verify_copy(owner):
    name, _ = QFileDialog.getOpenFileName(owner, "Verify or restore a copy", "", "Marked recovery (*.markedcopy)")
    if not name:
        return
    key, ok = QInputDialog.getText(owner, "Recovery key", "Enter the recovery key saved with this copy.",
                                   QLineEdit.EchoMode.Password)
    if not ok or not key:
        return

    def compare(repo, _):
        saved = recovery.verify(Path(name), key)
        same = 0
        different, missing = [], []
        with repo.read_snapshot():
            for uid, record in saved.records.items():
                row = repo.conn.execute("SELECT * FROM events WHERE event_uid=?", (uid,)).fetchone()
                if row is not None:
                    if all(row[k] == v for k, v in record["event"].items()):
                        same += 1
                    else:
                        different.append(uid)
                else:
                    missing.append(uid)
            manifest = saved.manifest
            if manifest["case_id"]:
                current = set(repo.case_event_uids(manifest["case_id"]))
            elif manifest["start"] and manifest["end"]:
                # Count local-only rows in this same period without loading an unlimited set into memory.
                rows = repo.conn.execute(
                    "SELECT COUNT(*) FROM events WHERE timestamp_utc BETWEEN ? AND ? AND event_uid NOT IN "
                    "(SELECT value FROM json_each(?))", (manifest["start"], manifest["end"], json.dumps(list(saved.records))))
                return saved, same, different, missing, rows.fetchone()[0]
            else:
                current = set()
        return saved, same, different, missing, len(current.difference(saved.records))

    def preview(result):
        saved, same, different, missing, additional = result
        m = saved.manifest
        msg = (f"{m['title']}\n{m['start'] or 'Unspecified start'} to {m['end'] or 'unspecified end'}\n"
               f"{len(saved.records):,} records in the authenticated copy\n"
               f"{same:,} match this PC · {len(different):,} differ · {len(missing):,} missing\n"
               f"{additional:,} additional local records in the case or period.\n\n"
               "Restore into a separate case?")
        box = QMessageBox(owner)
        box.setWindowTitle("Verified recovery copy")
        box.setText(literal_auto_text(msg))
        if different or missing:
            box.setDetailedText("\n".join([*(f"Different · {uid}" for uid in different),
                                           *(f"Missing · {uid}" for uid in missing)]))
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(QMessageBox.StandardButton.Cancel)
        if box.exec() == QMessageBox.StandardButton.Yes:
            def done(cid):
                owner.ctx.data_changed.emit()
                owner.ctx.cases_changed.emit()
                owner.ctx.open_case.emit(cid)
            run_task(owner, owner.ctx.db_path, lambda repo, _: recovery.restore(repo, saved), done, failed)

    def failed(message):
        QMessageBox.warning(owner, "Recovery unavailable", literal_auto_text(message))

    run_task(owner, owner.ctx.db_path, compare, preview, failed)
