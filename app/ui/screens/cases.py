"""Cases: saved investigations with notes, findings and bookmarked evidence."""

from __future__ import annotations

import logging
import sqlite3

from PySide6.QtCore import QElapsedTimer, QSize, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QInputDialog,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QSplitter,
    QStackedWidget,
    QStyledItemDelegate,
    QVBoxLayout,
    QWidget,
)

from app.core.text import visible
from app.core.timeutil import format_local, from_utc_iso, utc_now
from app.forensics import plain_language as plain
from app.forensics.chrome_history import split_case_sources
from app.services import recovery
from app.storage.repository import CaseRecord, EventFilter
from app.ui.components.event_table import EventTable, PagedEventModel
from app.ui.components.inspector import Inspector
from app.ui.components.widgets import (
    ChoiceBox,
    EmptyState,
    FlowLayout,
    PageHeader,
    button,
    choose_row,
    divider,
    label,
    literal_auto_text,
    scroll_page,
)
from app.ui.context import AppContext
from app.ui.dialogs.recovery import preserve_copy, save_report_receipt, verify_copy
from app.ui.tasks import run_task

log = logging.getLogger(__name__)

SAVE_PAUSE_MS = 600
SAVE_WITHIN_MS = 3000


class _FittedItem(QStyledItemDelegate):
    """A case is never wider than the list, so a long title ends with an ellipsis instead of being cut."""

    def sizeHint(self, option, index) -> QSize:  # noqa: N802 - Qt override
        return QSize(0, super().sizeHint(option, index).height())


class CasesScreen(QWidget):
    case_renamed = Signal()

    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self.case: CaseRecord | None = None
        self.save_error = ""
        self._health_revision = 0
        self._copy_info = None
        self._copy_path = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 24, 28, 20)
        lay.setSpacing(14)
        header = PageHeader("Cases", "Saved investigations. Your notes are kept apart from the original evidence.")
        new = button("New case", primary=True, shortcut_hint="Ctrl+N")
        new.setShortcut("Ctrl+N")
        new.clicked.connect(self._new_case)
        restore = button("Verify or restore…")
        restore.clicked.connect(lambda: verify_copy(self))
        header.add_action(restore)
        header.add_action(new)
        lay.addWidget(header)

        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        self.list = QListWidget()
        self.list.setItemDelegate(_FittedItem(self.list))
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list.setMinimumWidth(158)
        self.list.setAccessibleName("Cases")
        self.list.currentItemChanged.connect(lambda cur, _p: self._open(cur.data(Qt.ItemDataRole.UserRole) if cur else None))
        split.addWidget(self.list)

        self.stack = QStackedWidget()
        self.none = EmptyState("No case open", "")
        self.stack.addWidget(self.none)
        self.detail = self._build_detail()
        self.stack.addWidget(self.detail)
        split.addWidget(self.stack)
        split.setSizes([260, 900])
        lay.addWidget(split, 1)

        self._save_timer = QTimer(self, singleShot=True)
        self._save_timer.timeout.connect(self._save_text)
        self._unsaved_since = QElapsedTimer()
        ctx.cases_changed.connect(self.reload)
        ctx.data_changed.connect(self._copy_updated)
        ctx.open_case.connect(self.select_case)
        ctx.theme.changed.connect(self.model.set_tokens)
        ctx.detail_changed.connect(self._detail_changed)
        self.model.set_tokens(ctx.theme.tokens)
        self._apply_wording()
        self.reload()

    # --- Simple / Advanced ----------------------------------------------------------------------

    def _apply_wording(self) -> None:
        simple = self.ctx.simple
        self.none.body.setText(
            "Create a case, save an investigation as a case, or add events to a case from the timeline." if simple
            else "Create a case, save an investigation as a case, or add records to a case from the timeline.")
        self.rerun.setText("Look at this period again" if simple else "Investigate this period again")
        self.notes_heading.setText("Your notes" if simple else "Investigator notes")
        self.summary_heading.setText("What Marked found when you saved this" if simple else "Summary at the time of saving")
        self.findings_heading.setText("Worth checking" if simple else "Findings")
        self.table.set_simple(simple)

    def _detail_changed(self, _simple: bool) -> None:
        """Only wording changes. The title and notes editors are not touched, so nothing being typed is lost."""
        self._apply_wording()
        for i in range(self.list.count()):
            item = self.list.item(i)
            c = item.data(Qt.ItemDataRole.UserRole + 1)
            if c is not None:
                item.setText(self._item_text(*c))
        if self.case is not None:
            self._fill_saved_text()
            self._evidence_title()

    def _item_text(self, title: str, case_id: str, count: int, status: str) -> str:
        noun = ("event" if self.ctx.simple else "record") + ("" if count == 1 else "s")
        return visible(f"{title}\n{case_id}   {count} {noun}   {status}")

    def _build_detail(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(4, 0, 0, 0)
        lay.setSpacing(10)
        top = QHBoxLayout()
        from PySide6.QtWidgets import QLineEdit

        self.title = QLineEdit()
        self.title.setProperty("role", "titleedit")
        self.title.setAccessibleName("Case title")
        self.title.textChanged.connect(self._queue_save)  # not textEdited: dictation and screen readers set the text
        self.status = ChoiceBox()
        self.status.addItem("Open", "open")
        self.status.addItem("Closed", "closed")
        self.status.currentIndexChanged.connect(self._status_changed)
        top.addWidget(self.title, 1)
        top.addWidget(self.status)
        lay.addLayout(top)
        self.meta = label("", "monomuted", wrap=True, selectable=True)
        lay.addWidget(self.meta)
        actions = FlowLayout(h_spacing=8)
        self.rerun = button("")
        self.rerun.clicked.connect(self._rerun)
        self.resume_view = button("Open bookmarked Timeline")
        self.resume_view.clicked.connect(self._resume_view)
        report = button("Create report…")
        report.clicked.connect(self._report)
        delete = button("Delete case…", danger=True)
        delete.clicked.connect(self._delete)
        actions.addWidget(self.rerun)
        actions.addWidget(self.resume_view)
        preserve = button("Preserve case…")
        preserve.clicked.connect(self._preserve)
        actions.addWidget(preserve)
        actions.addWidget(report)
        actions.addWidget(delete)
        lay.addLayout(actions)

        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 8, 0)
        ll.setSpacing(8)
        self.notes_heading = label("", "subsection")
        ll.addWidget(self.notes_heading)
        self.notes = QPlainTextEdit()
        self.notes.setPlaceholderText("What you were investigating, what you checked, what you concluded.")
        self.notes.setAccessibleName("Investigator notes")
        self.notes.textChanged.connect(self._queue_save)
        self.notes.setMinimumHeight(130)
        ll.addWidget(self.notes)
        self.saved = label("", "caption")
        ll.addWidget(self.saved)
        # What matters first: what to check, then where the copies are, then the longer summary.
        ll.addWidget(divider())
        self.findings_heading = label("", "subsection")
        ll.addWidget(self.findings_heading)
        self.findings = label("", "body", wrap=True, selectable=True)
        ll.addWidget(self.findings)
        ll.addWidget(divider())
        ll.addWidget(label("Copies and receipts", "subsection"))
        self.copy_status = label("", "secondary", wrap=True, selectable=True)
        ll.addWidget(self.copy_status)
        copies = FlowLayout(h_spacing=6, v_spacing=6)
        self.check_copy = button("Check destination", compact=True)
        self.check_copy.clicked.connect(self._check_destination)
        copies.addWidget(self.check_copy)
        receipt = button("Save report receipt…", compact=True)
        receipt.clicked.connect(self._receipt)
        copies.addWidget(receipt)
        ll.addLayout(copies)
        ll.addWidget(divider())
        self.summary_heading = label("", "subsection", wrap=True)
        ll.addWidget(self.summary_heading)
        self.summary = label("", "secondary", wrap=True, selectable=True)
        ll.addWidget(self.summary)
        ll.addStretch(1)
        notes_page = scroll_page(left)
        notes_page.setMinimumWidth(240)
        split.addWidget(notes_page)

        right = QSplitter(Qt.Orientation.Vertical)
        right.setChildrenCollapsible(False)
        box = QWidget()
        bl = QVBoxLayout(box)
        bl.setContentsMargins(0, 0, 0, 0)
        bl.setSpacing(6)
        row = FlowLayout(h_spacing=6)
        self.evidence_label = label("Evidence", "subsection")
        self._evidence_counts = (0, 0)
        row.addWidget(self.evidence_label)
        note = button("Edit note…", compact=True)
        note.clicked.connect(self._edit_note)
        remove = button("Remove from case", compact=True)
        remove.clicked.connect(self._remove_selected)
        row.addWidget(note)
        row.addWidget(remove)
        bl.addLayout(row)
        self.model = PagedEventModel(self.ctx.repo, self)
        self.model.newest_first = False
        self.table = EventTable(self.model, compact=True)
        bl.addWidget(self.table)
        right.addWidget(box)
        self.inspector = Inspector(self.ctx)
        self.table.event_selected.connect(self.inspector.show_event)
        right.addWidget(self.inspector)
        right.setSizes([300, 380])
        split.addWidget(right)
        split.setSizes([360, 620])
        lay.addWidget(split, 1)
        return w

    # --- data -----------------------------------------------------------------------------------

    def reload(self) -> None:
        current = self.case.case_id if self.case else None
        selected_row = -1
        self.list.blockSignals(True)
        self.list.clear()
        for c in self.ctx.repo.list_cases():
            item = QListWidgetItem(self._item_text(c.title, c.case_id, c.event_count, c.status))
            item.setData(Qt.ItemDataRole.UserRole, c.case_id)
            item.setData(Qt.ItemDataRole.UserRole + 1, (c.title, c.case_id, c.event_count, c.status))
            item.setToolTip(literal_auto_text(f"{c.title}\nUpdated {format_local(c.updated_at, False)}"))
            self.list.addItem(item)
            if c.case_id == current:
                selected_row = self.list.row(item)
        if selected_row >= 0:
            choose_row(self.list, selected_row)
        self.list.blockSignals(False)
        self.list.setVisible(self.list.count() > 0)  # without a case it would only be an empty box
        if selected_row >= 0:
            self._open(current, remember=False)
        elif current or self.list.count() == 0:
            self._save_timer.stop()
            self.case = None
            self.inspector.show_event(None)
            self.model.notes = {}
            self.model.refresh(EventFilter(uids=()))
            self.stack.setCurrentWidget(self.none)

    def select_case(self, case_id: str) -> None:
        for i in range(self.list.count()):
            if self.list.item(i).data(Qt.ItemDataRole.UserRole) == case_id:
                if self.list.currentRow() != i:
                    choose_row(self.list, i)
                elif self.case is None or self.case.case_id != case_id:
                    self._open(case_id)
                return

    def _open(self, case_id: str | None, *, remember: bool = True) -> None:
        if not self._save_text():
            self._reselect()  # stay with the words that could not be written
            return
        self.case = self.ctx.repo.get_case(case_id) if case_id else None
        if self.case is None:
            self.stack.setCurrentWidget(self.none)
            return
        c = self.case
        if remember:
            previous = self.ctx.prefs.get("recent_case_ids")
            self.ctx.prefs.set("recent_case_ids", [c.case_id, *(i for i in previous if i != c.case_id)][:3])
        self.stack.setCurrentWidget(self.detail)
        for w in (self.title, self.notes, self.status):
            w.blockSignals(True)
        self.title.setText(c.title)
        self.notes.setPlainText(c.notes)
        self.status.setCurrentIndex(max(0, self.status.findData(c.status)))
        for w in (self.title, self.notes, self.status):
            w.blockSignals(False)
        period = (f"{format_local(c.investigation_start, False)} to {format_local(c.investigation_end, False)}"
                  if c.investigation_start and c.investigation_end else "no period set")
        self.meta.setText(f"{c.case_id}     created {format_local(c.created_at, False)}     period {period}")
        self.rerun.setEnabled(bool(c.investigation_start and c.investigation_end))
        self.resume_view.setVisible(self.ctx.repo.case_view(c.case_id) is not None)
        self._fill_saved_text()
        self.saved.setText(f"Saved {format_local(c.updated_at)}")
        self._load_evidence()

    def _fill_saved_text(self) -> None:
        """The summary and findings as saved. Simple mode rewords them; the stored text is unchanged."""
        c = self.case
        if c is None:
            return
        simple = self.ctx.simple
        lines = [x for x in c.summary.split("\n") if x.strip()] + c.coverage_gaps
        _, visits = split_case_sources(c.evidence_sources)
        lines.extend(v.display() for v in visits)
        self.summary.setText("\n\n".join(plain.plain_text(x) if simple else x for x in lines) or "No summary saved.")
        self.findings.setText("\n".join(
            f"{plain.severity_label(f.severity, simple)}:  {plain.finding_title(f) if simple else f.title}"
            for f in c.findings) or ("Nothing was worth checking." if simple else "No findings saved."))

    def _evidence_title(self) -> None:
        simple = self.ctx.simple
        n, missing = self._evidence_counts
        noun = "Events" if simple else "Evidence"
        self.evidence_label.setText(f"{noun} ({n:,} of {n + missing:,} available)" if missing else f"{noun} ({n:,})")
        self.evidence_label.setToolTip(
            f"{missing} {'event' if simple else 'record'}{'s' if missing != 1 else ''} in this case "
            f"{'is' if missing == 1 else 'are'} unavailable in local history." if missing else "")

    def _load_evidence(self) -> None:
        if not self.case:
            return
        case_id = self.case.case_id
        self.inspector.case_id = case_id
        self.model.notes = self.ctx.repo.case_event_notes(case_id, nonempty_only=True)
        self.model.refresh(EventFilter(case_id=case_id))
        self._evidence_counts = (self.model.total, max(0, self.case.event_count - self.model.total))
        self._evidence_title()
        self.inspector.show_event(None)
        self._refresh_copy()

    def _copy_updated(self):
        # Routine collections emit data_changed too. Avoid rescanning unchanged case links.
        if self.case and self.ctx.repo.get_setting(f"recovery_copy:{self.case.case_id}") != self._copy_info:
            self._refresh_copy()

    def _refresh_copy(self):
        cid = self.case.case_id
        self._health_revision += 1
        revision = self._health_revision
        self._copy_info = self.ctx.repo.get_setting(f"recovery_copy:{cid}")
        self._copy_path = None
        self.check_copy.hide()
        self.check_copy.setEnabled(True)
        if not self._copy_info:
            self.copy_status.setText("No verified copy recorded for this case.")
            return
        self.copy_status.setText("Checking saved case details…")

        def current():
            return self.case and self.case.case_id == cid and revision == self._health_revision

        def done(health):
            if not current():
                return
            lines = []
            if health.failed:
                lines.append(f"Last copy attempt failed {format_local(from_utc_iso(health.failed))}.")
            if health.verified:
                lines.append(f"Last verified copy · {format_local(from_utc_iso(health.verified))}")
                lines.append("Changed since then: " + ", ".join(health.changes) if health.changes
                             else "Case details, links and notes unchanged.")
                lines.append("Destination not checked.")
                self._copy_path = health.path
                self.check_copy.show()
            else:
                lines.append("No verified copy recorded for this case.")
            self.copy_status.setText("\n".join(lines))

        def failed(_):
            if current():
                self.copy_status.setText("Could not check the saved case details.")

        run_task(self, self.ctx.db_path, lambda repo, _: recovery.copy_health(repo, cid), done, failed)

    def _check_destination(self):
        path = self._copy_path
        if not self.case or not path:
            return
        revision = self._health_revision
        self.check_copy.setEnabled(False)

        def finish(message):
            if self.case and revision == self._health_revision:
                self.check_copy.setEnabled(True)
                summary = self.copy_status.text().rsplit("\n", 1)[0]
                self.copy_status.setText(f"{summary}\nChecked {format_local(utc_now())} · {message}")
                QMessageBox.information(self, "Recovery destination", literal_auto_text(f"{message}\n\n{path}"))

        run_task(self, self.ctx.db_path, lambda _repo, _: recovery.destination_status(path),
                 finish, lambda _: finish("Could not check the destination."))

    def _queue_save(self, _text: str = "") -> None:
        """Save in the first pause, and at the latest SAVE_WITHIN_MS after the first unsaved key."""
        if not self._save_timer.isActive():
            self._unsaved_since.start()
        self._save_timer.start(max(0, min(SAVE_PAUSE_MS, SAVE_WITHIN_MS - self._unsaved_since.elapsed())))

    def hideEvent(self, event) -> None:  # noqa: N802 - another page, the tray or the viewing lock
        self._save_text()
        super().hideEvent(event)

    def _reselect(self) -> None:
        self.list.blockSignals(True)
        for i in range(self.list.count()):
            if self.case and self.list.item(i).data(Qt.ItemDataRole.UserRole) == self.case.case_id:
                choose_row(self.list, i)
        self.list.blockSignals(False)

    def _save_text(self) -> bool:
        """Write the title and notes. False means they are still only on screen, and `save_error` says why."""
        self.save_error = ""
        self._save_timer.stop()
        if self.case is None:
            return True
        title, notes = self.title.text().strip() or "Untitled case", self.notes.toPlainText()
        if title != self.case.title or notes != self.case.notes:
            renamed = title != self.case.title
            try:
                self.ctx.repo.update_case(self.case.case_id, title=title, notes=notes)
            except (sqlite3.Error, OSError) as exc:
                log.exception("Case notes could not be saved")
                self.save_error = str(exc)
                self.saved.setText(f"Not saved yet: {exc}")
                self.ctx.status_message.emit("Your notes are not saved yet. Keep this window open and try again.")
                return False
            self.case.title, self.case.notes = title, notes
            self.saved.setText("Saved")
            self._refresh_copy()
            for i in range(self.list.count()):
                item = self.list.item(i)
                if item.data(Qt.ItemDataRole.UserRole) != self.case.case_id:
                    continue
                item.setText(self._item_text(title, self.case.case_id, self.case.event_count, self.case.status))
                item.setData(Qt.ItemDataRole.UserRole + 1, (title, self.case.case_id, self.case.event_count, self.case.status))
                updated = self.ctx.repo.get_case(self.case.case_id)
                if updated:
                    self.case.updated_at = updated.updated_at
                item.setToolTip(literal_auto_text(f"{title}\nUpdated {format_local(self.case.updated_at, False)}"))
                break
            if renamed:
                self.case_renamed.emit()
        return True

    def _status_changed(self) -> None:
        if self.case:
            self.ctx.repo.update_case(self.case.case_id, status=self.status.currentData())
            self.case.status = self.status.currentData()
            self.reload()

    # --- actions --------------------------------------------------------------------------------

    def _new_case(self) -> None:
        title, ok = QInputDialog.getText(self, "New case", "Case title")
        if ok and title.strip():
            case_id = self.ctx.repo.create_case(title.strip())
            self.reload()
            self.select_case(case_id)

    def _delete(self) -> None:
        if not self.case:
            return
        self._save_text()
        versions = self.ctx.repo.case_versions()
        case_id = self.case.case_id
        answer = QMessageBox.question(
            self, "Delete case",
            literal_auto_text(f"Delete \"{self.case.title}\" and its notes? The collected records stay in your history. "
                              "This cannot be undone."),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel, QMessageBox.StandardButton.Cancel,
        )
        if answer == QMessageBox.StandardButton.Yes and self.ctx.approve(
                self, "delete_case", f"Delete saved case {case_id} and its notes?"):
            # the delete ends with a disk scrub that may wait on other connections: keep it off the UI thread
            run_task(self, self.ctx.db_path, lambda repo, _p: repo.delete_cases([case_id], expected=versions),
                     lambda _r: self.ctx.cases_changed.emit(),
                     lambda m: self.ctx.status_message.emit(f"The case could not be deleted: {m}"))

    def _remove_selected(self) -> None:
        if not self.case:
            return
        self._save_text()
        case_id = self.case.case_id
        version = self.ctx.repo.case_versions().get(case_id)
        selected = self.table.selected_events()
        if not selected or not self.ctx.approve(
                self, "remove_evidence", f"Remove {len(selected)} evidence links from case {case_id}?"):
            return
        with self.ctx.repo._write_transaction():
            if version is None or self.ctx.repo.case_versions().get(case_id) != version:
                self.ctx.status_message.emit("This case changed. Review the selection again.")
                return
            for e in selected:
                self.ctx.repo.remove_case_event(case_id, e.event_uid)
        self.reload()

    def _edit_note(self) -> None:
        events = self.table.selected_events()
        if not self.case or len(events) != 1:
            self.ctx.status_message.emit("Select one event to edit its note" if self.ctx.simple
                                         else "Select one record to edit its note")
            return
        e = events[0]
        text, ok = QInputDialog.getText(self, "Evidence note", "Note for this event" if self.ctx.simple else "Note for this record",
                                        text=self.model.notes.get(e.event_uid, ""))
        if ok:
            self.ctx.repo.set_case_event_note(self.case.case_id, e.event_uid, text.strip())
            self._load_evidence()

    def _rerun(self) -> None:
        if self.case and self.case.investigation_start and self.case.investigation_end:
            self.ctx.investigate_range.emit(self.case.investigation_start, self.case.investigation_end)

    def _preserve(self):
        if self.case:
            self._save_text()
            preserve_copy(self, case_id=self.case.case_id)

    def _resume_view(self) -> None:
        if self.case:
            self.ctx.restore_case_view.emit(self.case.case_id)

    def _receipt(self):
        if self.case:
            save_report_receipt(self, self.case.case_id)

    def _report(self) -> None:
        if not self.case:
            return
        self._save_text()
        from app.ui.dialogs.report_dialog import ReportDialog

        ReportDialog(self.ctx, case_id=self.case.case_id, parent=self).exec()
