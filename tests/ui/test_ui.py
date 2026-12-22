"""UI behaviour with pytest-qt. Uses a temporary database seeded with TEST FIXTURES."""

from __future__ import annotations

import csv
import json
from datetime import timedelta

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, Qt, QThreadPool
from PySide6.QtWidgets import QFileDialog, QInputDialog

from app.core.timeutil import format_local, to_utc_iso
from app.services.collection import CollectionResult
from app.services.investigation import InvestigationService
from app.storage.repository import EventFilter
from app.ui.context import AppContext
from app.ui.dialogs.add_to_case import NEW, AddToCaseDialog
from app.ui.dialogs.report_dialog import ReportDialog
from app.ui.fonts import load_fonts
from app.ui.screens.investigate import to_qdt
from app.ui.theme import ThemeManager
from tests.fixtures import BASE, failed, lock, logon, usb


@pytest.fixture
def window(qtbot, qapp, repo, db_path):
    load_fonts()
    repo.set_setting("onboarded", True)
    repo.insert_events([lock(0), *[failed(30 + i * 0.5) for i in range(5)], logon(33), usb(40), lock(120, locked=False)])
    theme = ThemeManager(qapp, "light")
    theme.apply()
    ctx = AppContext(repo, db_path, theme)
    from app.ui.main_window import MainWindow

    w = MainWindow(ctx)
    w.show()
    qtbot.waitExposed(w)
    yield w
    w._shutdown()
    w.hide()
    w.deleteLater()  # destroy pending timers before the database fixture closes
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    QThreadPool.globalInstance().waitForDone(10_000)


def test_navigation_by_click_and_keyboard(window, qtbot):
    qtbot.mouseClick(window.nav["cases"], Qt.MouseButton.LeftButton)
    assert window.pages.currentWidget() is window.screens["cases"]
    qtbot.keyClick(window, Qt.Key.Key_2, Qt.KeyboardModifier.ControlModifier)
    assert window.pages.currentWidget() is window.screens["timeline"]
    assert window.nav["timeline"].isChecked() and not window.nav["cases"].isChecked()
    qtbot.keyClick(window, Qt.Key.Key_Comma, Qt.KeyboardModifier.ControlModifier)
    assert window.pages.currentWidget() is window.screens["settings"]


def test_theme_switch_applies_everywhere_and_persists(window, qtbot, qapp):
    window.go("settings")
    settings = window.screens["settings"]
    qtbot.mouseClick(settings.theme.buttons["dark"], Qt.MouseButton.LeftButton)
    assert window.ctx.theme.tokens.name == "dark"
    assert "#111215" in qapp.styleSheet()
    assert window.ctx.prefs.get("theme") == "dark"
    qtbot.mouseClick(settings.theme.buttons["light"], Qt.MouseButton.LeftButton)
    assert "#F5F5F7" in qapp.styleSheet() and window.ctx.theme.tokens.name == "light"


def test_timeline_search_filters_and_inspector_shows_evidence(window, qtbot):
    window.go("timeline")
    tl = window.screens["timeline"]
    tl.period.setCurrentIndex(0)  # all time
    qtbot.waitUntil(lambda: tl.model.total == 9)
    tl.search.setText("wrong password")
    qtbot.waitUntil(lambda: tl.model.total == 5, timeout=2000)
    tl.table.selectRow(0)
    assert "wrong password" in tl.inspector.title.text()
    assert "SHA-256" in tl.inspector.integrity.text()
    uid = tl.inspector.current.event_uid
    tl.inspector.toggle_bookmark()
    assert window.ctx.repo.is_bookmarked(uid)
    tl.search.clear()
    tl.bookmarked.setChecked(True)
    qtbot.waitUntil(lambda: tl.model.total == 1, timeout=2000)


def test_background_toggle_hides_service_activity(window, qtbot):
    window.ctx.repo.insert_events([logon(50, user="SYSTEM", logon_type=5)])
    tl = window.screens["timeline"]
    window.go("timeline")
    tl.period.setCurrentIndex(0)
    tl.background.setChecked(False)
    qtbot.waitUntil(lambda: tl.model.total == 9)
    tl.background.setChecked(True)
    qtbot.waitUntil(lambda: tl.model.total == 10)


def test_add_to_case_dialog_creates_case(window, qtbot):
    events = window.ctx.repo.load_events(EventFilter(categories={"device"}))
    dlg = AddToCaseDialog(window.ctx.repo, events)
    qtbot.addWidget(dlg)
    dlg.combo.setCurrentIndex(dlg.combo.findData(NEW))
    dlg.title.setText("USB question")
    dlg.note.setText("Not my drive?")
    dlg._accept()
    case = window.ctx.repo.get_case(dlg.case_id)
    assert case.title == "USB question" and case.event_count == 1
    assert window.ctx.repo.case_event_notes(dlg.case_id) == {events[0].event_uid: "Not my drive?"}


def test_investigation_to_case_to_notes(window, qtbot, monkeypatch):
    inv = window.screens["investigate"]
    window.ctx.investigate_range.emit(BASE - timedelta(minutes=5), BASE + timedelta(hours=2, minutes=5))
    assert window.pages.currentWidget() is inv
    qtbot.waitUntil(lambda: inv.result is not None, timeout=30_000)
    rules = {f.rule_id for f in inv.result.findings}
    assert {"R001", "R002", "R004"} <= rules
    assert inv.save_btn.isEnabled()
    monkeypatch.setattr(QInputDialog, "getText", lambda *a, **k: ("Library afternoon", True))
    inv._save_case()
    qtbot.waitUntil(lambda: window.pages.currentWidget() is window.screens["cases"])
    cases = window.screens["cases"]
    assert cases.case is not None and cases.case.title == "Library afternoon"
    assert cases.model.rowCount() == len(inv.result.events)
    qtbot.keyClicks(cases.notes, "Checked with staff.")
    qtbot.waitUntil(lambda: window.ctx.repo.get_case(cases.case.case_id).notes == "Checked with staff.", timeout=3000)


def test_report_form_writes_verified_files(window, qtbot, tmp_path):
    repo = window.ctx.repo
    end = BASE + timedelta(hours=2)
    cid = repo.create_case("Report me", BASE, end)
    first, second = repo.load_events(EventFilter())[:2]
    repo.add_case_events(cid, [first.event_uid])
    window.ctx.cases_changed.emit()
    form = window.screens["reports"].form
    window.go("settings")
    window.screens["settings"].include_computer.click()
    window.ctx.prefs.set("report_folder", str(tmp_path))
    window.go("reports")
    assert not form.include_computer.isChecked()
    assert form.folder_label.text() == str(tmp_path)
    form.mode_case.setChecked(True)
    form.case_combo.setCurrentIndex(form.case_combo.findData(cid))
    form.title.setText("Report me")
    form.create_btn.click()
    qtbot.waitUntil(form.export_btn.isVisible)
    preview = form.preview.toPlainText()
    assert f"{format_local(BASE)} to {format_local(end)}" in preview
    assert "Records: 1" in preview and "Computer name: excluded" in preview
    assert form.last is None and repo.list_reports() == []
    assert not list(tmp_path.rglob("SHA256SUMS.txt"))
    repo.add_case_events(cid, [second.event_uid])
    window.ctx.cases_changed.emit()
    form.export_btn.click()
    qtbot.waitUntil(lambda: form.last is not None, timeout=30_000)
    names = {p.name for p in form.last.files}
    assert {"report.pdf", "events.csv", "report.json", "SHA256SUMS.txt"} == names
    assert "verified" in form.status.text()
    assert form.last.folder.parent == tmp_path
    reports = window.screens["reports"]
    reports.table.selectRow(0)
    reports.verify_btn.click()
    qtbot.waitUntil(lambda: "saved in Marked at export" in reports.verify_label.text())
    doc = json.loads((form.last.folder / "report.json").read_text(encoding="utf-8"))
    assert doc["computer"] is None
    assert [(e["event_uid"], e["computer"]) for e in doc["events"]] == [(first.event_uid, "")]
    with (form.last.folder / "events.csv").open(encoding="utf-8-sig", newline="") as stream:
        assert [r["computer"] for r in csv.DictReader(stream)] == [""]


@pytest.mark.parametrize("source", ["cases", "investigate"])
def test_report_dialog_exports_reviewed_snapshot_with_draft_overrides(window, qtbot, monkeypatch, tmp_path, source):
    repo, prefs = window.ctx.repo, window.ctx.prefs
    prefs.set("report_folder", str(tmp_path / "default"))
    prefs.set("report_include_computer", False)
    window.go(source)
    screen = window.screens[source]
    dialogs = []

    def show_dialog(dialog):
        dialogs.append(dialog)
        dialog.show()

    monkeypatch.setattr(ReportDialog, "exec", show_dialog)
    end = BASE + timedelta(hours=1)
    if source == "cases":
        case_id = repo.create_case("No assigned period")
        window.ctx.cases_changed.emit()
        screen.select_case(case_id)
        expected_uids, gaps = [], []
    else:
        result = InvestigationService(repo).investigate(BASE, end)
        screen.result = result
        expected_uids = [e.event_uid for e in result.notable_events]
        gaps = result.gaps.copy()
        assert gaps
    screen._report()
    form = dialogs[0].form
    form.include_computer.click()
    chosen = tmp_path / "draft"
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *args: str(chosen))
    form._pick_folder()
    prefs.set("report_folder", str(tmp_path / "next"))
    prefs.set("report_include_computer", True)
    prefs.set("report_include_computer", False)
    assert form.include_computer.isChecked() and form.folder == chosen
    form.create_btn.click()
    qtbot.waitUntil(form.export_btn.isVisible)
    preview = form.preview.toPlainText()
    assert f"Records: {len(expected_uids)}" in preview and "Computer name: included" in preview
    assert all(gap in preview for gap in gaps)
    assert not chosen.exists() and not repo.list_reports()
    if source == "cases":
        assert "No period set" in preview
        assert "No gaps listed." in preview
        repo.add_case_events(case_id, [repo.load_events(EventFilter())[0].event_uid])
    else:
        assert f"{format_local(BASE)} to {format_local(end)}" in preview
        result.events.clear()
        result.gaps.clear()
    form.export_btn.click()
    qtbot.waitUntil(lambda: form.last is not None)
    assert form.last.folder.parent == chosen
    doc = json.loads((form.last.folder / "report.json").read_text(encoding="utf-8"))
    assert doc["computer"]
    assert [e["event_uid"] for e in doc["events"]] == expected_uids
    assert doc["coverage_gaps"] == gaps
    if source == "investigate":
        assert doc["period"] == {"start_utc": to_utc_iso(BASE), "end_utc": to_utc_iso(end)}
    assert not form.include_computer.isChecked() and form.folder == tmp_path / "next"


def test_changed_draft_rejects_pending_and_ready_previews(window, qtbot, monkeypatch, tmp_path):
    ctx = window.ctx
    ctx.prefs.set("report_folder", str(tmp_path))
    cid = ctx.repo.create_case("Changing draft")
    dialog = ReportDialog(ctx, case_id=cid, parent=window)
    dialog.show()
    form = dialog.form
    pending = []

    def hold_task(owner, db, work, done, failed, progress):
        pending.append((done, work(ctx.repo, progress)))

    monkeypatch.setattr("app.ui.dialogs.report_dialog.run_task", hold_task)
    form.create_btn.click()
    ctx.prefs.set("report_include_computer", False)
    done, stale_data = pending.pop()
    done(stale_data)
    assert form.export_btn.isHidden() and form.preview.isHidden()
    form.create_btn.click()
    done, fresh_data = pending.pop()
    done(fresh_data)
    assert "Computer name: excluded" in form.preview.toPlainText()
    form.title.setText("Revised title")
    assert form.export_btn.isHidden() and form.preview.isHidden()
    form.export_btn.click()
    assert not pending and not ctx.repo.list_reports()


def test_custom_period_reviews_collected_range_once(window, qtbot, monkeypatch, tmp_path):
    window.go("reports")
    form = window.screens["reports"].form
    window.ctx.prefs.set("report_folder", str(tmp_path))
    end = BASE + timedelta(hours=1)
    collected = []
    backfilled = usb(59)
    gap = "A source stopped before reaching the start of the selected period."

    def collect_range(collector, start, stop):
        collected.append((start, stop))
        collector.repo.insert_events([backfilled])
        return CollectionResult(errors=[gap])

    monkeypatch.setattr("app.ui.dialogs.report_dialog.CollectionService.collect_range", collect_range)
    form.mode_period.setChecked(True)
    form.start.setDateTime(to_qdt(BASE))
    form.end.setDateTime(to_qdt(end))
    form.create_btn.click()
    qtbot.waitUntil(form.export_btn.isVisible)
    preview = form.preview.toPlainText()
    assert gap in preview and collected == [(BASE, end)]
    later = usb(58)
    window.ctx.repo.insert_events([later])
    form.export_btn.click()
    qtbot.waitUntil(lambda: form.last is not None)
    doc = json.loads((form.last.folder / "report.json").read_text(encoding="utf-8"))
    assert collected == [(BASE, end)]
    assert doc["period"] == {"start_utc": to_utc_iso(BASE), "end_utc": to_utc_iso(end)}
    assert f"Records: {len(doc['events'])}" in preview
    assert doc["coverage_gaps"] == preview.split("Coverage gaps:\n", 1)[1].splitlines()
    uids = {e["event_uid"] for e in doc["events"]}
    assert backfilled.event_uid in uids and later.event_uid not in uids


def test_invalid_period_shows_message_instead_of_running(window):
    inv = window.screens["investigate"]
    inv.end.setDateTime(inv.start.dateTime().addSecs(-60))
    inv.run()
    assert not inv.running and "must be after" in inv.status.text()


def test_close_to_tray_keeps_running_with_notice(window, qtbot, monkeypatch):
    from PySide6.QtWidgets import QApplication, QSystemTrayIcon

    if QApplication.platformName() == "offscreen":
        monkeypatch.setattr(QSystemTrayIcon, "isSystemTrayAvailable", lambda: True)
    window.ctx.prefs.set("close_to_tray", True)
    window.close()
    assert not window.isVisible()
    assert window.ctx.prefs.get("tray_notice_shown") is True
    window.bring_to_front()
    assert window.isVisible()


def test_close_without_tray_exits(window, monkeypatch):
    from PySide6.QtGui import QCloseEvent
    from PySide6.QtWidgets import QApplication, QSystemTrayIcon

    window.ctx.prefs.set("close_to_tray", True)
    monkeypatch.setattr(QSystemTrayIcon, "isSystemTrayAvailable", lambda: False)
    actions = []
    monkeypatch.setattr(window, "_shutdown", lambda: actions.append("shutdown"))
    monkeypatch.setattr(QApplication.instance(), "quit", lambda: actions.append("quit"))
    event = QCloseEvent()
    window.closeEvent(event)
    assert event.isAccepted() and actions == ["shutdown", "quit"]
    assert not window.ctx.prefs.get("tray_notice_shown")
