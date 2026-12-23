"""Settings and investigator workflows against a temporary fixture profile."""
# ruff: noqa: F811 - pytest resolves the imported window fixture by parameter name
from datetime import timedelta

from PySide6.QtCore import QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QMessageBox, QPushButton

from app.core.timeutil import to_utc_iso, utc_now
from app.services.collection import CollectionResult
from tests.fixtures import BASE, failed, lock, logon
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401 - fixtures


def test_recovery_preview_distinguishes_recollection_and_blocks_conflicts(qtbot, repo, tmp_path, monkeypatch):
    from dataclasses import replace
    from types import SimpleNamespace

    from PySide6.QtWidgets import QWidget

    from app.services import recovery
    from app.ui.dialogs import recovery as dialog

    owner = QWidget()
    qtbot.addWidget(owner)
    original = replace(failed(1), collected_at=BASE + timedelta(minutes=2))
    repo.insert_events([original])
    cid = repo.create_case("Original", event_uids=[original.event_uid])
    saved = recovery.snapshot(repo, case_id=cid)
    key, path = recovery.new_key(), tmp_path / "test.markedcopy"
    recovery.preserve(repo, saved, path, key)
    monkeypatch.setattr(dialog.QFileDialog, "getOpenFileName", lambda *_: (str(path), ""))
    monkeypatch.setattr(dialog.QInputDialog, "getText", lambda *_: (key, True))
    monkeypatch.setattr(dialog, "run_task", lambda owner, db, work, done, failed: done(work(repo, None)))
    previews = []

    def dismiss(box):
        previews.append((box.text(), box.standardButtons(), box.detailedText()))
        return QMessageBox.StandardButton.Cancel

    monkeypatch.setattr(QMessageBox, "exec", dismiss)
    owner.ctx = SimpleNamespace(db_path=tmp_path / "test.db")
    repo.conn.execute("UPDATE events SET collector_version='later'")
    dialog.verify_copy(owner)
    message, buttons, details = previews.pop()
    assert "different collection details" in message and original.event_uid in details
    assert buttons & QMessageBox.StandardButton.Yes
    repo.conn.execute("UPDATE events SET description='Changed description'")
    dialog.verify_copy(owner)
    message, buttons, details = previews.pop()
    assert "Restore stopped" in message and original.event_uid in details
    assert buttons == QMessageBox.StandardButton.Close
    assert repo.case_ids() == [cid]


def test_case_pages_only_linked_evidence_in_time_order(window, qtbot):
    from app.ui.components.event_table import PAGE

    repo = window.ctx.repo
    events = [logon(i) for i in range(PAGE * 2 + 8)]
    repo.insert_events(events)
    linked = events[1:-1]
    cid = repo.create_case("Paged case", event_uids=[e.event_uid for e in reversed(linked)])
    repo.set_case_event_note(cid, linked[-1].event_uid, "Final review")
    window.ctx.cases_changed.emit()
    window.ctx.open_case.emit(cid)
    screen = window.screens["cases"]
    model = screen.model
    assert model.total == len(linked) and model.rowCount() == PAGE
    assert model.notes == {linked[-1].event_uid: "Final review"}
    screen.table.setCurrentIndex(model.index(0, 0))
    qtbot.keyClick(screen.table, Qt.Key.Key_Down)
    assert screen.inspector.current.event_uid == linked[1].event_uid
    while model.canFetchMore():
        model.fetchMore()
    assert [e.event_uid for e in model.events] == [e.event_uid for e in linked]
    repo.delete_case(cid)
    screen.reload()
    assert screen.inspector.current is None and model.total == 0 and not model.canFetchMore()


def test_switch_case_before_autosave_keeps_titles_with_their_cases(window):
    repo = window.ctx.repo
    first = repo.create_case("First case")
    second = repo.create_case("Second case")
    window.ctx.cases_changed.emit()
    window.ctx.open_case.emit(first)
    screen = window.screens["cases"]
    screen.title.setText("Renamed first")
    screen.notes.setPlainText("Keep with first")
    screen.select_case(second)
    assert screen.title.text() == "Second case"
    assert "Second case" in screen.list.currentItem().text()
    assert repo.get_case(first).notes == "Keep with first"
    screen.select_case(first)
    assert "Renamed first" in screen.list.currentItem().text()


def test_lock_preset_to_review_and_stale_export_at_narrow_width(window, qtbot):
    window.resize(880, 640)
    window.go("investigate")
    screen = window.screens["investigate"]
    window.ctx.repo.insert_events([lock(0.005), lock(0.015, False)])
    screen.lock_preset.setFocus()
    qtbot.keyClick(screen.lock_preset, Qt.Key.Key_Space)
    qtbot.waitUntil(lambda: screen._lock_period is not None)
    for btn in [screen.lock_preset, *screen.preset_buttons]:
        assert screen.rect().contains(btn.mapTo(screen, btn.rect().center()))
    screen.go.click()
    qtbot.waitUntil(lambda: screen.result is not None)
    assert [e.event_id for e in screen.result.events] == [4800, 4801]
    assert screen.report_btn.isEnabled()
    screen._preset("day")
    assert not screen.report_btn.isEnabled() and not screen.save_btn.isEnabled()


def test_evidence_copy_preserves_original_text(qtbot, monkeypatch):
    from types import SimpleNamespace

    from app.ui.components import widgets

    copies = []
    clipboard = SimpleNamespace(setText=copies.append)
    monkeypatch.setattr(widgets, "QGuiApplication", SimpleNamespace(clipboard=lambda: clipboard))
    # A markup-like case note, an unbroken digest, and a genuine zero-width character.
    for original in ("<b>Reviewed by Jo</b>", "0123456789abcdef" * 4, "Đặng\u200b王秀英", "A second line\n📁 reviewed"):
        field = widgets.label(original, wrap=True, selectable=True)
        qtbot.addWidget(field)
        assert field.textFormat() == Qt.TextFormat.PlainText
        displayed = widgets.QLabel.text(field)
        field.setSelection(0, len(displayed.encode("utf-16-le")) // 2)
        qtbot.keyClick(field, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
        assert copies[-1] == original
        field.clear()
        assert field.text() == ""


def test_open_folder_only_requests_folder_action(tmp_path, monkeypatch):
    from app.ui.dialogs import report_dialog

    calls = []
    monkeypatch.setattr(report_dialog.os, "startfile", lambda path, verb: calls.append((path, verb)), raising=False)
    ordinary_file = tmp_path / "report.txt"
    ordinary_file.write_text("fixture")
    assert report_dialog.open_folder(ordinary_file) and report_dialog.open_folder(tmp_path / "missing")
    assert report_dialog.open_folder(tmp_path) == ""
    assert calls == [(str(tmp_path), "explore")]


def test_cancel_shorter_retention_keeps_policy_and_history(window, monkeypatch):
    repo = window.ctx.repo
    event = failed(0)
    repo.insert_events([event])
    choices = []

    def cancel(parent, title, message, buttons, default):
        choices.append(default)
        return QMessageBox.StandardButton.Cancel

    monkeypatch.setattr(QMessageBox, "question", cancel)
    field = window.screens["settings"].retention
    field.setCurrentIndex(field.findData(30))
    assert choices == [QMessageBox.StandardButton.Cancel]
    assert field.currentData() == window.ctx.prefs.get("retention_days") == 0
    assert window._last_retention is None and not window._retention_running
    assert repo.get_event(event.event_uid)


def test_case_view_drops_deleted_selection_after_settings_cleanup(window):
    repo = window.ctx.repo
    removed = repo.create_case("Case to remove")
    repo.create_case("Keep")
    cases = window.screens["cases"]
    cases.reload()
    cases.select_case(removed)
    repo.delete_case(removed)
    window.ctx.cases_changed.emit()
    assert cases.case is None and cases.stack.currentWidget() is cases.none


def test_retention_only_prompts_when_reducing_protection(window, qtbot, monkeypatch):
    monkeypatch.setattr(window.ctx, "approve", lambda *args: True)
    field = window.screens["settings"].retention
    prompts = []

    def approve(*args):
        prompts.append(field.currentData())
        return QMessageBox.StandardButton.Yes

    monkeypatch.setattr(QMessageBox, "question", approve)
    for days in (90, 30, 180, 0):
        field.setCurrentIndex(field.findData(days))
        qtbot.waitUntil(lambda: not window._retention_running)
        assert window.ctx.prefs.get("retention_days") == days
    assert prompts == [90, 30]


def test_delete_all_cases_uses_confirmation_snapshot(window, qtbot, monkeypatch):
    monkeypatch.setattr(window.ctx, "approve", lambda *args: True)
    repo = window.ctx.repo
    original = repo.create_case("Included in confirmation")
    event = failed(0)
    repo.insert_events([event])
    repo.add_case_events(original, [event.event_uid], "Saved note")
    added = []

    def approve(parent, title, message, buttons, default):
        assert default == QMessageBox.StandardButton.Cancel and "1 saved case" in message
        added.append(repo.create_case("Created while the confirmation was open"))
        return QMessageBox.StandardButton.Yes

    monkeypatch.setattr(QMessageBox, "question", approve)
    settings = window.screens["settings"]
    settings._delete_cases()
    qtbot.waitUntil(lambda: settings.data_status.text() == "Deleted 1 case.")
    assert repo.case_ids() == added and repo.get_event(event.event_uid)


def test_wheel_scrolls_settings_without_changing_values(window, qtbot):
    window.go("settings")
    s = window.screens["settings"]
    for field in (s.interval, s.retention):
        for focused in (False, True):
            for direction in (-120, 120):
                s.page.ensureWidgetVisible(field)
                if focused:
                    field.setFocus()
                else:
                    s.open_data.setFocus()
                bar = s.page.verticalScrollBar()
                before = bar.value()
                point = field.mapTo(window, field.rect().center())
                QTest.wheelEvent(window.windowHandle(), point, QPoint(0, direction))
                qtbot.waitUntil(lambda bar=bar, before=before: bar.value() != before)
                assert s.interval.value() == 60 and s.retention.currentData() == 0
    assert window._last_retention is None
    s.interval.setFocus()
    qtbot.keyClick(s.interval, Qt.Key.Key_Up)
    assert window.ctx.monitor.interval_s == 61


def test_signin_check_asks_windows_itself_then_refreshes_after_access_changes(window, qtbot, monkeypatch):
    from app.models.source import SourceState
    from app.services import elevation

    repo = window.ctx.repo
    window._pass_finished(CollectionResult(unavailable={"security": "denied"}, finished_at=utc_now()))
    window.go("settings")
    settings = window.screens["settings"]
    prompts, answers = [], [QMessageBox.StandardButton.Cancel, QMessageBox.StandardButton.Yes]

    def confirm(owner, title, message, *args):
        prompts.append(message)
        return answers.pop(0)

    def missing_reader():
        raise FileNotFoundError

    monkeypatch.setattr(QMessageBox, "question", confirm)
    monkeypatch.setattr(elevation, "_trusted_reader", missing_reader)
    monkeypatch.setattr(elevation.eventlog, "probe_channel", lambda _: (SourceState.ACCESS_DENIED, "denied", None))
    monkeypatch.setattr(elevation, "_read_current", lambda days: iter([failed(1).raw_event]))
    settings.admin_btn.click()
    qtbot.waitUntil(settings.admin_btn.isEnabled)
    assert len(prompts) == 1 and "administrator's permission" in prompts[0] and "Microsoft" in prompts[0]
    assert "cancelled" in settings.sources_status.text()
    assert repo.get_setting("last_admin_import") is None
    monkeypatch.setattr(elevation.eventlog, "probe_channel", lambda _: (SourceState.AVAILABLE, "", BASE))
    settings.admin_btn.click()
    qtbot.waitUntil(lambda: repo.get_setting("last_admin_import") is not None and settings.admin_btn.isEnabled())
    assert len(prompts) == 2 and "current access" in prompts[1]
    assert settings.signins_btn.isVisible()
    window.go("overview")
    guide = window.screens["overview"]
    qtbot.waitUntil(lambda: "1 new sign-in" in guide.import_note.text())
    assert "check access" not in guide.import_note.text()


def test_import_opens_all_saved_signins_despite_filters_and_marks_review_stale(window, qtbot):
    repo = window.ctx.repo
    events = [logon(0, user="SYSTEM", logon_type=5), failed(1), lock(2)]
    repo.insert_events(events)
    inv = window.screens["investigate"]
    window.ctx.investigate_range.emit(BASE - timedelta(minutes=1), BASE + timedelta(minutes=5))
    qtbot.waitUntil(lambda: inv.result is not None)
    window.go("timeline")
    tl = window.screens["timeline"]
    tl.search.setText("absent")
    repo.set_setting("last_admin_import", {"id": "test", "finished_at": to_utc_iso(utc_now()), "total": 3,
                     "new_signins": 2, "security_error": "", "partial": False})
    window.go("settings")
    s = window.screens["settings"]
    s.sync_import()
    assert "2 new sign-in records" in s.sources_status.text()
    assert "New import" in inv.status.text() and not inv.save_btn.isEnabled()
    s.signins_btn.click()
    assert window.pages.currentWidget() is tl and tl.model.total == 2
    assert {e.event_id for e in tl.model.events} == {4624, 4625}


def test_pivot_back_and_pin_across_searches(window, qtbot, monkeypatch):
    repo = window.ctx.repo
    a, b = logon(1), logon(2, user="other")
    repo.insert_events([a, b, lock(3)])
    window.ctx.set_detail_level("advanced")
    window.go("timeline")
    tl = window.screens["timeline"]
    tl.period.setCurrentIndex(0)
    tl.search.setText("4624")
    tl.refresh()
    tl.table.selectRow(1)
    assert tl.inspector.current.event_uid == a.event_uid
    tl.inspector.pin_btn.click()
    tl._find_related("account")
    assert tl.model.total == 2 and a.account in tl.breadcrumb.text()
    tl.back_btn.click()
    assert tl.search.text() == "4624" and tl.inspector.current.event_uid == a.event_uid
    tl.search.setText("does not exist")
    tl.refresh()
    assert tl.inspector.current is None
    tl.search.setText("other")
    tl.refresh()
    tl.table.selectRow(0)
    compared = []
    def compare(left, right, parent):
        compared.extend((left, right))
        return type("Dialog", (), {"exec": lambda self: None})()
    monkeypatch.setattr("app.ui.screens.timeline.CompareRecordsDialog", compare)
    tl.compare_btn.click()
    assert [e.event_uid for e in compared] == [a.event_uid, b.event_uid]


def test_first_check_guides_to_the_time_away(window, qtbot):
    now = utc_now()
    window._pass_finished(CollectionResult(inserted=0, unavailable={"security": "denied"}, finished_at=now))
    guide = window.screens["overview"]
    qtbot.waitUntil(guide.first_review.isVisible)
    assert "0 events" in guide.import_note.text() and "check access" in guide.import_note.text()
    assert guide.away_btn.text() in guide.import_note.text() and guide.access_btn.isVisible()
    guide.away_btn.click()
    inv = window.screens["investigate"]
    qtbot.waitUntil(lambda: "manually" in inv.status.text())  # nothing is guessed when no lock was saved
    assert inv.result is None


def test_narrow_case_evidence_actions_fit_in_both_modes_and_themes(window, qtbot):
    repo = window.ctx.repo
    event = logon(1)
    repo.insert_events([event])
    cid = repo.create_case("Long case name " * 16)
    repo.add_case_events(cid, [event.event_uid])
    window.ctx.cases_changed.emit()
    window.ctx.open_case.emit(cid)
    window.resize(880, 640)
    cases = window.screens["cases"]
    for mode in ("light", "dark"):
        window.ctx.theme.set_mode(mode)
        for level in ("simple", "advanced"):
            window.ctx.set_detail_level(level)
            qtbot.wait(20)
            actions = [b for b in cases.findChildren(QPushButton) if b.text() in ("Remove from case", "Edit note…")]
            assert len(actions) == 2
            for b in actions:
                assert b.isVisible() and b.width() >= b.sizeHint().width()
                assert cases.rect().contains(b.mapTo(cases, b.rect().bottomRight()))


def test_owner_refusal_preserves_every_protected_entry(window, monkeypatch):
    from app.services import windows_verification as auth

    repo = window.ctx.repo
    event = failed(0)
    repo.insert_events([event])
    cid = repo.create_case("Fixture protected", event_uids=[event.event_uid])
    window.ctx.cases_changed.emit()
    window.ctx.open_case.emit(cid)
    cases = window.screens["cases"]
    cases.table.selectRow(0)
    settings = window.screens["settings"]
    monkeypatch.setattr(QMessageBox, "question", lambda *a: QMessageBox.StandardButton.Yes)
    monkeypatch.setattr(QMessageBox, "exec", lambda *a: QMessageBox.StandardButton.Yes)
    monkeypatch.setattr(auth, "verify", lambda *a: auth.Verification.CANCELLED)
    cases._remove_selected()
    cases._delete()
    settings._delete_cases()
    settings._delete_history()
    settings.retention.setCurrentIndex(settings.retention.findData(30))
    assert repo.case_ids() == [cid]
    assert repo.get_case(cid).event_count == 1 and repo.get_event(event.event_uid)
    assert window.ctx.prefs.get("retention_days") == 0
    audit = repo.get_setting("sensitive_action_history")
    assert {r["action"] for r in audit} == {"remove_evidence", "delete_case", "delete_cases", "delete_history", "shorten_retention"}
    assert {r["result"] for r in audit} == {"cancelled"}


def test_resume_bookmarked_case_view_with_missing_pin(window):
    repo = window.ctx.repo
    first, second = failed(0), failed(1)
    repo.insert_events([first, second])
    cid = repo.create_case("Review tomorrow")
    window.ctx.set_detail_level("advanced")
    timeline = window.screens["timeline"]
    window.go("timeline")
    timeline.search.setText("4625")
    timeline.refresh()
    timeline.table.selectRow(0)
    timeline._set_pin(first)
    saved = timeline._bookmark_view()
    assert repo.save_case_view(cid, saved)
    timeline.search.clear()
    timeline._unpin()
    window.go("cases")
    window.ctx.restore_case_view.emit(cid)
    assert window.pages.currentWidget() is timeline and timeline.search.text() == "4625"
    assert timeline._pinned_uid == first.event_uid
    repo.conn.execute("DELETE FROM events WHERE event_uid=?", (first.event_uid,))
    window.ctx.restore_case_view.emit(cid)
    assert timeline._pinned_uid is None
