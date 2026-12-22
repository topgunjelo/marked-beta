"""Advanced Timeline and preservation checks using isolated synthetic profiles."""
# ruff: noqa: F811
from PySide6.QtWidgets import QInputDialog

from app.services import recovery
from app.services.scheduled_copies import CopyPlan
from app.storage.repository import EventFilter
from tests.fixtures import failed, usb
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401


def test_named_query_and_case_device_history_preserve_scope(window, monkeypatch):
    repo = window.ctx.repo
    a, b = usb(0), usb(1)
    repo.insert_events([a, b])
    cid = repo.create_case("One", event_uids=[a.event_uid])
    window.go("timeline")
    tl = window.screens["timeline"]
    window.ctx.set_detail_level("advanced")
    assert tl.tools.isVisible()
    tl._open_scope(EventFilter(case_id=cid), cid)
    tl.table.selectRow(0)
    tl._build_tools()
    next(a for a in tl.tools.menu().actions() if a.text() == "Device history").trigger()
    assert [e.event_uid for e in tl.model.events] == [a.event_uid]
    assert tl.inspector.case_id == cid
    monkeypatch.setattr(QInputDialog, "getText", lambda *_: ("Device events", True))
    tl._save_query()
    tl._leave_scope()
    tl._leave_scope()
    tl._build_tools()
    saved = next(a.menu() for a in tl.tools.menu().actions() if a.text() == "Saved searches")
    saved.actions()[0].menu().actions()[0].trigger()
    assert tl.current_filter().case_id == cid
    assert tl.current_filter().device_id == a.fields["DeviceInstanceId"]
    assert [e.event_uid for e in tl.model.events] == [a.event_uid]
    repo.delete_case(cid)
    assert not repo.get_setting("timeline_queries")
    window.ctx.set_detail_level("simple")
    assert tl.tools.isHidden()


def test_session_only_copy_pause_resume_stop(window, qtbot, tmp_path):
    repo = window.ctx.repo
    ev = failed(3)
    repo.insert_events([ev])
    cid = repo.create_case("Demo", event_uids=[ev.event_uid])
    path, key = tmp_path / "manual.markedcopy", recovery.new_key()
    recovery.preserve(repo, recovery.snapshot(repo, case_id=cid), path, key)
    ui = window.screens["settings"].copy_schedule
    ui.plan = CopyPlan.prepare(repo, path, key, tmp_path)
    ui._write()
    qtbot.waitUntil(ui.timer.isActive, timeout=10000)
    ui.pause.click()
    assert not ui.timer.isActive()
    ui.pause.click()
    qtbot.waitUntil(ui.timer.isActive, timeout=10000)
    assert ui.plan.count == 2
    ui.stop.click()
    assert ui.plan is None and not ui.timer.isActive()


def test_compare_periods_in_case_requires_refresh_after_edit(window, qtbot):
    from datetime import timedelta

    from app.ui.dialogs.period_comparison import PeriodComparison

    repo = window.ctx.repo
    a, b = failed(1), failed(2)
    repo.insert_events([a, b])
    cid = repo.create_case("One", event_uids=[a.event_uid])
    dlg = PeriodComparison(window.screens["timeline"], EventFilter(case_id=cid, end=a.timestamp + timedelta(hours=1)))
    qtbot.addWidget(dlg)
    qtbot.waitUntil(dlg.compare.isEnabled, timeout=10000)
    assert dlg.table.rowCount() == 1 and dlg.table.item(0, 2).text() == "1"
    dlg.bounds[0].setDateTime(dlg.bounds[1].dateTime())
    assert not dlg.table.rowCount()
    dlg.compare.click()
    qtbot.waitUntil(dlg.compare.isEnabled, timeout=10000)
    assert "start before" in dlg.message.text()


def test_local_family_view_never_includes_restored_only_rows(window):
    repo = window.ctx.repo
    event = failed(1)
    repo.insert_events([event])
    repo.conn.execute("UPDATE events SET restored_only=1")
    tl = window.screens["timeline"]
    tl._open_scope(EventFilter(uids=[event.event_uid]), "Local links")
    assert not tl.model.events
    cid = repo.create_case("Case", event_uids=[event.event_uid])
    tl._open_scope(EventFilter(case_id=cid, uids=[event.event_uid]), "Case links")
    assert tl.model.total == 1
