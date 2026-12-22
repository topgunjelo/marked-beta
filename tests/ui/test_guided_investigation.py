"""Synthetic, temporary profiles only. No registry, live collection or session notifications."""
from datetime import timedelta

import pytest
from PySide6.QtWidgets import QInputDialog

from app.core.timeutil import format_local
from app.forensics.chrome_history import Visit
from app.models.source import SourceState, SourceStatus
from app.services.investigation import InvestigationService
from app.services.reports import data_from_case, data_from_investigation
from scripts.demo_data import seed
from tests.fixtures import BASE, SEC, boot, cleared, failed, lock, logon, make, process, usb
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401


@pytest.fixture(autouse=True)
def synthetic_only(monkeypatch):
    monkeypatch.setattr("app.ui.screens.overview.recognised_usb_storage", lambda: ([], ""))
    monkeypatch.setattr("app.ui.main_window.session_observer.register", lambda *_: False)


@pytest.fixture
def screens(window):  # noqa: F811
    return window.screens["overview"], window.screens["investigate"]


def test_returning_owner_and_demo(screens, repo, qtbot, monkeypatch):
    overview, screen = screens
    start, end = seed(repo, BASE)
    assert start.astimezone().strftime("%H:%M") == "14:14"
    assert end.astimezone().strftime("%H:%M") == "16:32"
    overview.refresh()
    qtbot.waitUntil(overview.away_btn.isVisible)
    overview.away_btn.click()
    qtbot.waitUntil(lambda: screen.result is not None)
    assert (screen.result.start, screen.result.end) == (start, end)
    assert "same session" in screen.status.text() and format_local(start, False) in screen.status.text()
    assert "3 failed sign-in" in screen.lead.text() and "Security" in screen.lead.text()
    assert "person" in screen.lead.text() and "app" in screen.limit.text()
    screen.review_btn.click()
    assert [e.event_id for e in screen.model.events] == [4625] * 3
    assert all(e.timestamp.astimezone().strftime("%H:%M") == "14:41" for e in screen.model.events)
    assert screen.inspector.current.raw_event
    device = next(e for e in screen.result.events if e.event_id == 400)
    assert device.timestamp.astimezone().strftime("%H:%M") == "15:12"
    saved = []
    monkeypatch.setattr("app.ui.screens.investigate.preserve_copy", lambda _, investigation: saved.append(investigation))
    screen.preserve_btn.click()
    assert saved == [screen.result]


def test_missing_or_interrupted_pair_requires_manual_times(screens, repo, qtbot):
    overview, screen = screens
    repo.insert_events([lock(0), boot(1), lock(2, False), lock(3)])
    overview.away_btn.click()
    qtbot.waitUntil(lambda: "manually" in screen.status.text())
    assert screen.isVisible() and screen.result is None and not screen.running
    repo.insert_events([lock(3.005, False)])
    overview.away_btn.click()
    qtbot.waitUntil(lambda: screen.result is not None)
    assert [e.event_id for e in screen.result.events] == [4800, 4801]
    assert screen.save_btn.isEnabled()


def available(repo, key="security"):
    repo.save_source_status(SourceStatus(key, key, key, SourceState.AVAILABLE, oldest_record=BASE - timedelta(days=45)))


def test_prior_gap_survives_success_and_case_report(screens, repo, qtbot, monkeypatch):
    _, screen = screens
    end = BASE + timedelta(hours=1)
    repo.observe("security", "probe", "access_denied", BASE, end, "Fixture denied", observed=end)
    repo.observe("devices", "devices.pnp", "possible_reset", BASE, end, "Record numbering changed")
    repo.observe("security", "security.process", "capped", BASE, end, "Import stopped early")
    repo.insert_events([failed(1), cleared(2)])
    available(repo)
    screen.investigate_range(BASE, end)
    qtbot.waitUntil(lambda: screen.result is not None)
    assert {"Access denied", "Possible reset", "Partial import", "Confirmed clear"} <= {
        screen.gap_picker.itemText(i).split(" · ")[0] for i in range(screen.gap_picker.count())}
    i = next(i for i in range(screen.gap_picker.count()) if "Access denied" in screen.gap_picker.itemText(i))
    screen.gap_picker.setCurrentIndex(i)
    detail = screen.gap_detail.text()
    assert "Fixture denied" in detail and format_local(end) in detail
    assert "Settings" in detail and "unknown" in detail and "Available" in detail
    monkeypatch.setattr(QInputDialog, "getText", lambda *_a, **_k: ("Fixture", True))
    screen.save_btn.click()
    qtbot.waitUntil(lambda: bool(repo.case_ids()))
    report = data_from_case(repo, repo.case_ids()[0], False)
    assert any("Fixture denied" in line for line in report.gaps)
    assert [e.event_id for e in report.events] == [4625, 1102]


def test_replay_keeps_original_selection_and_explains_order(screens, repo, qtbot):
    _, screen = screens
    events = [lock(0), failed(1), failed(1, "other"), make("Microsoft-Windows-Kernel-Power", 42, 2),
              make(SEC, 4616, 3), boot(4), usb(5), logon(6, "SYSTEM", 5)]
    repo.insert_events(events)
    screen.investigate_range(BASE, BASE + timedelta(minutes=10))
    qtbot.waitUntil(lambda: screen.result is not None)
    screen.result.browser_visits = [Visit(BASE, "example.test", "synced")]
    screen._render_report()
    screen.table.selectRow(2)
    screen.replay_btn.click()
    replay = screen.replay
    assert replay.inspector.current.event_uid == events[2].event_uid
    assert replay.inspector.current.raw_event
    replay.related.click()
    assert replay.inspector.current.event_uid == events[2].event_uid
    replay.related.click()
    replay.background.setChecked(True)
    rows = replay.model.rows
    assert [row.timestamp for row in rows] == sorted(row.timestamp for row in rows)
    text = " ".join(replay.model.description(row) for row in rows).lower()
    assert all(word in text for word in ("synced", "background", "clock", "sleep", "device"))
    replay.close()
    assert screen.inspector.current.event_uid == events[2].event_uid
    report = data_from_investigation(screen.result, "Fixture", False)
    assert [e.event_uid for e in report.events] == [e.event_uid for e in events if not e.background]
    assert any("clock" in line and "unlock" in line for line in report.gaps)


def test_pilot_opt_in_and_off(screens, repo, qtbot):
    _, screen = screens
    repo.insert_events([logon(1)])
    screen.investigate_range(BASE, BASE + timedelta(minutes=5))
    qtbot.waitUntil(lambda: screen.result is not None)
    assert not screen.pilot.isChecked()
    screen.pilot.click()
    assert repo.get_setting("history_pilot") is True
    qtbot.waitUntil(lambda: "skipped" in screen.comparison.text().lower())
    screen.pilot.click()
    assert repo.get_setting("history_pilot") is False and screen.comparison.isHidden()


def test_past_only_comparison_and_suppression(repo):
    from app.services.guided_review import compare_history

    available(repo)
    available(repo, "devices")
    history = []
    for day in range(1, 29):
        minute = -1440 * day
        history.extend([process(minute, r"C:\old.exe"), logon(minute), usb(minute)])
    repo.insert_events(history + [process(0, r"C:\new.exe"), usb(1), logon(600), process(800, r"C:\new.exe")])
    result = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=11))
    text = compare_history(repo, result)
    assert "new.exe" in text and "first observed here" in text.lower()
    assert "28 records" in text and "28 days" in text and "unusual" in text.lower()
    assert "schedule" in text and "SanDisk" not in text
    assert format_local(BASE - timedelta(days=28), False) in text
    repo.observe("security", "probe", "possible_reset", BASE - timedelta(days=1), BASE, "Reset")
    repo.observe("devices", "probe", "access_denied", BASE - timedelta(days=1), BASE, "Denied")
    assert "first observed" not in compare_history(repo, result).lower()
    assert "unusual" not in compare_history(repo, result).lower()


@pytest.mark.parametrize("problem", ["sparse", "legacy", "foreign", "restored", "clear", "partial"])
def test_unreliable_history_never_claims_a_new_device(repo, problem):
    from app.services.guided_review import compare_history

    available(repo, "devices")
    events = [usb(-1440 * day) for day in range(1, 29)]
    if problem == "foreign":
        events[3].computer = "OTHER-PC"
    if problem == "legacy":
        repo.observe("Marked", "migration", "legacy_restore", BASE - timedelta(days=5), BASE, "Unknown origin")
    if problem == "partial":
        repo.observe("devices", "devices.pnp", "capped", BASE - timedelta(days=5), BASE, "Capped")
    if problem == "clear":
        events.append(cleared(-100))
    repo.insert_events(events[:2] if problem == "sparse" else events)
    if problem == "restored":
        repo.conn.execute("UPDATE events SET restored_only=1")
    repo.insert_events([usb(5, r"USBSTOR\Disk&Ven_Test&Prod_Drive\1234")])
    result = InvestigationService(repo).investigate(BASE, BASE + timedelta(minutes=10))
    text = compare_history(repo, result).lower()
    assert "skipped" in text and "first observed" not in text


@pytest.mark.parametrize("with_finding", [False, True])
def test_guided_case_to_independent_profile(window, repo, qtbot, monkeypatch, tmp_path, with_finding):  # noqa: F811
    from app.reporting.exports import verify_receipt, write_receipt
    from app.services import recovery
    from app.services.reports import write_report
    from app.storage.db import open_database
    from app.storage.repository import EventFilter, Repository

    earlier = repo.create_case("Away")
    if with_finding:
        start, end = seed(repo, BASE)
    else:
        start, end = BASE, BASE + timedelta(minutes=4)
        repo.insert_events([lock(0), lock(4, False)])
    repo.observe("devices", "probe", "access_denied", start, end, "Demo gap", observed=end)
    screen = window.screens["investigate"]
    window.screens["overview"].away_btn.click()
    qtbot.waitUntil(lambda: screen.result is not None, timeout=15000)
    assert bool(screen.result.findings) == with_finding
    if with_finding:
        screen.review_btn.click()
        assert screen.inspector.current.raw_event
    assert any("Demo gap" in line for line in screen.result.gaps)
    monkeypatch.setattr(QInputDialog, "getText", lambda *_a, **_k: ("Away", True))
    cases = window.screens["cases"]
    screen.save_btn.click()
    qtbot.waitUntil(lambda: cases.case is not None and cases.case.case_id != earlier, timeout=15000)
    cid = cases.case.case_id
    cases.notes.setPlainText("Review device gap")
    cases.select_case(earlier)
    assert not cases.notes.toPlainText()
    cases.select_case(cid)
    assert cases.notes.toPlainText() == "Review device gap"
    data = data_from_case(repo, cid, False)
    output = write_report(data, tmp_path, {"csv", "pdf", "json"}, False)
    receipt = tmp_path / "separate.txt"
    write_receipt(receipt, output.manifest_digest)
    assert verify_receipt(receipt, output.folder) == []
    copy, key = tmp_path / "test.markedcopy", recovery.new_key()
    recovery.preserve(repo, recovery.snapshot(repo, case_id=cid), copy, key)
    fresh = Repository(open_database(tmp_path / "separate.db"))
    try:
        restored = recovery.restore(fresh, recovery.verify(copy, key))
        assert fresh.get_case(restored).notes == cases.notes.toPlainText()
        result = data_from_case(fresh, restored, False)
        assert {e.event_uid: e.raw_event_hash for e in result.events} == {
            e.event_uid: e.raw_event_hash for e in data.events}
        assert any("Demo gap" in line for line in result.gaps)
        assert fresh.count_events(EventFilter()) == 0
    finally:
        fresh.conn.close()
