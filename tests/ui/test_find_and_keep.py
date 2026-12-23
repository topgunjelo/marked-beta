"""An empty search says why, and a view switch never loses the place. TEST FIXTURES ONLY."""

from __future__ import annotations

from datetime import timedelta

import pytest
from PySide6.QtCore import QItemSelectionModel, Qt

from app.core.timeutil import utc_now
from app.models.source import SourceState, SourceStatus
from app.ui.components.widgets import choose_row
from tests.fixtures import BASE, boot, failed, lock, logon, process, usb
from tests.ui.conftest import hold
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401


@pytest.fixture(autouse=True)
def synthetic_only(monkeypatch):
    monkeypatch.setattr("app.ui.screens.overview.recognised_usb_storage", lambda: ([], ""))
    monkeypatch.setattr("app.ui.main_window.session_observer.register", lambda *_: False)


def minutes_ago(m):
    return (utc_now() - BASE).total_seconds() / 60 - m


def search(window, text):  # noqa: F811
    window.go("timeline")
    timeline = window.screens["timeline"]
    timeline.search.setText(text)
    timeline.refresh()
    return timeline


@pytest.mark.parametrize("simple", [True, False])
def test_empty_search_explains_itself(window, repo, simple):  # noqa: F811
    window.ctx.set_detail_level("simple" if simple else "advanced")
    repo.insert_events([logon(minutes_ago(30), "ROUTINE-NAME$", 5), usb(minutes_ago(60 * 24 * 300)), failed(minutes_ago(20))])
    window.ctx.prefs.set("hide_background", True)
    timeline = search(window, "ROUTINE-NAME")
    assert timeline.empty.isVisible() and "1 matching" in timeline.empty.body.text()
    assert timeline.reveal_btn.text() == "Show routine activity"
    timeline.reveal_btn.click()
    assert timeline.model.total == 1 and timeline.empty.isHidden()

    timeline.period.setCurrentIndex(1)
    timeline = search(window, "4C530001")  # recorded 300 days ago
    assert "outside the filters" in timeline.empty.body.text()
    timeline.reveal_btn.click()
    assert timeline.model.total == 1 and timeline.search.text() == "4C530001"

    timeline = search(window, "never recorded")
    body = timeline.empty.body.text()
    assert "never recorded" in body and "every recorded detail" in body and "does not prove" in body
    assert timeline.reveal_btn.isHidden()


def test_an_empty_store_points_to_the_first_check(window):  # noqa: F811
    timeline = search(window, "")
    assert timeline.empty.isVisible() and "Overview" in timeline.empty.body.text()


def opened(window, repo, qtbot):  # noqa: F811
    repo.save_source_status(SourceStatus("security", "s", "Security", SourceState.AVAILABLE, oldest_record=BASE - timedelta(days=45)))
    for kind in ("access_denied", "capped", "possible_reset"):
        repo.observe("security", kind, kind, BASE, BASE + timedelta(hours=1), f"Fixture {kind}")
    repo.insert_events([lock(0), boot(1), logon(2, "SYSTEM", 5), *(failed(3 + n) for n in range(4)), process(9, r"C:\a\b.exe")])
    screen = window.screens["investigate"]
    screen.investigate_range(BASE - timedelta(minutes=1), BASE + timedelta(minutes=30))
    qtbot.waitUntil(lambda: screen.result is not None)
    return screen


def test_view_switches_keep_selection(window, repo, qtbot):  # noqa: F811
    screen = opened(window, repo, qtbot)
    screen.table.selectRow(3)
    chosen = screen.inspector.current.event_uid
    screen.table.selectionModel().select(screen.model.index(4, 0), QItemSelectionModel.SelectionFlag.Select
                                         | QItemSelectionModel.SelectionFlag.Rows)
    several = {e.event_uid for e in screen.table.selected_events()}
    assert len(several) == 2
    for switch in (screen.include_bg.click, screen.include_bg.click,
                   lambda: window.ctx.set_detail_level("advanced"), lambda: window.ctx.set_detail_level("simple")):
        switch()
        assert screen.inspector.current.event_uid == chosen
        assert {e.event_uid for e in screen.table.selected_events()} == several


def test_the_chosen_gap_and_the_named_list_survive_a_change_of_wording(window, repo, qtbot):  # noqa: F811
    screen = opened(window, repo, qtbot)
    assert screen.gap_picker.count() > 2
    screen.gap_picker.setCurrentIndex(2)
    text = screen.gap_detail.text()
    screen.review_btn.click()
    title, rows = screen.records_label.text(), len(screen.model.events)
    window.ctx.set_detail_level("advanced")
    screen.include_bg.click()
    assert screen.gap_picker.currentIndex() == 2 and screen.gap_detail.text() == text
    assert screen.records_label.text() == title and len(screen.model.events) == rows
    screen.investigate_range(BASE, BASE + timedelta(minutes=30))  # a new review starts from its first gap
    qtbot.waitUntil(lambda: not screen.running)
    assert screen.gap_picker.currentIndex() == 0


@pytest.mark.parametrize("key", [Qt.KeyboardModifier.ControlModifier, Qt.KeyboardModifier.ShiftModifier])
def test_a_held_key_does_not_change_what_a_screen_selects(window, repo, qtbot, key):  # noqa: F811
    """Ctrl+I and Ctrl+4 open a screen that fills itself while the key is still down."""
    screen = opened(window, repo, qtbot)
    screen.table.clearSelection()
    choose_row(screen.table, 3)
    chosen = screen.inspector.current.event_uid
    hold(key)
    for _ in range(3):
        screen.include_bg.click()
        assert screen.inspector.current.event_uid == chosen
        assert [e.event_uid for e in screen.table.selected_events()] == [chosen]

    case_id = repo.create_case("First")
    repo.create_case("Second")
    cases = window.screens["cases"]
    window.go("cases")
    cases.reload()
    cases.select_case(case_id)
    for _ in range(3):
        cases.reload()
        assert [i.data(Qt.ItemDataRole.UserRole) for i in cases.list.selectedItems()] == [case_id]
