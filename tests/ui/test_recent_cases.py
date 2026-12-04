"""Recently opened cases in the expanded sidebar. All records are synthetic."""
# ruff: noqa: F811
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QToolTip

from app.services.preferences import Preferences
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401


def test_recents_follow_opens_and_survive_rename_and_refresh(window, qtbot):
    ctx, side = window.ctx, window.sidebar
    screen = window.screens["cases"]
    assert not side.recent.isVisible()
    title = "夜間のサインイン · Shared workstation — after the quarterly access review"
    ids = [ctx.repo.create_case(t) for t in ("A", title, title, "USB review")]
    ctx.cases_changed.emit()
    for cid in ids:
        ctx.open_case.emit(cid)
    assert [b.case_id for b in side.recent_buttons] == ids[:0:-1]
    ctx.cases_changed.emit()
    ctx.data_changed.emit()
    assert Preferences(ctx.repo).get("recent_case_ids") == ids[:0:-1]
    window.nav["timeline"].click()
    button = side.recent_buttons[2]
    assert title in button.accessibleName() and ids[1] in button.text()
    previous = side.recent_buttons[1]
    previous.setFocus(Qt.FocusReason.TabFocusReason)
    qtbot.keyClick(previous, Qt.Key.Key_Tab)
    assert button.hasFocus() and button.focus_ring_visible
    assert title in QToolTip.text() and ids[1] in QToolTip.text()
    qtbot.keyClick(button, Qt.Key.Key_Return)
    assert screen.case.case_id == ids[1] and window.pages.currentWidget() is screen
    screen.title.setText("Evening review")
    screen.notes.setPlainText("Pending observation")
    side.recent_buttons[1].click()
    assert ctx.repo.get_case(ids[1]).notes == "Pending observation"
    assert side.recent_buttons[1].text() == "Evening review"
    screen.title.setText("Cable check")
    qtbot.waitUntil(lambda: side.recent_buttons[0].text() == "Cable check")
    assert [b.case_id for b in side.recent_buttons] == [ids[3], ids[1], ids[2]]
    ctx.repo.delete_case(ids[3])
    ctx.cases_changed.emit()
    assert Preferences(ctx.repo).get("recent_case_ids") == [ids[1], ids[2]]
    assert not side.recent_buttons[2].isVisible()
    window.screens["settings"].show_recent.click()
    assert not side.recent.isVisible() and not Preferences(ctx.repo).get("show_recent_cases")
    side.set_collapsed(True)
    side.set_collapsed(False)
    assert not side.recent.isVisible()


def test_three_recent_cases_fit_at_minimum_width_in_both_themes(window, qtbot):
    ctx, side = window.ctx, window.sidebar
    ids = [ctx.repo.create_case(t) for t in ("A", "After lunch", "Workstation after a security update")]
    ctx.cases_changed.emit()
    for cid in ids:
        ctx.open_case.emit(cid)
    window.go("timeline")
    window.resize(window.minimumWidth(), window.minimumHeight())
    for theme in ("light", "dark"):
        ctx.theme.set_mode(theme)
        side.set_collapsed(False)
        qtbot.wait(20)
        for b in [*side.recent_buttons, window.nav["settings"]]:
            assert b.isVisible() and window.rect().contains(b.mapTo(window, b.rect().bottomRight()))
        assert side.recent.geometry().bottom() < side.status_block.geometry().top()
        assert side.status_block.geometry().bottom() < window.nav["settings"].geometry().top()
        side.set_collapsed(True)
        assert not side.recent.isVisible()
        for key in ("cases", "settings"):
            assert window.nav[key].isVisible()
            window.nav[key].click()
            assert window.pages.currentWidget() is window.screens[key]
