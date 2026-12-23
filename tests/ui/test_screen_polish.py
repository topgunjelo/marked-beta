"""Focus, reading room and one clear next step on each screen. TEST FIXTURES ONLY."""

from __future__ import annotations

from datetime import timedelta

import pytest
from PySide6.QtCore import QPoint, Qt
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QLineEdit,
    QMenu,
    QPushButton,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from app.storage.repository import EventFilter
from app.ui.components.event_table import DESC, ID_COL, EventListModel, EventTable
from app.ui.components.widgets import button
from app.ui.theme import ThemeManager
from tests.fixtures import BASE, failed, lock, logon, usb
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401


@pytest.fixture(autouse=True)
def synthetic_only(monkeypatch):
    monkeypatch.setattr("app.ui.screens.overview.recognised_usb_storage", lambda: ([], ""))
    monkeypatch.setattr("app.ui.main_window.session_observer.register", lambda *_: False)


def changed(a, b) -> int:
    a, b = a.toImage(), b.toImage()
    return sum(a.pixel(x, y) != b.pixel(x, y) for x in range(a.width()) for y in range(a.height()))


@pytest.mark.parametrize("mode", ["light", "dark"])
def test_keyboard_focus_can_be_seen_and_a_click_stays_quiet(qapp, qtbot, mode):
    theme = ThemeManager(qapp, mode)
    theme.apply()
    box = QWidget()
    qtbot.addWidget(box)
    lay = QVBoxLayout(box)
    first = QLineEdit()
    segment = QPushButton("Segment")
    segment.setProperty("segment", "true")
    controls = [button("Main", primary=True), button("Main small", primary=True, compact=True), button("Other"),
                button("Small", compact=True), button("Delete", danger=True), segment, QCheckBox("Box"), QRadioButton("Choice")]
    for w in (first, *controls):
        lay.addWidget(w)
    box.show()
    box.activateWindow()
    first.setFocus()
    qtbot.waitUntil(first.hasFocus)
    rest = {w: (w.grab(), w.sizeHint()) for w in controls}
    for w in controls:
        qtbot.keyClick(QApplication.focusWidget(), Qt.Key.Key_Tab)
        assert w.hasFocus()
        picture, size = rest[w]
        assert changed(picture, w.grab()) > 60, f"{w.text()} shows no keyboard focus in {mode}"
        assert w.sizeHint() == size, f"{w.text()} moves when it is focused"
    first.setFocus()
    for w in controls[2:4]:
        qtbot.mouseClick(w, Qt.MouseButton.LeftButton)
        assert w.hasFocus() and not w.property("keyboard")


def test_enter_presses_a_button_and_a_menu_button_shows_its_arrow(qapp, qtbot):
    ThemeManager(qapp, "light").apply()
    pressed = []
    plain, menu = button("Same words"), button("Same words")
    menu.setMenu(QMenu(menu))
    for w in (plain, menu):
        qtbot.addWidget(w)
        w.show()
    plain.clicked.connect(lambda: pressed.append(1))
    plain.setFocus()
    qtbot.keyClick(plain, Qt.Key.Key_Return)
    assert pressed == [1]
    assert menu.sizeHint().width() == plain.sizeHint().width() + 15
    arrow = menu.grab().toImage().copy(menu.width() - 26, 0, 16, menu.height())
    assert len({arrow.pixel(x, y) for x in range(3, arrow.width()) for y in range(8, arrow.height() - 8)}) > 3


def records():
    return [lock(0), *(failed(n) for n in range(1, 6)), usb(6), lock(9, locked=False), logon(10)]


@pytest.mark.parametrize("simple", [True, False])
def test_narrow_toolbar_budget(window, repo, qtbot, simple):  # noqa: F811
    """At the smallest window the first record starts in the upper 40 percent and says what happened."""
    window.ctx.set_detail_level("simple" if simple else "advanced")
    repo.insert_events(records())
    window.resize(880, 640)
    window.go("timeline")
    timeline = window.screens["timeline"]
    timeline.period.setCurrentIndex(0)
    qtbot.wait(50)
    table = timeline.table
    assert table.viewport().mapTo(window, QPoint(0, 0)).y() <= 245
    assert table.viewport().height() // table.rowHeight(0) >= 8
    assert table.horizontalScrollBar().maximum() == 0
    assert table.columnWidth(2) >= 190
    timeline.category.setCurrentIndex(9)  # the longest name: the filters take a line of their own and stay readable
    qtbot.wait(50)
    for combo in (timeline.period, timeline.category, timeline.severity, timeline.source):
        assert combo.width() >= combo.sizeHint().width() - 1 and combo.toolTip() == combo.currentText()


def test_what_happened_gets_the_room_first(window, repo, qtbot):  # noqa: F811
    repo.insert_events(records())
    window.go("timeline")
    timeline = window.screens["timeline"]
    for width in (900, 1100, 1320, 1700):
        timeline.table.resize(width - 560, 500)
        timeline.table._fit_columns()
        shown = [c for c in (1, 4) if not timeline.table.isColumnHidden(c)]
        others = sum(timeline.table._widths[c] for c in (0, *shown))
        assert not shown or timeline.table.viewport().width() - others >= timeline.table.READABLE
        assert shown in ([], [1], [1, 4])


def test_one_primary_action_per_screen(window, repo, qtbot):  # noqa: F811
    repo.insert_events(records())
    for page in ("overview", "timeline", "investigate", "cases", "reports", "settings"):
        window.go(page)
        qtbot.wait(30)
        assert len(filled(window)) <= 1, page
    screen = window.screens["investigate"]
    window.go("investigate")
    assert filled(window) == [screen.go]
    screen.investigate_range(BASE - timedelta(minutes=1), BASE + timedelta(minutes=30))
    qtbot.waitUntil(lambda: screen.result is not None and not screen.running)
    qtbot.waitUntil(lambda: filled(window) == [screen.review_btn])
    assert all(b.isEnabled() for b in screen.outputs)
    screen.start.set_moment(BASE)  # an edited period has to be reviewed again before anything else
    assert filled(window) == [screen.go] and not any(b.isEnabled() for b in screen.outputs)


def filled(window):  # noqa: F811
    return [b for b in window.findChildren(QPushButton) if b.isVisible() and b.property("primary")]


def test_a_cut_page_says_there_is_more(window, qtbot):  # noqa: F811
    window.resize(880, 640)
    window.go("settings")
    qtbot.wait(30)
    page = window.screens["settings"].page
    bar = page.verticalScrollBar()
    assert bar.maximum() > 0 and page._fade.isVisible()
    bar.setValue(bar.maximum())
    assert not page._fade.isVisible()


@pytest.mark.parametrize("scale", [10, 15])
def test_a_time_that_gains_seconds_is_still_readable(window, qapp, scale):  # noqa: F811
    from PySide6.QtGui import QFont

    screen = window.screens["investigate"]
    window.go("investigate")
    font = QFont(qapp.font())
    try:
        qapp.setFont(QFont(font.family(), scale))
        for field in (screen.start, screen.end):
            field.set_moment(BASE)
        for field in (screen.start, screen.end):
            field.set_moment(BASE + timedelta(seconds=17))
        QApplication.processEvents()
        for field in (screen.start, screen.end):
            edit = field.lineEdit()
            margins = edit.textMargins()
            room = edit.width() - margins.left() - margins.right() - 4
            assert edit.text().endswith(":17") and room >= edit.fontMetrics().horizontalAdvance(edit.text())
    finally:
        qapp.setFont(font)


def test_a_long_choice_ends_with_an_ellipsis(qtbot, qapp):
    from app.ui.components.widgets import ChoiceBox

    ThemeManager(qapp, "light").apply()
    box = ChoiceBox()
    qtbot.addWidget(box)
    box.addItems(["Unknown tracking · 23 Dec 2026 13:30", "Short"])
    box.resize(180, box.sizeHint().height())
    box.show()
    assert box.shown_text().endswith("…") and box.currentText().endswith("13:30")
    assert box.fontMetrics().horizontalAdvance(box.shown_text()) <= box.width() - 40
    box.setCurrentIndex(1)
    assert box.shown_text() == "Short"


def test_scripts_are_a_choice_that_is_off(window, repo, qtbot, monkeypatch):  # noqa: F811
    checks = []

    class Fake:
        def __init__(self, repo):
            pass

        def probe_sources(self):
            checks.append(1)
            return {}

    monkeypatch.setattr("app.ui.screens.settings.CollectionService", Fake)
    window.go("settings")
    settings = window.screens["settings"]
    assert not settings.read_scripts.isChecked() and window.ctx.prefs.get("read_scripts") is False
    settings.read_scripts.click()
    assert window.ctx.prefs.get("read_scripts") is True
    qtbot.waitUntil(lambda: checks == [1] and settings.check_btn.isEnabled())
    settings.check_btn.setEnabled(False)  # an import is running
    settings.read_scripts.click()
    assert window.ctx.prefs.get("read_scripts") is False and checks == [1] and not settings.check_btn.isEnabled()


def test_no_cases_means_no_empty_box(window, repo):  # noqa: F811
    window.go("cases")
    cases = window.screens["cases"]
    assert cases.list.isHidden() and cases.none.isVisible()
    case_id = repo.create_case("First")
    cases.reload()
    assert cases.list.isVisible() and cases.list.width() >= 158
    repo.delete_case(case_id)
    cases.reload()
    assert cases.list.isHidden()


def test_a_long_case_title_fits_the_list(window, repo):  # noqa: F811
    case_id = repo.create_case("A very long title that somebody typed about the laptop, the desk and the drive")
    window.go("cases")
    cases = window.screens["cases"]
    cases.reload()
    cases.select_case(case_id)
    window.resize(880, 640)
    QApplication.processEvents()
    item = cases.list.item(0)
    assert cases.list.visualItemRect(item).width() <= cases.list.viewport().width()
    assert not cases.list.horizontalScrollBar().isVisible() and "very long title" in item.toolTip()


@pytest.mark.parametrize("width", [880, 1320])
def test_the_description_has_room_in_a_case(window, repo, width):  # noqa: F811
    repo.insert_events([failed(1), usb(2)])
    case_id = repo.create_case("First", event_uids=[e.event_uid for e in repo.load_events(EventFilter())])
    window.ctx.set_detail_level("advanced")
    window.go("cases")
    cases = window.screens["cases"]
    cases.select_case(case_id)
    window.resize(width, 640)
    QApplication.processEvents()
    assert cases.table.columnWidth(DESC) >= 150
    if width == 1320:
        assert not cases.table.isColumnHidden(ID_COL)


@pytest.mark.parametrize("simple", [True, False])
def test_the_id_gives_way_in_a_narrow_list(qtbot, qapp, simple):
    ThemeManager(qapp, "light").apply()
    table = EventTable(EventListModel(), compact=True)
    qtbot.addWidget(table)
    table.set_simple(simple)
    for width, shown in ((330, False), (460, not simple), (330, False)):
        table.resize(width, 200)
        table.show()
        QApplication.processEvents()
        assert table.isColumnHidden(ID_COL) != shown and table.columnWidth(DESC) >= 150
