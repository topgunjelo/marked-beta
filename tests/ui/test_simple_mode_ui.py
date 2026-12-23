"""0.1.3: Simple / Advanced detail level, controls that fit their text, and buttons that look clickable."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, Qt, QThreadPool
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import QAbstractSpinBox, QCheckBox, QLabel, QPushButton, QWidget

from app.forensics import plain_language as plain
from app.reporting import exports
from app.services.investigation import InvestigationService
from app.services.reports import data_from_investigation
from app.ui.components.event_table import DESC, ID_COL
from app.ui.components.widgets import TEXT_MARGIN
from app.ui.context import AppContext
from app.ui.fonts import load_fonts
from app.ui.theme import DARK, LIGHT, ThemeManager
from tests.fixtures import BASE, failed, lock, logon, process, service, usb
from tests.ui.test_audit_fixes_ui import FakeCollection, fake_collection  # noqa: F401 - fixture reuse

SEED = [lock(0), *[failed(30 + i * 0.5) for i in range(5)], logon(33), usb(40),
        process(45, r"C:\Users\alex\Downloads\photo_viewer_setup.exe"), service(50, "Contoso Update Service"),
        lock(120, locked=False), *[logon(200 + i) for i in range(120)]]


def _make_window(qapp, repo, db_path):
    load_fonts()
    theme = ThemeManager(qapp, "light")
    theme.apply()
    ctx = AppContext(repo, db_path, theme)
    from app.ui.main_window import MainWindow

    return MainWindow(ctx)


def _close(w) -> None:
    w._shutdown()
    w.hide()
    w.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    QThreadPool.globalInstance().waitForDone(10_000)


@pytest.fixture
def window(qtbot, qapp, repo, db_path, fake_collection, monkeypatch):  # noqa: F811 - pytest fixture
    repo.set_setting("onboarded", True)
    repo.insert_events(SEED)
    monkeypatch.setattr("app.ui.screens.investigate.CollectionService", FakeCollection)
    w = _make_window(qapp, repo, db_path)
    w.resize(1320, 840)
    w.show()
    qtbot.waitExposed(w)
    yield w
    _close(w)


def _timeline(window, qtbot):
    window.go("timeline")
    tl = window.screens["timeline"]
    tl.period.setCurrentIndex(0)  # fixtures are dated March 2026
    qtbot.waitUntil(lambda: tl.model.total == len(SEED))
    return tl


def _investigate(window, qtbot):
    inv = window.screens["investigate"]
    window.ctx.investigate_range.emit(BASE - timedelta(minutes=5), BASE + timedelta(hours=2, minutes=5))
    qtbot.waitUntil(lambda: not inv.running and inv.result is not None, timeout=10_000)
    return inv


def _texts(widget: QWidget, cls=QLabel) -> list[str]:
    return [w.text() for w in widget.findChildren(cls) if w.isVisibleTo(widget) and w.text()]


# --- default, persistence ------------------------------------------------------------------------

def test_simple_is_the_default_and_the_choice_persists_across_restarts(qtbot, qapp, repo, db_path):
    repo.set_setting("onboarded", True)
    repo.insert_events(SEED[:5])
    w = _make_window(qapp, repo, db_path)
    assert w.ctx.simple and w.ctx.prefs.get("detail_level") == "simple"
    assert w.screens["timeline"].table.isColumnHidden(ID_COL)
    w.ctx.set_detail_level("advanced")
    _close(w)

    w2 = _make_window(qapp, repo, db_path)  # a restart: new context, new window, same database
    try:
        assert not w2.ctx.simple
        assert not w2.screens["timeline"].table.isColumnHidden(ID_COL)
        assert w2.screens["settings"].detail.buttons["advanced"].isChecked()
    finally:
        _close(w2)


def test_unknown_detail_level_is_refused(window):
    with pytest.raises(ValueError):
        window.ctx.set_detail_level("expert")


# --- live switching ------------------------------------------------------------------------------

def test_switch_updates_timeline_and_inspector_and_keeps_page_selection_and_scroll(window, qtbot):
    tl = _timeline(window, qtbot)
    model, table, insp = tl.model, tl.table, tl.inspector
    table.selectRow(40)
    selected = table.selected_events()[0]
    bar = table.verticalScrollBar()
    bar.setValue(bar.maximum() // 2)
    scroll = bar.value()
    assert scroll > 0

    # Simple (default): no ID column, plain wording, plain inspector summary first
    assert table.isColumnHidden(ID_COL)
    assert model.headerData(DESC, Qt.Orientation.Horizontal) == "What happened"
    assert model.data(model.index(40, DESC)) == plain.describe(selected)
    assert insp.plain_box.isVisibleTo(insp) and not insp.tech_box.isVisibleTo(insp)
    assert insp.title.text() == plain.describe(selected)
    assert insp.plain_values["who"].text() == "alex"

    window.ctx.set_detail_level("advanced")
    assert window.pages.currentWidget() is tl
    assert not table.isColumnHidden(ID_COL)
    assert model.headerData(DESC, Qt.Orientation.Horizontal) == "Description"
    assert model.data(model.index(40, DESC)) == selected.description
    assert model.data(model.index(40, 1)) == selected.category.label
    assert not insp.plain_box.isVisibleTo(insp) and insp.tech_box.isVisibleTo(insp)
    assert not insp.details_btn.isVisibleTo(insp)
    assert insp.title.text() == selected.description
    assert table.selected_events()[0].event_uid == selected.event_uid
    assert bar.value() == scroll

    window.ctx.set_detail_level("simple")
    assert table.isColumnHidden(ID_COL) and table.selected_events()[0].event_uid == selected.event_uid
    assert bar.value() == scroll


def test_simple_inspector_keeps_every_technical_detail_behind_the_toggle(window, qtbot):
    tl = _timeline(window, qtbot)
    tl.table.selectRow(0)
    insp = tl.inspector
    assert insp.details_btn.text() == "Show technical details" and insp.details_btn.accessibleName()
    qtbot.mouseClick(insp.details_btn, Qt.MouseButton.LeftButton)
    assert insp.tech_box.isVisibleTo(insp) and insp.details_btn.text() == "Hide technical details"
    keys = [insp.grid.itemAtPosition(i, 0).widget().text() for i in range(insp.grid.rowCount())
            if insp.grid.itemAtPosition(i, 0)]
    for k in ("Event ID", "Provider", "Log channel", "Record ID", "Event UID", "SHA-256"):
        assert k in keys
    assert "SHA-256" in insp.integrity.text() and insp.raw.toPlainText().startswith("<Event")
    # the toggle survives selecting another record
    tl.table.selectRow(1)
    assert insp.tech_box.isVisibleTo(insp)


def test_settings_switch_applies_everywhere_at_once(window, qtbot):
    window.go("settings")
    s = window.screens["settings"]
    assert s.rule_checks["R001"].text() == plain.RULES["R001"]
    assert "Tell me after" in _texts(s.rules_box)
    qtbot.mouseClick(s.detail.buttons["advanced"], Qt.MouseButton.LeftButton)
    QCoreApplication.processEvents()  # rebuilt rows are shown on the next event-loop pass
    assert not window.ctx.simple and window.ctx.prefs.get("detail_level") == "advanced"
    assert window.pages.currentWidget() is s
    assert s.rule_checks["R001"].text().startswith("R001")
    assert {"failures", "minutes"} <= set(_texts(s.rules_box))
    assert not window.screens["timeline"].table.isColumnHidden(ID_COL)
    qtbot.mouseClick(s.detail.buttons["simple"], Qt.MouseButton.LeftButton)
    assert window.ctx.simple and s.rule_checks["R001"].text() == plain.RULES["R001"]
    # rule numbers stay wired to the same preference in both modes
    s.rule_fields[("R001", "threshold")].setValue(7)
    assert window.ctx.prefs.rule_config()["R001"]["threshold"] == 7


def test_findings_and_report_pane_switch_wording_and_keep_place(window, qtbot):
    inv = _investigate(window, qtbot)
    QCoreApplication.processEvents()
    assert inv.result.findings
    f = inv.result.findings[0]
    titles = _texts(inv.report_scroll.widget())
    assert plain.finding_title(f) in titles and f.title not in titles
    assert "How complete is this picture" in titles
    inv.table.selectRow(2)
    uid = inv.table.selected_events()[0].event_uid

    window.ctx.set_detail_level("advanced")
    QCoreApplication.processEvents()
    titles = _texts(inv.report_scroll.widget())
    assert f.title in titles and "Evidence coverage" in titles
    assert any(t.startswith(f"{f.rule_id}  ") for t in titles)  # rule IDs come back in Advanced
    assert inv.table.selected_events()[0].event_uid == uid
    assert window.pages.currentWidget() is inv


def test_unsaved_case_notes_survive_a_switch(window, qtbot):
    case_id = window.ctx.repo.create_case("Library")
    window.ctx.cases_changed.emit()
    window.go("cases")
    cases = window.screens["cases"]
    cases.select_case(case_id)
    cases.notes.setPlainText("typing, not saved yet")
    cases.notes.moveCursor(cases.notes.textCursor().MoveOperation.End)
    window.ctx.set_detail_level("advanced")
    assert cases.notes.toPlainText() == "typing, not saved yet"
    assert cases.notes.textCursor().position() == len("typing, not saved yet")
    assert cases.notes_heading.text() == "Investigator notes"
    window.ctx.set_detail_level("simple")
    assert cases.notes_heading.text() == "Your notes"


# --- search ------------------------------------------------------------------------------------

def test_event_id_search_still_works_in_simple_mode(window, qtbot):
    tl = _timeline(window, qtbot)
    assert window.ctx.simple and tl.table.isColumnHidden(ID_COL)
    tl.search.setText("4625")
    tl.refresh()
    assert tl.model.total == 5 and {e.event_id for e in tl.model.events} == {4625}


def test_plain_words_find_technical_records_in_simple_mode(window, qtbot):
    tl = _timeline(window, qtbot)
    tl.search.setText("usb drive")
    tl.refresh()
    assert [e.event_id for e in tl.model.events] == [410]
    tl.search.setText("background program")
    tl.refresh()
    assert 7045 in [e.event_id for e in tl.model.events]


# --- nothing exported changes --------------------------------------------------------------------

def test_exports_are_identical_in_both_modes_and_only_the_pdf_gains_a_plain_summary(repo, tmp_path):
    repo.insert_events(SEED)
    result = InvestigationService(repo).investigate(BASE - timedelta(minutes=5), BASE + timedelta(hours=2))
    advanced = data_from_investigation(result, "t", True)
    simple = data_from_investigation(result, "t", True)
    simple.report_id, simple.generated_at = advanced.report_id, advanced.generated_at
    simple.plain_summary = plain.report_summary(simple.summary, simple.findings)
    assert simple.plain_summary
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    exports.write_json(advanced, a, True)
    exports.write_json(simple, b, True)
    assert a.read_bytes() == b.read_bytes()
    assert "plain" not in json.loads(a.read_text(encoding="utf-8"))
    ca, cb = tmp_path / "a.csv", tmp_path / "b.csv"
    exports.write_csv(advanced, ca, True)
    exports.write_csv(simple, cb, True)
    assert ca.read_bytes() == cb.read_bytes()


# --- controls fit their text ---------------------------------------------------------------------

def _check_fits(root: QWidget, panel_of) -> list[str]:
    problems = []
    for w in root.findChildren(QWidget):
        if not w.isVisibleTo(root) or w.width() <= 0:
            continue
        name = f"{type(w).__name__} {getattr(w, 'text', lambda: '')()!r}"
        if isinstance(w, QAbstractSpinBox):
            edit = w.lineEdit()
            m = edit.textMargins()
            need = edit.fontMetrics().horizontalAdvance(edit.text()) + 2 * TEXT_MARGIN
            if m.left() < TEXT_MARGIN or m.right() < TEXT_MARGIN:
                problems.append(f"{name}: text touches the field border (margins {m.left()}/{m.right()})")
            if edit.width() < need or w.width() < w.minimumSizeHint().width():
                problems.append(f"{name}: {w.width()} px for {need} px of text")
            if getattr(w, "suffix", lambda: "")():
                problems.append(f"{name}: unit {w.suffix()!r} is inside the field; put it in a label after it")
        elif isinstance(w, QPushButton | QCheckBox):
            if w.width() < w.sizeHint().width():
                problems.append(f"{name}: {w.width()} < {w.sizeHint().width()}")
        elif isinstance(w, QLabel) and w.text():
            if w.wordWrap():
                if w.height() < w.heightForWidth(w.width()) - 1:
                    problems.append(f"{name}: clipped height {w.height()} < {w.heightForWidth(w.width())}")
            elif w.width() < w.fontMetrics().horizontalAdvance(w.text()):
                problems.append(f"{name}: {w.width()} < {w.fontMetrics().horizontalAdvance(w.text())}")
        panel = panel_of(w)
        if panel is not None:
            r = w.rect().translated(w.mapTo(panel, w.rect().topLeft()))
            if r.right() > panel.width() or r.left() < 0:
                problems.append(f"{name}: sticks out of its section ({r.left()}..{r.right()} of {panel.width()})")
    return problems


def _panel_of(w: QWidget):
    p = w.parentWidget()
    while p is not None and not p.property("panel"):
        p = p.parentWidget()
    return p


@pytest.mark.parametrize("detail", ["simple", "advanced"])
@pytest.mark.parametrize("scale", [1.0, 1.5])
def test_settings_controls_are_never_narrower_than_their_text(window, qtbot, detail, scale):
    window.ctx.set_detail_level(detail)
    window.resize(880, 640)  # the narrowest supported window
    window.go("settings")
    s = window.screens["settings"]
    if scale != 1.0:  # larger text, as with Windows text scaling: controls must grow from font metrics
        f = QFont(s.font())
        f.setPointSizeF(f.pointSizeF() * scale)
        s.setFont(f)
    qtbot.wait(50)
    s.page.sync()
    QCoreApplication.processEvents()
    problems = _check_fits(s, _panel_of)
    assert not problems, "\n".join(problems)
    assert s.rule_fields[("R001", "threshold")].isVisibleTo(s)


def test_number_fields_size_from_font_metrics(window):
    s = window.screens["settings"]
    box = s.rule_fields[("R001", "threshold")]
    small = box.sizeHint().width()
    f = QFont(box.font())
    f.setPointSizeF(f.pointSizeF() * 2)
    box.setFont(f)
    assert box.sizeHint().width() > small * 1.5
    assert box.lineEdit().textMargins().left() == TEXT_MARGIN


# --- buttons look clickable ----------------------------------------------------------------------

AUDITED = {
    "Open data folder", "Open log folder", "Show the introduction again", "Details and permissions", "Investigate",
    "Change…", "Add selection to case…", "Edit note…", "Remove from case", "Show all events", "Copy details",
    "Last hour", "Today", "Last 24 hours", "Last 7 days", "Not now", "Quit", "Delete case…", "Stop", "Open folder",
    "Close", "Show technical details",
}


def _all_buttons(window, qtbot):
    """Every push button in the window and its dialogs, with each screen showing real content."""
    _timeline(window, qtbot).table.selectRow(0)
    window.go("overview")
    ov = window.screens["overview"]
    qtbot.waitUntil(lambda: ov.data is not None, timeout=10_000)
    inv = _investigate(window, qtbot)
    inv._show_records(inv.result.findings[0])
    case_id = window.ctx.repo.create_case("Library")
    window.ctx.repo.add_case_events(case_id, [e.event_uid for e in SEED[:3]], "")
    window.ctx.cases_changed.emit()
    window.screens["cases"].select_case(case_id)
    from app.ui.dialogs.add_to_case import AddToCaseDialog
    from app.ui.dialogs.onboarding import OnboardingDialog
    from app.ui.dialogs.report_dialog import ReportDialog
    from app.ui.startup import SplashScreen

    extra = [OnboardingDialog(window.ctx, window), ReportDialog(window.ctx, parent=window),
             AddToCaseDialog(window.ctx.repo, SEED[:1], window, simple=True), SplashScreen(reduced=True)]
    buttons = window.findChildren(QPushButton) + [b for d in extra for b in d.findChildren(QPushButton)]
    for b in buttons:
        b.ensurePolished()
    return buttons, extra


@pytest.mark.parametrize("tokens", [LIGHT, DARK], ids=["light", "dark"])
def test_every_button_is_outlined_or_primary_with_cursor_focus_and_name(window, qtbot, tokens):
    window.ctx.theme.set_mode(tokens.name)
    buttons, extra = _all_buttons(window, qtbot)
    found = {b.text() for b in buttons}
    assert AUDITED <= found, f"audited buttons not found: {AUDITED - found}"
    for b in buttons:
        if b.property("nav"):
            continue
        label = b.text() or b.accessibleName()
        assert label, "a button without a text or accessible name"
        assert b.property("quiet") is None, label
        assert b.cursor().shape() == Qt.CursorShape.PointingHandCursor, label
        assert b.focusPolicy() & Qt.FocusPolicy.TabFocus, label
        if not b.isEnabled() or b.width() < 12 or b.height() < 12:
            continue
        img = b.grab().toImage()
        x = img.width() // 2
        edge, fill = QColor(img.pixel(x, 0)), QColor(img.pixel(x, img.height() // 4))
        if b.property("primary"):
            assert fill.name().lower() == tokens.primary_bg.lower(), label
        else:  # outlined: the 1 px edge is drawn in the border token and differs from the fill
            assert edge != fill, f"{label!r} has no visible edge (edge {edge.name()}, fill {fill.name()})"
            assert fill.name().lower() in (tokens.surface.lower(), tokens.selected.lower()), label
    for d in extra:
        d.deleteLater()


def test_narrow_timeline_moves_filters_to_their_own_line(window, qtbot):
    tl = _timeline(window, qtbot)
    window.resize(880, 640)
    # The last option can fit beside search on native Windows. Exercise the widest actual labels.
    for combo in (tl.category, tl.source):
        metrics = combo.fontMetrics()
        widest = max(range(combo.count()), key=lambda i: metrics.horizontalAdvance(combo.itemText(i)))
        combo.setCurrentIndex(widest)

    def narrow_layout():
        # Moving the layout precedes the queued Qt resize of the controls inside it.
        assert tl.filters_below.indexOf(tl.filters) >= 0
        for field in (tl.period, tl.category, tl.severity, tl.source):
            assert field.width() >= field.sizeHint().width() - 1
        assert tl.table.isColumnHidden(1) and tl.table.isColumnHidden(4)

    qtbot.waitUntil(narrow_layout)
    # Exercise a wide layout even on monitors that cannot fit a 1600-DIP top-level window.
    tl.setMinimumWidth(1360)
    window.resize(1600, 900)
    qtbot.waitUntil(lambda: tl.bar.indexOf(tl.filters) >= 0)


def test_switch_with_active_alias_keeps_result_and_report_form_wording(window, qtbot):
    tl = _timeline(window, qtbot)
    tl.search.setText("usb drive")
    tl.refresh()
    tl.table.selectRow(0)
    uid = tl.inspector.current.event_uid
    window.go("settings")
    window.ctx.set_detail_level("advanced")
    assert tl.inspector.current.event_uid == uid
    assert tl.model.total == 1
    assert "1 record" in tl.header.subtitle.text()
    assert window.screens["reports"].form.csv.text() == "CSV records"


def test_advanced_comparison_uses_two_selected_records(window, qtbot, monkeypatch):
    from PySide6.QtCore import QItemSelectionModel

    from app.ui.dialogs.compare_records import CompareRecordsDialog

    tl = _timeline(window, qtbot)
    assert tl.compare_btn.isHidden()
    window.ctx.set_detail_level("advanced")
    assert not tl.compare_btn.isHidden() and not tl.compare_btn.isEnabled()
    flags = QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows
    tl.table.selectionModel().clearSelection()
    for row in (0, 1):
        tl.table.selectionModel().select(tl.model.index(row, 0), flags)
    opened = []

    def inspect(dialog):
        opened.append(True)
        for i, (_, left, right) in enumerate(dialog.rows):
            assert dialog.table.isRowHidden(i) == (left == right)
        dialog.differences.setChecked(False)
        assert all(not dialog.table.isRowHidden(i) for i in range(len(dialog.rows)))
        assert dialog.values.toPlainText()

    monkeypatch.setattr(CompareRecordsDialog, "exec", inspect)
    tl.compare_btn.click()
    assert opened
    window.ctx.set_detail_level("simple")
    assert tl.compare_btn.isHidden()


def test_source_guidance_can_be_opened_and_survives_refresh(window):
    from app.models.source import SourceState, SourceStatus

    ctx = window.ctx
    ctx.repo.save_source_status(SourceStatus("security", "Windows Security log", "Security", SourceState.ACCESS_DENIED))
    window.go("settings")
    ctx.set_detail_level("advanced")
    settings = window.screens["settings"]

    def control():
        QCoreApplication.processEvents()
        return next(b for b in settings.findChildren(QPushButton)
                    if b.isVisibleTo(settings) and b.accessibleName() == "Access details for Windows Security log")

    assert not control().isChecked()
    control().click()
    assert "security" in settings.expanded_sources
    settings.render_sources()
    assert control().isChecked()
    control().click()
    assert "security" not in settings.expanded_sources


def test_comparison_distinguishes_absent_empty_and_zero(qtbot):
    from app.ui.dialogs.compare_records import CompareRecordsDialog

    a, b = failed(0), failed(1)
    a.fields = {"Target": "", "Same": "value"}
    b.fields = {"Number": "0", "Same": "value"}
    dlg = CompareRecordsDialog(a, b)
    qtbot.addWidget(dlg)
    items = {name: i for i, (name, _, _) in enumerate(dlg.rows)}
    assert dlg.table.isRowHidden(items["Data / Same"])
    for name, expected in (("Target", ["(empty)", "(not recorded)"]), ("Number", ["(not recorded)", "0"])):
        row = items["Data / " + name]
        assert not dlg.table.isRowHidden(row)
        assert [dlg.table.item(row, col).text() for col in (1, 2)] == expected
