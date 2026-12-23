"""No text from a log can hide, reorder or break what the app shows. TEST FIXTURES ONLY."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel

from app.core.text import storable, visible
from app.services.investigation import InvestigationService
from app.services.reports import data_from_investigation, write_report
from app.storage.repository import EventFilter
from app.ui.components import widgets
from tests.fixtures import BASE, process, service
from tests.fixtures.hostile_text import HIDDEN, HOSTILE_TEXT
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401


@pytest.fixture(autouse=True)
def synthetic_only(monkeypatch):
    monkeypatch.setattr("app.ui.screens.overview.recognised_usb_storage", lambda: ([], ""))
    monkeypatch.setattr("app.ui.main_window.session_observer.register", lambda *_: False)


def test_what_nobody_can_see_is_spelled_out():
    assert visible("invoice\u202efdp.exe") == "invoice[U+202E]fdp.exe"
    assert visible("Đặng 王小明 مستخدم 📁 a\tb\nc") == "Đặng 王小明 مستخدم 📁 a\tb\nc"
    assert visible("می\u200cخواهم") == "می\u200cخواهم" and visible("ab\u200ccd") == "ab[U+200C]cd"
    for text in HOSTILE_TEXT.values():
        assert not set(visible(text)) & set(HIDDEN)


@pytest.mark.parametrize("text", HOSTILE_TEXT.values(), ids=HOSTILE_TEXT.keys())
def test_a_selection_copies_the_exact_characters(qtbot, text):
    field = widgets.label(text, wrap=True, selectable=True)
    qtbot.addWidget(field)
    shown = QLabel.text(field)
    assert not set(shown) & set(HIDDEN) - {widgets.ZWSP}
    field.setSelection(0, len(shown.encode("utf-16-le")) // 2)
    if field.hasSelectedText():
        assert field._selected_original() == text
    field.setSelection(2, 3)
    assert field._selected_original() in text and field._selected_original()


@pytest.mark.parametrize("simple", [True, False])
def test_lists_details_and_reports_survive_hostile_text(window, repo, qtbot, tmp_path, simple):  # noqa: F811
    window.ctx.set_detail_level("simple" if simple else "advanced")
    texts = list(HOSTILE_TEXT.values())
    events = [process(n, text) for n, text in enumerate(texts)] + [service(n + 40, text) for n, text in enumerate(texts)]
    assert repo.insert_events(events) == len(events)
    window.go("timeline")
    timeline = window.screens["timeline"]
    timeline.background.setChecked(True)
    timeline.period.setCurrentIndex(0)
    timeline.refresh()
    model = timeline.model
    assert model.total == len(events)
    for row in range(model.rowCount()):
        for role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole, Qt.ItemDataRole.AccessibleTextRole):
            for column in range(model.columnCount()):
                assert not set(str(model.data(model.index(row, column), role) or "")) & set(HIDDEN)
        timeline.table.selectRow(row)
        for shown in timeline.inspector.findChildren(QLabel):
            assert not set(QLabel.text(shown)) & set(HIDDEN) - {widgets.ZWSP}, shown.objectName()
            assert shown.textFormat() == Qt.TextFormat.PlainText
    assert timeline.inspector.scroll.widget().width() <= timeline.inspector.scroll.viewport().width()

    result = InvestigationService(repo).investigate(BASE - timedelta(minutes=1), BASE + timedelta(hours=2))
    out = write_report(data_from_investigation(result, "Fixture \u202e\ud83d", True, "Pasted \ud83d note"), tmp_path, {"pdf", "csv", "json"}, True)
    saved = json.loads((out.folder / "report.json").read_text(encoding="utf-8"))
    kept = {value for record in saved["events"] for value in record["fields"].values()}
    # An XML reader turns a Windows line end into one character; nothing else about the text may change.
    assert {storable(t).replace("\r\n", "\n") for t in texts} <= kept, "JSON keeps the exact characters"


def test_half_a_character_in_a_note_does_not_stop_saving(repo):
    event = process(1, r"C:\a.exe")
    repo.insert_events([event])
    case = repo.create_case("Title \ud83d", event_uids=[event.event_uid])
    repo.update_case(case, title="New \ud83d", notes="Kept words \ud83d")
    repo.set_case_event_note(case, event.event_uid, "Checked \ud83d")
    saved = repo.get_case(case)
    assert (saved.title, saved.notes) == ("New [U+D83D]", "Kept words [U+D83D]")


def test_hostile_text_can_be_searched(repo):
    repo.insert_events([process(n, text) for n, text in enumerate(HOSTILE_TEXT.values())])
    for name, text in HOSTILE_TEXT.items():
        if name in ("lines", "hidden space", "hebrew mark", "emoji family"):
            continue  # a pasted search drops the invisible marks, so these are found by their visible parts
        assert repo.count_events(EventFilter(text=text[:1000])) == 1, name
    assert repo.count_events(EventFilter(text="Contoso")) == 1
