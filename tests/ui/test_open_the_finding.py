"""The card you click is the answer you get. TEST FIXTURES ONLY: temporary databases, made-up records."""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import timedelta

import pytest
from PySide6.QtWidgets import QPushButton

from app.core.timeutil import format_local, utc_now
from app.forensics import plain_language as plain
from app.forensics.rules.engine import evaluate
from app.ui.components.widgets import DateTimeBox
from tests.fixtures import BASE, boot, failed, lock, service, usb
from tests.fixtures.review_truth import SCENARIOS
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401


@pytest.fixture(autouse=True)
def synthetic_only(monkeypatch):
    monkeypatch.setattr("app.ui.screens.overview.recognised_usb_storage", lambda: ([], ""))
    monkeypatch.setattr("app.ui.main_window.session_observer.register", lambda *_: False)


def recent(minutes_ago: float) -> float:
    return (utc_now() - BASE).total_seconds() / 60 - minutes_ago


def open_card(window, qtbot, index):  # noqa: F811
    overview, screen = window.screens["overview"], window.screens["investigate"]
    finding = overview.data.findings[index]
    screen.result = None
    box = overview.findings_box
    cards = [b for i in range(box.count()) for b in box.itemAt(i).widget().findChildren(QPushButton)]
    assert len(cards) == len(overview.data.findings)
    cards[index].click()
    qtbot.waitUntil(lambda: screen.result is not None and not screen.running)
    return finding, screen


def test_each_card_opens_its_own_finding(window, repo, qtbot):  # noqa: F811
    at = recent(240)
    repo.insert_events([lock(at), *(failed(at + 5 + n * 0.1) for n in range(5)), service(at + 12), usb(at + 20),
                        lock(at + 40, False)])
    overview = window.screens["overview"]
    overview.refresh()
    qtbot.waitUntil(lambda: overview.data is not None and len(overview.data.findings) >= 3)
    seen = set()
    for index in range(len(overview.data.findings)):
        window.ctx.navigate.emit("overview")
        finding, screen = open_card(window, qtbot, index)
        assert screen._lead.rule_id == finding.rule_id and set(screen._lead.event_uids) == set(finding.event_uids)
        assert plain.finding_explanation(finding) in screen.lead.text()
        assert plain.finding_limits(finding) in screen.limit.text()
        assert {e.event_uid for e in screen.model.events} == set(finding.event_uids)
        assert screen.table.selected_events()
        seen.add(screen.lead.text())
        screen.show_all.click()  # the rest of the period is one press away
        assert len(screen.model.events) == len(screen.result.notable_events)
    assert len(seen) == len(overview.data.findings)


@pytest.mark.parametrize("scenario", [s for s in SCENARIOS if s.findings and not s.config], ids=lambda s: s.name)
def test_every_kind_of_finding_can_be_opened(window, repo, qtbot, scenario):  # noqa: F811
    screen = window.screens["investigate"]
    records = list(scenario.records.values())
    # Other days around it, so the wider review and the opened period really differ.
    repo.insert_events([*records, boot(-3 * 24 * 60), usb(-2 * 24 * 60), service(9 * 24 * 60, "Later")])
    for finding in (f for f in evaluate(records)):
        screen.result = None
        screen.investigate_finding(finding)
        qtbot.waitUntil(lambda: screen.result is not None and not screen.running)
        assert screen._lead is not None, finding.title
        assert set(finding.event_uids) <= set(screen._lead.event_uids)


def test_a_finding_that_is_gone_is_said_to_be_gone(window, repo, qtbot):  # noqa: F811
    screen = window.screens["investigate"]
    finding = evaluate([failed(n * 0.1) for n in range(5)])[0]
    repo.insert_events([lock(0), lock(5, False)])  # the failures themselves were removed
    screen.investigate_finding(finding)
    qtbot.waitUntil(lambda: screen.result is not None)
    assert screen._lead is None and "no longer" in screen.status.text()
    screen.investigate_range(BASE - timedelta(hours=1), BASE + timedelta(hours=1))
    qtbot.waitUntil(lambda: not screen.running)
    assert "no longer" not in screen.status.text()


def test_period_shown_is_the_period_used(window, repo, qtbot):  # noqa: F811
    screen = window.screens["investigate"]
    start = BASE.replace(second=37)
    repo.insert_events([failed((start - BASE).total_seconds() / 60 - 0.2)])  # 12 seconds before the start
    screen.investigate_range(start, start + timedelta(minutes=5))
    qtbot.waitUntil(lambda: screen.result is not None)
    assert screen.start.text().endswith(":37") and format_local(start) in screen.status.text()
    assert screen.result.start == start and not screen.result.events


def test_hidden_seconds_never_count(qapp):
    box = DateTimeBox(BASE.replace(second=37, microsecond=5))
    assert box.moment() == BASE.replace(second=37, microsecond=5)  # set exactly, used exactly
    box.setDisplayFormat("dd MMM yyyy  HH:mm")
    box.setDateTime(box.dateTime().addSecs(60))
    assert box.moment() == BASE.replace(second=0, microsecond=0) + timedelta(minutes=1)


def test_an_hour_that_happens_twice_is_covered_from_first_to_last():
    code = """
import sys
from datetime import UTC, datetime
from PySide6.QtCore import QDateTime
from PySide6.QtWidgets import QApplication
app = QApplication([])
from app.ui.components.widgets import DateTimeBox
box = DateTimeBox(datetime(2026, 11, 1, 5, 0, tzinfo=UTC))
box.setDateTime(QDateTime.fromString("2026-11-01T01:30:00", "yyyy-MM-ddTHH:mm:ss"))
print(box.moment().astimezone(UTC).isoformat(), box.moment(latest=True).astimezone(UTC).isoformat(), box.happened_twice())
box.setDateTime(QDateTime.fromString("2026-06-01T01:30:00", "yyyy-MM-ddTHH:mm:ss"))
print(box.moment() == box.moment(latest=True), box.happened_twice())
exact = datetime(2026, 11, 1, 6, 30, tzinfo=UTC)
box.set_moment(exact)
print(box.moment() == exact, box.happened_twice())
"""
    out = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=60,
                         env={**os.environ, "TZ": "EST5EDT", "QT_QPA_PLATFORM": "offscreen"}, check=True).stdout.split()
    assert out == ["2026-11-01T05:30:00+00:00", "2026-11-01T06:30:00+00:00", "True", "True", "False", "True", "False"]
