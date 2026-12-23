"""The first ten minutes. TEST FIXTURES ONLY: temporary databases, made-up records, no live collection."""

from __future__ import annotations

from datetime import timedelta

import pytest
from PySide6.QtWidgets import QAbstractButton, QCheckBox, QLabel, QPushButton

from app.core.timeutil import utc_now
from app.forensics.sources import EVIDENCE_SOURCES
from app.services.collection import CollectionResult
from app.services.investigation import AwayPeriod, InvestigationService
from app.ui.components import away
from app.ui.dialogs.onboarding import OnboardingDialog
from tests.fixtures import BASE, boot, failed, lock, make
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401

POWER, GENERAL = "Microsoft-Windows-Kernel-Power", "Microsoft-Windows-Kernel-General"


@pytest.fixture(autouse=True)
def synthetic_only(monkeypatch):
    monkeypatch.setattr("app.ui.screens.overview.recognised_usb_storage", lambda: ([], ""))
    monkeypatch.setattr("app.ui.main_window.session_observer.register", lambda *_: False)


@pytest.fixture
def commands(window, monkeypatch):  # noqa: F811
    seen = []
    monkeypatch.setattr(window.ctx.monitor, "collect_now", lambda: seen.append("check"))
    monkeypatch.setattr(window.ctx.monitor, "start", lambda: seen.append("monitor"))
    return seen


def test_first_answer_needs_no_tutorial(window, commands):  # noqa: F811
    window.ctx.prefs.set("onboarded", False)
    dialog = OnboardingDialog(window.ctx, window)
    dialog.show()
    words = " ".join(w.text() for w in dialog.findChildren(QLabel) if w.isVisible())
    assert len(words.split()) < 110  # one screen, read in half a minute
    assert "stays on this computer" in words and "cannot show" in words
    dialog.check.click()  # one press, no pages
    assert commands == ["check"] and window.ctx.prefs.get("onboarded")
    assert dialog.result() == dialog.DialogCode.Accepted


def test_monitoring_needs_an_explicit_yes(window, commands):  # noqa: F811
    for press in ("check", "later"):
        dialog = OnboardingDialog(window.ctx, window)
        assert not [b for b in dialog.findChildren(QCheckBox) if b.isChecked()]
        getattr(dialog, press).click()
    assert "monitor" not in commands
    assert window.ctx.monitor.state == "off" and not window.ctx.prefs.get("monitor_on_launch")


def test_introduction_names_controls_that_exist(window, qtbot, commands):  # noqa: F811
    overview = window.screens["overview"]
    window._pass_finished(CollectionResult(inserted=3, finished_at=utc_now()))
    qtbot.waitUntil(overview.first_review.isVisible)
    controls = {b.text() for b in window.findChildren(QAbstractButton)}
    assert "While I was away" in overview.import_note.text() and "While I was away" in controls
    dialog = OnboardingDialog(window.ctx, window)
    dialog.more.click()
    assert "Settings" in " ".join(w.text() for w in dialog.findChildren(QLabel))
    assert not dialog.details.isHidden()


def finished_first_review(window, qtbot):  # noqa: F811
    window._pass_finished(CollectionResult(inserted=0, finished_at=utc_now()))
    screen = window.screens["investigate"]
    screen.investigate_range(BASE, BASE + timedelta(minutes=5))
    qtbot.waitUntil(lambda: screen.result is not None)
    window.go("overview")


@pytest.mark.parametrize("answer", ["Keep checking", "Not now"])
def test_watching_is_offered_once_and_only_after_an_answer(window, qtbot, commands, answer):  # noqa: F811
    overview = window.screens["overview"]
    window._pass_finished(CollectionResult(inserted=0, finished_at=utc_now()))
    qtbot.waitUntil(overview.first_review.isVisible)
    assert overview.keep_checking.isHidden()
    finished_first_review(window, qtbot)
    qtbot.waitUntil(overview.keep_checking.isVisible)
    next(b for b in overview.keep_checking.findChildren(QPushButton) if b.text() == answer).click()
    assert commands == (["monitor"] if answer == "Keep checking" else [])
    overview.refresh()
    qtbot.waitUntil(lambda: not overview._loading)
    assert overview.keep_checking.isHidden() and not window.ctx.prefs.get("monitor_on_launch")


def test_source_count_matches_the_list(window, qtbot):  # noqa: F811
    overview = window.screens["overview"]
    window._pass_finished(CollectionResult(inserted=0, finished_at=utc_now()))
    qtbot.waitUntil(lambda: overview.data is not None and overview.figures["sources"][0].text() != "—")
    readable, listed = overview.figures["sources"][0].text().split(" of ")
    assert int(listed) == len(EVIDENCE_SOURCES) == overview.sources_grid.rowCount()
    assert int(readable) <= int(listed)


def night(start, end, provider=POWER, ids=(42, 107)):
    return [make(provider, ids[0], start), make(provider, ids[1], end)]


def test_every_time_away_can_be_chosen(repo):
    repo.insert_events([
        *night(0, 90),  # asleep on its own
        lock(200), *night(210, 300), lock(320, False),  # asleep while locked: one absence
        *night(400, 403),  # too short to matter
        make(GENERAL, 13, 500), boot(560),  # off
        lock(700), lock(700.5, False),  # half a minute
        *[e for n in range(3) for e in (lock(800 + n * 20), lock(810 + n * 20, False))],
        make(POWER, 42, 900), boot(960), make(POWER, 107, 961),  # restarted while asleep: not one sleep
    ])
    found = InvestigationService(repo).away_periods()
    minutes = [(p.kind, (p.start - BASE).total_seconds() / 60, (p.end - BASE).total_seconds() / 60) for p in found]
    assert minutes == [("locked", 840, 850), ("locked", 820, 830), ("locked", 800, 810), ("off", 500, 560),
                       ("locked", 200, 320), ("asleep", 0, 90)]
    assert len(InvestigationService(repo).away_periods(limit=2)) == 2


def test_without_a_lock_the_person_chooses(window, repo, qtbot):  # noqa: F811
    at = (utc_now() - BASE).total_seconds() / 60 - 600
    repo.insert_events([*night(at, at + 90), failed(at + 30)])
    overview, screen = window.screens["overview"], window.screens["investigate"]
    overview.refresh()
    qtbot.waitUntil(lambda: overview.data is not None and bool(overview.data.away))
    assert "Choose a time" in overview.away_note.text()
    overview.away_btn.click()
    assert overview.away_choices.menu.isVisible() and screen.result is None and not screen.running
    (action,) = overview.away_choices.menu.actions()
    assert action.text().startswith("Asleep") and "1 h 30 min" in action.text()
    overview.away_choices.menu.hide()
    action.trigger()
    qtbot.waitUntil(lambda: screen.result is not None)
    period = overview.data.away[0]
    assert (screen.result.start, screen.result.end) == (period.start, period.end)
    assert [e.event_id for e in screen.result.events if e.event_id == 4625]


def test_the_latest_lock_is_named_before_it_is_opened(window, repo, qtbot):  # noqa: F811
    at = (utc_now() - BASE).total_seconds() / 60 - 600
    repo.insert_events([lock(at), lock(at + 45, False)])
    overview = window.screens["overview"]
    overview.refresh()
    qtbot.waitUntil(lambda: overview.data is not None and bool(overview.data.away))
    period = overview.data.away[0]
    assert away.when(period) in overview.away_note.text()
    overview.away_btn.click()
    screen = window.screens["investigate"]
    qtbot.waitUntil(lambda: screen.result is not None)
    assert (screen.result.start, screen.result.end) == (period.start, period.end)


def test_days_are_named_the_way_people_say_them():
    now = BASE.astimezone().replace(hour=15, minute=0)

    def said(start, end):
        return away.line(AwayPeriod("locked", start, end, "Fixture"), now)

    at = now.replace(hour=9)
    assert said(at, at + timedelta(minutes=48)) == "Locked today 09:00 to 09:48  (48 min)"
    night_before = at - timedelta(hours=10)
    assert said(night_before, at) == "Locked yesterday 23:00 to today 09:00  (10 h)"
    old = at - timedelta(days=5)
    assert said(old, old + timedelta(days=1, hours=2)) == f"Locked {old:%d %b} 09:00 to {old + timedelta(days=1):%d %b} 11:00  (1 d 2 h)"
