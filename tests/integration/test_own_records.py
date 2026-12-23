"""Marked's records about itself: why it was closed, for how long, and who may have ended it."""

from datetime import timedelta

import pytest

from app.core.timeutil import utc_now
from app.forensics import plain_language as plain
from app.forensics.collectors import session_observer as own
from app.forensics.rules import engine
from app.forensics.sources import OBSERVER
from app.services import sign_in_start
from app.services.investigation import InvestigationService
from app.storage.repository import EventFilter
from tests.fixtures import make


@pytest.fixture
def boot(monkeypatch):
    state = {"id": "boot-1"}
    monkeypatch.setattr(own, "boot_identifier", lambda: state["id"])
    return state


@pytest.fixture
def history(repo, boot):
    repo.set_collector_state("system", 1, utc_now(), "")
    return repo


def records(repo):
    return [(e.event_id, e.fields) for e in sorted(
        repo.load_events(EventFilter(channels={OBSERVER}), limit=99), key=lambda e: e.timestamp)]


def run(repo, end=None, **context):
    own.open_run(repo, launch=True)
    own.start_coverage(repo)
    if end:
        own.close_run(repo, end, **context)


def test_the_first_start_after_an_update_accuses_nobody(history):
    history.start_observer_span(utc_now() - timedelta(hours=1))  # an older Marked kept spans, and no word on how it closed
    run(history)
    assert [code for code, _ in records(history)] == [own.OPENED]


def test_a_new_user_does_not_start_with_records_about_marked(repo, boot):
    run(repo, own.QUIT, verified="no")
    run(repo)
    assert not records(repo)


@pytest.mark.parametrize("end", [own.QUIT, own.ENDED_BY_WINDOWS])
def test_a_proper_close_has_its_reason_and_no_finding(history, end):
    run(history, end)
    assert own.last_closed(history) is None  # still closed
    run(history)
    before, after = own.last_closed(history)
    assert (before.event_id, after.event_id) == (end, own.OPENED)
    assert not engine.evaluate([before, after])


@pytest.mark.parametrize(("later_boot", "severity"), [("boot-1", 2), ("boot-2", 1)])
def test_being_cut_off_is_found_at_the_next_start(history, boot, later_boot, severity):
    run(history)
    history.conn.execute("UPDATE observer_spans SET end_utc=start_utc")
    seen = history.last_tracked()
    boot["id"] = later_boot
    run(history)
    before, after = own.last_closed(history)
    assert before.event_id == own.STOPPED and before.timestamp == seen
    (finding,) = engine.evaluate([before, after])
    assert finding.rule_id == "R011" and finding.severity.rank == severity
    assert "Task Manager" in finding.limitations and plain.finding_title(finding) == "Marked was cut off"


def test_a_power_cut_is_reported_once(history):
    run(history)
    run(history)
    before, after = own.last_closed(history)
    crash = make("Microsoft-Windows-Kernel-Power", 41, 0, {"BugcheckCode": "0"})
    crash.computer, crash.timestamp = before.computer, after.timestamp
    assert [f.rule_id for f in engine.evaluate([before, crash, after])] == ["R008"]


def test_tries_within_an_hour_are_one_finding():
    start = utc_now() - timedelta(hours=5)
    tries = [own.own_event(own.QUIT_REFUSED, start + timedelta(minutes=m), result="cancelled") for m in (0, 2, 200)]
    found = engine.evaluate(tries)
    assert [len(f.event_uids) for f in found] == [2, 1] and all(f.severity.rank == 2 for f in found)
    assert plain.finding_title(found[0]) == "Someone tried to close Marked 2 times"


def test_the_record_is_part_of_an_investigation(history):
    own.note(history, own.QUIT_REFUSED, result="cancelled")
    now = utc_now()
    result = InvestigationService(history).investigate(now - timedelta(minutes=5), now + timedelta(minutes=1))
    assert "R011" in {f.rule_id for f in result.findings} and not result.locked


def test_turning_tracking_off_and_on_is_written_down(history):
    run(history)
    own.close_run(history, own.TRACKING_OFF)
    own.open_run(history, launch=False)
    assert [code for code, _ in records(history)][-2:] == [own.TRACKING_OFF, own.TRACKING_ON]


def test_a_full_disk_never_stops_marked_from_closing(history, monkeypatch):
    def full(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(history, "insert_events", full)
    monkeypatch.setattr(history, "set_setting", full)
    own.close_run(history, own.QUIT, verified="yes")


# --- open at sign-in -----------------------------------------------------------------------------

@pytest.fixture
def registry(monkeypatch):
    """A stand-in for the two registry keys. The computer that runs the tests is not touched."""
    import winreg

    store = {}

    class Key:
        def __init__(self, name):
            self.name = name

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    def read(key, name):
        if (key.name, name) not in store:
            raise FileNotFoundError
        return store[key.name, name], 1

    def drop(key, name):
        if store.pop((key.name, name), None) is None:
            raise FileNotFoundError

    monkeypatch.setattr(winreg, "OpenKey", lambda _root, name: Key(name))
    monkeypatch.setattr(winreg, "CreateKeyEx", lambda _root, name, *_: Key(name))
    monkeypatch.setattr(winreg, "QueryValueEx", read)
    monkeypatch.setattr(winreg, "SetValueEx", lambda key, name, _r, _t, value: store.__setitem__((key.name, name), value))
    monkeypatch.setattr(winreg, "DeleteValue", drop)
    monkeypatch.setattr(sign_in_start, "available", lambda: True)
    monkeypatch.setattr("sys.executable", r"C:\Zoë 李 apps\marked\marked.exe")
    return store


def test_sign_in_start_is_off_until_asked_for(registry):
    assert not sign_in_start.enabled() and not registry
    sign_in_start.set_enabled(False)
    sign_in_start.set_enabled(True)
    assert registry == {(sign_in_start.RUN, "Marked"): r'"C:\Zoë 李 apps\marked\marked.exe" --tray'}
    sign_in_start.set_enabled(False)
    assert not registry


def test_sign_in_start_requires_consent_for_a_moved_folder_and_respects_windows(registry, monkeypatch):
    sign_in_start.set_enabled(True)
    monkeypatch.setattr("sys.executable", r"D:\marked\marked.exe")
    registry[sign_in_start.APPROVED, "Marked"] = bytes([3, 0, 0, 0])
    assert sign_in_start.other_copy() and not sign_in_start.enabled()
    sign_in_start.set_enabled(False)
    assert registry[sign_in_start.RUN, "Marked"] == r'"C:\Zoë 李 apps\marked\marked.exe" --tray'
    sign_in_start.set_enabled(True)
    assert registry[sign_in_start.RUN, "Marked"] == r'"D:\marked\marked.exe" --tray'
    assert sign_in_start.blocked() and registry[sign_in_start.APPROVED, "Marked"] == bytes([3, 0, 0, 0])


def test_refusals_do_not_prove_tracking_or_join_accounts_and_rolling_hours():
    at = utc_now()
    attempts = [own.own_event(own.QUIT_REFUSED, at + timedelta(minutes=m)) for m in (0, 5, 50, 95)]
    for e, account in zip(attempts, ("A", "B", "a", "A"), strict=True):
        e.account = account
    found = engine.evaluate(attempts)
    assert sorted(len(f.event_uids) for f in found) == [1, 1, 2]
    for f in found:
        assert "kept recording" not in f.explanation
        assert "records going" not in plain.finding_explanation(f)


def test_interruption_never_uses_another_account_or_later_session_as_its_restart():
    at = utc_now()
    stop = own.own_event(own.STOPPED, at)
    other = own.own_event(own.OPENED, at + timedelta(minutes=2))
    stop.account, other.account = "A", "B"
    first = own.own_event(own.STOPPED, at + timedelta(minutes=4))
    start = own.own_event(own.OPENED, at + timedelta(minutes=5))
    first.account = start.account = "A"
    found = engine.evaluate([stop, other, first, start])
    assert {tuple(f.event_uids) for f in found} == {(stop.event_uid,), (first.event_uid, start.event_uid)}
    assert all("exact stop time" in f.limitations for f in found)
