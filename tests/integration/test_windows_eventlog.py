"""Against the real Windows Event Log of the machine running the tests. Read-only."""

from __future__ import annotations

import ctypes
import sys
from contextlib import closing
from datetime import timedelta

import pytest

from app.core.timeutil import utc_now
from app.forensics.collectors.eventlog import build_xpath, probe_channel, read_records
from app.forensics.parsers.event_xml import parse_event_xml
from app.forensics.sources import SOURCE_SPECS
from app.models.source import SourceState
from app.services.collection import CollectionService
from app.storage.db import open_database
from app.storage.repository import EventFilter, Repository

pytestmark = [pytest.mark.windows, pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")]


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def test_system_log_is_readable_and_parses():
    state, _detail, oldest = probe_channel("System")
    assert state == SourceState.AVAILABLE and oldest is not None
    records = list(read_records("System", "*", 25))
    assert records
    for xml in records:
        assert parse_event_xml(xml).channel == "System"


def test_every_xpath_marked_builds_is_accepted_by_windows():
    since = utc_now() - timedelta(days=2)
    for spec in SOURCE_SPECS:
        state, *_ = probe_channel(spec.channel)
        if state != SourceState.AVAILABLE:
            continue
        list(read_records(spec.channel, build_xpath(spec, after_record=1, start=since, end=utc_now()), 5))


def test_missing_channel_is_reported_as_not_installed():
    state, detail, _ = probe_channel("Microsoft-Windows-This-Does-Not-Exist/Operational")
    assert state == SourceState.NOT_INSTALLED and "does not exist" in detail


def test_system_subscription_delivers_native_wakeup_and_releases_handles(qtbot, monkeypatch):
    """Use a real Windows subscription and Qt wait handle, with a simulated event-ready batch."""
    import win32event
    import win32evtlog
    from PySide6.QtCore import QObject

    from app.forensics.collectors.eventlog_wakeups import EventLogWakeups

    parent = QObject()
    wakeups = EventLogWakeups(parent)
    handles = []
    create = win32event.CreateEvent

    def capture(*args):
        handles.append(create(*args))
        return handles[-1]

    monkeypatch.setattr(win32event, "CreateEvent", capture)
    wakeups._queries = {"System": wakeups._queries["System"]}
    wakeups.refresh()
    try:
        assert "System" in wakeups._active
        drained = []
        class Record:
            def Close(self):
                drained.append(True)
        monkeypatch.setattr(win32evtlog, "EvtNext", lambda *_: () if drained else (Record(),))
        with qtbot.waitSignal(wakeups.changed, timeout=3000):
            win32event.SetEvent(handles[0])
        assert drained == [True]
    finally:
        wakeups.close()
    assert not wakeups._active and not int(handles[0])


@pytest.mark.skipif(is_admin(), reason="running elevated; access is granted")
def test_security_log_without_rights_is_access_denied_with_a_clear_message():
    state, detail, _ = probe_channel("Security")
    if state == SourceState.AVAILABLE:
        pytest.skip("this account is in Event Log Readers")
    assert state == SourceState.ACCESS_DENIED
    assert "permissions" in detail


@pytest.fixture
def live_repo():
    """Keep live Windows records out of pytest's retained temporary directories."""
    with closing(open_database(":memory:")) as conn:
        conn.execute("PRAGMA temp_store=MEMORY")
        assert conn.execute("PRAGMA database_list").fetchone()["file"] == ""
        yield Repository(conn)


def test_real_collection_end_to_end(live_repo):
    repo = live_repo
    svc = CollectionService(repo, lookback_days=7)
    first = svc.collect()
    assert first.ok
    stored = repo.count_events(EventFilter())
    second = svc.collect()
    assert second.inserted <= 5  # only genuinely new records arrive between passes
    assert repo.count_events(EventFilter()) == stored + second.inserted
    for row in repo.query_events(EventFilter(), limit=20):
        assert row["computer"] != "FIXTURE-PC"
