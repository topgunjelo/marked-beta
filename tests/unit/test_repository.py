import sqlite3
from datetime import timedelta

import pytest

from app.storage.db import SCHEMA_VERSION, DatabaseError, migrate, open_database
from app.storage.repository import EventFilter
from tests.fixtures import BASE, failed, logon, process, usb


def test_migrations_set_schema_version(db_path):
    conn = open_database(db_path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert migrate(conn) == SCHEMA_VERSION  # idempotent


def test_newer_schema_is_refused(db_path):
    conn = open_database(db_path)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    with pytest.raises(DatabaseError):
        migrate(conn)


def test_insert_is_idempotent(repo):
    events = [logon(0), failed(1)]
    assert repo.insert_events(events) == 2
    assert repo.insert_events(events) == 0
    assert repo.count_events(EventFilter()) == 2


def test_roundtrip_preserves_evidence(repo):
    e = process(0, r"C:\Tools\a.exe")
    repo.insert_events([e])
    back = repo.get_event(e.event_uid)
    assert back.raw_event == e.raw_event and back.raw_event_hash == e.raw_event_hash
    assert back.timestamp == e.timestamp and back.fields == e.fields


def test_filters(repo):
    repo.insert_events([logon(0), logon(1, user="SYSTEM", logon_type=5), failed(2), usb(3), process(4, r"C:\x\100%_done.exe")])
    assert repo.count_events(EventFilter(include_background=False)) == 4
    assert repo.count_events(EventFilter(categories={"device"})) == 1
    assert repo.count_events(EventFilter(severities={"low"})) == 1
    assert repo.count_events(EventFilter(text="wrong password")) == 1
    assert repo.count_events(EventFilter(text="4625")) == 1  # numeric search matches event IDs
    assert repo.count_events(EventFilter(text="100%_")) == 1  # LIKE wildcards are escaped
    assert repo.count_events(EventFilter(text="%")) == 1
    assert repo.count_events(EventFilter(start=BASE + timedelta(minutes=2), end=BASE + timedelta(minutes=3))) == 2


def test_paging_and_order(repo):
    repo.insert_events([logon(i) for i in range(10)])
    newest = repo.query_events(EventFilter(), limit=3)
    oldest = repo.query_events(EventFilter(), limit=3, newest_first=False)
    assert newest[0]["timestamp_utc"] > newest[-1]["timestamp_utc"]
    assert oldest[0]["timestamp_utc"] < oldest[-1]["timestamp_utc"]
    assert len(repo.query_events(EventFilter(), limit=5, offset=8)) == 2


def test_retention_keeps_case_evidence_and_bookmarks(repo):
    old = [logon(0), logon(1), logon(2)]
    repo.insert_events(old)
    case = repo.create_case("Keep")
    repo.add_case_events(case, [old[0].event_uid])
    repo.set_bookmark(old[1].event_uid, True)
    assert repo.purge_events_before(BASE + timedelta(days=1)) == 1
    assert repo.get_event(old[2].event_uid) is None
    assert repo.get_event(old[0].event_uid) and repo.get_event(old[1].event_uid)


def test_cases(repo):
    e = failed(0)
    repo.insert_events([e])
    cid = repo.create_case("  ", BASE, BASE + timedelta(hours=1))
    case = repo.get_case(cid)
    assert case.title == "Untitled case" and case.status == "open"
    assert repo.add_case_events(cid, [e.event_uid], "note") == 1
    assert repo.add_case_events(cid, [e.event_uid]) == 0
    repo.update_case(cid, notes="my notes", status="closed")
    case = repo.get_case(cid)
    assert (case.notes, case.status, case.event_count) == ("my notes", "closed", 1)
    assert repo.case_event_notes(cid) == {e.event_uid: "note"}
    with pytest.raises(KeyError):
        repo.update_case(cid, bogus="x")
    repo.delete_case(cid)
    assert repo.get_case(cid) is None
    assert repo.case_event_uids(cid) == []  # cascade
    assert repo.get_event(e.event_uid) is not None  # evidence itself is kept


def test_delete_history_keeps_case_evidence(repo):
    a, b = logon(0), logon(1)
    repo.insert_events([a, b])
    cid = repo.create_case("x")
    repo.add_case_events(cid, [a.event_uid])
    assert repo.delete_all_events() == 1
    assert repo.get_event(a.event_uid) is not None


@pytest.mark.parametrize("operation", ["delete history", "retention"])
def test_cleanup_error_preserves_saved_evidence(repo, operation):
    event = logon(0)
    repo.insert_events([event])
    repo.set_collector_state("security.auth", event.record_id, event.timestamp)

    def deny_span_delete(action, table, *_):
        if action == sqlite3.SQLITE_DELETE and table == "observer_spans":
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    repo.conn.set_authorizer(deny_span_delete)
    try:
        with pytest.raises(sqlite3.DatabaseError):
            if operation == "delete history":
                repo.delete_all_events()
            else:
                repo.purge_events_before(BASE + timedelta(days=1))
    finally:
        repo.conn.set_authorizer(None)

    assert repo.get_event(event.event_uid) is not None
    assert repo.get_collector_state("security.auth")["last_record_id"] == event.record_id
    assert not repo.scrub_pending()


def test_settings_roundtrip(repo):
    assert repo.get_setting("missing", 5) == 5
    repo.set_setting("theme", "dark")
    repo.set_setting("rules", {"R001": {"threshold": 3}})
    assert repo.get_setting("theme") == "dark"
    assert repo.get_setting("rules") == {"R001": {"threshold": 3}}


def test_case_batch_rolls_back_notes_and_links_if_any_delete_fails(repo):
    first, second = [repo.create_case(name) for name in ("First", "Second")]
    event = logon(0)
    repo.insert_events([event])
    repo.add_case_events(first, [event.event_uid], "case note")
    repo.conn.execute(
        "CREATE TEMP TRIGGER interrupt_delete BEFORE DELETE ON cases WHEN OLD.title = 'Second' "
        "BEGIN SELECT RAISE(ABORT, 'fixture interruption'); END"
    )
    with pytest.raises(sqlite3.IntegrityError, match="fixture interruption"):
        repo.delete_cases([first, second])
    assert repo.get_case(first) and repo.get_case(second)
    assert repo.case_event_notes(first) == {event.event_uid: "case note"}
    assert not repo.scrub_pending()


def test_case_batch_deletes_only_confirmed_cases_and_counts_actual_changes(repo):
    first, second, later = [repo.create_case(name) for name in ("First", "Second", "Later")]
    repo.delete_case(second)
    assert repo.delete_cases([first, second]) == 1
    assert repo.get_case(later)
