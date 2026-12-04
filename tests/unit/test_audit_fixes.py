"""Regression tests for the audit fixes: secure deletion, lock pairing, keyset paging, coverage spans."""

from __future__ import annotations

import json
from datetime import timedelta

from app.forensics.collectors.session_observer import build_event, coverage_within, extend_coverage
from app.forensics.correlation.timeline import lock_intervals
from app.forensics.rules.engine import evaluate
from app.storage.db import MIGRATIONS, SCHEMA_VERSION, connect, migrate
from app.storage.repository import EventFilter, Repository
from tests.fixtures import BASE, failed, lock, logon, usb

# --- 1. deleting really removes data from the file ------------------------------------------------

def _file_bytes(db_path) -> bytes:
    data = db_path.read_bytes()
    wal = db_path.with_name(db_path.name + "-wal")
    return data + (wal.read_bytes() if wal.exists() else b"")


def test_delete_history_leaves_no_readable_remnants(repo, db_path):
    repo.insert_events([failed(i, user=f"REMNANTUSER{i:04d}") for i in range(300)])
    assert b"REMNANTUSER" in _file_bytes(db_path)
    assert repo.delete_all_events() == 300
    assert b"REMNANTUSER" not in _file_bytes(db_path)


def test_retention_purge_leaves_no_readable_remnants(repo, db_path):
    repo.insert_events([failed(i, user=f"OLDUSER{i:04d}") for i in range(200)])
    repo.insert_events([logon(60 * 24 * 40)])  # one recent record survives
    assert repo.purge_events_before(BASE + timedelta(days=30)) == 200
    assert b"OLDUSER" not in _file_bytes(db_path)


def test_deleted_case_notes_leave_no_readable_remnants(repo, db_path):
    cid = repo.create_case("x")
    repo.update_case(cid, notes="CONFIDENTIALNOTE " * 50)
    repo.delete_case(cid)
    assert b"CONFIDENTIALNOTE" not in _file_bytes(db_path)


# --- 2. two lock sources do not invent a locked period --------------------------------------------

def test_security_and_observer_lock_records_make_one_interval():
    early_usb = usb(-60)
    events = sorted([
        early_usb,
        lock(0), build_event(7, 1, BASE + timedelta(seconds=1)),
        build_event(8, 1, BASE + timedelta(minutes=120)), lock(120.01, locked=False),
    ], key=lambda e: e.timestamp)
    intervals = lock_intervals(events)
    assert len(intervals) == 1 and intervals[0].start == BASE
    r004 = [f for f in evaluate(events) if f.rule_id == "R004"]
    assert not any(early_usb.event_uid in f.event_uids for f in r004)


def test_unlock_before_any_lock_still_means_locked_since_before_the_records():
    events = [usb(-30), lock(0, locked=False)]
    intervals = lock_intervals(events)
    assert len(intervals) == 1 and intervals[0].start is None


def test_duplicate_unlock_in_either_order_is_ignored():
    for unlock_order in ((120, 120.02), (120.02, 120)):
        events = sorted([lock(0), build_event(8, 1, BASE + timedelta(minutes=unlock_order[0])),
                         lock(unlock_order[1], locked=False)], key=lambda e: e.timestamp)
        assert len(lock_intervals(events)) == 1


# --- 3. keyset paging is stable while records arrive ----------------------------------------------

def test_paging_is_stable_when_new_records_are_inserted(repo):
    repo.insert_events([logon(i) for i in range(650)])
    first = repo.query_events(EventFilter(), limit=300)
    repo.insert_events([logon(1000 + i) for i in range(5)])  # newer records arrive
    key = (first[-1]["timestamp_utc"], first[-1]["id"])
    second = repo.query_events(EventFilter(), limit=300, after=key)
    third = repo.query_events(EventFilter(), limit=300, after=(second[-1]["timestamp_utc"], second[-1]["id"]))
    uids = [r["event_uid"] for r in first + second + third]
    assert len(uids) == len(set(uids)) == 650


def test_paging_handles_identical_timestamps(repo):
    same = [logon(0) for _ in range(5)]  # distinct record IDs, identical timestamp
    assert len({e.timestamp for e in same}) == 1
    repo.insert_events(same)
    page1 = repo.query_events(EventFilter(), limit=2)
    page2 = repo.query_events(EventFilter(), limit=10, after=(page1[-1]["timestamp_utc"], page1[-1]["id"]))
    assert len(page1) + len(page2) == 5
    assert not {r["event_uid"] for r in page1} & {r["event_uid"] for r in page2}


# --- 4. dashboards analyse the newest records when capped -----------------------------------------

def test_load_events_newest_keeps_the_most_recent_in_time_order(repo):
    repo.insert_events([logon(i) for i in range(10)])
    newest = repo.load_events(EventFilter(), limit=3, newest=True)
    oldest = repo.load_events(EventFilter(), limit=3)
    assert newest[-1].timestamp == BASE + timedelta(minutes=9)
    assert newest[0].timestamp < newest[-1].timestamp
    assert oldest[0].timestamp == BASE


# --- 5. "marked was running" coverage has no size cap ---------------------------------------------

def test_coverage_spans_extend_split_and_are_not_trimmed(repo):
    t = BASE
    for _ in range(1500):  # far more than the old 1,000-span cap
        extend_coverage(repo, t)
        extend_coverage(repo, t + timedelta(minutes=1))
        t += timedelta(hours=1)  # a sleep gap: next call starts a new span
    assert repo.conn.execute("SELECT COUNT(*) FROM observer_spans").fetchone()[0] == 1500
    assert coverage_within(repo, BASE, BASE + timedelta(minutes=30)) == timedelta(minutes=1)


def test_migration_v2_moves_old_coverage_out_of_settings(tmp_path):
    conn = connect(tmp_path / "old.db")
    conn.execute("BEGIN")
    for statement in MIGRATIONS[0].split(";"):
        if statement.strip():
            conn.execute(statement)
    conn.execute("PRAGMA user_version = 1")
    conn.execute("COMMIT")
    spans = [["2026-03-14T14:00:00.000000Z", "2026-03-14T15:00:00.000000Z"]]
    conn.execute("INSERT INTO settings (key, value) VALUES ('observer_coverage', ?)", (json.dumps(spans),))
    assert migrate(conn) == SCHEMA_VERSION
    repo = Repository(conn)
    assert repo.get_setting("scrub_pending") == "vacuum"
    assert repo.get_setting("observer_coverage") is None
    # Version 1 measured app uptime. Keep the times but never present them as verified WTS tracking.
    span, = repo.span_details(BASE, BASE + timedelta(hours=2))
    assert span["provenance"] == "legacy_uptime"
    assert (span["start_utc"], span["end_utc"]) == tuple(spans[0])
    assert coverage_within(repo, BASE, BASE + timedelta(hours=2)) == timedelta(0)
