"""Regression tests for problems found by the adversarial review of the audit fixes."""

from __future__ import annotations

import threading
from datetime import timedelta

from app.forensics.collectors.session_observer import coverage_within, extend_coverage
from app.storage.db import MIGRATIONS, connect, open_database
from app.storage.repository import SCRUB_PENDING, Repository
from tests.fixtures import BASE, failed, logon


def _bytes(path) -> bytes:
    wal = path.with_name(path.name + "-wal")
    return path.read_bytes() + (wal.read_bytes() if wal.exists() else b"")


# --- a busy checkpoint is detected and retried --------------------------------------------------

def test_blocked_checkpoint_is_flagged_and_finished_later(repo, db_path):
    repo.insert_events([failed(i, user=f"BUSYMARK{i:04d}") for i in range(200)])
    repo.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    repo.conn.execute("PRAGMA busy_timeout = 200")  # keep the test fast
    reader = connect(db_path)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM events").fetchone()  # holds an old snapshot
    try:
        assert repo.delete_all_events() == 200
        assert repo.scrub_pending()  # not claimed as done while the reader blocks the checkpoint
    finally:
        reader.execute("COMMIT")
        reader.close()
    assert repo.scrub() is True
    assert not repo.scrub_pending()
    assert b"BUSYMARK" not in _bytes(db_path)


def test_deferred_vacuum_is_remembered(repo):
    repo.set_setting(SCRUB_PENDING, "vacuum")
    assert repo.scrub() is True
    assert repo.get_setting(SCRUB_PENDING) is False


# --- databases from older builds are cleaned once on upgrade -------------------------------------

def test_free_pages_from_an_older_build_are_wiped_on_upgrade(tmp_path):
    path = tmp_path / "old.db"
    conn = connect(path)
    conn.execute("PRAGMA secure_delete = OFF")  # how builds before schema 2 deleted
    conn.execute("BEGIN")
    for statement in MIGRATIONS[0].split(";"):
        if statement.strip():
            conn.execute(statement)
    conn.execute("PRAGMA user_version = 1")
    conn.execute("COMMIT")
    old = Repository(conn)
    old.insert_events([failed(i, user=f"OLDBUILD{i:04d}") for i in range(200)])
    conn.execute("DELETE FROM events")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    assert b"OLDBUILD" in path.read_bytes()  # the old build left the text in free pages
    open_database(path).close()
    assert b"OLDBUILD" not in _bytes(path)


# --- edited notes do not linger ------------------------------------------------------------------

def test_overwritten_case_notes_are_scrubbed(repo, db_path):
    cid = repo.create_case("x")
    repo.update_case(cid, notes="OLDNOTETEXT " * 40)
    repo.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    repo.update_case(cid, notes="nothing here")
    assert repo.scrub_pending()
    assert repo.scrub()
    assert b"OLDNOTETEXT" not in _bytes(db_path)


def test_record_note_edits_and_removals_request_a_scrub(repo):
    e = failed(0)
    repo.insert_events([e])
    cid = repo.create_case("x")
    repo.add_case_events(cid, [e.event_uid], "first")
    repo.scrub()
    repo.set_case_event_note(cid, e.event_uid, "second")
    assert repo.scrub_pending()
    repo.scrub()
    repo.remove_case_event(cid, e.event_uid)
    assert repo.scrub_pending()


# --- coverage spans: retention keeps saved cases, delete history removes the rest ----------------

def _span(repo, start_min: int, length_min: int = 2):
    extend_coverage(repo, BASE + timedelta(minutes=start_min))
    extend_coverage(repo, BASE + timedelta(minutes=start_min + length_min))


def test_retention_keeps_spans_of_saved_cases(repo):
    _span(repo, 0)  # inside the case period
    _span(repo, 600)  # unrelated, also old
    repo.create_case("kept", BASE - timedelta(minutes=5), BASE + timedelta(minutes=30))
    repo.purge_events_before(BASE + timedelta(days=60))
    assert coverage_within(repo, BASE - timedelta(minutes=5), BASE + timedelta(minutes=30)) == timedelta(minutes=2)
    assert coverage_within(repo, BASE + timedelta(minutes=590), BASE + timedelta(minutes=700)) == timedelta(0)


def test_delete_history_removes_running_periods_except_saved_cases(repo):
    _span(repo, 0)
    _span(repo, 600)
    repo.create_case("kept", BASE - timedelta(minutes=5), BASE + timedelta(minutes=30))
    repo.delete_all_events()
    rows = repo.conn.execute("SELECT COUNT(*) FROM observer_spans").fetchone()[0]
    assert rows == 1


def test_clock_moving_backwards_starts_a_new_span(repo):
    extend_coverage(repo, BASE + timedelta(minutes=10))
    extend_coverage(repo, BASE + timedelta(minutes=9))  # clock set back one minute
    spans = repo.conn.execute("SELECT start_utc, end_utc FROM observer_spans ORDER BY id").fetchall()
    assert len(spans) == 2
    assert all(a <= b for a, b in spans)


# --- keyset paging at the model level -------------------------------------------------------------

def test_paged_model_has_no_duplicates_when_records_arrive_between_pages(repo, qapp):
    from app.storage.repository import EventFilter
    from app.ui.components.event_table import PAGE, PagedEventModel

    repo.insert_events([logon(i) for i in range(PAGE * 2 + 50)])
    model = PagedEventModel(repo)
    model.refresh(EventFilter())
    repo.insert_events([logon(10_000 + i) for i in range(7)])  # monitoring adds newer records
    while model.canFetchMore():
        model.fetchMore()
    uids = [e.event_uid for e in model.events]
    assert len(uids) == len(set(uids)) == PAGE * 2 + 50  # new rows wait for "Show new records"
    assert model.changes() == (7, 0)


def test_paged_model_reports_deletions(repo, qapp):
    from app.storage.repository import EventFilter
    from app.ui.components.event_table import PagedEventModel

    repo.insert_events([logon(i) for i in range(50)])
    model = PagedEventModel(repo)
    model.refresh(EventFilter())
    repo.purge_events_before(BASE + timedelta(minutes=20))  # removes 20 of the loaded rows
    repo.insert_events([logon(500 + i) for i in range(5)])
    assert model.changes() == (5, 20)


def test_snapshot_reads_are_consistent_while_another_thread_writes(repo, db_path):
    repo.insert_events([logon(i) for i in range(100)])
    writer_done = threading.Event()

    def writer():
        conn = open_database(db_path)
        Repository(conn).insert_events([logon(1000 + i) for i in range(50)])
        conn.close()
        writer_done.set()

    with repo.read_snapshot():
        first = repo.max_event_id()
        t = threading.Thread(target=writer)
        t.start()
        writer_done.wait(10)
        assert repo.max_event_id() == first  # the snapshot does not see the concurrent insert
    t.join()
    assert repo.max_event_id() > first


def test_paged_model_skips_nothing_when_loaded_records_are_deleted(repo, qapp):
    """OFFSET paging would skip rows here; keyset paging continues after the last row shown."""
    from app.storage.repository import EventFilter
    from app.ui.components.event_table import PAGE, PagedEventModel

    repo.insert_events([logon(i) for i in range(PAGE * 2 + 50)])
    model = PagedEventModel(repo)
    model.refresh(EventFilter())
    gone = [e.event_uid for e in model.events[:25]]  # 25 rows the reader already saw are deleted
    repo.conn.executemany("DELETE FROM events WHERE event_uid = ?", [(u,) for u in gone])
    while model.canFetchMore():
        model.fetchMore()
    loaded = {e.event_uid for e in model.events}
    remaining = {r[0] for r in repo.conn.execute("SELECT event_uid FROM events")}
    assert remaining <= loaded  # every surviving record was reached
