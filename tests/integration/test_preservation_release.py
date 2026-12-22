"""Security and recovery acceptance checks. Every database, key and visit is a fixture."""
import sqlite3
import struct
from datetime import timedelta

import pytest

from app.forensics.chrome_history import EPOCH, case_sources, read_preview
from app.reporting.exports import write_csv, write_json
from app.services import elevation, recovery
from app.services.investigation import InvestigationService
from app.services.reports import data_from_case
from app.storage.db import open_database
from app.storage.repository import EventFilter, Repository
from app.ui.components.app_starts import group_starts
from tests.fixtures import BASE, failed, process


@pytest.mark.parametrize("host", ["FIXTURE-PC", "SECOND-PC"])
def test_restored_evidence_stays_in_its_case_even_on_same_named_pc(repo, tmp_path, host, monkeypatch):
    from contextlib import closing

    from app.forensics.normalization.normalizer import normalize
    from app.forensics.parsers.event_xml import parse_event_xml
    from tests.fixtures import lock, logon

    end = BASE + timedelta(hours=1)
    with closing(open_database(tmp_path / "origin.db")) as conn:
        origin = Repository(conn)
        events = [lock(0), failed(1), failed(2), failed(3), lock(4, locked=False)]
        origin.insert_events(normalize(parse_event_xml(e.raw_event.replace("FIXTURE-PC", host))) for e in events)
        review = InvestigationService(origin).investigate(BASE, end)
        key, path = recovery.new_key(), tmp_path / "origin.markedcopy"
        recovery.preserve(origin, recovery.snapshot(origin, investigation=review), path, key)

    local = logon(5)
    repo.insert_events([local])
    service = InvestigationService(repo)
    counts = repo.channel_counts()
    bounds = repo.time_bounds()
    case_id = recovery.restore(repo, recovery.verify(path, key))
    result = service.investigate(BASE, end)
    assert [e.event_uid for e in result.events] == [local.event_uid]
    assert not result.findings
    assert service.last_recorded_lock() is None
    assert repo.channel_counts() == counts and repo.time_bounds() == bounds
    assert repo.count_events(EventFilter(text="4625")) == 0
    assert repo.count_events(EventFilter(case_id=case_id)) == 5
    assert len(data_from_case(repo, case_id, False).events) == 5
    review_records = recovery.snapshot(repo, case_id=case_id).records
    assert len(review_records) == 5

    # A fresh observation can move a matching row into local scope exactly once.
    collected = normalize(parse_event_xml(events[1].raw_event))
    if host == "FIXTURE-PC":
        assert repo.insert_events([collected]) == 1
        assert repo.insert_events([collected]) == 0
        assert repo.count_events(EventFilter(text="4625")) == 1
        assert repo.get_event(collected.event_uid).collected_at == collected.collected_at
        assert recovery.snapshot(repo, case_id=case_id).records == review_records
    else:
        # Legacy UIDs do not encode the computer. Never promote a different PC's row.
        with pytest.raises(sqlite3.IntegrityError, match="restored"):
            repo.insert_events([collected])
        monkeypatch.setattr(elevation, "_read_current", lambda days: iter([collected.raw_event]))
        ok, message = elevation.run_elevated_collection(repo)
        assert not ok and "restored" in message and repo.get_setting("last_admin_import")["partial"]
        assert repo.count_events(EventFilter(text="4625")) == 0
    assert len(recovery.snapshot(repo, case_id=case_id).records) == 5


def test_recollection_keeps_both_acquisitions_without_overwriting_local_evidence(repo, tmp_path):
    from contextlib import closing
    from dataclasses import replace

    event = replace(failed(1), collected_at=BASE + timedelta(minutes=5))
    with closing(open_database(tmp_path / "source.db")) as conn:
        source = Repository(conn)
        source.insert_events([event])
        original = source.create_case("Original", event_uids=[event.event_uid])
        saved = recovery.snapshot(source, case_id=original)
        key, path = recovery.new_key(), tmp_path / "original.markedcopy"
        recovery.preserve(source, saved, path, key)
    later = replace(event, collected_at=BASE + timedelta(hours=2), collector_version="later")
    repo.insert_events([later])
    verified = recovery.verify(path, key)
    comparison = recovery.compare(repo, verified)
    assert comparison.recollected == [event.event_uid]
    assert not comparison.conflicts
    restored = recovery.restore(repo, verified)
    assert repo.count_events(EventFilter()) == 1
    assert repo.get_event(event.event_uid).collected_at == later.collected_at
    assert recovery.snapshot(repo, case_id=restored).records == saved.records
    reported, = data_from_case(repo, restored, False).events
    assert reported.collected_at == event.collected_at
    assert reported.collector_version == event.collector_version
    assert repo.get_event(event.event_uid, case_id=restored).collected_at == event.collected_at
    repo.conn.execute("UPDATE events SET fields_json='{}'")
    assert recovery.compare(repo, verified).conflicts == [event.event_uid]
    with pytest.raises(recovery.RecoveryError):
        recovery.restore(repo, verified)
    assert repo.case_ids() == [restored]


@pytest.mark.parametrize("restored", [False, True])
def test_v4_migration_warns_only_about_possible_mixed_history(tmp_path, restored):
    from contextlib import closing

    from app.storage.db import MIGRATIONS, connect, migrate

    with closing(connect(tmp_path / "v4.db")) as conn:
        for sql in MIGRATIONS[:4]:
            conn.executescript(sql)
        conn.execute("PRAGMA user_version=4")
        event = failed(2)
        row = event.to_row()
        conn.execute(f"INSERT INTO events ({','.join(row)}) VALUES ({','.join(':'+k for k in row)})", row)
        repo = Repository(conn)
        if restored:
            repo.record_action("restore_copy", "completed")
        migrate(conn)
        migrate(conn)
        review = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
        assert len(review.events) == 1
        assert repo.get_event(event.event_uid).raw_event == event.raw_event
        assert sum("older restore" in gap for gap in review.gaps) == int(restored)
        assert not repo.legacy_restore_warning(BASE + timedelta(hours=1), BASE + timedelta(hours=2))
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_schema_five_retains_restored_acquisition_after_independent_collection(tmp_path):
    from contextlib import closing
    from dataclasses import replace

    from app.storage.db import MIGRATIONS, connect, migrate

    with closing(connect(tmp_path / "old.db")) as conn:
        for sql in MIGRATIONS[:5]:
            conn.executescript(sql)
        conn.execute("PRAGMA user_version=5")
        repo = Repository(conn)
        event = replace(failed(1), collected_at=BASE + timedelta(minutes=2))
        repo.insert_events([event])
        cid = repo.create_case("Old restored case", event_uids=[event.event_uid])
        conn.execute("UPDATE events SET restored_only=1")
        migrate(conn)
        migrate(conn)
        assert repo.count_events(EventFilter()) == 0
        repo.insert_events([replace(event, collected_at=BASE + timedelta(minutes=3))])
        assert repo.get_event(event.event_uid, case_id=cid).collected_at == event.collected_at
        assert repo.get_event(event.event_uid).collected_at == BASE + timedelta(minutes=3)
        repo.delete_case(cid)
        assert not repo.case_acquisitions(cid)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_recover_case_and_compare_in_clean_store(repo, tmp_path):
    event = failed(1)
    repo.insert_events([event])
    case_id = repo.create_case("Before repair", BASE, BASE + timedelta(hours=1), coverage_gaps=["No device log"],
                               event_uids=[event.event_uid])
    repo.update_case(case_id, notes="Owner note")
    repo.set_case_event_note(case_id, event.event_uid, "Check this attempt")
    path = tmp_path / "saved.markedcopy"
    key = recovery.new_key()
    saved = recovery.snapshot(repo, case_id=case_id)
    recovery.preserve(repo, saved, path, key)
    with pytest.raises(recovery.RecoveryError):
        recovery.preserve(repo, saved, path, key)
    assert b"Owner note" not in path.read_bytes()
    with pytest.raises(recovery.RecoveryError):
        recovery.verify(path, recovery.new_key())
    altered = tmp_path / "incomplete.markedcopy"
    altered.write_bytes(path.read_bytes()[:-128])
    with pytest.raises(recovery.RecoveryError):
        recovery.verify(altered, key)
    fresh = Repository(open_database(tmp_path / "fresh.db"))
    try:
        copied = recovery.restore(fresh, recovery.verify(path, key))
        assert copied != case_id and fresh.get_case(copied).notes == "Owner note"
        assert fresh.case_event_notes(copied)[event.event_uid] == "Check this attempt"
        assert "No device log" in fresh.get_case(copied).coverage_gaps
        assert fresh.get_event(event.event_uid).raw_event_hash == event.raw_event_hash
        fresh.conn.execute("UPDATE events SET description='fixture change'")
        with pytest.raises(recovery.RecoveryError):
            recovery.restore(fresh, saved)
        assert fresh.case_ids() == [copied]
    finally:
        fresh.conn.close()


def test_selected_history_is_domain_only_and_needs_export_opt_in(repo, tmp_path, qapp):
    path = tmp_path / "History"
    t = (BASE - EPOCH) // timedelta(microseconds=1)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT);"
                       "CREATE TABLE visits(id INTEGER,url INTEGER,visit_time INTEGER,originator_cache_guid TEXT);"
                       "CREATE TABLE visit_source(id INTEGER,source INTEGER);")
    conn.executemany("INSERT INTO urls VALUES(?,?)", [(1, "https://one.example/search?q=private"),
                                                        (2, "https://two.example/private"), (3, "https://old.example")])
    conn.executemany("INSERT INTO visits VALUES(?,?,?,?)", [(1, 1, t, ""), (2, 2, t+1, "remote"), (3, 3, t-1, "")])
    conn.commit()
    conn.close()
    raw_before = path.read_bytes()
    visits = read_preview(path, BASE, BASE + timedelta(seconds=5))
    assert path.read_bytes() == raw_before
    assert [(v.domain, v.origin) for v in visits] == [("one.example", "local"), ("two.example", "synced")]
    cid = repo.create_case("Selected visits", evidence_sources=case_sources([], visits[:1]))
    assert data_from_case(repo, cid, False).browser_visits == []
    data = data_from_case(repo, cid, False, include_visits=True)
    assert len(data.browser_visits) == 1 and data.browser_visits[0]["domain"] == "one.example"
    for writer, suffix in ((write_json, "json"), (write_csv, "csv")):
        dest = tmp_path / ("out." + suffix)
        writer(data, dest)
        text = dest.read_text(encoding="utf-8-sig")
        assert "one.example" in text and "two.example" not in text and "q=private" not in text
    from PySide6.QtPdf import QPdfDocument

    from app.reporting.pdf_report import build_pdf

    for include in (False, True):
        dest = tmp_path / f"review-{include}.pdf"
        build_pdf(data_from_case(repo, cid, False, include_visits=include), dest, {})
        document = QPdfDocument(None)
        assert document.load(str(dest)) == QPdfDocument.Error.None_
        page_text = " ".join(document.getAllText(page).text() for page in range(document.pageCount()))
        assert ("one.example" in page_text) == include
        assert "two.example" not in page_text and "q=private" not in page_text
        document.close()
    recovery.preserve(repo, recovery.snapshot(repo, case_id=cid), tmp_path / "domain.markedcopy", recovery.new_key())
    assert "private" not in str(repo.get_case(cid).evidence_sources)


def test_signed_in_reader_deduplicates_and_bounds_frames(repo, monkeypatch):
    raw = failed(0).raw_event
    monkeypatch.setattr(elevation, "_read_current", lambda _: iter([raw, raw]))
    assert elevation.run_elevated_collection(repo)[0]
    assert repo.get_setting("last_admin_import")["new_signins"] == 1
    utf16 = raw.encode("utf-16le")
    frame = struct.pack("<I", len(utf16)) + utf16
    assert list(elevation._frames(iter([frame[:3], frame[3:20], frame[20:]]))) == [raw]
    with pytest.raises(ValueError):
        list(elevation._frames(iter([frame[:-1]])))
    with pytest.raises(ValueError):
        list(elevation._frames(iter([struct.pack("<I", 2**30)])))


def test_reader_needs_consent_and_preserves_partial_import(repo, monkeypatch):
    def denied(days):
        raise elevation.eventlog.EventLogUnavailable(elevation.SourceState.ACCESS_DENIED, "denied", 5)

    calls = []
    raw = failed(1).raw_event.encode("utf-16le")

    def reader(days):
        calls.append(days)
        yield struct.pack("<I", len(raw)) + raw
        raise ValueError("Reader interrupted")

    monkeypatch.setattr(elevation, "_read_current", denied)
    monkeypatch.setattr(elevation, "_native_chunks", reader)
    assert not elevation.run_elevated_collection(repo)[0]
    assert not calls
    assert elevation.run_elevated_collection(repo, allow_reader=True) == (False, "Reader interrupted")
    receipt = repo.get_setting("last_admin_import")
    assert len(calls) == 1 and receipt["new_signins"] == 1 and receipt["partial"]
    elevation.run_elevated_collection(repo, allow_reader=True)
    assert repo.get_setting("last_admin_import")["new_signins"] == 0


def test_grouped_starts_trace_paths_and_persist_gap(repo):
    events = [process(1, r"C:\Apps\helper.exe"), process(2, r"C:\Apps\helper.exe"),
              process(3, r"C:\Tools\helper.exe")]
    repo.insert_events(events)
    groups = group_starts(events)
    assert sorted(len(rows) for rows in groups.values()) == [1, 2]
    repo.observe("security", "test", "unreadable", BASE, BASE+timedelta(minutes=3), "Fixture read failed")
    result = InvestigationService(repo).investigate(BASE, BASE+timedelta(hours=1))
    assert any("Fixture read failed" in gap for gap in result.gaps)


def test_reviewed_period_round_trip_and_identity(repo, db_path, tmp_path):
    events = [failed(n) for n in range(6)]
    repo.insert_events(events)
    result = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    saved = recovery.snapshot(repo, investigation=result)
    assert set(saved.records) == {e.event_uid for e in events}
    assert saved.manifest["findings"] and saved.manifest["gaps"]
    assert recovery.profile_continuity(repo, db_path) == ""
    assert recovery.profile_continuity(repo, db_path) == ""
    fresh = Repository(open_database(tmp_path / "new.db"))
    try:
        assert "differs" in recovery.profile_continuity(fresh, db_path)
        assert "differs" in recovery.profile_continuity(fresh, db_path)
    finally:
        fresh.conn.close()


def test_clock_change_interrupts_a_lock_pair(repo):
    from app.forensics.correlation.timeline import lock_intervals
    from tests.fixtures import lock, make

    events = [lock(0), make("Microsoft-Windows-Kernel-General", 1, 2, channel="System"),
              lock(4, locked=False)]
    repo.insert_events(events)
    assert not lock_intervals(events)
    assert InvestigationService(repo).last_recorded_lock() is None


def test_local_pipe_transport_with_unprivileged_fixture_writer(tmp_path, monkeypatch):
    import os
    import subprocess
    import sys
    if os.name != "nt":
        pytest.skip("Windows named pipe")
    from win32com.shell import shell

    # Same production pipe and peer checks. Substitute a user-mode fixture for the UAC application.
    child = tmp_path / "send_fixture.py"
    child.write_text("import sys, time\n"
                     "with open('\\\\\\\\.\\\\pipe\\\\Marked-Security-' + sys.argv[1], 'wb', buffering=0) as f:\n"
                     "    f.write(b'fixture only')\n    time.sleep(0.2)\n")
    launch = shell.ShellExecuteEx
    def start(**kwargs):
        assert kwargs["lpVerb"] == "runas"
        kwargs.update(lpVerb="open", lpParameters=subprocess.list2cmdline([str(child), *kwargs["lpParameters"].split()]))
        return launch(**kwargs)
    from pathlib import Path
    monkeypatch.setattr(elevation, "_trusted_reader", lambda: Path(sys._base_executable))
    monkeypatch.setattr(shell, "ShellExecuteEx", start)
    assert b"".join(elevation._native_chunks(1)) == b"fixture only"


def test_interrupted_copy_keeps_the_previous_file(repo, tmp_path, monkeypatch):
    event = failed(4)
    repo.insert_events([event])
    cid = repo.create_case("Interrupted write", event_uids=[event.event_uid])
    saved = recovery.snapshot(repo, case_id=cid)
    key = recovery.new_key()
    first = tmp_path / "first.markedcopy"
    recovery.preserve(repo, saved, first, key)
    last_good = repo.get_setting(recovery.LAST_BACKUP)
    with pytest.raises(OSError):
        recovery.preserve(repo, saved, tmp_path / "absent" / "second.markedcopy", key)
    with monkeypatch.context() as patch:
        def interrupted(_fd):
            raise OSError("Fixture write interrupted")
        patch.setattr(recovery.os, "fsync", interrupted)
        with pytest.raises(OSError):
            recovery.preserve(repo, saved, tmp_path / "second.markedcopy", key)
    assert recovery.verify(first, key) == saved
    assert list(tmp_path.glob("*.markedcopy")) == [first]
    assert repo.get_setting(recovery.LAST_BACKUP) == last_good


def test_confirmed_clear_and_original_fields_survive_a_later_read(repo):
    from app.ui.components.inspector import compare_source_fields
    from tests.fixtures import cleared

    e = cleared(5)
    repo.insert_events([e])
    repo.insert_events([e])
    rows = repo.observations(BASE, BASE + timedelta(hours=1))
    assert len(rows) == 1 and rows[0]["kind"] == "confirmed_clear"
    assert e.event_uid in rows[0]["detail"]
    assert compare_source_fields(e)[0]
    e.fields["SubjectUserName"] = "changed locally"
    assert not compare_source_fields(e)[0]


def test_explicit_history_delete_keeps_later_evidence_and_observations(repo):
    from app.core.timeutil import utc_now

    first = failed(1)
    repo.insert_events([first])
    cutoff, maximum = utc_now(), repo.max_event_id()
    later = failed(2)
    repo.insert_events([later])
    repo.observe("observer", "registration", "unavailable", BASE, BASE, "Recorded after confirmation",
                 observed=cutoff + timedelta(minutes=1))
    assert repo.delete_all_events(maximum, cutoff) == 1
    assert repo.get_event(later.event_uid) and not repo.get_event(first.event_uid)
    assert repo.observations(BASE, BASE)[0]["detail"] == "Recorded after confirmation"
