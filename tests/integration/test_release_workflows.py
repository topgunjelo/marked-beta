"""Controlled evidence and disposable SQLite databases only."""
from datetime import timedelta

import pytest

from app.core.timeutil import utc_now
from app.forensics.sources import SECURITY_AUDITING
from app.models.source import SourceState, SourceStatus
from app.services.investigation import InvestigationService
from app.storage.repository import EventFilter
from app.storage.search import index_present, prepare_index
from tests.fixtures import BASE, failed, lock, logon, process
from tests.integration.test_collection import FakeEventLog, service


def test_one_time_check_counts_new_signins_and_preserves_regular_access(repo):
    log = FakeEventLog()
    service(log, repo).probe_sources()
    log.denied.clear()
    for eid in (4624, 4625, 4800, 4688):
        log.add("Security", SECURITY_AUDITING, eid, utc_now(), {"TargetUserName": "sam", "LogonType": "2"})
    result = service(log, repo, one_time_import=True).collect()
    assert result.new_signins == 2
    assert result.inserted == 4
    assert service(log, repo, one_time_import=True).collect().new_signins == 0
    assert repo.source_state("security") == SourceState.ACCESS_DENIED


def test_investigation_reports_capped_period_and_keeps_full_case_gaps(repo):
    log = FakeEventLog()
    start, end = BASE - timedelta(hours=1), BASE + timedelta(hours=1)
    for n in range(3):
        log.add("System", "Microsoft-Windows-Kernel-General", 12, BASE + timedelta(minutes=n))
    report = InvestigationService(repo).investigate_period(start, end, service(log, repo, max_per_spec=2))
    assert len(report.events) == 2
    assert any("more than 2" in g and "shorter period" in g for g in report.gaps)
    cid = repo.create_case("Review", coverage_gaps=report.gaps)
    assert repo.get_case(cid).coverage_gaps == report.gaps


def test_later_security_log_cannot_give_broad_coverage(repo):
    repo.save_source_status(SourceStatus("security", "Windows Security log", "Security",
                                         SourceState.AVAILABLE, "", BASE + timedelta(days=1)))
    from app.core.timeutil import to_utc_iso

    end = BASE + timedelta(hours=1)
    repo.conn.execute("INSERT INTO observer_spans(start_utc,end_utc) VALUES(?,?)", (to_utc_iso(BASE), to_utc_iso(end)))
    r = InvestigationService(repo).investigate(BASE, end)
    assert r.coverage_level != "Broad" and any("only retains records" in gap for gap in r.gaps)


def test_large_store_index_preserves_literal_alias_and_id_search(repo):
    events = [lock(0), logon(1, user='sam%"_'), failed(2), process(3, r"C:\tmp\unique-search-name.exe")]
    repo.insert_events(events)
    filters = [EventFilter(text=text) for text in ('%"_', 'AM%"_', "4688", "nique-search", "xx", "²", "9" * 25,
                                               r"C:\tmp\unique", "FIXTURE-PC", events[2].event_uid, events[3].raw_event_hash[:12],
                                               str(events[0].record_id), "0xC000006A", "TargetUserName")]
    filters.append(EventFilter(text="wrong code", text_alternatives=("password",)))
    def matches(f):
        return {r["event_uid"] for r in repo.query_events(f)}
    before = [matches(f) for f in filters]
    prepare_index(repo.conn, threshold=1)
    if not index_present(repo.conn):
        pytest.skip("SQLite build has no supported FTS5")
    assert [matches(f) for f in filters] == before
    assert repo.insert_events(events) == 0
    assert repo.insert_events([logon(5)]) == 1
    assert repo.delete_all_events() == 5
    assert not repo.conn.execute("SELECT rowid FROM evidence_search(?)", ('"uni" AND "nam"',)).fetchall()


@pytest.mark.parametrize("formats", [{"pdf"}, {"pdf", "csv"}, {"pdf", "json"}])
def test_pdf_omission_message_only_names_written_companions(repo, tmp_path, qapp, monkeypatch, formats):
    from PySide6.QtPdf import QPdfDocument

    from app.services.reports import data_from_investigation, write_report

    repo.insert_events([failed(1), failed(2)])
    result = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    data = data_from_investigation(result, "Fixture", False)
    monkeypatch.setattr("app.reporting.pdf_report.MAX_TIMELINE_ROWS", 1)
    out = write_report(data, tmp_path, formats, False)
    doc = QPdfDocument()
    assert doc.load(str(out.folder / "report.pdf")) == QPdfDocument.Error.None_
    text = " ".join(" ".join(doc.getAllText(i).text().split()) for i in range(doc.pageCount()))
    assert "omits 1" in text
    assert ("events.csv" in text) == ("csv" in formats)
    assert ("report.json" in text) == ("json" in formats)
    doc.close()
