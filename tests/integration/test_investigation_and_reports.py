"""Controlled forensic scenarios (TEST FIXTURES) through investigation, cases and report export."""

from __future__ import annotations

import csv
import json
from datetime import timedelta

import pytest

from app.core.timeutil import to_utc_iso
from app.forensics.chrome_history import Visit
from app.forensics.sources import EVIDENCE_SOURCES, OBSERVER
from app.models.source import SourceState, SourceStatus
from app.reporting.exports import verify_manifest
from app.services.investigation import InvestigationService
from app.services.reports import ReportError, data_from_case, data_from_investigation, write_report
from tests.fixtures import BASE, cleared, failed, lock, logon, process, usb


def scenario(repo):
    """Laptop locked 14:00, failed attempts at 14:30, sign-in at 14:33, USB at 14:40, unlocked 16:00."""
    events = [lock(0), *[failed(30 + i * 0.5) for i in range(5)], logon(33), usb(40),
              process(45, r"C:\Users\alex\Downloads\setup.exe"), lock(120, locked=False)]
    repo.insert_events(events)
    for key, state in (("security", SourceState.AVAILABLE), ("system", SourceState.AVAILABLE),
                       ("sysmon", SourceState.NOT_INSTALLED)):
        repo.save_source_status(SourceStatus(key, key, key, state, "", BASE - timedelta(days=10)))
    return events


def test_locked_laptop_scenario(repo):
    scenario(repo)
    r = InvestigationService(repo).investigate(BASE - timedelta(minutes=5), BASE + timedelta(hours=2, minutes=5))
    rules = {f.rule_id for f in r.findings}
    assert {"R001", "R002", "R004", "R005", "R006"} <= rules
    assert any("locked from" in s for s in r.summary)
    assert r.coverage_level in {"Partial", "Broad"}
    assert any("cannot confirm when its session tracking was active" in g for g in r.gaps)
    # every finding is traceable to stored records
    stored = {e.event_uid for e in r.events}
    assert all(set(f.event_uids) <= stored for f in r.findings)


def test_missing_security_access_is_stated_and_coverage_is_limited(repo):
    repo.insert_events([usb(10)])
    repo.save_source_status(SourceStatus("security", "s", "Security", SourceState.ACCESS_DENIED, "denied"))
    r = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    assert r.coverage_level == "Limited"
    assert any("Security log could not be read" in g for g in r.gaps)


def test_log_retention_gap_is_reported(repo):
    repo.insert_events([usb(10)])
    repo.save_source_status(SourceStatus("system", "System", "System", SourceState.AVAILABLE, "", BASE + timedelta(minutes=30)))
    r = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    assert any("only retains records from" in g for g in r.gaps)


def test_denied_core_source_limits_coverage_even_with_security_and_observer(repo):
    start, end = BASE, BASE + timedelta(hours=1)
    repo.conn.execute("INSERT INTO observer_spans(start_utc, end_utc, provenance) VALUES (?, ?, 'wts')",
                      (to_utc_iso(start), to_utc_iso(end)))
    for source in EVIDENCE_SOURCES:
        if source.channel != OBSERVER:
            repo.save_source_status(SourceStatus(source.key, source.name, source.channel, SourceState.AVAILABLE, "", start))
    service = InvestigationService(repo)
    # A readable log alone does not establish which activity types Windows recorded.
    repo.insert_events([failed(-2), process(-1, r"C:\Apps\earlier.exe")])
    quiet = service.investigate(start, end)
    assert quiet.coverage_level == "Partial"
    assert any("program starts" in gap for gap in quiet.gaps)
    assert any("sign-in attempts" in gap for gap in quiet.gaps)
    assert not any("disabled" in gap for gap in quiet.gaps)
    repo.insert_events([failed(1), process(2, r"C:\Apps\fixture.exe")])
    assert service.investigate(start, end).coverage_level == "Broad"

    repo.save_source_status(SourceStatus("system", "Windows System log", "System", SourceState.ACCESS_DENIED))
    r = service.investigate(start, end)
    assert r.coverage_level == "Partial"
    assert any("System log could not be read" in gap for gap in r.gaps)


def test_sysmon_program_start_and_saved_signins_survive_missing_current_access(repo):
    from tests.fixtures import make

    repo.insert_events([failed(0), make("Microsoft-Windows-Sysmon", 1, 3,
                                        {"Image": r"C:\Apps\fixture.exe", "User": "FIXTURE\\alex"})])
    repo.save_source_status(SourceStatus("security", "Security", "Security", SourceState.ACCESS_DENIED))
    result = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    assert result.coverage_level == "Partial"
    assert not any("No program starts" in gap for gap in result.gaps)
    assert "Sysmon" in result.activity["Programs started"]
    assert "Saved" in result.activity["Sign-in attempts"]
    assert "unavailable" in result.activity["Sign-in attempts"]
    assert "Not checked" in result.activity["USB and devices"]
    assert any("saved" in gap.lower() for gap in result.gaps if "Security log" in gap)


def test_empty_period_never_claims_nothing_happened(repo):
    r = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    assert "does not mean nothing happened" in r.summary[0]


def test_invalid_range_rejected(repo):
    with pytest.raises(ValueError):
        InvestigationService(repo).investigate(BASE, BASE)


def test_saved_lock_picker_needs_matching_account_session_and_both_boundaries(repo):
    svc = InvestigationService(repo)
    repo.insert_events([lock(5), lock(7, False, session="0x99")])
    assert svc.last_recorded_lock() is None
    start, end = lock(10.005), lock(90.005, False)
    repo.insert_events([start, end, lock(100)])
    assert [e.event_uid for e in svc.last_recorded_lock()] == [start.event_uid, end.event_uid]


def test_case_with_no_findings_retains_reviewed_evidence_and_rejects_incomplete_save(repo):
    only = process(2, r"C:\Windows\System32\notepad.exe")
    repo.insert_events([only])
    result = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    assert result.findings == []
    ids = [event.event_uid for event in result.events]
    case = repo.create_case("Quiet interval", result.start, result.end, event_uids=ids)
    repo.delete_all_events()
    assert [event.event_uid for event in data_from_case(repo, case, False).events] == ids
    with pytest.raises(ValueError, match="no longer in history"):
        repo.create_case("Incomplete", event_uids=[*ids, "missing-fixture"])
    assert repo.case_ids() == [case]


def test_separate_sessions_keep_findings_and_overlap_is_excluded(repo):
    events = [lock(0, session="A"), failed(1), lock(2, False, "A"),
              lock(3, session="B"), failed(4), lock(5, False, "B")]
    repo.insert_events(events)
    svc = InvestigationService(repo)
    result = svc.investigate(BASE, BASE + timedelta(hours=1))
    assert len(result.locked) == 2
    assert [f.event_uids for f in result.findings if f.rule_id == "R004"] == [
        [events[i].event_uid for i in indices] for indices in ((0, 2, 1), (3, 5, 4))]
    repo.insert_events([lock(6, session="C"), lock(7, session="D"), usb(8),
                        lock(9, False, "D"), lock(10, False, "C")])
    result = svc.investigate(BASE, BASE + timedelta(hours=1))
    assert len(result.locked) == 2
    assert len([f for f in result.findings if f.rule_id == "R004"]) == 2
    assert any("different session details" in gap for gap in result.gaps)
    assert [e.event_uid for e in svc.last_recorded_lock()] == [events[3].event_uid, events[5].event_uid]


@pytest.mark.parametrize("missing", ["lock", "unlock", "session"])
def test_incomplete_session_is_visible_but_does_not_prove_locked_activity(repo, missing):
    session = "" if missing == "session" else "0x41"
    events = [lock(1, session=session), usb(2), lock(3, False, session)]
    if missing != "session":
        events.pop(0 if missing == "lock" else 2)
    repo.insert_events(events)
    service = InvestigationService(repo)
    result = service.investigate(BASE, BASE + timedelta(hours=1))
    assert len(result.events) == len(events)
    assert not result.locked and not any(f.rule_id == "R004" for f in result.findings)
    assert any("incomplete" in gap for gap in result.gaps)
    assert service.last_recorded_lock() is None


def test_different_sessions_do_not_create_a_locked_activity_finding(repo):
    repo.insert_events([lock(0, session="0x1"), usb(10), lock(30, False, session="0x2")])
    result = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    assert result.locked == [] and not any(f.rule_id == "R004" for f in result.findings)
    assert any("different session details" in g for g in result.gaps)
    assert len(result.events) == 3


def test_export_receipt_is_specific_to_original_manifest(repo, tmp_path):
    data = data_from_investigation(InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1)), "A", False)
    first = write_report(data, tmp_path / "first", {"json"}, False)
    data.title = "B"
    other = write_report(data, tmp_path / "other", {"json"}, False)
    manifest = other.folder / "SHA256SUMS.txt"
    assert verify_manifest(manifest, ["report.json"], saved_digest=other.manifest_digest) == []
    assert verify_manifest(manifest, ["report.json"], saved_digest=first.manifest_digest) == [manifest.name]
    manifest.write_bytes(b" " * 2049)
    assert verify_manifest(manifest) == [manifest.name]


def test_period_report_keeps_background_evidence_referenced_by_a_finding(repo, tmp_path):
    flagged = process(1, r"C:\Windows\Temp\setup.exe", "SYSTEM")
    routine = process(2, r"C:\Windows\System32\svchost.exe", "SYSTEM")
    repo.insert_events([flagged, routine])
    review = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    assert not review.notable_events
    assert review.findings[0].event_uids == [flagged.event_uid]
    data = data_from_investigation(review, "Trace", False)
    output = write_report(data, tmp_path, {"json", "csv", "pdf"}, False)
    doc = json.loads((output.folder / "report.json").read_text(encoding="utf-8"))
    assert [row["event_uid"] for row in doc["events"]] == [flagged.event_uid]
    assert doc["findings"][0]["event_uids"] == [flagged.event_uid]
    assert "raw_event" not in doc["events"][0]
    with (output.folder / "events.csv").open(encoding="utf-8-sig", newline="") as stream:
        assert [row["event_uid"] for row in csv.DictReader(stream)] == [flagged.event_uid]
    assert any("background" in line for line in doc["summary"])
    assert data.summary != review.summary


def test_report_identifies_missing_supporting_record_without_inventing_a_row(repo, tmp_path):
    event = cleared(1)
    repo.insert_events([event])
    review = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    case_id = repo.create_case("Earlier case", findings=review.findings)
    repo.delete_all_events()
    data = data_from_case(repo, case_id, False)
    assert data.missing_references() == [event.event_uid]
    out = write_report(data, tmp_path, {"json", "pdf"}, False)
    doc = json.loads((out.folder / "report.json").read_text(encoding="utf-8"))
    assert doc["events"] == []
    assert doc["missing_supporting_event_uids"] == [event.event_uid]


def test_pdf_limit_is_visible_and_names_only_exported_companions(repo, tmp_path, monkeypatch, qapp):
    from PySide6.QtPdf import QPdfDocument

    from app.reporting import pdf_report

    monkeypatch.setattr(pdf_report, "MAX_TIMELINE_ROWS", 1)
    repo.insert_events([cleared(1), cleared(2)])
    r = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    for formats in ({"pdf"}, {"pdf", "csv"}):
        data = data_from_investigation(r, "Limited", False)
        folder = write_report(data, tmp_path, formats).folder
        pdf = QPdfDocument()
        assert pdf.load(str(folder / "report.pdf")) == QPdfDocument.Error.None_
        text = " ".join(pdf.getAllText(i).text() for i in range(pdf.pageCount()))
        pdf.close()
        assert "first 1 of 2 records and omits 1" in " ".join(text.split())
        assert ("events.csv" in text) == ("csv" in formats)
        assert "report.json" not in text


def test_restricted_destination_and_disk_full_allow_retry(repo, tmp_path, monkeypatch):
    from app.services import reports

    scenario(repo)
    r = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=3))
    data = data_from_investigation(r, "Scenario", False)
    existing = tmp_path / "keep.txt"
    existing.write_text("keep")
    original = set(tmp_path.iterdir())
    with pytest.raises(ReportError, match="create the report folder"):
        write_report(data, existing, {"json"})

    def full(*args, **kwargs):
        raise OSError(28, "disk full")

    with monkeypatch.context() as m:
        m.setattr(reports.exports, "write_csv", full)
        with pytest.raises(ReportError, match="disk full"):
            write_report(data, tmp_path, {"csv", "json"})
    assert set(tmp_path.iterdir()) == original and existing.read_text() == "keep"
    assert write_report(data, tmp_path, {"csv", "json"}).folder.is_dir()


def test_report_export_all_formats_and_verification(repo, tmp_path):
    scenario(repo)
    repo.insert_events([cleared(50)])
    r = InvestigationService(repo).investigate(BASE - timedelta(minutes=5), BASE + timedelta(hours=3))
    data = data_from_investigation(r, "Scenario", include_computer=False, notes="Investigator note")
    out = write_report(data, tmp_path, {"pdf", "csv", "json"}, include_computer=False)
    names = sorted(p.name for p in out.files)
    assert names == ["SHA256SUMS.txt", "events.csv", "report.json", "report.pdf"]
    doc = json.loads((out.folder / "report.json").read_text(encoding="utf-8"))
    assert doc["computer"] is None and doc["investigator_notes"] == "Investigator note"
    assert len(doc["events"]) == len(r.notable_events)
    assert all(e["computer"] == "" for e in doc["events"])
    assert {f["rule_id"] for f in doc["findings"]} >= {"R001", "R003"}
    assert any("not a legal" in line for line in doc["limitations"])
    assert verify_manifest(out.folder / "SHA256SUMS.txt") == []
    # tampering is detected
    with (out.folder / "events.csv").open("a", encoding="utf-8") as fh:
        fh.write("tampered\n")
    assert verify_manifest(out.folder / "SHA256SUMS.txt") == ["events.csv"]


@pytest.mark.parametrize(("event_count", "visit_count", "formats"), [
    (0, 1, {"csv"}), (1, 2, {"pdf", "json", "csv"}), (1, 0, {"csv", "json"}),
])
def test_csv_report_handles_selected_visits_and_quoted_notes(repo, tmp_path, event_count, visit_count, formats):
    events = [failed(i) for i in range(event_count)]
    repo.insert_events(events)
    result = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    data = data_from_investigation(result, "Browser report", False)
    data.browser_visits = [Visit(BASE, f"demo{i}.example", "local").fields() for i in range(visit_count)]
    for event in events:
        data.event_notes[event.event_uid] = 'Note, "quoted"\nMañana'
    out = write_report(data, tmp_path, formats, False)
    with (out.folder / "events.csv").open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == event_count + visit_count
    assert [r["description"] for r in rows[event_count:]] == [
        f"demo{i}.example (local)" for i in range(visit_count)]
    if events:
        assert rows[0]["note"] == 'Note, "quoted"\nMañana'
    if "json" in formats:
        doc = json.loads((out.folder / "report.json").read_text(encoding="utf-8"))
        assert doc.get("browser_visits", []) == data.browser_visits
    assert verify_manifest(out.files[-1], saved_digest=out.manifest_digest) == []


def test_csv_neutralises_formula_injection(repo, tmp_path):
    e = process(0, r"C:\x\=HYPERLINK(evil).exe")
    e.description = "=cmd|' /C calc'!A0"
    repo.insert_events([e])
    r = InvestigationService(repo).investigate(BASE - timedelta(minutes=1), BASE + timedelta(minutes=1))
    out = write_report(data_from_investigation(r, "csv", True), tmp_path, {"csv"})
    rows = list(csv.DictReader((out.folder / "events.csv").open(encoding="utf-8-sig")))
    assert rows[0]["description"].startswith("'=")


def test_case_report_contains_notes_and_evidence(repo, tmp_path):
    events = scenario(repo)
    cid = repo.create_case("Library", BASE, BASE + timedelta(hours=2), "summary line")
    repo.add_case_events(cid, [events[1].event_uid], "first failure")
    repo.update_case(cid, notes="Checked with the librarian.")
    data = data_from_case(repo, cid, include_computer=True)
    assert data.notes == "Checked with the librarian." and len(data.events) == 1
    out = write_report(data, tmp_path, {"json", "pdf"})
    doc = json.loads((out.folder / "report.json").read_text(encoding="utf-8"))
    assert doc["case_id"] == cid and doc["events"][0]["note"] == "first failure"


@pytest.mark.parametrize("failure", ["bad_csv", "bad_json", "full_disk", "failed_checksum"])
def test_failed_validation_leaves_no_report_or_partial_files(repo, tmp_path, monkeypatch, failure):
    from app.reporting import exports

    repo.insert_events([failed(1)])
    data = data_from_investigation(InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1)), "Test", False)
    folder = tmp_path / "reports"
    folder.mkdir()
    existing = folder / "keep.txt"
    existing.write_text("original", encoding="utf-8")
    with monkeypatch.context() as patch:
        if failure == "failed_checksum":
            patch.setattr(exports, "verify_manifest", lambda *args, **kwargs: ["report.json"])
        else:
            name = "write_csv" if failure == "bad_csv" else "write_json"
            original = getattr(exports, name)

            def interrupted(data, path, include):
                original(data, path, include)
                if failure == "full_disk":
                    raise OSError("disk full")
                # Keep every row but replace its identity before manifest creation.
                path.write_bytes(path.read_bytes().replace(data.events[0].event_uid.encode(), b"0" * 32))

            patch.setattr(exports, name, interrupted)
        with pytest.raises(ReportError):
            write_report(data, folder, {"csv", "json"}, False)
    assert list(folder.iterdir()) == [existing]
    assert existing.read_text(encoding="utf-8") == "original"
    out = write_report(data, folder, {"csv", "json"}, False)
    assert all(p.is_file() and p.parent == out.folder for p in out.files)
    with pytest.raises(ReportError):
        write_report(data, folder, {"csv", "json"}, False)
    assert verify_manifest(out.files[-1], saved_digest=out.manifest_digest) == []


def test_report_needs_a_format_and_a_writable_folder(repo, tmp_path):
    data = data_from_investigation(InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1)), "x", True)
    with pytest.raises(ReportError):
        write_report(data, tmp_path, set())
    blocker = tmp_path / "file"
    blocker.write_text("not a folder")
    with pytest.raises(ReportError):
        write_report(data, blocker, {"json"})


def test_checksum_verification_rejects_incomplete_and_unreadable_lists(tmp_path):
    import hashlib

    manifest = tmp_path / "SHA256SUMS.txt"
    (tmp_path / "report.json").write_bytes(b"{}")
    line = hashlib.sha256(b"{}").hexdigest() + "  report.json\n"
    for content in ("", "invalid", line + line):
        manifest.write_text(content)
        assert verify_manifest(manifest, ["report.json"])
    manifest.write_text(line)
    assert verify_manifest(manifest, ["report.json", "report.pdf"]) == ["report.pdf"]
