"""Controlled forensic scenarios (TEST FIXTURES) through investigation, cases and report export."""

from __future__ import annotations

import csv
import json
from datetime import timedelta

import pytest

from app.core.timeutil import to_utc_iso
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
    assert service.investigate(start, end).coverage_level == "Broad"

    repo.save_source_status(SourceStatus("system", "Windows System log", "System", SourceState.ACCESS_DENIED))
    r = service.investigate(start, end)
    assert r.coverage_level == "Partial"
    assert any("System log could not be read" in gap for gap in r.gaps)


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
