"""Synthetic report sharing and independent verification."""

import csv
import json
import logging
from datetime import timedelta

import pytest
from PySide6.QtPdf import QPdfDocument
from PySide6.QtWidgets import QFileDialog

from app.forensics.chrome_history import CASE_KEY, Visit, case_sources
from app.reporting import exports
from app.services.investigation import InvestigationService
from app.services.reports import data_from_case, data_from_investigation, write_report
from app.ui.context import AppContext
from app.ui.screens.reports import ReportsScreen
from app.ui.theme import ThemeManager
from tests.fixtures import BASE, failed

VISIT = Visit(BASE, "hidden.example", "synced")


def pdf_text(folder):
    doc = QPdfDocument(None)
    assert doc.load(str(folder / "report.pdf")) == QPdfDocument.Error.None_
    try:
        return " ".join(doc.getAllText(i).text() for i in range(doc.pageCount()))
    finally:
        doc.close()


@pytest.fixture
def case(repo):
    event = failed(1)
    event.computer = "PRIVATE-PC"
    event.fields["Path"] = r"C:\Users\sample\personal.txt"
    repo.insert_events([event])
    cid = repo.create_case("Private title", evidence_sources=case_sources([], [VISIT]),
                           event_uids=[event.event_uid])
    repo.update_case(cid, notes="Private notes")
    repo.set_case_event_note(cid, event.event_uid, "Event note")
    return cid


@pytest.fixture
def screen(qtbot, qapp, repo, db_path, tmp_path):
    ctx = AppContext(repo, db_path, ThemeManager(qapp, "light"))
    ctx.prefs.set("report_include_computer", False)
    ctx.prefs.set("report_folder", str(tmp_path))
    widget = ReportsScreen(ctx)
    qtbot.addWidget(widget)
    return widget


@pytest.mark.parametrize("simple", [True, False])
def test_opt_out_preview_matches_files(case, screen, qtbot, caplog, simple):
    caplog.set_level(logging.INFO)
    screen.ctx.set_detail_level("simple" if simple else "advanced")
    form = screen.form
    form.title.setText("Shared title")
    form.include_visits.click()
    form.create()
    qtbot.waitUntil(lambda: form._preview is not None)
    assert VISIT.domain in form.preview.toPlainText()
    form.include_visits.click()
    assert not form.preview.toPlainText() and form._preview is None
    form.create()
    qtbot.waitUntil(lambda: form._preview is not None)
    preview = form.preview.toPlainText().lower()
    for word in ("browser visits: excluded", "account", "device", "paths", "notes", "fields",
                 "folder", "shared-title", "report.pdf", "events.csv", "report.json"):
        assert word in preview
    assert VISIT.domain not in preview
    form.export_btn.click()
    qtbot.waitUntil(lambda: form.last is not None, timeout=15000)
    folder = form.last.folder
    assert folder.name.lower() in preview
    doc = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    assert "browser_visits" not in doc and doc["evidence_coverage"] == []
    assert doc["events"][0]["fields"]["Path"].endswith("personal.txt")
    assert doc["events"][0]["note"] == "Event note" and doc["investigator_notes"] == "Private notes"
    assert not doc["computer"] and not doc["events"][0]["computer"]
    text = pdf_text(folder)
    assert "Private notes" in text
    for secret in (VISIT.domain, CASE_KEY, "PRIVATE-PC", "Private title"):
        assert secret not in text + caplog.text
        assert all(secret.encode() not in f.read_bytes() for f in form.last.files)


def test_consent_is_for_one_draft(case, repo, screen, qtbot):
    other = repo.create_case("Other", evidence_sources=case_sources([], [VISIT]))
    screen.ctx.cases_changed.emit()
    form = screen.form
    form.case_combo.setCurrentIndex(form.case_combo.findData(case))
    form.include_visits.click()
    form.case_combo.setCurrentIndex(form.case_combo.findData(other))
    assert not form.include_visits.isChecked()
    form.include_visits.click()
    form.mode_period.click()
    assert not form.include_visits.isChecked()
    form.mode_case.click()
    form.pdf.setChecked(False)
    form.json.setChecked(False)
    form.include_visits.click()
    form.create()
    qtbot.waitUntil(lambda: form._preview is not None)
    assert VISIT.domain in form.preview.toPlainText()
    form.export_btn.click()
    qtbot.waitUntil(lambda: form.last is not None)
    assert VISIT.domain in (form.last.folder / "events.csv").read_text(encoding="utf-8-sig")
    assert not form.include_visits.isChecked()


def test_browser_metadata_cannot_piggyback_on_coverage(repo, tmp_path):
    source = {"key": "security", "name": "Security", "visits": [VISIT.fields()]}
    cid = repo.create_case("Fixture", evidence_sources=case_sources([source], [VISIT]))
    data = data_from_case(repo, cid, False)
    output = write_report(data, tmp_path, {"json"}, False)
    text = (output.folder / "report.json").read_text(encoding="utf-8")
    assert VISIT.domain not in text and "Security" in text
    assert repo.get_case(cid).evidence_sources[0] == source


def test_default_writers_respect_computer_opt_out_and_skip_invalid_private_rows(case, repo, tmp_path):
    private = {"key": CASE_KEY, "visits": [{"timestamp_utc": VISIT.domain}]}
    repo.update_case(case, evidence_sources=[private])
    data = data_from_case(repo, case, False)
    assert not data.coverage and not data.browser_visits
    for include in (False, True):
        if include:
            repo.update_case(case, evidence_sources=[])
            data = data_from_case(repo, case, True)
        expected = "PRIVATE-PC" if include else ""
        exports.write_json(data, tmp_path / "report.json")
        exports.write_csv(data, tmp_path / "events.csv")
        doc = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        assert doc["events"][0]["computer"] == expected
        with (tmp_path / "events.csv").open(encoding="utf-8-sig", newline="") as stream:
            assert next(csv.DictReader(stream))["computer"] == expected


def test_investigation_consent_and_final_computer_opt_out(repo, tmp_path, qapp, monkeypatch):
    result = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    result.browser_visits = [VISIT]
    monkeypatch.setattr("app.services.reports.platform.node", lambda: "PRIVATE-PC")
    data = data_from_investigation(result, "Fixture", True)
    folder = write_report(data, tmp_path, {"pdf", "json"}, False).folder
    for text in (pdf_text(folder), (folder / "report.json").read_text(encoding="utf-8")):
        assert VISIT.domain not in text and "PRIVATE-PC" not in text
    assert data.computer == "PRIVATE-PC"
    assert data_from_investigation(result, "Fixture", False, include_visits=True).browser_visits == [VISIT.fields()]


def test_receipt_pins_original_manifest_and_contains_no_history(case, repo, tmp_path):
    data = data_from_case(repo, case, False, include_visits=True)
    out = write_report(data, tmp_path, {"json", "csv"}, False)
    receipt = tmp_path / "receipt.txt"
    exports.write_receipt(receipt, out.manifest_digest)
    text = receipt.read_text(encoding="ascii")
    assert out.manifest_digest in text
    for private in (VISIT.domain, case, data.title, data.notes, "Event note", str(out.folder)):
        assert private not in text
    with pytest.raises(FileExistsError):
        exports.write_receipt(receipt, "0" * 64)
    assert exports.verify_receipt(receipt, out.folder) == []
    report = out.folder / "report.json"
    report.unlink()
    assert exports.verify_receipt(receipt, out.folder) == ["report.json"]
    report.write_text("{}", encoding="ascii")
    manifest, _ = exports.write_manifest(out.folder, out.files[:-1])
    assert exports.verify_manifest(manifest) == []
    assert exports.verify_receipt(receipt, out.folder) == [manifest.name]
    for malformed in (b"", b"\xff", receipt.read_bytes() + b"extra", b"a" * 10000):
        receipt.write_bytes(malformed)
        with pytest.raises(ValueError, match="receipt"):
            exports.verify_receipt(receipt, out.folder)


def test_reports_verify_with_empty_history(case, screen, repo, tmp_path, monkeypatch, qtbot):
    out = write_report(data_from_case(repo, case, False), tmp_path, {"json"}, False)
    entries = [{"name": "report.json"}, {"name": "SHA256SUMS.txt", "sha256": out.manifest_digest}]
    repo.record_report(out.report_id, "Private title", str(out.folder), entries, case, None, None)
    screen.reload()
    screen.table.selectRow(0)
    inside = out.folder / "receipt.txt"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args, **kwargs: (str(inside), ""))
    screen.save_receipt_btn.click()
    assert not inside.exists() and "outside" in screen.receipt_status.text()
    receipt = tmp_path / "receipt.txt"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args, **kwargs: (str(receipt), ""))
    screen.save_receipt_btn.click()
    qtbot.waitUntil(receipt.exists)
    repo.conn.execute("DELETE FROM reports")
    screen.reload()
    assert screen.table.rowCount() == 0
    moved = out.folder.rename(tmp_path / "moved")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *args: (str(receipt), ""))
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *args: str(moved))
    screen.check_receipt_btn.click()
    qtbot.waitUntil(lambda: "match the receipt" in screen.receipt_status.text())
    (moved / "report.json").unlink()
    screen.check_receipt_btn.click()
    qtbot.waitUntil(lambda: "report.json" in screen.receipt_status.text())
