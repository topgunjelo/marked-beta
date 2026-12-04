"""Assemble report data from a case or a period, write PDF/CSV/JSON, then verify what was written."""

from __future__ import annotations

import csv
import json
import logging
import platform
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from app import COLLECTOR_VERSION
from app.core.timeutil import utc_now
from app.forensics.chrome_history import split_case_sources
from app.reporting import exports
from app.reporting.model import ReportData
from app.reporting.pdf_report import build_pdf
from app.services.investigation import InvestigationResult
from app.storage.repository import EventFilter, Repository

log = logging.getLogger(__name__)


class ReportError(RuntimeError):
    pass


@dataclass(slots=True)
class ReportOutput:
    report_id: str
    folder: Path
    files: list[Path]
    manifest_digest: str


def new_report_id() -> str:
    return "MR-" + uuid.uuid4().hex[:10].upper()


def data_from_case(repo: Repository, case_id: str, include_computer: bool, *, include_visits: bool = False) -> ReportData:
    with repo.read_snapshot():
        return _case_snapshot(repo, case_id, include_computer, include_visits)


def _case_snapshot(repo: Repository, case_id: str, include_computer: bool, include_visits: bool) -> ReportData:
    case = repo.get_case(case_id)
    if case is None:
        raise ReportError("That case no longer exists.")
    uids = set(repo.case_event_uids(case_id))
    for f in case.findings:
        uids.update(f.event_uids)
    events = repo.load_events(EventFilter(uids=sorted(uids)), limit=100_000) if uids else []
    gaps = list(case.coverage_gaps)
    if len(events) < len(uids):
        gaps.append(f"Only {len(events):,} of {len(uids):,} referenced events appear in this report. "
                    "Some are unavailable or exceed the 100,000-event export limit.")
    coverage, visits = split_case_sources(case.evidence_sources)
    return ReportData(
        browser_visits=[v.fields() for v in visits] if include_visits else [],
        report_id=new_report_id(), title=case.title, generated_at=utc_now(),
        start=case.investigation_start, end=case.investigation_end,
        summary=[line for line in case.summary.split("\n") if line.strip()],
        coverage=coverage, gaps=gaps, findings=case.findings, events=events,
        notes=case.notes, case_id=case.case_id,
        computer=platform.node() if include_computer else None,
        event_notes=repo.case_event_notes(case_id), app_version=COLLECTOR_VERSION,
    )


def data_from_investigation(result: InvestigationResult, title: str, include_computer: bool, notes: str = "") -> ReportData:
    return ReportData(
        report_id=new_report_id(), title=title, generated_at=utc_now(), start=result.start, end=result.end,
        summary=result.summary, coverage=result.evidence_sources(), gaps=result.gaps, findings=result.findings,
        events=result.notable_events, notes=notes,
        computer=platform.node() if include_computer else None, app_version=COLLECTOR_VERSION,
    )


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-")[:40] or "report"


def write_report(data: ReportData, root: Path, formats: set[str], include_computer: bool = True) -> ReportOutput:
    if not formats:
        raise ReportError("Choose at least one format.")
    folder = root / f"{data.generated_at.astimezone():%Y-%m-%d} {_slug(data.title)} {data.report_id}"
    try:
        folder.mkdir(parents=True, exist_ok=False)
    except OSError as exc:
        raise ReportError(f"Marked could not create the report folder {folder}: {exc.strerror or exc}") from exc
    files: list[Path] = []
    checksums: dict[str, str] = {}
    try:
        if "csv" in formats:
            f = folder / "events.csv"
            exports.write_csv(data, f, include_computer)
            files.append(f)
            checksums[f.name] = exports.sha256_file(f)
        if "json" in formats:
            f = folder / "report.json"
            exports.write_json(data, f, include_computer)
            files.append(f)
            checksums[f.name] = exports.sha256_file(f)
        if "pdf" in formats:
            f = folder / "report.pdf"
            build_pdf(data, f, checksums or None)
            files.append(f)
        manifest, digest = exports.write_manifest(folder, files)
    except OSError as exc:
        raise ReportError(f"The report could not be written: {exc.strerror or exc}. Check free disk space and permissions.") from exc
    _validate(data, folder, files, manifest, digest)
    return ReportOutput(data.report_id, folder, [*files, manifest], digest)


def _validate(data: ReportData, folder: Path, files: list[Path], manifest: Path, digest: str) -> None:
    """Read back what was written; fail loudly rather than hand over a broken export."""
    bad = exports.verify_manifest(manifest, [f.name for f in files], saved_digest=digest)
    if bad:
        raise ReportError(f"Checksum verification failed for: {', '.join(bad)}")
    for f in files:
        if f.stat().st_size == 0:
            raise ReportError(f"{f.name} is empty.")
        if f.suffix == ".json":
            doc = json.loads(f.read_text(encoding="utf-8"))
            if doc.get("report_id") != data.report_id or len(doc.get("events", [])) != len(data.events):
                raise ReportError("The JSON export does not match the report contents.")
        elif f.suffix == ".csv":
            with f.open(encoding="utf-8-sig", newline="") as fh:
                rows = sum(1 for _ in csv.reader(fh)) - 1
            if rows != len(data.events):
                raise ReportError("The CSV export does not contain every record.")
        elif f.suffix == ".pdf" and not f.read_bytes()[:5] == b"%PDF-":
            raise ReportError("The PDF file is not valid.")
    log.info("Report %s written to %s", data.report_id, folder)
