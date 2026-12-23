"""Assemble report data from a case or a period, write PDF/CSV/JSON, then verify what was written."""

from __future__ import annotations

import csv
import json
import logging
import platform
import re
import tempfile
import uuid
from dataclasses import dataclass, replace
from pathlib import Path

from app import COLLECTOR_VERSION
from app.core.text import storable
from app.core.timeutil import from_utc_iso, utc_now
from app.forensics.chrome_history import split_case_sources
from app.reporting import exports
from app.reporting.model import ReportData
from app.reporting.privacy import leave_out_computers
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
    acquisitions = repo.case_acquisitions(case_id)
    for event in events:
        if original := acquisitions.get(event.event_uid):
            event.collected_at = from_utc_iso(original["collected_at"]) if original["collected_at"] else None
            event.collector_version = original["collector_version"]
    gaps = list(case.coverage_gaps)
    if len(events) < len(uids):
        gaps.append(f"Only {len(events):,} of {len(uids):,} referenced events appear in this report. "
                    "Some are unavailable or exceed the 100,000-event export limit.")
    # Don't parse private rows at all when they were declined. Even a malformed
    # timestamp can otherwise end up in a background task's exception log.
    visits = split_case_sources(case.evidence_sources)[1] if include_visits else []
    return ReportData(
        browser_visits=[v.fields() for v in visits],
        report_id=new_report_id(), title=case.title, generated_at=utc_now(),
        start=case.investigation_start, end=case.investigation_end,
        summary=[line for line in case.summary.split("\n") if line.strip()],
        coverage=case.evidence_sources, gaps=gaps, findings=case.findings, events=events,
        notes=case.notes, case_id=case.case_id,
        computer=platform.node() if include_computer else None,
        include_event_computers=include_computer,
        event_notes=repo.case_event_notes(case_id), app_version=COLLECTOR_VERSION,
    )


def data_from_investigation(result: InvestigationResult, title: str, include_computer: bool, notes: str = "",
                            *, include_visits: bool = False) -> ReportData:
    cited = {uid for finding in result.findings for uid in finding.event_uids}
    events = [event for event in result.events if not event.background or event.event_uid in cited]
    omitted = len(result.events) - len(events)
    summary = list(result.summary)
    scope_note = ""
    if omitted:
        noun = "event" if omitted == 1 else "events"
        scope_note = f"This report omits {omitted:,} routine background {noun} unrelated to the findings."
        summary.append(scope_note)
    return ReportData(
        browser_visits=[v.fields() for v in result.browser_visits] if include_visits else [],
        report_id=new_report_id(), title=title, generated_at=utc_now(), start=result.start, end=result.end,
        summary=summary, coverage=result.evidence_sources(), gaps=result.gaps, findings=result.findings,
        events=events, notes=notes, scope_note=scope_note,
        include_event_computers=include_computer,
        computer=platform.node() if include_computer else None, app_version=COLLECTOR_VERSION,
    )


def report_folder_name(data: ReportData) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", data.title).strip("-")[:40] or "report"
    return f"{data.generated_at.astimezone():%Y-%m-%d} {slug} {data.report_id}"


def write_report(data: ReportData, root: Path, formats: set[str], include_computer: bool = True) -> ReportOutput:
    if not formats:
        raise ReportError("Choose at least one format.")
    if not formats <= {"pdf", "csv", "json"}:
        raise ReportError("Unsupported report format.")
    data = replace(data, title=storable(data.title), notes=storable(data.notes))
    if not include_computer or not data.include_event_computers:
        data = leave_out_computers(data)
    destination = root / report_folder_name(data)
    try:
        root.mkdir(parents=True, exist_ok=True)
        if destination.exists() or destination.is_symlink():
            raise ReportError("This report folder already exists. Create a fresh preview to export again.")
        folder = Path(tempfile.mkdtemp(prefix=".marked-incomplete-", dir=root))
    except OSError as exc:
        raise ReportError(f"Marked could not create the report folder in {root}: {exc.strerror or exc}") from exc
    try:
        files, digest = _write_and_validate(data, folder, formats, include_computer)
        # Rename on the same volume only after all formats and the manifest pass.
        folder.rename(destination)
    except BaseException as exc:
        try:
            for name in ("report.pdf", "events.csv", "report.json", "SHA256SUMS.txt"):
                (folder / name).unlink(missing_ok=True)
            folder.rmdir()
        except OSError as cleanup_error:
            raise ReportError(f"Export failed. Incomplete files may remain in {folder}. "
                              "Do not share them.") from cleanup_error
        if isinstance(exc, (OSError, csv.Error, ValueError)):
            raise ReportError(f"The report could not be written or verified. {exc}") from exc
        raise
    log.info("Report %s written and verified", data.report_id)
    return ReportOutput(data.report_id, destination, [destination / f.name for f in files], digest)


def _write_and_validate(data: ReportData, folder: Path, formats: set[str],
                        include_computer: bool) -> tuple[list[Path], str]:
    files: list[Path] = []
    checksums: dict[str, str] = {}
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
        # Imported here because the PDF library alone was a third of the launch time.
        from app.reporting.pdf_report import build_pdf

        f = folder / "report.pdf"
        build_pdf(data, f, checksums or None)
        files.append(f)
    manifest, digest = exports.write_manifest(folder, files)
    _validate(data, files, manifest, digest)
    return [*files, manifest], digest


def _validate(data: ReportData, files: list[Path], manifest: Path, digest: str) -> None:
    """Read back what was written; fail loudly rather than hand over a broken export."""
    bad = exports.verify_manifest(manifest, [f.name for f in files], saved_digest=digest)
    if bad:
        raise ReportError(f"Checksum verification failed for: {', '.join(bad)}")
    for f in files:
        if f.stat().st_size == 0:
            raise ReportError(f"{f.name} is empty.")
        if f.suffix == ".json":
            doc = json.loads(f.read_text(encoding="utf-8"))
            if (doc.get("report_id") != data.report_id
                    or doc.get("browser_visits", []) != data.browser_visits
                    or doc.get("findings") != [finding.to_dict() for finding in data.findings]
                    or doc.get("missing_supporting_event_uids") != data.missing_references()
                    or len(doc.get("events", [])) != len(data.events)
                    or any(row.get("event_uid") != event.event_uid or row.get("raw_event_hash") != event.raw_event_hash
                           for row, event in zip(doc["events"], data.events, strict=True))):
                raise ReportError("The JSON export does not match the report contents.")
        elif f.suffix == ".csv":
            with f.open(encoding="utf-8-sig", newline="") as fh:
                rows = csv.DictReader(fh)
                if rows.fieldnames != exports.CSV_COLUMNS:
                    raise ReportError("The CSV column headings are incomplete.")
                for event in data.events:
                    row = next(rows, None)
                    if not row or row["event_uid"] != event.event_uid or row["raw_event_hash"] != event.raw_event_hash:
                        raise ReportError("The CSV event list does not match the preview.")
                for visit in data.browser_visits:
                    row = next(rows, None)
                    if (not row or row["category"] != "browser visit" or row["source"] != visit["source"]
                            or row["timestamp_utc"] != visit["timestamp_utc"]
                            or row["description"] != f"{visit['domain']} ({visit['origin']})"):
                        raise ReportError("The CSV browser visits do not match the preview.")
                if next(rows, None) is not None:
                    raise ReportError("The CSV contains unexpected rows.")
        elif f.suffix == ".pdf":
            try:
                exports.check_pdf(f)
            except ValueError as exc:
                raise ReportError(str(exc)) from exc
