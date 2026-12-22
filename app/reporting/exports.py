"""Machine-readable exports (JSON, CSV) and SHA-256 manifests."""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections.abc import Iterable
from pathlib import Path

from app.core.timeutil import to_utc_iso
from app.reporting.model import LIMITATIONS, ReportData

CSV_COLUMNS = [
    "event_uid", "timestamp_utc", "timestamp_local", "category", "severity", "description", "source", "channel",
    "provider", "event_id", "record_id", "computer", "account", "process_name", "process_id", "background",
    "raw_event_hash", "collector_version", "note",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection from event text (e.g. command lines starting with '=')."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def write_csv(data: ReportData, path: Path, include_computer: bool = True) -> int:
    with path.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_COLUMNS)
        for e in data.events:
            row = e.to_row()
            row["note"] = data.event_notes.get(e.event_uid, "")
            if not include_computer or not data.include_event_computers:
                row["computer"] = ""
            writer.writerow([_csv_safe(row.get(c)) for c in CSV_COLUMNS])
        for visit in data.browser_visits:
            row = {"timestamp_utc": visit["timestamp_utc"], "source": visit["source"],
                   "description": f"{visit['domain']} ({visit['origin']})", "category": "browser visit"}
            writer.writerow([_csv_safe(row.get(c)) for c in CSV_COLUMNS])
    return len(data.events) + len(data.browser_visits)


def write_json(data: ReportData, path: Path, include_computer: bool = True) -> None:
    def event_dict(e):
        row = e.to_row()
        row.pop("raw_event", None)
        row["fields"] = e.fields
        row.pop("fields_json", None)
        row["note"] = data.event_notes.get(e.event_uid, "")
        if not include_computer or not data.include_event_computers:
            row["computer"] = ""
        return row

    doc = {
        "format": "marked-report",
        "format_version": 1,
        "report_id": data.report_id,
        "title": data.title,
        "generated_at_utc": to_utc_iso(data.generated_at),
        "generated_by": data.app_version,
        "case_id": data.case_id,
        "computer": data.computer if include_computer else None,
        "period": {
            "start_utc": to_utc_iso(data.start) if data.start else None,
            "end_utc": to_utc_iso(data.end) if data.end else None,
        },
        "summary": data.summary,
        "evidence_coverage": data.coverage,
        "coverage_gaps": data.gaps,
        **({"browser_visits": data.browser_visits} if data.browser_visits else {}),
        "findings": [f.to_dict() for f in data.findings],
        "missing_supporting_event_uids": data.missing_references(),
        "investigator_notes": data.notes,
        "events": [event_dict(e) for e in data.events],
        "limitations": LIMITATIONS,
    }
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")


def write_manifest(folder: Path, files: list[Path]) -> tuple[Path, str]:
    manifest = folder / "SHA256SUMS.txt"
    lines = [f"{sha256_file(f)}  {f.name}" for f in files]
    contents = ("\n".join(lines) + "\n").encode("utf-8")
    manifest.write_bytes(contents)
    return manifest, hashlib.sha256(contents).hexdigest()


# Only the digest crosses this boundary. The pinned manifest already binds
# every exported file name and hash, so the receipt needs no case metadata.
_RECEIPT_HEADER = b"Marked report receipt v1\nSHA256SUMS.txt SHA-256 "


def write_receipt(path: Path, manifest_digest: str) -> None:
    """Retain the original fingerprint without re-hashing a possibly changed folder."""
    if not re.fullmatch(r"[0-9a-f]{64}", manifest_digest):
        raise ValueError("The saved fingerprint is invalid.")
    with path.open("xb") as stream:
        stream.write(_RECEIPT_HEADER + manifest_digest.encode("ascii") + b"\n")


def verify_receipt(path: Path, folder: Path) -> list[str]:
    """Check a moved report using only a separately retained receipt and the report files."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("Choose a saved Marked receipt file.")
    with path.open("rb") as stream:
        contents = stream.read(len(_RECEIPT_HEADER) + 66)
    match = re.fullmatch(re.escape(_RECEIPT_HEADER) + rb"([0-9a-f]{64})\n", contents)
    if not match:
        raise ValueError("This receipt is incomplete or invalid. Choose the original Marked receipt.")
    return verify_manifest(folder / "SHA256SUMS.txt", saved_digest=match[1].decode("ascii"))


def verify_manifest(manifest: Path, expected_names: Iterable[str] | None = None, *,
                    saved_digest: str | None = None) -> list[str]:
    """Check each exported file and the manifest's completeness against the saved report."""
    allowed = {"report.json", "events.csv", "report.pdf"}
    expected = set(expected_names) if expected_names is not None else None
    seen: set[str] = set()
    bad: set[str] = set()
    try:
        if manifest.is_symlink() or not manifest.is_file():
            return [manifest.name]
        with manifest.open("rb") as stream:
            contents = stream.read(2049)  # Three exported formats need under 300 bytes.
        if len(contents) > 2048 or (saved_digest is not None and hashlib.sha256(contents).hexdigest() != saved_digest):
            return [manifest.name]
        for line in contents.decode("utf-8").splitlines():
            if not line.strip():
                continue
            digest, sep, name = line.partition("  ")
            if not sep or not re.fullmatch(r"[a-fA-F0-9]{64}", digest) or name not in allowed or name in seen:
                return [manifest.name]
            seen.add(name)
            target = manifest.parent / name
            if target.is_symlink() or not target.is_file() or sha256_file(target) != digest.lower():
                bad.add(name)
    except (OSError, UnicodeError):
        return [manifest.name]
    if not seen:
        return [manifest.name]
    if expected is not None:
        bad.update(expected.symmetric_difference(seen))
    return sorted(bad)
