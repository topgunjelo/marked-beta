"""On-demand, domain-only projection of one detached Chrome History database."""

from __future__ import annotations

import os
import re
import sqlite3
import time
from collections.abc import Sequence
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.core.timeutil import from_utc_iso, to_utc_iso

SOURCE = "Chrome History"
CASE_KEY = "approved_chrome_visits_v1"
EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
LIMIT = 2000
EMPTY = "No browser history available for this period."
UNAVAILABLE = "History unavailable. Choose a local History file after closing its Chrome profile."
_AUTHORITY = re.compile(r"^https?://([^/?#\\\s]+)(?:[/?#]|$)", re.I)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class PreviewError(ValueError):
    """Safe to display without logging any input."""


def _domain(url: object) -> str | None:
    # urlsplit caches its input, which would retain full URLs after the preview closes.
    match = _AUTHORITY.match(url) if isinstance(url, str) else None
    if not match:
        return None
    host, sep, port = match[1].rsplit("@", 1)[-1].partition(":")
    host = host.lower().removesuffix(".")
    if sep and not re.fullmatch(r"[0-9]{1,5}", port):
        return None
    if len(host) > 253 or not all(_LABEL.fullmatch(part) for part in host.split(".")):
        return None
    return host


@dataclass(frozen=True, slots=True)
class Visit:
    timestamp: datetime
    domain: str
    origin: str

    def fields(self) -> dict[str, str]:
        return dict(timestamp_utc=to_utc_iso(self.timestamp), domain=self.domain, source=SOURCE, origin=self.origin)

    def display(self) -> str:
        return f"{to_utc_iso(self.timestamp)}  {self.domain}  ·  {SOURCE} ({self.origin})"


def case_sources(coverage: list[dict], visits: Sequence[Visit]) -> list[dict]:
    if visits:
        return [*coverage, {"key": CASE_KEY, "visits": [visit.fields() for visit in visits]}]
    return coverage


def split_case_sources(sources: list[dict]) -> tuple[list[dict], list[Visit]]:
    coverage, visits = [], []
    for entry in sources:
        if entry.get("key") == CASE_KEY:
            for row in entry["visits"]:
                visits.append(Visit(from_utc_iso(row["timestamp_utc"]), row["domain"], row["origin"]))
        else:
            coverage.append(entry)
    return coverage, visits


def _local_copy(path: Path) -> Path:
    if not path.is_absolute() or path.drive.startswith("\\\\"):
        raise PreviewError(UNAVAILABLE)
    if os.name == "nt":
        import ctypes

        if ctypes.windll.kernel32.GetDriveTypeW(path.anchor) not in (2, 3, 6):
            raise PreviewError(UNAVAILABLE)
    if path != path.resolve(strict=True) or not path.is_file() or path.stat().st_nlink > 1:
        raise PreviewError(UNAVAILABLE)
    if any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
        raise PreviewError(UNAVAILABLE)
    return path


def read_preview(path: Path, start: datetime, end: datetime) -> list[Visit]:
    if end <= start:
        raise PreviewError("Choose a period with an end after its start.")
    bounds = tuple((instant - EPOCH) // timedelta(microseconds=1) for instant in (start, end))
    try:
        path = _local_copy(path)
        before = path.stat()
        if before.st_size > 128 * 1024 * 1024:
            raise PreviewError("This History file exceeds the 128 MiB preview limit.")
        with path.open("rb") as source:
            snapshot = source.read(before.st_size + 1)
        after = _local_copy(path).stat()
        if len(snapshot) != before.st_size or (before.st_ino, before.st_mtime_ns) != (after.st_ino, after.st_mtime_ns):
            raise PreviewError(UNAVAILABLE)
        with closing(sqlite3.connect(":memory:")) as conn:
            deadline = time.monotonic() + 10
            conn.set_progress_handler(lambda: int(time.monotonic() > deadline), 10_000)
            # SQLite deserialize requires rollback mode. Only edit the in-memory copy after the
            # closed, checkpointed file and absence of sidecars have been checked a second time.
            if snapshot.startswith(b"SQLite format 3\x00") and snapshot[18:20] == b"\x02\x02":
                snapshot = bytearray(snapshot)
                snapshot[18:20] = b"\x01\x01"
            conn.deserialize(snapshot)
            del snapshot
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("PRAGMA temp_store=MEMORY")
            tables = {r[1]: r[2] for r in conn.execute("PRAGMA main.table_list")}
            if any(tables.get(t) != "table" for t in ("visits", "urls")):
                raise PreviewError(UNAVAILABLE)
            join = ""
            origin = "'unknown'"
            if tables.get("visit_source") == "table":
                # Chrome omits the visit_source row for SOURCE_BROWSED.
                join = "LEFT JOIN visit_source s ON s.id=v.id"
                origin = ("CASE WHEN s.id IS NULL OR s.source=1 THEN 'local' "
                          "WHEN s.source=0 THEN 'synced' ELSE 'unknown' END")
            columns = {r[1] for r in conn.execute("PRAGMA table_info(visits)")}
            if "originator_cache_guid" in columns:
                origin = f"CASE WHEN length(v.originator_cache_guid)>0 THEN 'synced' ELSE {origin} END"
            conn.create_function("domain_only", 1, _domain)
            rows = conn.execute(
                f"SELECT v.visit_time, domain_only(u.url), {origin} FROM visits v "
                f"JOIN urls u ON u.id=v.url {join} WHERE v.visit_time BETWEEN ? AND ? "
                "AND domain_only(u.url) IS NOT NULL ORDER BY v.visit_time, v.id LIMIT ?",
                (*bounds, LIMIT + 1),
            ).fetchall()
            if len(rows) > LIMIT:
                raise PreviewError(f"More than {LIMIT:,} visits match. Choose a shorter investigation period.")
            return [Visit(EPOCH + timedelta(microseconds=t), domain, origin) for t, domain, origin in rows]
    except (sqlite3.Error, OSError, OverflowError, TypeError, RuntimeError):
        raise PreviewError(UNAVAILABLE) from None
