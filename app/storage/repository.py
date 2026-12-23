"""All SQL lives here. Screens and services talk to the database only through these methods."""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import uuid
from collections.abc import Iterable, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from app.core.text import storable
from app.core.timeutil import from_utc_iso, to_utc_iso, utc_now
from app.models.event import Event
from app.models.finding import Finding
from app.models.source import SourceState, SourceStatus
from app.storage import search
from app.storage.upgrade_copy import database_of, drop_copy

log = logging.getLogger(__name__)

ACQUISITION_FIELDS = ("collected_at", "collector_version", "timestamp_local")


def same_evidence(stored: sqlite3.Row, incoming: dict) -> bool:
    """Only acquisition metadata may differ. Compare raw bytes and parsed values as well as hashes."""
    return all(stored[k] == v for k, v in incoming.items() if k not in ACQUISITION_FIELDS)


LIST_COLUMNS = (
    "event_uid, source, channel, provider, event_id, record_id, computer, timestamp_utc, timestamp_local, "
    "category, severity, account, process_id, process_name, description, background, fields_json, "
    "raw_event_hash, collected_at, collector_version, bookmarked, id"
)


@dataclass(slots=True)
class EventFilter:
    start: datetime | None = None
    end: datetime | None = None
    categories: set[str] = field(default_factory=set)
    severities: set[str] = field(default_factory=set)
    channels: set[str] = field(default_factory=set)
    text: str = ""
    include_background: bool = True
    bookmarked_only: bool = False
    uids: Sequence[str] | None = None
    min_id: int | None = None  # only rows stored after this row id (exclusive)
    text_alternatives: tuple[str, ...] = ()  # extra description matches for plain-language searches
    event_ids: tuple[int, ...] = ()
    account: str | None = None
    process_name: str | None = None
    case_id: str | None = None
    computer: str | None = None
    device_id: str | None = None
    local_only: bool = False

    def where(self) -> tuple[str, list]:
        clauses: list[str] = []
        params: list = []
        # A report or saved case names the evidence it needs explicitly.
        # Unscoped queries describe activity collected on this installation.
        if self.local_only or (self.case_id is None and self.uids is None):
            clauses.append("restored_only = 0")
        if self.computer is not None:
            clauses.append("computer = ? COLLATE NOCASE")
            params.append(self.computer)
        if self.device_id is not None:
            clauses.append("json_extract(fields_json, '$.DeviceInstanceId') = ? COLLATE NOCASE")
            params.append(self.device_id)
        if self.start:
            clauses.append("timestamp_utc >= ?")
            params.append(to_utc_iso(self.start))
        if self.end:
            clauses.append("timestamp_utc <= ?")
            params.append(to_utc_iso(self.end))
        for column, values in (("category", self.categories), ("severity", self.severities), ("channel", self.channels)):
            if values:
                clauses.append(f"{column} IN ({','.join('?' * len(values))})")
                params.extend(sorted(values))
        if self.event_ids:
            clauses.append(f"event_id IN ({','.join('?' * len(self.event_ids))})")
            params.extend(self.event_ids)
        for column, value in (("account", self.account), ("process_name", self.process_name)):
            if value is not None:
                clauses.append(f"{column} = ? COLLATE NOCASE")
                params.append(value)
        if not self.include_background:
            clauses.append("background = 0")
        if self.min_id is not None:
            clauses.append("id > ?")
            params.append(self.min_id)
        if self.bookmarked_only:
            clauses.append("bookmarked = 1")
        if self.case_id is not None:
            clauses.append("event_uid IN (SELECT event_uid FROM case_events WHERE case_id = ?)")
            params.append(self.case_id)
        if self.uids is not None:
            if not self.uids:
                clauses.append("0")
            else:
                clauses.append("event_uid IN (SELECT value FROM json_each(?))")
                params.append(json.dumps(list(self.uids)))
        if text := search.clean(self.text):
            clause, values = search.matching(text, self.text_alternatives)
            clauses.append(clause)
            params.extend(values)
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


@dataclass(slots=True)
class CaseRecord:
    case_id: str
    title: str
    created_at: datetime
    updated_at: datetime
    investigation_start: datetime | None
    investigation_end: datetime | None
    status: str
    notes: str
    summary: str
    findings: list[Finding]
    evidence_sources: list[dict]
    event_count: int = 0
    coverage_gaps: list[str] = field(default_factory=list)


# Older Investigate builds appended these generated lines directly to the saved narrative,
# including for empty periods which have no final "Evidence coverage" summary sentence.
_LEGACY_GAP = re.compile(
    r"^(?:This period holds more than [\d,]+ records;|Marked was not running during this period, so |"
    r"Marked was running for only .+? of the period;|The .+? only retains records from |"
    r"The .+? could not be read just now\. Missing from it:|No workstation lock records exist in the Security log|"
    r"No process creation records exist, which usually means )", re.IGNORECASE,
)


def _case_coverage(summary: str, encoded: str | None) -> tuple[str, list[str]]:
    if encoded is not None:
        try:
            gaps = json.loads(encoded)
        except (TypeError, ValueError):
            gaps = None
        if isinstance(gaps, list) and all(isinstance(g, str) for g in gaps):
            return summary, gaps
    narrative, legacy_gaps = [], []
    for line in summary.splitlines():
        if _LEGACY_GAP.match(line.strip()):
            legacy_gaps.append(line.strip())
        else:
            narrative.append(line)
    return ("\n".join(narrative) if legacy_gaps else summary), legacy_gaps


SCRUB_PENDING = "scrub_pending"
_SPAN_NOT_IN_CASE = (
    "NOT EXISTS (SELECT 1 FROM cases c WHERE c.investigation_start IS NOT NULL AND c.investigation_end IS NOT NULL "
    "AND c.investigation_start < observer_spans.end_utc AND c.investigation_end > observer_spans.start_utc)"
)
_OBSERVATION_NOT_IN_CASE = (
    "NOT EXISTS (SELECT 1 FROM cases c WHERE c.investigation_start <= source_observations.end_utc "
    "AND c.investigation_end >= source_observations.start_utc)"
)


class EvidenceConflict(sqlite3.IntegrityError):
    """An incoming observation cannot safely be identified with a restored row."""


class Repository:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self._observer_span_id = None

    def _where(self, flt: EventFilter) -> tuple[str, list]:
        where, params = flt.where()
        text = search.clean(flt.text)
        narrowed = search.candidates(text, flt.text_alternatives) if text else None
        if narrowed is None or not search.index_present(self.conn):
            return where, params
        sql, values = narrowed
        return where + f" AND id IN ({sql})", [*params, *values]

    # --- events ---------------------------------------------------------------------------------

    def insert_events(self, events: Iterable[Event]) -> int:
        """Insert events, ignoring ones already stored. Returns the number of new rows."""
        rows = []
        clears = []
        for event in events:
            rows.append(event.to_row())
            if event.provider == "Microsoft-Windows-Eventlog" and event.event_id in (104, 1102):
                clears.append(event)
        if not rows:
            return 0
        cols = list(rows[0].keys())
        sql = f"INSERT OR IGNORE INTO events ({','.join(cols)}) VALUES ({','.join(':' + c for c in cols)})"
        self.conn.execute("BEGIN")
        try:
            inserted = self.conn.executemany(sql, rows).rowcount
            if inserted < len(rows):
                inserted += self._confirm_local_observations(rows)
            for event in clears:
                target = event.fields.get("Channel", "Security" if event.event_id == 1102 else "unspecified")
                source = "security" if event.event_id == 1102 else "system"
                self.observe(source, "log_clear", "confirmed_clear", event.timestamp, event.timestamp,
                             f"Windows recorded a clear of {target}. Supporting record {event.event_uid}.")
            self.conn.execute("COMMIT")
        except sqlite3.Error:
            self.conn.execute("ROLLBACK")
            raise
        return inserted

    def _confirm_local_observations(self, rows: list[dict]) -> int:
        """Keep original acquisition data when this installation independently sees the same evidence."""
        if not self.conn.execute("SELECT 1 FROM events WHERE restored_only=1 LIMIT 1").fetchone():
            return 0
        incoming = {row["event_uid"]: row for row in rows}
        confirmed = []
        for stored in self.conn.execute(
            "SELECT * FROM events WHERE restored_only=1 AND event_uid IN (SELECT value FROM json_each(?))",
            (json.dumps(list(incoming)),),
        ):
            uid = stored["event_uid"]
            if not same_evidence(stored, incoming[uid]):
                raise EvidenceConflict("A local event shares an ID with different restored evidence. "
                                       "Marked skipped this batch. Keep the original backup and review "
                                       "the restored case in a separate profile.")
            confirmed.append(incoming[uid])
        return self.conn.executemany(
            "UPDATE events SET restored_only=0, collected_at=:collected_at, collector_version=:collector_version, "
            "timestamp_local=:timestamp_local WHERE event_uid=:event_uid", confirmed).rowcount

    def query_events(self, flt: EventFilter, limit: int = 200, offset: int = 0, newest_first: bool = True,
                     after: tuple[str, int] | None = None) -> list[sqlite3.Row]:
        """One page of events.

        `after` is the (timestamp_utc, id) of the last row already shown. Paging by key instead of OFFSET
        keeps pages stable while monitoring inserts new rows, and stays fast deep into the list.
        """
        where, params = self._where(flt)
        order = "DESC" if newest_first else "ASC"
        if after is not None:
            where += (" AND " if where else " WHERE ") + f"(timestamp_utc, id) {'<' if newest_first else '>'} (?, ?)"
            params = [*params, after[0], after[1]]
            offset = 0
        sort = f"ORDER BY timestamp_utc {order}, id {order}"
        if flt.case_id and 0 < limit <= 1000:
            # Sort only the narrow keys. A large case may have tens of thousands of
            # linked rows with long parsed fields. Fetch those fields only for this page.
            sql = (f"SELECT {LIST_COLUMNS} FROM events WHERE id IN "
                   f"(SELECT id FROM events{where} {sort} LIMIT ? OFFSET ?) {sort}")
        else:
            sql = f"SELECT {LIST_COLUMNS} FROM events{where} {sort} LIMIT ? OFFSET ?"
        return self.conn.execute(sql, [*params, limit, offset]).fetchall()

    @contextmanager
    def read_snapshot(self):
        """Run several reads against one consistent view of the database (WAL read transaction)."""
        if self.conn.in_transaction:
            yield
            return
        self.conn.execute("BEGIN")
        try:
            yield
        finally:
            self.conn.execute("COMMIT")

    def max_event_id(self) -> int:
        return self.conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]

    @contextmanager
    def _write_transaction(self):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.conn.commit()
        except BaseException:
            self.conn.rollback()
            raise

    def count_events(self, flt: EventFilter) -> int:
        where, params = self._where(flt)
        return self.conn.execute(f"SELECT COUNT(*) FROM events{where}", params).fetchone()[0]

    def load_events(self, flt: EventFilter, limit: int = 50_000, newest: bool = False) -> list[Event]:
        """Chronological events without raw payloads, for correlation and rules.

        When more than `limit` records match, `newest=True` keeps the most recent ones (dashboards),
        `newest=False` keeps the oldest ones (investigations read a period from its start).
        """
        rows = self.query_events(flt, limit=limit, newest_first=newest)
        if newest:
            rows.reverse()
        return [Event.from_row(r) for r in rows]

    def case_acquisitions(self, case_id: str, uid: str | None = None) -> dict[str, dict]:
        sql = "SELECT * FROM case_acquisitions WHERE case_id=?"
        rows = self.conn.execute(sql + " AND event_uid=?", (case_id, uid)) if uid else self.conn.execute(sql, (case_id,))
        return {row["event_uid"]: {k: row[k] for k in ACQUISITION_FIELDS} for row in rows}

    def get_event(self, uid: str, *, case_id: str | None = None) -> Event | None:
        row = self.conn.execute("SELECT * FROM events WHERE event_uid = ?", (uid,)).fetchone()
        if row and case_id:
            return Event.from_row({**row, **self.case_acquisitions(case_id, uid).get(uid, {})})
        return Event.from_row(row) if row else None

    def is_bookmarked(self, uid: str) -> bool:
        row = self.conn.execute("SELECT bookmarked FROM events WHERE event_uid = ?", (uid,)).fetchone()
        return bool(row and row[0])

    def set_bookmark(self, uid: str, on: bool) -> None:
        self.conn.execute("UPDATE events SET bookmarked = ? WHERE event_uid = ?", (int(on), uid))

    def category_counts(self, flt: EventFilter) -> dict[str, int]:
        where, params = self._where(flt)
        rows = self.conn.execute(f"SELECT category, COUNT(*) FROM events{where} GROUP BY category", params)
        return {r[0]: r[1] for r in rows}

    def channel_counts(self) -> dict[str, int]:
        return {r[0]: r[1] for r in self.conn.execute(
            "SELECT channel, COUNT(*) FROM events WHERE restored_only=0 GROUP BY channel")}

    def time_bounds(self) -> tuple[datetime | None, datetime | None]:
        row = self.conn.execute(
            "SELECT MIN(timestamp_utc), MAX(timestamp_utc) FROM events WHERE restored_only=0").fetchone()
        return (from_utc_iso(row[0]) if row[0] else None, from_utc_iso(row[1]) if row[1] else None)

    def event_span(self, uids: Sequence[str]) -> tuple[datetime, datetime] | None:
        """First and last time among these saved events."""
        found = []
        for i in range(0, len(uids), 500):
            part = list(uids[i : i + 500])
            found += [t for t in self.conn.execute(
                "SELECT MIN(timestamp_utc), MAX(timestamp_utc) FROM events WHERE event_uid IN "
                f"({','.join('?' * len(part))})", part).fetchone() if t]
        return (from_utc_iso(min(found)), from_utc_iso(max(found))) if found else None

    def purge_events_before(self, cutoff: datetime) -> int:
        """Retention: delete old events that no case references and nobody bookmarked.

        Coverage spans older than the cutoff go too, except those overlapping a saved case's period, so
        re-running a kept case can still say whether marked was running.
        """
        cutoff_utc = to_utc_iso(cutoff)
        with self._write_transaction():
            removed = self.conn.execute(
                "DELETE FROM events WHERE timestamp_utc < ? AND bookmarked = 0 "
                "AND event_uid NOT IN (SELECT event_uid FROM case_events)",
                (cutoff_utc,),
            ).rowcount
            spans = self.conn.execute(
                f"DELETE FROM observer_spans WHERE end_utc < ? AND {_SPAN_NOT_IN_CASE}", (cutoff_utc,)
            ).rowcount
            observations = self.conn.execute(
                f"DELETE FROM source_observations WHERE end_utc < ? AND {_OBSERVATION_NOT_IN_CASE}", (cutoff_utc,)
            ).rowcount
            if removed or spans or observations:
                self.record_action("scheduled_cleanup", "completed")
                self.mark_scrub_pending()
        if removed or spans or observations:
            self.scrub()
        return removed

    def record_action(self, action: str, result: str) -> None:
        """Append within the caller's transaction, or acquire a short write transaction."""
        def append():
            history = self.get_setting("sensitive_action_history") or []
            history.append({"at": to_utc_iso(utc_now()), "action": action, "result": result})
            self.set_setting("sensitive_action_history", history[-100:])

        if self.conn.in_transaction:
            append()
        else:
            with self._write_transaction():
                append()

    def cleanup_count(self, cutoff: datetime | None = None) -> int:
        where = "event_uid NOT IN (SELECT event_uid FROM case_events)"
        if cutoff is None:
            return self.conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}").fetchone()[0]
        return self.conn.execute(f"SELECT COUNT(*) FROM events WHERE {where} AND bookmarked=0 AND timestamp_utc<?",
                                 (to_utc_iso(cutoff),)).fetchone()[0]

    def delete_all_events(self, max_id: int | None = None, approved_at: datetime | None = None,
                          *, protected: dict[str, str] | None = None) -> int:
        """Delete collected history, including when marked was running. Case evidence and the running
        periods that overlap saved cases are kept so cases stay complete."""
        with self._write_transaction():
            if protected is not None and self.case_versions() != protected:
                raise ValueError("Case protection changed. Review the history deletion again.")
            cur = self.conn.execute("DELETE FROM events WHERE id <= ? AND event_uid NOT IN (SELECT event_uid FROM case_events)",
                                    (self.max_event_id() if max_id is None else max_id,))
            until = to_utc_iso(approved_at or utc_now())
            self.conn.execute("DELETE FROM collector_state WHERE COALESCE(last_run_utc,'')<=?", (until,))
            self.conn.execute("DELETE FROM settings WHERE key IN ('first_check','last_admin_import','guided_review_opened') "
                              "AND COALESCE(json_extract(value,'$.finished_at'),'')<=?", (until,))
            self.conn.execute(f"DELETE FROM observer_spans WHERE {_SPAN_NOT_IN_CASE} AND end_utc<=?", (until,))
            self.conn.execute(f"DELETE FROM source_observations WHERE {_OBSERVATION_NOT_IN_CASE} AND observed_utc<=?", (until,))
            self.record_action("delete_history", "completed")
            self.set_setting(SCRUB_PENDING, "vacuum")
        self._drop_upgrade_copy()
        self.scrub(vacuum=True)
        return cur.rowcount

    def _drop_upgrade_copy(self) -> None:
        """What its owner deletes must not live on in the copy kept from before an update."""
        if path := database_of(self.conn):
            drop_copy(path)

    def scrub(self, vacuum: bool = False) -> bool:
        """Make deletions final on disk. Returns True when nothing deleted can remain in the files.

        secure_delete zeroes freed pages, but in WAL mode those zeroed pages (and the old page images)
        live in the -wal file until a checkpoint copies them into the main file. A TRUNCATE checkpoint
        cannot finish while another connection is reading; SQLite then reports busy instead of raising,
        so the result row is checked and the work is retried later (see SCRUB_PENDING).
        """
        prev = self.get_setting(SCRUB_PENDING, False)
        vacuum = vacuum or prev == "vacuum"  # a deferred VACUUM is still owed
        vacuumed = True
        if vacuum:
            try:
                self.conn.execute("VACUUM")
            except sqlite3.OperationalError as exc:
                log.warning("VACUUM after delete was deferred: %s", exc)
                vacuumed = False
        checkpointed_all = True
        try:
            busy, log_frames, checkpointed = self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            checkpointed_all = not busy and not (log_frames > 0 and checkpointed < log_frames)
        except sqlite3.OperationalError as exc:
            log.warning("Checkpoint after delete was deferred: %s", exc)
            checkpointed_all = False
        pending = "vacuum" if not vacuumed else (not checkpointed_all)
        if pending:
            log.warning("Deleted data is not yet removed from disk because the database is busy; marked will retry")
        if prev != pending:
            self.set_setting(SCRUB_PENDING, pending)
        return not pending

    def mark_scrub_pending(self) -> None:
        """Text was overwritten in place (notes); have the next idle scrub make the old text unrecoverable."""
        if self.get_setting(SCRUB_PENDING, False) is False:
            self.set_setting(SCRUB_PENDING, True)

    def scrub_pending(self) -> bool:
        return bool(self.get_setting(SCRUB_PENDING, False))

    # --- observer coverage ----------------------------------------------------------------------

    def start_observer_span(self, now: datetime, boot_id: str | None = None, tick: float | None = None) -> None:
        stamp = to_utc_iso(now)
        self._observer_span_id = self.conn.execute(
            "INSERT INTO observer_spans(start_utc,end_utc,provenance,boot_id,last_tick) VALUES(?,?,'wts',?,?)",
            (stamp, stamp, boot_id, tick)
        ).lastrowid

    def last_tracked(self) -> datetime | None:
        row = self.conn.execute("SELECT max(end_utc) FROM observer_spans WHERE provenance='wts'").fetchone()
        return from_utc_iso(row[0]) if row[0] else None

    @property
    def tracking_span_id(self) -> int | None:
        return self._observer_span_id

    def extend_observer_span(self, now: datetime, gap: timedelta, boot_id: str | None = None,
                             tick: float | None = None) -> None:
        row = self.conn.execute("SELECT * FROM observer_spans WHERE id=? AND provenance='wts'",
                                (self._observer_span_id,)).fetchone()
        if row and row["boot_id"] == boot_id:
            previous = from_utc_iso(row["end_utc"])
            elapsed = now - previous
            drift = (elapsed.total_seconds() - (tick - row["last_tick"])
                     if tick is not None and row["last_tick"] is not None else 0)
            if elapsed < timedelta(0) or abs(drift) > 5:
                self.observe("observer", "heartbeat", "clock", previous, now,
                             "The observer clock changed between heartbeats.", observed=now)
            elif elapsed <= gap:
                self.conn.execute("UPDATE observer_spans SET end_utc=?,last_tick=? WHERE id=?",
                                  (to_utc_iso(now), tick, row["id"]))
                return
        self.start_observer_span(now, boot_id, tick)

    def observe(self, source: str, spec: str, kind: str, start: datetime, end: datetime,
                detail: str, *, observed: datetime | None = None) -> None:
        self.conn.execute(
            "INSERT INTO source_observations(source_key,spec_key,kind,start_utc,end_utc,observed_utc,detail) "
            "VALUES(?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
            (source, spec, kind, to_utc_iso(min(start, end)), to_utc_iso(max(start, end)),
             to_utc_iso(observed or utc_now()), detail))

    def observations(self, start: datetime, end: datetime, limit: int = 121) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM source_observations WHERE end_utc>=? AND start_utc<=? "
                                 "ORDER BY start_utc,id LIMIT ?", (to_utc_iso(start), to_utc_iso(end), limit)).fetchall()

    def legacy_restore_warning(self, start: datetime, end: datetime) -> str:
        row = self.conn.execute(
            "SELECT detail FROM source_observations WHERE kind='legacy_restore' AND end_utc>=? AND start_utc<=? LIMIT 1",
            (to_utc_iso(start), to_utc_iso(end))).fetchone()
        return row[0] if row else ""

    def span_details(self, start: datetime, end: datetime) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM observer_spans WHERE end_utc>=? AND start_utc<=? ORDER BY start_utc",
                                 (to_utc_iso(start), to_utc_iso(end))).fetchall()

    def observer_spans(self, start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
        rows = self.conn.execute(
            "SELECT start_utc, end_utc FROM observer_spans WHERE provenance='wts' AND end_utc > ? AND start_utc < ? ORDER BY start_utc",
            (to_utc_iso(start), to_utc_iso(end)),
        )
        return [(from_utc_iso(a), from_utc_iso(b)) for a, b in rows]

    # --- collector state ------------------------------------------------------------------------

    def get_collector_state(self, spec_key: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM collector_state WHERE spec_key = ?", (spec_key,)).fetchone()

    def set_collector_state(self, spec_key: str, last_record_id: int | None, last_time: datetime | None, error: str = "") -> None:
        self.conn.execute(
            "INSERT INTO collector_state (spec_key, last_record_id, last_time_utc, last_run_utc, last_error) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(spec_key) DO UPDATE SET "
            "last_record_id = COALESCE(excluded.last_record_id, last_record_id), "
            "last_time_utc = COALESCE(excluded.last_time_utc, last_time_utc), "
            "last_run_utc = excluded.last_run_utc, last_error = excluded.last_error",
            (spec_key, last_record_id, to_utc_iso(last_time) if last_time else None, to_utc_iso(utc_now()), error),
        )

    def reset_collector_state(self, spec_key: str) -> None:
        self.conn.execute("DELETE FROM collector_state WHERE spec_key = ?", (spec_key,))

    def last_collection_time(self) -> datetime | None:
        row = self.conn.execute(
            "SELECT MAX(last_run_utc) FROM collector_state WHERE last_error = ''"
        ).fetchone()
        return from_utc_iso(row[0]) if row and row[0] else None

    # --- source status --------------------------------------------------------------------------

    def save_source_status(self, status: SourceStatus) -> None:
        self.conn.execute(
            "INSERT INTO source_status (source_key, state, detail, oldest_record_utc, checked_at) VALUES (?,?,?,?,?) "
            "ON CONFLICT(source_key) DO UPDATE SET state=excluded.state, detail=excluded.detail, "
            "oldest_record_utc=excluded.oldest_record_utc, checked_at=excluded.checked_at",
            (
                status.key,
                status.state.value,
                status.detail,
                to_utc_iso(status.oldest_record) if status.oldest_record else None,
                to_utc_iso(utc_now()),
            ),
        )

    def source_statuses(self) -> dict[str, sqlite3.Row]:
        return {r["source_key"]: r for r in self.conn.execute("SELECT * FROM source_status")}

    def source_state(self, key: str) -> SourceState:
        row = self.conn.execute("SELECT state FROM source_status WHERE source_key = ?", (key,)).fetchone()
        return SourceState(row[0]) if row else SourceState.UNKNOWN

    # --- settings -------------------------------------------------------------------------------

    def get_setting(self, key: str, default=None):
        row = self.conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row[0])
        except json.JSONDecodeError:
            return default

    def set_setting(self, key: str, value) -> None:
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, json.dumps(value)),
        )

    # --- cases ----------------------------------------------------------------------------------

    def case_view(self, case_id: str) -> dict | None:
        return self.get_setting(f"timeline_view:{case_id}")

    def save_case_view(self, case_id: str, view: dict) -> bool:
        with self._write_transaction():
            if not self.conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone():
                return False
            self.set_setting(f"timeline_view:{case_id}", view)
            self.mark_scrub_pending()
        return True

    def create_case(self, title: str, start: datetime | None = None, end: datetime | None = None,
                    summary: str = "", findings: Sequence[Finding] = (), evidence_sources: Sequence[dict] = (),
                    coverage_gaps: Sequence[str] | None = None, *, event_uids: Sequence[str] = ()) -> str:
        case_id = "MK-" + uuid.uuid4().hex[:8].upper()
        now = to_utc_iso(utc_now())
        if coverage_gaps is None:
            summary, coverage_gaps = _case_coverage(summary, None)
        with self._write_transaction():
            self.conn.execute(
                "INSERT INTO cases (case_id, title, created_at, updated_at, investigation_start, investigation_end, "
                "summary, findings_json, evidence_sources_json, coverage_gaps_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (case_id, storable(title.strip()) or "Untitled case", now, now,
                 to_utc_iso(start) if start else None, to_utc_iso(end) if end else None, summary,
                 json.dumps([f.to_dict() for f in findings]), json.dumps(list(evidence_sources)), json.dumps(list(coverage_gaps))),
            )
            if event_uids:
                ids = list(dict.fromkeys(event_uids))
                attached = self.conn.execute(
                    "INSERT INTO case_events (case_id, event_uid, note, added_at) "
                    "SELECT ?, event_uid, '', ? FROM events WHERE event_uid IN (SELECT value FROM json_each(?))",
                    (case_id, now, json.dumps(ids)),
                ).rowcount
                if attached != len(ids):
                    raise ValueError("Some reviewed events are no longer in history. Review the period again before saving.")
        return case_id

    def update_case(self, case_id: str, **changes) -> None:
        allowed = {"title", "status", "notes", "summary", "investigation_start", "investigation_end",
                   "findings", "evidence_sources", "coverage_gaps"}
        sets, params = [], []
        for key, value in changes.items():
            if key not in allowed:
                raise KeyError(key)
            if key == "findings":
                key, value = "findings_json", json.dumps([f.to_dict() for f in value])
            elif key in {"evidence_sources", "coverage_gaps"}:
                key, value = key + "_json", json.dumps(list(value))
            elif key in ("investigation_start", "investigation_end") and value is not None:
                value = to_utc_iso(value)
            if isinstance(value, str):
                value = storable(value)
            sets.append(f"{key} = ?")
            params.append(value)
        sets.append("updated_at = ?")
        params.append(to_utc_iso(utc_now()))
        self.conn.execute(f"UPDATE cases SET {', '.join(sets)} WHERE case_id = ?", [*params, case_id])
        if {"title", "notes", "summary", "coverage_gaps"} & changes.keys():
            self.mark_scrub_pending()

    def case_versions(self) -> dict[str, str]:
        return dict(self.conn.execute("SELECT case_id,updated_at FROM cases"))

    def delete_cases(self, case_ids: Sequence[str], *, expected: dict[str, str] | None = None) -> int:
        """Remove exactly the confirmed cases and their links as one operation."""
        with self._write_transaction():
            if expected is not None:
                current = self.case_versions()
                if any(cid not in expected or current.get(cid) != expected[cid] for cid in case_ids):
                    raise ValueError("A selected case changed. Review the updated case before deleting it.")
            removed = self.conn.executemany(
                "DELETE FROM cases WHERE case_id = ?", ((case_id,) for case_id in case_ids)
            ).rowcount
            if removed:
                self.record_action("delete_cases", "completed")
                queries = self.get_setting("timeline_queries", {})
                deleted = set(case_ids)
                if queries:
                    self.set_setting("timeline_queries", {k: v for k, v in queries.items()
                                                          if v["scope"].get("case_id") not in deleted})
                self.conn.executemany("DELETE FROM settings WHERE key = ?",
                                      ((f"{prefix}:{case_id}",) for case_id in case_ids
                                       for prefix in ("timeline_view", "recovery_copy")))
                self.mark_scrub_pending()
        if removed:
            self._drop_upgrade_copy()
            self.scrub()
        return removed

    def delete_case(self, case_id: str) -> None:
        self.delete_cases([case_id])

    def case_ids(self) -> list[str]:
        return [row[0] for row in self.conn.execute("SELECT case_id FROM cases")]

    def list_cases(self) -> list[CaseRecord]:
        rows = self.conn.execute(
            "SELECT c.*, (SELECT COUNT(*) FROM case_events ce WHERE ce.case_id = c.case_id) AS n "
            "FROM cases c ORDER BY updated_at DESC"
        ).fetchall()
        return [self._case(r) for r in rows]

    def get_case(self, case_id: str) -> CaseRecord | None:
        row = self.conn.execute(
            "SELECT c.*, (SELECT COUNT(*) FROM case_events ce WHERE ce.case_id = c.case_id) AS n "
            "FROM cases c WHERE case_id = ?", (case_id,)
        ).fetchone()
        return self._case(row) if row else None

    def recent_case_titles(self, ids: Sequence[str]) -> list[tuple[str, str]]:
        titles = dict(self.conn.execute(
            "SELECT case_id, title FROM cases WHERE case_id IN (SELECT value FROM json_each(?))",
            (json.dumps(list(ids)),),
        ))
        return [(cid, titles[cid]) for cid in ids if cid in titles]

    @staticmethod
    def _case(r: sqlite3.Row) -> CaseRecord:
        summary, gaps = _case_coverage(r["summary"], r["coverage_gaps_json"])
        return CaseRecord(
            case_id=r["case_id"],
            title=r["title"],
            created_at=from_utc_iso(r["created_at"]),
            updated_at=from_utc_iso(r["updated_at"]),
            investigation_start=from_utc_iso(r["investigation_start"]) if r["investigation_start"] else None,
            investigation_end=from_utc_iso(r["investigation_end"]) if r["investigation_end"] else None,
            status=r["status"],
            notes=r["notes"],
            summary=summary,
            coverage_gaps=gaps,
            findings=[Finding.from_dict(d) for d in json.loads(r["findings_json"] or "[]")],
            evidence_sources=json.loads(r["evidence_sources_json"] or "[]"),
            event_count=r["n"],
        )

    def add_case_events(self, case_id: str, uids: Iterable[str], note: str = "") -> int:
        now = to_utc_iso(utc_now())
        before = self.conn.total_changes
        self.conn.executemany(
            "INSERT OR IGNORE INTO case_events (case_id, event_uid, note, added_at) VALUES (?,?,?,?)",
            [(case_id, u, note, now) for u in uids],
        )
        added = self.conn.total_changes - before
        self.update_case(case_id)
        return added

    def remove_case_event(self, case_id: str, uid: str) -> None:
        self.conn.execute("DELETE FROM case_events WHERE case_id = ? AND event_uid = ?", (case_id, uid))
        self.conn.execute("DELETE FROM case_acquisitions WHERE case_id=? AND event_uid=?", (case_id, uid))
        self.update_case(case_id)
        self.mark_scrub_pending()

    def case_event_uids(self, case_id: str) -> list[str]:
        return [r[0] for r in self.conn.execute(
            "SELECT event_uid FROM case_events WHERE case_id = ? ORDER BY added_at", (case_id,)
        )]

    def case_event_notes(self, case_id: str, *, nonempty_only: bool = False) -> dict[str, str]:
        condition = " AND note <> ''" if nonempty_only else ""
        return {r[0]: r[1] for r in self.conn.execute(
            "SELECT event_uid, note FROM case_events WHERE case_id = ?" + condition, (case_id,)
        )}

    def set_case_event_note(self, case_id: str, uid: str, note: str) -> None:
        self.conn.execute("UPDATE case_events SET note = ? WHERE case_id = ? AND event_uid = ?",
                          (storable(note), case_id, uid))
        self.update_case(case_id)
        self.mark_scrub_pending()

    # --- reports --------------------------------------------------------------------------------

    def record_report(self, report_id: str, title: str, folder: str, files: list[dict], case_id: str | None,
                      start: datetime | None, end: datetime | None) -> None:
        self.conn.execute(
            "INSERT INTO reports (report_id, created_at, title, case_id, period_start, period_end, folder, files_json) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (report_id, to_utc_iso(utc_now()), title, case_id, to_utc_iso(start) if start else None,
             to_utc_iso(end) if end else None, folder, json.dumps(files)),
        )

    def list_reports(self) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM reports ORDER BY created_at DESC").fetchall()
