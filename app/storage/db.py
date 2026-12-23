"""SQLite connection management and schema migrations (PRAGMA user_version)."""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime
from pathlib import Path

from app.storage.repository import SCRUB_PENDING, Repository
from app.storage.upgrade_copy import CopyError, make_copy

log = logging.getLogger(__name__)

MIGRATIONS: list[str] = [
    # v1 — initial schema
    """
    CREATE TABLE events (
        id                INTEGER PRIMARY KEY,
        event_uid         TEXT NOT NULL UNIQUE,
        source            TEXT NOT NULL,
        channel           TEXT NOT NULL,
        provider          TEXT NOT NULL,
        event_id          INTEGER NOT NULL,
        record_id         INTEGER,
        computer          TEXT NOT NULL DEFAULT '',
        timestamp_utc     TEXT NOT NULL,
        timestamp_local   TEXT NOT NULL,
        category          TEXT NOT NULL,
        severity          TEXT NOT NULL,
        account           TEXT,
        process_id        INTEGER,
        process_name      TEXT,
        description       TEXT NOT NULL,
        background        INTEGER NOT NULL DEFAULT 0,
        fields_json       TEXT NOT NULL DEFAULT '{}',
        raw_event         TEXT NOT NULL,
        raw_event_hash    TEXT NOT NULL,
        collected_at      TEXT,
        collector_version TEXT NOT NULL DEFAULT '',
        bookmarked        INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX idx_events_time ON events(timestamp_utc);
    CREATE INDEX idx_events_cat_time ON events(category, timestamp_utc);
    CREATE INDEX idx_events_channel_time ON events(channel, timestamp_utc);
    CREATE INDEX idx_events_bg_time ON events(background, timestamp_utc);
    CREATE INDEX idx_events_bookmarked ON events(bookmarked) WHERE bookmarked = 1;

    CREATE TABLE collector_state (
        spec_key        TEXT PRIMARY KEY,
        last_record_id  INTEGER,
        last_time_utc   TEXT,
        last_run_utc    TEXT,
        last_error      TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE source_status (
        source_key        TEXT PRIMARY KEY,
        state             TEXT NOT NULL,
        detail            TEXT NOT NULL DEFAULT '',
        oldest_record_utc TEXT,
        checked_at        TEXT
    );

    CREATE TABLE settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );

    CREATE TABLE cases (
        case_id             TEXT PRIMARY KEY,
        title               TEXT NOT NULL,
        created_at          TEXT NOT NULL,
        updated_at          TEXT NOT NULL,
        investigation_start TEXT,
        investigation_end   TEXT,
        status              TEXT NOT NULL DEFAULT 'open',
        notes               TEXT NOT NULL DEFAULT '',
        summary             TEXT NOT NULL DEFAULT '',
        findings_json       TEXT NOT NULL DEFAULT '[]',
        evidence_sources_json TEXT NOT NULL DEFAULT '[]'
    );

    CREATE TABLE case_events (
        case_id   TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
        event_uid TEXT NOT NULL,
        note      TEXT NOT NULL DEFAULT '',
        added_at  TEXT NOT NULL,
        PRIMARY KEY (case_id, event_uid)
    );
    CREATE INDEX idx_case_events_uid ON case_events(event_uid);

    CREATE TABLE reports (
        report_id    TEXT PRIMARY KEY,
        created_at   TEXT NOT NULL,
        title        TEXT NOT NULL,
        case_id      TEXT,
        period_start TEXT,
        period_end   TEXT,
        folder       TEXT NOT NULL,
        files_json   TEXT NOT NULL DEFAULT '[]'
    );
    """,
    # v2 — periods when Marked was running, in their own table (no size cap). Older builds kept up to
    # 1,000 spans in settings, which dropped the oldest ones on laptops that sleep often.
    """
    CREATE TABLE observer_spans (
        id        INTEGER PRIMARY KEY,
        start_utc TEXT NOT NULL,
        end_utc   TEXT NOT NULL
    );
    CREATE INDEX idx_observer_spans_end ON observer_spans(end_utc);
    INSERT INTO observer_spans (start_utc, end_utc)
        SELECT json_extract(j.value, '$[0]'), json_extract(j.value, '$[1]')
        FROM settings, json_each(settings.value) AS j
        WHERE settings.key = 'observer_coverage';
    DELETE FROM settings WHERE key = 'observer_coverage'
    """,
    # v3 — NULL identifies cases saved before coverage gaps were stored separately.
    "ALTER TABLE cases ADD COLUMN coverage_gaps_json TEXT",
    # Existing spans measured application uptime. Only new registrations attest to WTS coverage.
    """
    ALTER TABLE observer_spans ADD COLUMN provenance TEXT NOT NULL DEFAULT 'legacy_uptime';
    ALTER TABLE observer_spans ADD COLUMN boot_id TEXT;
    ALTER TABLE observer_spans ADD COLUMN last_tick REAL;
    CREATE TABLE source_observations (
        id INTEGER PRIMARY KEY,
        source_key TEXT NOT NULL,
        spec_key TEXT NOT NULL,
        kind TEXT NOT NULL,
        start_utc TEXT NOT NULL,
        end_utc TEXT NOT NULL,
        observed_utc TEXT NOT NULL,
        detail TEXT NOT NULL,
        UNIQUE(source_key, spec_key, kind, start_utc, end_utc, detail)
    );
    CREATE INDEX idx_observations_end ON source_observations(end_utc);
    """,
    # v5 — older stores did not record which rows arrived via restore.
    # Preserve those rows as-is. New restores are visible only through explicit references.
    """
    ALTER TABLE events ADD COLUMN restored_only INTEGER NOT NULL DEFAULT 0 CHECK(restored_only IN (0,1));
    CREATE INDEX idx_restored_events ON events(event_uid) WHERE restored_only=1;
    """,
    # v6 — keep each restored case's acquisition metadata when a local observation
    # shares the same evidence. Old restore-only rows still have their original values.
    """
    CREATE TABLE case_acquisitions (
        case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
        event_uid TEXT NOT NULL REFERENCES events(event_uid) ON DELETE CASCADE,
        collected_at TEXT,
        collector_version TEXT NOT NULL,
        timestamp_local TEXT NOT NULL,
        PRIMARY KEY (case_id, event_uid)
    );
    CREATE INDEX idx_acquisitions_uid ON case_acquisitions(event_uid);
    INSERT INTO case_acquisitions
        SELECT ce.case_id, e.event_uid, e.collected_at, e.collector_version, e.timestamp_local
        FROM case_events ce JOIN events e USING(event_uid) WHERE e.restored_only=1;
    """,
    # v7 — software, protection and script records. The tables stay the same, but an older Marked cannot
    # show these types. The version makes it say so instead of failing on the first one.
    "",
]

SCHEMA_VERSION = len(MIGRATIONS)


class DatabaseError(RuntimeError):
    """A storage failure with a message suitable for the user."""

    def __init__(self, message: str, *, damaged: bool = False):
        super().__init__(message)
        self.damaged = damaged  # the file itself is broken: trying again cannot help


def _damaged(exc: BaseException) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    return code is not None and code & 0xFF in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB)


def _damage(path: Path | str) -> DatabaseError:
    return DatabaseError(f"The saved history at {path} looks damaged, so Marked stopped before changing it. "
                         "Keep a copy of that file before you try anything else.", damaged=True)


def set_aside(path: Path) -> Path:
    """Give a damaged database another name beside the old one, so Marked can start with an empty history.
    Nothing is deleted: a specialist may still recover records from it."""
    kept = path.with_name(f"{path.stem}.damaged-{datetime.now():%Y-%m-%d-%H%M%S}{path.suffix}")
    number = 1
    while kept.exists():
        number += 1
        kept = kept.with_name(f"{path.stem}.damaged-{datetime.now():%Y-%m-%d-%H%M%S}-{number}{path.suffix}")
    path.rename(kept)
    for tail in ("-wal", "-shm"):
        beside = path.with_name(path.name + tail)
        if beside.exists():
            beside.rename(kept.with_name(kept.name + tail))
    return kept


def connect(path: Path | str) -> sqlite3.Connection:
    """Open a connection configured for marked. One connection per thread."""
    try:
        conn = sqlite3.connect(str(path), timeout=15, isolation_level=None)
    except sqlite3.Error as exc:
        raise DatabaseError(f"Marked could not open its database at {path}: {exc}") from exc
    try:
        return _configured(conn, path)
    except BaseException as exc:
        conn.close()
        if _damaged(exc):
            raise _damage(path) from exc
        raise


def _configured(conn: sqlite3.Connection, path: Path | str) -> sqlite3.Connection:
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    # Deleted records are overwritten with zeros, so "delete" really removes evidence from the file.
    conn.execute("PRAGMA secure_delete = ON")
    # After each checkpoint, shrink the -wal file so old page images do not linger in it.
    conn.execute("PRAGMA journal_size_limit = 0")
    if str(path) != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def migrate(conn: sqlite3.Connection) -> int:
    """Bring the schema up to date. Each migration runs in its own transaction."""
    current = conn.execute("PRAGMA user_version").fetchone()[0]
    if current > SCHEMA_VERSION:
        raise DatabaseError(
            f"This database was created by a newer version of Marked (schema {current}). "
            "Update Marked to open it."
        )
    for version in range(current, SCHEMA_VERSION):
        log.info("Applying database migration %d", version + 1)
        try:
            conn.execute("BEGIN")
            for statement in MIGRATIONS[version].split(";"):
                if statement.strip():
                    conn.execute(statement)
            if current == 1 and version == 1:
                Repository(conn).set_setting(SCRUB_PENDING, "vacuum")
            if version == 4 and current:
                repo = Repository(conn)
                actions = repo.get_setting("sensitive_action_history", [])
                if isinstance(actions, list) and any(
                    isinstance(a, dict) and a.get("action") == "restore_copy" and a.get("result") == "completed"
                    for a in actions
                ):
                    first, last = repo.time_bounds()
                    if first and last:
                        repo.observe("Marked", "migration", "legacy_restore", first, last,
                                     "An older restore may have mixed events from another PC into this history. "
                                     "Check the computer on each event before relying on a connection.")
            conn.execute(f"PRAGMA user_version = {version + 1}")
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            conn.execute("ROLLBACK")
            raise DatabaseError(f"Database upgrade to version {version + 1} failed: {exc}") from exc
    return SCHEMA_VERSION


def open_database(path: Path | str) -> sqlite3.Connection:
    conn = connect(path)
    try:
        before = conn.execute("PRAGMA user_version").fetchone()[0]
        if 0 < before < SCHEMA_VERSION and str(path) != ":memory:":
            try:
                make_copy(conn, Path(path))  # an older version cannot open what comes next
            except CopyError as exc:
                raise (_damage(path) if _damaged(exc.__cause__) else DatabaseError(str(exc))) from exc
        migrate(conn)
        if before == 1:
            Repository(conn).scrub(vacuum=True)
    except BaseException:
        conn.close()
        raise
    return conn
