"""Text search over everything the inspector shows, and an optional index for large stores.

The predicate in `matching` decides what matches. The index only narrows the rows it has to look at,
so a store with and without it always gives the same answer.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3

from app.core.text import storable

log = logging.getLogger(__name__)
INDEX_THRESHOLD = 100_000
INDEX = "evidence_search"
_COLUMNS = ("description", "account", "process_name", "provider", "computer", "fields_json")
_OLD_INDEX = "event_search"  # descriptions, accounts, programs and providers only
_LONGEST_NUMBER = 18  # digits that fit an SQLite integer
_FINGERPRINT = re.compile(r"[0-9a-fA-F]{8,64}")
_MOST_PARTS = 48  # of a long search: enough to narrow the rows, the predicate checks the whole text


def clean(text: str) -> str:
    """A pasted search as the person meant it: without the invisible break marks that long values carry on
    screen, and without the quotes that "Copy as path" in File Explorer adds."""
    text = "".join(c for c in storable(text) if c not in "\u200b\u200c\u200d\u2060\ufeff\u200e\u200f").strip()
    return text[1:-1].strip() if len(text) > 2 and text[0] == text[-1] == '"' and '"' not in text[1:-1] else text


def like(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _as_stored(text: str) -> str:
    """How this text looks inside fields_json, where a backslash or a quote is written with two characters."""
    return json.dumps(text, ensure_ascii=False)[1:-1]


def _is_number(text: str) -> bool:
    return text.isascii() and text.isdigit() and len(text) <= _LONGEST_NUMBER


def matching(text: str, alternatives: tuple[str, ...] = ()) -> tuple[str, list]:
    """The condition for one search. `alternatives` are other descriptions that mean the same words."""
    if _is_number(text):
        # A number is an identifier: an event ID, record number or process ID, never a part of a longer one.
        number = int(text)
        clause = "event_id = ? OR record_id = ? OR process_id = ? OR description LIKE ? ESCAPE '\\'"
        params: list = [number, number, number, like(text)]
        if len(text) > 3:
            clause += (" OR (fields_json LIKE ? ESCAPE '\\' AND EXISTS "
                       "(SELECT 1 FROM json_each(fields_json) WHERE CAST(value AS TEXT) = ?))")
            params += [like(text), text]
    else:
        pattern = like(text)
        clause = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in _COLUMNS[:-1])
        params = [pattern] * (len(_COLUMNS) - 1)
        # The first test is cheap and drops most rows. The second looks at values only, not at field names.
        clause += (" OR (fields_json LIKE ? ESCAPE '\\' AND EXISTS "
                   "(SELECT 1 FROM json_each(fields_json) WHERE value LIKE ? ESCAPE '\\'))")
        params += [like(_as_stored(text)), pattern]
        for other in dict.fromkeys(a for a in alternatives if a.strip()):
            clause += " OR description LIKE ? ESCAPE '\\'"
            params.append(like(other))
    if _FINGERPRINT.fullmatch(text):
        clause += " OR event_uid LIKE ? OR raw_event_hash LIKE ?"
        params += [f"{text}%"] * 2
    return f"({clause})", params


def _parts(term: str) -> str:
    """Every run of three characters, all required."""
    runs = dict.fromkeys(term[i : i + 3] for i in range(len(term) - 2))
    return "(" + " AND ".join('"' + run.replace('"', '""') + '"' for run in list(runs)[:_MOST_PARTS]) + ")"


def candidates(text: str, alternatives: tuple[str, ...] = ()) -> tuple[str, list] | None:
    """Rows the index knows could match, or None when it cannot help with this search."""
    terms = [t for t in dict.fromkeys((text, _as_stored(text), *alternatives)) if t.strip()]
    if any(len(t) < 3 or not t.isascii() or "\0" in t for t in terms):
        return None
    sql = f"SELECT rowid FROM {INDEX}(?)"
    params: list = [" OR ".join(_parts(t) for t in terms)]
    if _is_number(text):
        for column in ("event_id", "record_id", "process_id"):
            sql += f" UNION SELECT id FROM events WHERE {column} = ?"
            params.append(int(text))
    if _FINGERPRINT.fullmatch(text):
        for column in ("event_uid", "raw_event_hash"):  # both are stored in lower case
            sql += f" UNION SELECT id FROM events WHERE {column} >= ? AND {column} < ?"
            params += [text.lower(), text.lower() + "g"]
    return sql, params


def index_present(conn: sqlite3.Connection) -> bool:
    return bool(conn.execute("SELECT 1 FROM sqlite_schema WHERE name=?", (INDEX,)).fetchone())


def prepare_index(conn: sqlite3.Connection, threshold: int = INDEX_THRESHOLD) -> None:
    """Built by the startup and collection workers only, never while someone waits for a page."""
    if sqlite3.sqlite_version_info < (3, 42) or index_present(conn):
        return
    if conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0] < threshold:
        return
    if not conn.execute("SELECT sqlite_compileoption_used('ENABLE_FTS5')").fetchone()[0]:
        return
    columns = ",".join(_COLUMNS)
    new, old = (",".join(f"{row}.{c}" for c in _COLUMNS) for row in ("new", "old"))
    try:
        conn.execute("BEGIN IMMEDIATE")
        if not index_present(conn):
            for statement in (f"DROP TRIGGER IF EXISTS {_OLD_INDEX}_insert", f"DROP TRIGGER IF EXISTS {_OLD_INDEX}_delete",
                              f"DROP TABLE IF EXISTS {_OLD_INDEX}"):
                conn.execute(statement)
            conn.execute(f"CREATE VIRTUAL TABLE {INDEX} USING fts5({columns}, content='events', content_rowid='id', "
                         "tokenize='trigram', detail=none, columnsize=0)")
            conn.execute(f"INSERT INTO {INDEX}({INDEX},rank) VALUES('secure-delete',1)")
            conn.execute(f"INSERT INTO {INDEX}({INDEX}) VALUES('rebuild')")
            conn.execute(f"CREATE TRIGGER {INDEX}_insert AFTER INSERT ON events BEGIN "
                         f"INSERT INTO {INDEX}(rowid,{columns}) VALUES(new.id,{new}); END")
            # Indexed evidence fields are immutable. Bookmark updates never rewrite the index.
            conn.execute(f"CREATE TRIGGER {INDEX}_delete AFTER DELETE ON events BEGIN "
                         f"INSERT INTO {INDEX}({INDEX},rowid,{columns}) VALUES('delete',old.id,{old}); END")
            for column in ("event_id", "record_id", "process_id", "raw_event_hash"):
                conn.execute(f"CREATE INDEX IF NOT EXISTS idx_events_{column} ON events({column})")
        conn.execute("COMMIT")
    except sqlite3.OperationalError:
        if conn.in_transaction:
            conn.rollback()
        log.warning("Search index unavailable; using ordinary search", exc_info=True)
