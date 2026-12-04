"""Optional substring index for large evidence stores. Only collection/startup workers build it."""

import logging
import sqlite3

log = logging.getLogger(__name__)
INDEX_THRESHOLD = 100_000


def index_present(conn: sqlite3.Connection) -> bool:
    return bool(conn.execute("SELECT 1 FROM sqlite_schema WHERE name='event_search'").fetchone())


def prepare_index(conn: sqlite3.Connection, threshold: int = INDEX_THRESHOLD) -> None:
    if sqlite3.sqlite_version_info < (3, 42) or index_present(conn):
        return
    if conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0] < threshold:
        return
    if not conn.execute("SELECT sqlite_compileoption_used('ENABLE_FTS5')").fetchone()[0]:
        return
    try:
        conn.execute("BEGIN IMMEDIATE")
        if not index_present(conn):
            conn.execute("""CREATE VIRTUAL TABLE event_search USING fts5(
                description, account, process_name, provider, content='events', content_rowid='id', tokenize='trigram')""")
            conn.execute("INSERT INTO event_search(event_search,rank) VALUES('secure-delete',1)")
            conn.execute("INSERT INTO event_search(event_search) VALUES('rebuild')")
            conn.execute("""CREATE TRIGGER event_search_insert AFTER INSERT ON events BEGIN
                INSERT INTO event_search(rowid,description,account,process_name,provider)
                VALUES(new.id,new.description,new.account,new.process_name,new.provider); END""")
            # Indexed evidence fields are immutable. Bookmark updates never rewrite the index.
            conn.execute("""CREATE TRIGGER event_search_delete AFTER DELETE ON events BEGIN
                INSERT INTO event_search(event_search,rowid,description,account,process_name,provider)
                VALUES('delete',old.id,old.description,old.account,old.process_name,old.provider); END""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_event_id ON events(event_id)")
        conn.execute("COMMIT")
    except sqlite3.OperationalError:
        if conn.in_transaction:
            conn.rollback()
        log.warning("Search index unavailable; using ordinary search", exc_info=True)
