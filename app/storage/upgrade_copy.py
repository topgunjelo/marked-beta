"""One checked copy of the database from before an upgrade, so there is a way back.

An older Marked cannot open an upgraded database. The copy sits beside it, holds only what was still
there (never the remains of deleted records) and goes away by itself, or at once when its owner deletes
history or a case.
"""

from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

log = logging.getLogger(__name__)

KEEP_DAYS = 14
_SPARE = 32 * 1024 * 1024  # room for the upgrade itself


class CopyError(RuntimeError):
    """No checked copy could be made. The original was not touched."""


def copy_path(database: Path) -> Path:
    return database.with_name(f"{database.stem}.before-update.db")


def _figures(conn: sqlite3.Connection) -> dict[str, int]:
    names = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND sql NOT LIKE 'CREATE VIRTUAL%'")]
    figures = {n: conn.execute('SELECT COUNT(*) FROM "{}"'.format(n.replace('"', '""'))).fetchone()[0] for n in names}
    return figures | {"user_version": conn.execute("PRAGMA user_version").fetchone()[0]}


def make_copy(conn: sqlite3.Connection, database: Path) -> Path:
    final = copy_path(database)
    partial = final.with_suffix(".partial")
    size = sum(p.stat().st_size for p in (database, Path(f"{database}-wal")) if p.exists())
    free = shutil.disk_usage(database.parent).free
    if free < 2 * size + _SPARE:
        need = (2 * size + _SPARE - free) // (1024 * 1024) + 1
        raise CopyError(f"Marked needs about {need:,} MB more free space to update its saved history safely. "
                        "Nothing was changed. Free some space, then try again.")
    try:
        partial.unlink(missing_ok=True)
        conn.execute("VACUUM INTO ?", (str(partial),))
        with closing(sqlite3.connect(partial.as_uri() + "?mode=ro", uri=True)) as made:
            if made.execute("PRAGMA quick_check").fetchone()[0] != "ok" or _figures(made) != _figures(conn):
                raise CopyError("The safety copy did not match your saved history, so Marked did not update it. "
                                "Nothing was changed.")
        with partial.open("rb+") as stream:
            os.fsync(stream.fileno())
        os.replace(partial, final)
    except (OSError, sqlite3.Error) as exc:
        raise CopyError(f"Marked could not make a safety copy before updating your saved history ({exc}). "
                        "Nothing was changed.") from exc
    finally:
        try:
            partial.unlink(missing_ok=True)
        except OSError:
            log.warning("An unfinished safety copy could not be removed")
    log.info("Kept a checked copy from before the database upgrade")
    return final


def drop_copy(database: Path) -> bool:
    """Remove the copy. True when none is left."""
    target = copy_path(database)
    for attempt in range(3):
        try:
            target.unlink(missing_ok=True)
            return True
        except OSError as exc:  # e.g. a virus scanner has it open for a moment
            if attempt == 2:
                log.warning("The copy from before the update could not be removed: %s", exc)
            time.sleep(0.05)
    return False


def expires(database: Path) -> datetime | None:
    try:
        made = datetime.fromtimestamp(copy_path(database).stat().st_mtime, UTC)
    except OSError:
        return None
    return made + timedelta(days=KEEP_DAYS)


def drop_expired(database: Path, now: datetime | None = None) -> bool:
    due = expires(database)
    return bool(due and (now or datetime.now(UTC)) >= due and drop_copy(database))


def database_of(conn: sqlite3.Connection) -> Path | None:
    row = next((r for r in conn.execute("PRAGMA database_list") if r[1] == "main"), None)
    return Path(row[2]) if row and row[2] else None
