"""An update never leaves someone without a way back. TEST FIXTURES ONLY: temporary databases."""

from __future__ import annotations

import os
import sqlite3
from collections import namedtuple
from contextlib import closing
from datetime import timedelta

import pytest

from app.core.timeutil import utc_now
from app.storage import upgrade_copy
from app.storage.db import MIGRATIONS, SCHEMA_VERSION, DatabaseError, connect, migrate, open_database
from app.storage.repository import EventFilter, Repository
from tests.fixtures import failed


def old_store(path, schema=4, events=3):
    """A store exactly as an earlier version left it, WAL file included."""
    conn = connect(path)
    for sql in MIGRATIONS[:schema]:
        conn.executescript(sql)
    conn.execute(f"PRAGMA user_version={schema}")
    for event in [failed(n) for n in range(events)]:
        row = event.to_row()
        conn.execute(f"INSERT INTO events ({','.join(row)}) VALUES ({','.join(':' + k for k in row)})", row)
    conn.execute("INSERT INTO cases(case_id,title,created_at,updated_at,notes) VALUES('MK-00000001','Fixture','t','t','Kept words')")
    conn.close()
    return path


def names(folder):
    return sorted(p.name for p in folder.iterdir())


@pytest.mark.parametrize("schema", range(1, SCHEMA_VERSION))
def test_upgrade_leaves_a_checked_copy(tmp_path, schema):
    path = old_store(tmp_path / "marked.db", schema)
    with closing(open_database(path)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert Repository(conn).count_events(EventFilter()) == 3
    copy = upgrade_copy.copy_path(path)
    assert copy.name == "marked.before-update.db"
    with closing(sqlite3.connect(copy)) as kept:  # an older version would open it as its own
        assert kept.execute("PRAGMA user_version").fetchone()[0] == schema
        assert kept.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3
        assert kept.execute("SELECT notes FROM cases").fetchone()[0] == "Kept words"
        assert kept.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    before = copy.read_bytes()
    open_database(path).close()  # nothing to upgrade the second time
    assert copy.read_bytes() == before


def test_a_new_or_current_store_gets_no_copy(tmp_path):
    open_database(tmp_path / "marked.db").close()
    open_database(tmp_path / "marked.db").close()
    assert not upgrade_copy.copy_path(tmp_path / "marked.db").exists()


def test_the_way_back_works(tmp_path):
    path = old_store(tmp_path / "marked.db")
    with closing(open_database(path)) as conn:
        Repository(conn).insert_events([failed(50)])
    for part in (path, tmp_path / "marked.db-wal", tmp_path / "marked.db-shm"):
        part.unlink(missing_ok=True)
    os.replace(upgrade_copy.copy_path(path), path)
    with closing(connect(path)) as conn:  # what the older version sees
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3
        migrate(conn)
        assert Repository(conn).count_events(EventFilter()) == 3


def test_deleted_text_from_an_old_build_is_not_copied(tmp_path):
    path = tmp_path / "marked.db"
    old_store(path, 1, 0)
    with closing(connect(path)) as conn:
        conn.execute("PRAGMA secure_delete = OFF")
        conn.execute("UPDATE cases SET notes=?", ("OLDSECRET" * 2000,))
        conn.execute("UPDATE cases SET notes=''")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    assert b"OLDSECRET" in path.read_bytes()
    open_database(path).close()
    assert b"OLDSECRET" not in path.read_bytes() + upgrade_copy.copy_path(path).read_bytes()


def refuse(monkeypatch, kind):
    if kind == "full disk":
        usage = namedtuple("usage", "total used free")
        monkeypatch.setattr(upgrade_copy.shutil, "disk_usage", lambda _: usage(10, 10, 5))
    elif kind == "different copy":
        real = upgrade_copy._figures
        seen = []
        monkeypatch.setattr(upgrade_copy, "_figures", lambda conn: seen.append(1) or real(conn) | {"events": len(seen)})
    else:
        def locked(*_):
            raise PermissionError("in use")
        monkeypatch.setattr(upgrade_copy.os, "replace", locked)


@pytest.mark.parametrize("kind", ["full disk", "different copy", "locked"])
def test_without_a_good_copy_nothing_is_changed(tmp_path, monkeypatch, kind):
    path = old_store(tmp_path / "marked.db")
    with monkeypatch.context() as m:
        refuse(m, kind)
        with pytest.raises(DatabaseError, match="Nothing was changed"):
            open_database(path)
    assert not [n for n in names(tmp_path) if "before-update" in n]
    with closing(connect(path)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3
    open_database(path).close()  # and trying again works
    assert upgrade_copy.copy_path(path).exists()


@pytest.mark.parametrize("damage", ["schema", "records", "not a database"])
def test_a_damaged_store_is_left_alone(tmp_path, damage):
    path = old_store(tmp_path / "marked.db", events=400)
    data = bytearray(path.read_bytes())
    if damage == "not a database":
        data = bytearray(b"FIXTURE " * 1000)
    else:
        first = 4096 * 5 if damage == "schema" else len(data) // 2
        data[first : first + 4096 * 20] = b"\xa5" * (4096 * 20)
    path.write_bytes(data)
    with pytest.raises(DatabaseError, match="looks damaged"):
        open_database(path)
    assert path.read_bytes() == data
    assert not [n for n in names(tmp_path) if "before-update" in n]


@pytest.mark.parametrize("delete", ["history", "case"])
def test_what_the_owner_deletes_does_not_live_on_in_the_copy(tmp_path, delete):
    path = old_store(tmp_path / "marked.db")
    with closing(open_database(path)) as conn:
        repo = Repository(conn)
        assert upgrade_copy.copy_path(path).exists()
        repo.purge_events_before(utc_now() - timedelta(days=4000))  # nothing removed: the copy stays
        assert upgrade_copy.copy_path(path).exists()
        repo.delete_all_events() if delete == "history" else repo.delete_case("MK-00000001")
    assert not upgrade_copy.copy_path(path).exists()


def test_the_copy_goes_away_by_itself(tmp_path):
    path = old_store(tmp_path / "marked.db")
    open_database(path).close()
    now = utc_now()
    assert not upgrade_copy.drop_expired(path, now + timedelta(days=13))
    assert upgrade_copy.copy_path(path).exists()
    assert upgrade_copy.drop_expired(path, now + timedelta(days=15))
    assert not upgrade_copy.copy_path(path).exists()
    assert not upgrade_copy.drop_expired(path, now + timedelta(days=15))
