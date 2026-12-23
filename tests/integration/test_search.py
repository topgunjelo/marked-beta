"""Whatever the inspector shows can be searched for. TEST FIXTURES ONLY: temporary databases."""

from __future__ import annotations

import pytest

from app.storage import search
from app.storage.repository import EventFilter
from tests.fixtures import boot, failed, lock, logon, make, process, service, usb

DOWNLOAD = r"C:\Users\alex\Downloads\setup 100%_new.exe"


def records():
    return [
        process(1, DOWNLOAD), usb(2), service(3, "Updater"), failed(4, "sam"), logon(5), lock(6), boot(7),
        make("Service Control Manager", 7045, 8, {"ServiceName": 'Odd "name"', "ImagePath": r"D:\tools\run.exe /q", "ServiceType": "x"}),
        make("Microsoft-Windows-Kernel-Power", 42, 9, {"Reason": "4"}),
    ]


@pytest.fixture(params=["small store", "large store"])
def store(repo, request):
    repo.insert_events(records())
    if request.param == "large store":
        search.prepare_index(repo.conn, threshold=1)
        if not search.index_present(repo.conn):
            pytest.skip("SQLite build has no supported FTS5")
    return repo


def found(repo, text):
    return {e["event_uid"] for e in repo.query_events(EventFilter(text=text), limit=1000)}


def test_every_visible_identifier_can_be_found(store):
    events = store.load_events(EventFilter())
    assert len(events) == len(records())
    for event in events:
        shown = [event.event_uid, event.raw_event_hash, event.raw_event_hash[:12].upper(), event.computer, event.provider,
                 event.account, event.process_name, str(event.record_id), str(event.event_id), event.description,
                 *(str(v) for v in event.fields.values() if len(str(v)) > 3)]
        for text in filter(None, shown):
            assert event.event_uid in found(store, text), (event.event_id, text)


@pytest.mark.parametrize(("text", "ids"), [
    ("Downloads", {4688}), ("downloads\\SETUP", {4688}), ("100%_new", {4688}), ("100%new", set()),
    ("4C530001", {410}), (r"D:\tools", {7045}), ('Odd "name"', {7045}), ("no such thing", set()),
    ("ServiceName", set()), ("TargetUserSid", set()),  # names of fields are not evidence
])
def test_words_and_parts_of_paths(store, text, ids):
    assert {e["event_id"] for e in store.query_events(EventFilter(text=text), limit=1000)} == ids


def test_pasted_values_are_found_as_they_were_copied(store):
    path = r"C:\Users\alex\Downloads"
    broken = "\u200b".join(path[i : i + 16] for i in range(0, len(path), 16))  # long values break on screen
    for typed in (f'"{path}"', f"  {path}\n", broken, "\ufeff" + path):
        assert found(store, typed) == found(store, path) != set()
    assert not found(store, '""')


def test_a_number_is_never_part_of_a_longer_one(store):
    store.insert_events([make("Service Control Manager", 7045, 30, {"ServiceName": "x", "Handle": "1234567"})])
    assert not found(store, "234567") and len(found(store, "1234567")) == 1


def test_an_index_from_an_earlier_version_is_replaced(repo):
    repo.conn.execute("CREATE VIRTUAL TABLE event_search USING fts5(description, content='events', content_rowid='id', tokenize='trigram')")
    repo.conn.execute("CREATE TRIGGER event_search_insert AFTER INSERT ON events BEGIN "
                      "INSERT INTO event_search(rowid,description) VALUES(new.id,new.description); END")
    repo.insert_events(records())
    search.prepare_index(repo.conn, threshold=1)
    names = {r[0] for r in repo.conn.execute("SELECT name FROM sqlite_schema")}
    assert "evidence_search" in names and not [n for n in names if n.startswith("event_search")]
    assert found(repo, "Downloads")


def test_deleted_text_leaves_the_index_file(repo, db_path):
    repo.insert_events([process(1, r"C:\private\QZXWORD.exe")])
    search.prepare_index(repo.conn, threshold=1)
    assert found(repo, "QZXWORD")
    repo.delete_all_events()
    assert not repo.conn.execute("SELECT rowid FROM evidence_search(?)", ('"qzx"',)).fetchall()
    data = b"".join(p.read_bytes() for p in db_path.parent.iterdir() if p.name.startswith(db_path.name)).lower()
    assert b"qzxword" not in data and b"0qzx" not in data
