"""Run the two Windows portable builds against a disposable synthetic profile."""

from __future__ import annotations

import argparse
import hashlib
import os
import sqlite3
import subprocess
import tempfile
import time
import uuid
import zipfile
from contextlib import closing
from datetime import timedelta
from pathlib import Path

from app.services import recovery
from app.storage.db import connect, open_database
from app.storage.repository import EventFilter, Repository
from tests.fixtures import BASE, failed

PREVIOUS_SHA256 = "6d5b53058be1d44915c7810056bc1701fada3063c9a24424b164862f55e7e4b3"
PREFERENCES = {"detail_level": "advanced", "theme": "dark", "show_recent_cases": False,
               "monitor_on_launch": False, "session_tracking": False, "onboarded": True}


def require(ok: bool, message: str) -> None:
    if not ok:
        raise RuntimeError(message)


def unpack(archive: Path, expected: str, folder: Path) -> Path:
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        require(digest == expected.lower(), f"Unexpected SHA-256 for {archive.name}")
        stream.seek(0)
        with zipfile.ZipFile(stream) as package:
            package.extractall(folder)
    return folder / "marked" / "marked.exe"


def run_build(exe: Path, profile: Path, version: str, schema: int) -> None:
    # Never attach to a user's running instance or inherit its database location.
    env = dict(os.environ, USERNAME="marked-qa-" + uuid.uuid4().hex, MARKED_DATA_DIR=str(profile),
               QT_QPA_PLATFORM="offscreen")
    log = profile / "logs" / "marked.log"
    start = log.stat().st_size if log.exists() else 0
    db = profile / "marked.db"
    with subprocess.Popen([exe, "--db", db], env=env, cwd=profile, creationflags=subprocess.CREATE_NO_WINDOW) as child:
        try:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                require(child.poll() is None, f"{version} exited during startup")
                text = log.read_bytes()[start:].decode("utf-8", errors="replace") if log.exists() else ""
                require("ERROR" not in text, f"{version} reported a startup error")
                if f"marked {version} starting" in text and "Main window ready" in text:
                    break
                time.sleep(0.25)
            else:
                raise TimeoutError(f"{version} did not reach its main window")
            with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
                require(conn.execute("PRAGMA user_version").fetchone()[0] == schema,
                        f"Unexpected schema after launching {version}")
        finally:
            # Deliberately interrupt only this test child. The next launch must reopen its WAL.
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=15)
    print(f"Opened {version}, schema {schema}", flush=True)


def validate(previous: Path, candidate: Path, digest: str) -> None:
    with tempfile.TemporaryDirectory(prefix="mk-upgrade-") as folder:
        root = Path(folder).resolve()
        old = unpack(previous, PREVIOUS_SHA256, root / "beta")
        new = unpack(candidate, digest, root / "candidate")
        profile = root / "profile"
        profile.mkdir()
        db = profile / "marked.db"
        run_build(old, profile, "0.1.6", 4)
        event = failed(1)
        event.collector_version = "marked/0.1.6"
        uid = event.event_uid
        # Use the schema created by the old executable. No source migration before launch.
        with closing(connect(db)) as conn:
            repo = Repository(conn)
            repo.insert_events([event])
            repo.set_bookmark(uid, True)
            cid = repo.create_case("Synthetic upgrade", BASE, BASE + timedelta(hours=1),
                                   coverage_gaps=["Missing USB history"], event_uids=[uid])
            repo.update_case(cid, notes="Original note")
            repo.set_case_event_note(cid, uid, "Review this record")
            for key, value in PREFERENCES.items():
                repo.set_setting(key, value)
            with closing(sqlite3.connect(root / "pre-upgrade.db")) as saved:
                conn.backup(saved)
        run_build(old, profile, "0.1.6", 4)
        for _ in range(2):
            run_build(new, profile, "0.3.0", 7)
            with closing(connect(db)) as conn:
                repo = Repository(conn)
                require(conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "Database integrity error")
                require(not conn.execute("PRAGMA foreign_key_check").fetchall(), "Broken database references")
                require(repo.case_ids() == [cid] and repo.is_bookmarked(uid), "Case or bookmark missing")
                require(all(repo.get_setting(k) == v for k, v in PREFERENCES.items()), "Preference changed")
                require(repo.count_events(EventFilter()) == 1, "Unexpected event count")
                require(repo.get_event(uid).to_row() == event.to_row(), "Original event changed")
                require(repo.get_case(cid).notes == "Original note" and
                        repo.get_case(cid).coverage_gaps == ["Missing USB history"], "Case details changed")
                require(repo.case_event_notes(cid) == {uid: "Review this record"}, "Evidence link changed")

        # Verify a new recovery package in an independent database on the same host.
        key, path = recovery.new_key(), root / "fixture.markedcopy"
        with closing(connect(db)) as conn:
            repo = Repository(conn)
            recovery.preserve(repo, recovery.snapshot(repo, case_id=cid), path, key)
        with closing(open_database(root / "recovered.db")) as conn:
            repo = Repository(conn)
            restored = recovery.restore(repo, recovery.verify(path, key))
            require(repo.get_event(uid, case_id=restored).to_row() == event.to_row(), "Restored evidence changed")
            require(repo.get_case(restored).notes == "Original note", "Restored notes changed")
            require(repo.count_events(EventFilter()) == 0, "Restored evidence entered local activity")

        rollback = root / "rollback"
        rollback.mkdir()
        (root / "pre-upgrade.db").rename(rollback / "marked.db")
        run_build(old, rollback, "0.1.6", 4)
        with closing(connect(rollback / "marked.db")) as conn:
            require(Repository(conn).get_case(cid).notes == "Original note", "Snapshot lost the case")
        print("PASS portable upgrade, interrupted restart, local recovery and pre-upgrade snapshot")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path, help="Published 0.1.6 portable ZIP")
    parser.add_argument("candidate", type=Path, help="Local 0.3.0 portable ZIP")
    parser.add_argument("sha256", help="Independently recorded candidate ZIP digest")
    args = parser.parse_args()
    validate(args.previous, args.candidate, args.sha256)
