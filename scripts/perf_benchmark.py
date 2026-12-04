"""Performance benchmark with a large SYNTHETIC dataset (test fixtures, temporary database only).

    python scripts/perf_benchmark.py [--events 100000]

Prints timings as a Markdown table. Results depend on the machine; record them with the hardware.
"""

from __future__ import annotations

import argparse
import os
import platform
import sys
import tempfile
import time
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("MARKED_DATA_DIR", tempfile.mkdtemp(prefix="marked-perf-"))


def build(n: int):
    from app.core.timeutil import utc_now
    from app.models.event import Event
    from tests.fixtures import boot, failed, lock, logon, make, process, service, usb

    templates = [
        logon(0), logon(0, user="SYSTEM", logon_type=5), failed(0), lock(0), lock(0, locked=False),
        process(0, r"C:\Windows\System32\notepad.exe"), process(0, r"C:\Users\alex\Downloads\setup.exe"),
        usb(0), service(0), boot(0),
        make("Microsoft-Windows-Kernel-Power", 506, 0, {"Reason": "12"}),
        make("Microsoft-Windows-Kernel-Power", 507, 0, {"Reason": "31"}),
    ]
    end = utc_now()
    span = timedelta(days=60)
    events: list[Event] = []
    for i in range(n):
        t = templates[i % len(templates)]
        when = end - span + span * (i / n)
        raw = t.raw_event.replace("<EventRecordID>", f"<!-- synthetic {i} --><EventRecordID>", 1)
        events.append(replace(t, record_id=i + 1, timestamp=when, raw_event=raw, raw_event_hash="", event_uid=""))
        events[-1].__post_init__()
    return events


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=100_000)
    args = ap.parse_args()

    from PySide6.QtWidgets import QApplication

    from app.core.timeutil import utc_now
    from app.forensics.rules.engine import evaluate
    from app.services.investigation import InvestigationService
    from app.storage.db import open_database
    from app.storage.repository import EventFilter, Repository
    from app.ui.components.event_table import PagedEventModel

    results: list[tuple[str, float, str]] = []

    def timed(name: str, fn, note: str = ""):
        t = time.perf_counter()
        value = fn()
        results.append((name, (time.perf_counter() - t) * 1000, note if not callable(note) else note(value)))
        return value

    events = timed("Build synthetic events", lambda: build(args.events), f"{args.events:,} records")
    tmp = Path(tempfile.mkdtemp(prefix="marked-perf-db-")) / "perf.db"
    repo = Repository(open_database(tmp))

    def insert():
        total = 0
        for i in range(0, len(events), 5000):
            total += repo.insert_events(events[i:i + 5000])
        return total

    timed("Insert (batches of 5,000)", insert, lambda v: f"{v:,} inserted")
    timed("Insert again (all duplicates)", lambda: repo.insert_events(events[:20_000]), lambda v: f"{v} new of 20,000")
    timed("Count all", lambda: repo.count_events(EventFilter()), lambda v: f"{v:,}")
    timed("Count, background hidden", lambda: repo.count_events(EventFilter(include_background=False)), lambda v: f"{v:,}")
    timed("First timeline page (300, newest)", lambda: repo.query_events(EventFilter(), limit=300), lambda v: f"{len(v)} rows")
    timed("Timeline page at offset 50,000", lambda: repo.query_events(EventFilter(), limit=300, offset=50_000), lambda v: f"{len(v)} rows")
    last7 = EventFilter(start=utc_now() - timedelta(days=7))
    timed("Category filter, last 7 days", lambda: repo.count_events(replace(last7, categories={"device"})), lambda v: f"{v:,}")
    timed("Text search over all records", lambda: repo.count_events(EventFilter(text="wrong password")), lambda v: f"{v:,} matches")
    timed("Event ID search", lambda: repo.count_events(EventFilter(text="4688")), lambda v: f"{v:,} matches")
    loaded = timed("Load 7 days for analysis", lambda: repo.load_events(last7), lambda v: f"{len(v):,} records")
    timed("Run all rules over 7 days", lambda: evaluate(loaded), lambda v: f"{len(v)} findings")
    timed("Investigate 24 hours (end to end)",
          lambda: InvestigationService(repo).investigate(utc_now() - timedelta(days=1), utc_now()),
          lambda v: f"{len(v.events):,} records, {len(v.findings)} findings")

    QApplication.instance() or QApplication([])
    model = PagedEventModel(repo)
    timed("Timeline model refresh", lambda: model.refresh(EventFilter()), lambda _v: f"{len(model.events)} loaded of {model.total:,}")
    timed("Timeline model fetch 10 more pages", lambda: [model.fetchMore() for _ in range(10)], lambda _v: f"{len(model.events):,} loaded")
    timed("Timeline new/removed check (each monitor pass)", model.changes, lambda v: f"{v[0]} new, {v[1]} removed")

    size = tmp.stat().st_size + (tmp.with_name(tmp.name + "-wal").stat().st_size if tmp.with_name(tmp.name + "-wal").exists() else 0)
    print(f"Machine: {platform.processor() or platform.machine()}, {platform.system()} {platform.release()}, "
          f"Python {platform.python_version()}")
    print(f"Database size on disk: {size / 1e6:.0f} MB for {args.events:,} records\n")
    print("| Operation | Time (ms) | Result |\n|---|---:|---|")
    for name, ms, note in results:
        print(f"| {name} | {ms:,.1f} | {note} |")
    repo.conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
