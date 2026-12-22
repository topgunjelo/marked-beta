"""Exercise the actual review limits with synthetic fixtures in a disposable database."""
from __future__ import annotations

import os
import tempfile
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from pathlib import Path


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="marked-limits-") as temp:
        os.environ["MARKED_DATA_DIR"] = temp
        from app.forensics.rules.engine import evaluate
        from app.services.investigation import MAX_EVENTS, InvestigationService
        from app.storage.db import open_database
        from app.storage.repository import EventFilter, Repository
        from app.ui.screens.overview import ANALYSIS_LIMIT
        from tests.fixtures import BASE, cleared, logon

        if MAX_EVENTS != ANALYSIS_LIMIT or MAX_EVENTS != 50_000:
            raise RuntimeError("Review limit changed. Revisit the boundary fixtures.")
        with closing(open_database(Path(temp) / "limits.db")) as conn:
            repo = Repository(conn)
            first, last = cleared(0), cleared(1000)
            service = InvestigationService(repo)
            routine = logon(1, user="SYSTEM", logon_type=5)
            repo.insert_events([first])
            for start in range(1, MAX_EVENTS, 2000):
                batch = [replace(routine, timestamp=BASE + timedelta(seconds=i),
                                 record_id=i + 100, event_uid="") for i in range(start, min(start + 2000, MAX_EVENTS))]
                repo.insert_events(batch)
            repo.insert_events([last])
            for count in (49_999, 50_000, 50_001):
                end = BASE + timedelta(seconds=count - 1) if count <= MAX_EVENTS else last.timestamp
                scope = EventFilter(start=BASE, end=end)
                if repo.count_events(scope) != count:
                    raise RuntimeError("Incorrect fixture size")
                result = service.investigate(BASE, end)
                capped = count > MAX_EVENTS
                if result.truncated != capped or len(result.events) != min(MAX_EVENTS, count):
                    raise RuntimeError("Investigate reported the wrong review scope")
                if any("only the first 50,000" in gap for gap in result.gaps) != capped:
                    raise RuntimeError("Wrong cap explanation")
                older = {uid for finding in result.findings for uid in finding.event_uids}
                del result
                newest = repo.load_events(scope, limit=ANALYSIS_LIMIT, newest=True)
                recent = {uid for finding in evaluate(newest) for uid in finding.event_uids}
                del newest
                if older != {first.event_uid} or recent != {last.event_uid if capped else first.event_uid}:
                    raise RuntimeError("Wrong finding at a review boundary")
                print(f"PASS {count:,} rows, oldest and newest review slices, truncated={capped}", flush=True)


if __name__ == "__main__":
    main()
