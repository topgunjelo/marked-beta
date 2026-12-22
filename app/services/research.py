"""Advanced Timeline tools. Never infer process ancestry from a PID alone."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
from uuid import UUID

from app.forensics.sources import SYSMON
from app.models.event import Event
from app.storage.repository import EventFilter, Repository


def compare_periods(repo: Repository, scope: EventFilter, ranges) -> list[dict[str, int]]:
    if len(ranges) != 2 or any(start >= end for start, end in ranges):
        raise ValueError("Each period needs a start before its end.")
    with repo.read_snapshot():
        return [repo.category_counts(replace(scope, start=start, end=end)) for start, end in ranges]


@dataclass
class Links:
    uids: list[str]
    note: str


def _guid(value):
    try:
        key = UUID(str(value))
        return key if key.int else None
    except ValueError:
        return None


def _sysmon(event):
    return (event.channel == SYSMON and event.provider == "Microsoft-Windows-Sysmon"
            and event.event_id == 1 and event.process_id and event.process_id > 0)


def lineage(repo: Repository, chosen: Event, case_id: str | None) -> Links:
    """Restrict to one explicit scope, computer, known boot and unique Sysmon GUIDs."""
    if not _sysmon(chosen) or chosen.computer.strip().lower() in ("", "-", "unknown"):
        return Links([], "Select a Sysmon process start with a recorded computer and process ID.")
    with repo.read_snapshot():
        source = EventFilter(computer=chosen.computer, case_id=case_id, event_ids=(12, 13, 41, 4616, 1))
        where, params = source.where()
        boundaries = list(repo.conn.execute(
            "SELECT timestamp_utc,provider,event_id FROM events" + where +
            " AND ((provider='Microsoft-Windows-Kernel-General' AND event_id IN (1,12,13)) "
            "OR (provider='Microsoft-Windows-Kernel-Power' AND event_id=41) "
            "OR (provider='Microsoft-Windows-Security-Auditing' AND event_id=4616)) "
            "ORDER BY timestamp_utc,id", params))
        earlier = [r for r in boundaries if r[0] <= chosen.timestamp_utc]
        if not earlier or earlier[-1][2] != 12 or earlier[-1][0] == chosen.timestamp_utc:
            return Links([], "A compatible startup record is missing or the clock changed.")
        start = earlier[-1][0]
        end = next((r[0] for r in boundaries if r[0] > chosen.timestamp_utc), None)
        rows = repo.conn.execute(
            "SELECT event_uid,timestamp_utc,process_id,fields_json FROM events" + where +
            " AND channel=? AND provider=? AND event_id=1 AND timestamp_utc>? "
            "AND (? IS NULL OR timestamp_utc<?) ORDER BY timestamp_utc,id LIMIT 50001",
            [*params, SYSMON, chosen.provider, start, end, end])
        import json
        starts = []
        for uid, stamp, pid, fields in rows:
            if len(starts) == 50000:
                return Links([], "More than 50,000 starts in this boot. Review a smaller case.")
            data = json.loads(fields)
            starts.append((uid, stamp, pid, _guid(data.get("ProcessGuid")), _guid(data.get("ParentProcessGuid")),
                           data.get("ParentProcessId")))
    counts = Counter(row[3] for row in starts)
    current = next((row for row in starts if row[0] == chosen.event_uid), None)
    if not current or not current[3] or counts[current[3]] != 1:
        return Links([], "The selected process GUID is absent or duplicated in this scope.")

    def related(parent, child):
        return (parent[1] < child[1] and parent[3] == child[4] and parent[2] and parent[2] > 0
                and str(parent[2]) == str(child[5]))

    matches = [row for row in starts if row[3] and counts[row[3]] == 1 and
               (related(row, current) or related(current, row))]
    if not matches:
        return Links([], "No matching parent or child with compatible GUIDs, process IDs and times in this boot.")
    parents = sum(row[1] < current[1] for row in matches)
    return Links([row[0] for row in matches],
                 f"Sysmon · {parents} parent · {len(matches)-parents} child starts · same recorded boot")
