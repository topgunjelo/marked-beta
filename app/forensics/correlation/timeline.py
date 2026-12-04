"""Correlate events into intervals (locked periods, standby periods)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from app.forensics.sources import OBSERVER, SECURITY
from app.models.event import Event


@dataclass(slots=True)
class Interval:
    kind: str  # "locked" | "standby"
    start: datetime | None  # None: began before the investigated window / first record
    end: datetime | None  # None: still open at the end of the evidence
    start_uid: str | None
    end_uid: str | None
    source: str


def _is_lock(e: Event) -> bool:
    return (e.channel == SECURITY and e.event_id == 4800) or (e.channel == OBSERVER and e.event_id == 7)


def _is_unlock(e: Event) -> bool:
    if e.channel == SECURITY and e.event_id == 4801:
        return True
    return e.channel == OBSERVER and e.event_id == 8


def _pair(events: list[Event], is_start, is_end, kind: str) -> list[Interval]:
    """Pair start/end records into intervals.

    Two sources can report the same transition (Security 4800 and marked's observer both record a
    lock), so a second start while one is open, or a second end after one closed, is a duplicate and
    is ignored. Only an end that comes before any start in the window means "began before the records".
    """
    intervals: list[Interval] = []
    open_iv: Interval | None = None
    seen_boundary = False
    for e in events:
        if is_start(e):
            seen_boundary = True
            if open_iv is None:
                open_iv = Interval(kind, e.timestamp, None, e.event_uid, None, e.source)
        elif is_end(e):
            first = not seen_boundary
            seen_boundary = True
            if open_iv is None:
                if first:
                    intervals.append(Interval(kind, None, e.timestamp, None, e.event_uid, e.source))
            else:
                open_iv.end, open_iv.end_uid = e.timestamp, e.event_uid
                intervals.append(open_iv)
                open_iv = None
    if open_iv is not None:
        intervals.append(open_iv)
    return intervals


def _lock_candidates(events: list[Event]) -> list[Interval]:
    """Infer a workstation interval only when the boundary records have compatible contexts."""
    boundaries = lock_boundaries(events)
    for channel, field in ((SECURITY, "TargetLogonId"), (OBSERVER, "session_id")):
        same_source = [e for e in boundaries if e.channel == channel]
        sessions = {e.fields[field] for e in same_source if e.fields.get(field) not in (None, "", "-")}
        accounts = {e.account.casefold() for e in same_source if e.account}
        if len(sessions) > 1 or len(accounts) > 1:
            return []  # Overlapping user sessions cannot establish one workstation-wide interval.
    computers = {e.computer.casefold() for e in boundaries if e.computer}
    accounts = {e.account.casefold() for e in boundaries if e.account}
    if len(computers) > 1 or len(accounts) > 1:
        # Different sources may describe the same transition under different account contexts.
        # Keep complete, single-source pairs only. Never splice incompatible endpoints together.
        for channel in (SECURITY, OBSERVER):
            same_source = [e for e in boundaries if e.channel == channel]
            if len({e.computer.casefold() for e in same_source}) > 1:
                continue
            pairs = _pair(same_source, _is_lock, _is_unlock, "locked")
            complete = [iv for iv in pairs if iv.start is not None and iv.end is not None]
            if complete:
                return complete
        return []
    return _pair(boundaries, _is_lock, _is_unlock, "locked")


def session_break(before: Event, after: Event) -> bool:
    a, b = before.fields, after.fields
    if a.get("tracking_span") and b.get("tracking_span") and a["tracking_span"] != b["tracking_span"]:
        return True
    first, last = a.get("boot_id"), b.get("boot_id")
    if first and last and "unknown" not in (first, last) and first != last:
        return True
    try:
        elapsed = float(b["monotonic_seconds"]) - float(a["monotonic_seconds"])
    except (KeyError, ValueError, TypeError):
        return False
    return elapsed < 0 or abs(elapsed - (after.timestamp - before.timestamp).total_seconds()) > 120


def lock_intervals(events: list[Event]) -> list[Interval]:
    candidates = _lock_candidates(events)
    if not candidates:
        return []
    by_uid = {e.event_uid: e for e in events}
    boundaries = {("Microsoft-Windows-Kernel-General", 12), ("Microsoft-Windows-Kernel-General", 1),
                  ("Microsoft-Windows-Kernel-Power", 41), ("Microsoft-Windows-Security-Auditing", 4616)}
    breaks = [e.timestamp for e in events if (e.provider, e.event_id) in boundaries]
    kept = []
    for iv in candidates:
        if any((iv.start is None or iv.start <= boot) and (iv.end is None or boot <= iv.end) for boot in breaks):
            continue
        if iv.start_uid and iv.end_uid and session_break(by_uid[iv.start_uid], by_uid[iv.end_uid]):
            continue
        kept.append(iv)
    return kept


def lock_boundaries(events: list[Event]) -> list[Event]:
    return [e for e in events if _is_lock(e) or _is_unlock(e)]


def standby_intervals(events: list[Event]) -> list[Interval]:
    def start(e: Event) -> bool:
        return e.provider == "Microsoft-Windows-Kernel-Power" and e.event_id in (42, 506)

    def end(e: Event) -> bool:
        return e.provider == "Microsoft-Windows-Kernel-Power" and e.event_id in (107, 507)

    return _pair(events, start, end, "standby")
