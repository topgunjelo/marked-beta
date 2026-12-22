"""Correlate events into intervals (locked periods, standby periods)."""

from __future__ import annotations

from bisect import bisect_left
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


def _source_locks(events: list[Event], field: str) -> tuple[list[Interval], bool]:
    """A conflicting overlap invalidates that stretch, not independent sessions before or after it."""
    active: dict[tuple[str, str, str], Event] = {}
    intervals = []
    conflict = skipped = False
    for index, event in enumerate(events):
        key = (event.computer.strip().casefold(), (event.account or "").strip().casefold(),
               str(event.fields.get(field) or "").strip().casefold())
        if any(part in ("", "-", "unknown") for part in key):
            skipped = True
            active.clear()
            conflict = False
            continue
        if _is_lock(event):
            active.setdefault(key, event)
            if len(active) > 1:
                conflict = skipped = True
            continue
        if not active:
            if index == 0:
                intervals.append(Interval("locked", None, event.timestamp, None, event.event_uid, event.source))
            continue
        before = active.pop(key, None)
        if before is None:
            active.clear()
            skipped = True
        elif not conflict:
            if before.timestamp < event.timestamp and not session_break(before, event):
                intervals.append(Interval("locked", before.timestamp, event.timestamp,
                                          before.event_uid, event.event_uid, before.source))
            else:
                skipped = True
        if not active:
            conflict = False
    if active and not conflict:
        before = next(iter(active.values()))
        intervals.append(Interval("locked", before.timestamp, None, before.event_uid, None, before.source))
    return intervals, skipped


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
    """Include open boundaries for callers displaying individual observations."""
    return review_locks(events, include_open=True)[0]


def review_locks(events: list[Event], *, include_open: bool = False) -> tuple[list[Interval], bool]:
    """Return defensible intervals and whether any boundaries had to be rejected."""
    locks = lock_boundaries(events)
    if not locks:
        return [], False
    candidates = []
    skipped = False
    for channel, field in ((SECURITY, "TargetLogonId"), (OBSERVER, "session_id")):
        source = [e for e in locks if e.channel == channel]
        pairs, rejected = _source_locks(source, field)
        skipped |= rejected
        candidates.extend(pairs)
    # Never join half-pairs from different sources. Prefer a complete Windows pair
    # over duplicate observer notifications, which can arrive a little later.
    by_uid = {e.event_uid: e for e in locks}
    candidates.sort(key=lambda iv: iv.start or events[0].timestamp)
    transitions = {("Microsoft-Windows-Kernel-General", 12), ("Microsoft-Windows-Kernel-General", 1),
                   ("Microsoft-Windows-Kernel-Power", 41), ("Microsoft-Windows-Security-Auditing", 4616)}
    breaks = [e.timestamp for e in events if (e.provider, e.event_id) in transitions]
    mixed = len({e.channel for e in locks}) > 1
    kept: list[Interval] = []
    index = 0
    while index < len(candidates):
        iv = candidates[index]
        start = iv.start or events[0].timestamp
        end = iv.end or events[-1].timestamp
        index += 1
        if (mixed or not include_open) and (iv.start is None or iv.end is None):
            skipped = True
            continue
        # Reject an entire cluster of incompatible overlaps, including nested intervals.
        overlaps = []
        while index < len(candidates) and (candidates[index].start or events[0].timestamp) < end:
            other = candidates[index]
            index += 1
            if (mixed or not include_open) and (other.start is None or other.end is None):
                skipped = True
                continue
            end = max(end, other.end or events[-1].timestamp)
            overlaps.append(other)
        if overlaps:
            other = overlaps[0]
            if (len(overlaps) != 1 or not iv.start or not iv.end or not other.start or not other.end
                    or iv.source == other.source
                    or abs((iv.start - other.start).total_seconds()) > 5
                    or abs((iv.end - other.end).total_seconds()) > 5):
                skipped = True
                continue
            if by_uid[other.start_uid].channel == SECURITY:
                iv = other
        idx = bisect_left(breaks, start)
        if idx < len(breaks) and breaks[idx] <= end:
            skipped = True
            continue
        kept.append(iv)
    return kept, skipped


def lock_boundaries(events: list[Event]) -> list[Event]:
    return [e for e in events if _is_lock(e) or _is_unlock(e)]


def standby_intervals(events: list[Event]) -> list[Interval]:
    def start(e: Event) -> bool:
        return e.provider == "Microsoft-Windows-Kernel-Power" and e.event_id in (42, 506)

    def end(e: Event) -> bool:
        return e.provider == "Microsoft-Windows-Kernel-Power" and e.event_id in (107, 507)

    return _pair(events, start, end, "standby")
