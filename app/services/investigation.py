"""Reconstruct what the available evidence says about a period of time."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import pairwise

from app.core.timeutil import format_local, format_local_time, from_utc_iso, utc_now
from app.forensics.chrome_history import Visit
from app.forensics.collectors.session_observer import coverage_within
from app.forensics.correlation.timeline import (
    Interval,
    lock_boundaries,
    review_locks,
    standby_intervals,
)
from app.forensics.normalization.normalizer import HUMAN_LOGON_TYPES
from app.forensics.rules import engine
from app.forensics.sources import EVIDENCE_SOURCES, OBSERVER, SECURITY, SECURITY_AUDITING, SYSMON
from app.models.event import Category, Event
from app.models.finding import Finding
from app.models.source import SourceState
from app.services.collection import CollectionService
from app.storage.repository import EventFilter, Repository

MAX_EVENTS = 50_000


@dataclass(slots=True)
class CoverageLine:
    source_key: str
    name: str
    state: SourceState
    note: str
    event_count: int = 0


@dataclass(slots=True)
class InvestigationResult:
    start: datetime
    end: datetime
    events: list[Event]
    findings: list[Finding]
    coverage: list[CoverageLine]
    summary: list[str]
    gaps: list[str]
    locked: list[Interval]
    standby: list[Interval]
    coverage_level: str  # "Broad" | "Partial" | "Limited"
    truncated: bool = False
    collection_notes: list[str] = field(default_factory=list)

    browser_visits: list[Visit] = field(default_factory=list)
    activity: dict[str, str] = field(default_factory=dict)

    @property
    def notable_events(self) -> list[Event]:
        return [e for e in self.events if not e.background]

    def evidence_sources(self) -> list[dict]:
        return [{"key": c.source_key, "name": c.name, "state": c.state.value, "note": c.note, "events": c.event_count}
                for c in self.coverage]


def _plural(n: int, word: str, plural: str | None = None) -> str:
    return f"{n} {word if n == 1 else (plural or word + 's')}"


@dataclass(slots=True, frozen=True)
class AwayPeriod:
    kind: str  # "locked" | "asleep" | "off"
    start: datetime
    end: datetime
    source: str

    def overlaps(self, other: AwayPeriod) -> bool:
        return self.start < other.end and other.start < self.end


SHORTEST_LOCK = timedelta(minutes=1)
SHORTEST_SLEEP = timedelta(minutes=10)


class InvestigationService:
    def __init__(self, repo: Repository, rule_config: dict | None = None):
        self.repo = repo
        self.rule_config = rule_config or {}

    def last_recorded_lock(self) -> tuple[Event, Event] | None:
        """Find the newest completed pair among recent saved session boundaries from each source."""
        return max(self._lock_pairs(newest_only=True), key=lambda pair: pair[1].timestamp, default=None)

    def away_periods(self, limit: int = 6) -> list[AwayPeriod]:
        """Recent times this computer was locked, asleep or off, newest first, for a person to choose from.

        A computer that slept while it was locked was away once, not twice. Short pauses are left out:
        Windows often sleeps and wakes for a moment on its own.
        """
        locks: list[AwayPeriod] = []
        for before, after in sorted(self._lock_pairs(), key=lambda pair: pair[0].channel != SECURITY):
            period = AwayPeriod("locked", before.timestamp, after.timestamp, before.source)
            if period.end - period.start >= SHORTEST_LOCK and not any(period.overlaps(other) for other in locks):
                locks.append(period)
        power = {("Microsoft-Windows-Kernel-Power", n) for n in (42, 107, 506, 507)}
        general = "Microsoft-Windows-Kernel-General"
        events = [e for e in self.repo.load_events(
            EventFilter(channels={"System"}, event_ids=(12, 13, 42, 107, 506, 507)), limit=512, newest=True)
            if (e.provider, e.event_id) in power or e.provider == general and e.event_id in (12, 13)]
        events.sort(key=lambda e: e.timestamp)
        found = [AwayPeriod("asleep", iv.start, iv.end, iv.source) for iv in standby_intervals(events)
                 if iv.start and iv.end and not any(e.provider == general and iv.start < e.timestamp < iv.end for e in events)]
        found += [AwayPeriod("off", a.timestamp, b.timestamp, a.source) for a, b in pairwise(
            e for e in events if e.provider == general) if (a.event_id, b.event_id) == (13, 12)]
        found = [p for p in found if p.end - p.start >= SHORTEST_SLEEP and not any(p.overlaps(lock) for lock in locks)]
        return sorted([*locks, *found], key=lambda p: p.end, reverse=True)[:limit]

    def _lock_pairs(self, *, newest_only: bool = False) -> list[tuple[Event, Event]]:
        pairs = []
        with self.repo.read_snapshot():
            sources = (
                (SECURITY, (4800, 4801), 4800, 4801, "TargetLogonId"),
                (OBSERVER, tuple(range(1, 9)), 7, 8, "session_id"),
            )
            recent = {channel: self.repo.load_events(EventFilter(channels={channel}, event_ids=ids),
                                                     limit=128, newest=True) for channel, ids, *_ in sources}
            combined = sorted((e for rows in recent.values() for e in rows), key=lambda e: e.timestamp)
            valid = {(iv.start_uid, iv.end_uid) for iv in review_locks(combined)[0]}
            for channel, _, lock, unlock, session_field in sources:
                events = recent[channel]
                for after, before in pairwise(reversed(events)):
                    session = before.fields.get(session_field)
                    if (before.event_id == lock and after.event_id == unlock and before.timestamp < after.timestamp
                            and before.provider == after.provider == (SECURITY_AUDITING if channel == SECURITY else "marked")
                            and before.computer and before.computer == after.computer
                            and before.account and before.account == after.account
                            and session not in (None, "", "-") and session == after.fields.get(session_field)):
                        boots = self.repo.conn.execute(
                            "SELECT 1 FROM events WHERE restored_only=0 AND computer=? "
                            "AND ((provider='Microsoft-Windows-Kernel-General' AND event_id IN (1,12)) OR "
                            "(provider='Microsoft-Windows-Kernel-Power' AND event_id=41) OR "
                            "(provider='Microsoft-Windows-Security-Auditing' AND event_id=4616)) "
                            "AND timestamp_utc BETWEEN ? AND ? LIMIT 1",
                            (before.computer, before.to_row()["timestamp_utc"], after.to_row()["timestamp_utc"])).fetchone()
                        if boots or (before.event_uid, after.event_uid) not in valid:
                            continue
                        pairs.append((before, after))
                        if newest_only:
                            break
        return pairs

    def investigate_period(self, start: datetime, end: datetime,
                           collector: CollectionService | None = None) -> InvestigationResult:
        """Collect this exact interval and review its saved evidence. Used by both period workflows."""
        if end <= start:
            raise ValueError("The end of the period must be after the start.")
        collected = (collector or CollectionService(self.repo)).collect_range(start, end)
        gaps = [cap.gap() for cap in collected.capped_sources.values()]
        gaps.extend(collected.errors)
        gaps.extend(collected.notes)
        if collected.malformed:
            gaps.append(f"{collected.malformed:,} matching record{'' if collected.malformed == 1 else 's'} could not be interpreted during collection.")
        if gaps:
            return self.investigate(start, end, collection_gaps=gaps)
        return self.investigate(start, end)

    def investigate(self, start: datetime, end: datetime, collection_notes: list[str] | None = None,
                    *, collection_gaps: list[str] | None = None) -> InvestigationResult:
        if end <= start:
            raise ValueError("The end of the period must be after the start.")
        flt = EventFilter(start=start, end=end)
        events = self.repo.load_events(flt, limit=MAX_EVENTS + 1)
        truncated = len(events) > MAX_EVENTS
        events = events[:MAX_EVENTS]
        findings = engine.evaluate(events, self.rule_config)
        coverage, gaps, level, activity = self._coverage(events, start, end)
        observed = self.repo.observations(start, end)
        warning = self.repo.legacy_restore_warning(start, end)
        if warning:
            gaps.insert(0, warning)
        if len(observed) > 120:
            gaps.append("More than 120 source observations overlap this period. Choose a shorter period to see the rest.")
        for row in observed[:120]:
            if row["kind"] == "legacy_restore":
                continue
            gaps.append(f"{row['source_key']} · {row['kind']} · {row['start_utc']} to {row['end_utc']}. "
                        f"{row['detail']} Observed {row['observed_utc']}.")
        if any(row["provenance"] == "legacy_uptime" for row in self.repo.span_details(start, end)):
            gaps.append("An older Marked version recorded app uptime here. Session tracking coverage is unknown.")
        locked, ambiguous_locks = review_locks(events)
        if ambiguous_locks:
            gaps.append("Lock and unlock records have different session details, are incomplete, overlap or cross "
                        "a restart or clock change. "
                        "Marked skipped the uncertain intervals.")
        standby = standby_intervals(events)
        gaps.extend(collection_gaps or ())
        if truncated:
            gaps.insert(0, f"This period holds more than {MAX_EVENTS:,} records; only the first {MAX_EVENTS:,} were analysed. "
                           "Choose a shorter period for a complete review.")
        if level == "Broad" and (truncated or collection_gaps or ambiguous_locks or observed):
            level = "Partial"
        summary = self._summary(events, findings, locked, standby, start, end, level)
        gaps = list(dict.fromkeys(gaps))
        return InvestigationResult(start, end, events, findings, coverage, summary, gaps, locked, standby, level,
                                   truncated, list(collection_notes or []), activity=activity)

    # --- coverage -------------------------------------------------------------------------------

    def _coverage(self, events: list[Event], start: datetime, end: datetime) -> tuple[list[CoverageLine], list[str], str, dict[str, str]]:
        statuses = self.repo.source_statuses()
        per_channel: dict[str, int] = {}
        ranges = {}
        for e in events:
            first, last = ranges.get(e.channel, (e.timestamp, e.timestamp))
            ranges[e.channel] = min(first, e.timestamp), max(last, e.timestamp)
            per_channel[e.channel] = per_channel.get(e.channel, 0) + 1
        lines: list[CoverageLine] = []
        gaps: list[str] = []
        core_full = True
        security_partial = bool(per_channel.get(SECURITY))
        observer_share = 0.0
        late: list[tuple[str, str]] = []  # optional sources that begin inside the period
        empty: list[str] = []

        for src in EVIDENCE_SOURCES:
            count = per_channel.get(src.channel, 0)
            if src.channel == OBSERVER:
                watched = coverage_within(self.repo, start, end)
                total = end - start
                observer_share = watched / total if total else 0.0
                if watched <= timedelta(0):
                    state, note = SourceState.UNKNOWN, "No tracking time is saved for this period."
                    gaps.append("Marked cannot confirm when its session tracking was active during this period.")
                else:
                    state = SourceState.AVAILABLE
                    note = f"Marked was running for {_duration(watched)} of this {_duration(total)} period."
                    if observer_share < 1:
                        gaps.append(f"Marked was running for only {_duration(watched)} of the period; its own "
                                    "lock/unlock observations cover only that time.")
                spans = self.repo.observer_spans(start, end)
                if spans:
                    bounds = [f"{format_local(max(a, start))} to {format_local(min(b, end))}" for a, b in spans[:8]]
                    note += " Active tracking intervals: " + ", ".join(bounds) + "."
                    if len(spans) > 8:
                        note += f" {len(spans) - 8} additional intervals. Narrow the period for detail."
                lines.append(CoverageLine(src.key, src.name, state, note, count))
                continue

            row = statuses.get(src.key)
            state = SourceState(row["state"]) if row else SourceState.UNKNOWN
            note = row["detail"] if row and row["detail"] else ""
            oldest = from_utc_iso(row["oldest_record_utc"]) if row and row["oldest_record_utc"] else None
            if not src.optional and (state != SourceState.AVAILABLE or oldest is None or oldest > start):
                core_full = False
            if state == SourceState.AVAILABLE:
                if oldest and oldest > start:
                    note = f"The earliest record still available in this log is from {format_local(oldest, seconds=False)}."
                    if src.optional:
                        late.append((src.name, format_local(oldest, seconds=False)))
                    else:
                        gaps.append(_retains(src.name, format_local(oldest, seconds=False)))
                elif oldest:
                    note = note or "Readable now. The oldest retained record predates or matches the start of this period."
                else:
                    note = "The earliest retained record could not be dated."
                    gaps.append(f"The start of the {src.name} history could not be verified for this period.")
                if src.channel == SECURITY:
                    security_partial |= oldest is not None and oldest <= end
            elif state == SourceState.ACCESS_DENIED:
                if count:
                    note = "Previously saved events are included. Current access is unavailable."
                    gaps.append(f"The {src.name} could not be read just now. Previously saved events are included.")
                else:
                    gaps.append(f"The {src.name} could not be read just now. Check access in Settings.")
            elif state == SourceState.NOT_INSTALLED and src.optional:
                note = "Optional. Not installed on this computer."
            elif state == SourceState.UNKNOWN:
                note = "Not checked yet. Run a collection first."
                gaps.append(f"The {src.name} has not been checked for this period.")
            elif state in (SourceState.ERROR, SourceState.NOT_INSTALLED):
                gaps.append(f"The {src.name} could not be read for this period. {note}".strip())
            elif state == SourceState.EMPTY:
                empty.append(src.name)
            if src.channel in ranges:
                first, last = ranges[src.channel]
                note += f" Saved records in this period span {format_local(first)} to {format_local(last)}."
            lines.append(CoverageLine(src.key, src.name, state, note, count))

        if len(late) == 1:
            gaps.append(_retains(*late[0]))
        elif late:
            gaps.append("Some optional sources begin inside this period: "
                        + "; ".join(f"{name} from {first}" for name, first in late)
                        + ". Earlier activity in this period cannot be reviewed from them.")
        gaps += [f"The {name} currently holds no records." for name in empty] if len(empty) < 3 else [
            f"These sources currently hold no records: {', '.join(empty)}."]

        # Only use evidence in this review. A historical event elsewhere in the
        # database does not establish audit policy or coverage in this period.
        by_key = {line.source_key: line for line in lines}
        signins = sum(e.channel == SECURITY and e.event_id in (4624, 4625) for e in events)
        programs = sum(e.channel == SECURITY and e.event_id == 4688 for e in events)
        sysmon = sum(e.channel == SYSMON and e.event_id == 1 for e in events)
        locks = len(lock_boundaries(events))
        devices = sum(e.category == Category.DEVICE for e in events)

        def status(count: int, *keys: str) -> str:
            states = {by_key[key].state for key in keys}
            readable = bool(states & {SourceState.AVAILABLE, SourceState.EMPTY})
            if count:
                text = f"Saved {count:,}"
                if not readable:
                    text += " · current access unavailable" if states != {SourceState.UNKNOWN} else " · access unchecked"
                return text
            if states == {SourceState.UNKNOWN}:
                return "Not checked"
            return "No saved matches" if readable else "Unavailable"

        program_sources = []
        if programs:
            program_sources.append("Windows")
        if sysmon:
            program_sources.append("Sysmon")
        tracking = "full period" if observer_share >= 1 else "part of this period" if observer_share else "no saved time"
        activity = {
            "Sign-in attempts": status(signins, "security"),
            "Lock and unlock": status(locks, "security", "observer") + f" · Marked tracking: {tracking}",
            "Programs started": status(programs + sysmon, "security", "sysmon")
                                + (" · " + " and ".join(program_sources) if program_sources else ""),
            "USB and devices": status(devices, "devices", "storage"),
            "Programs and apps installed": status(sum(e.category == Category.SOFTWARE for e in events), "installs", "apps"),
            "Virus protection and firewall": status(
                sum(e.category == Category.PROTECTION for e in events), "defender", "firewall"),
        }
        if by_key["security"].state == SourceState.AVAILABLE:
            if not signins:
                gaps.append("No sign-in attempts were found in the selected period. Sign-in auditing is unverified.")
            if not programs and not sysmon:
                gaps.append("No program starts were found in the selected period. Process auditing is unverified.")
        if core_full and observer_share >= 1 and signins and (programs or sysmon):
            level = "Broad"
        elif security_partial or observer_share > 0:
            level = "Partial"
        else:
            level = "Limited"
        return lines, gaps, level, activity

    # --- narrative ------------------------------------------------------------------------------

    def _summary(self, events: list[Event], findings: list[Finding], locked: list[Interval], standby: list[Interval],
                 start: datetime, end: datetime, level: str) -> list[str]:
        out: list[str] = []
        sources = {e.source for e in events}
        background = sum(1 for e in events if e.background)
        if not events:
            out.append(f"Marked found no stored records between {format_local(start, False)} and {format_local(end, False)}. "
                       "This does not mean nothing happened; check evidence coverage below.")
            return out
        out.append(
            f"Marked reviewed {_plural(len(events), 'record')} from {_plural(len(sources), 'source')} between "
            f"{format_local(start, False)} and {format_local(end, False)}"
            + (f", {background} of them routine background activity." if background else ".")
        )

        lock_parts = []
        for iv in locked[:4]:
            a = format_local_time(iv.start) if iv.start else "before the period"
            b = format_local_time(iv.end) if iv.end else "the end of the records"
            lock_parts.append(f"{a} to {b}")
        if locked:
            out.append(f"The workstation was recorded as locked from {', '.join(lock_parts)}"
                       + (f" and {_plural(len(locked) - 4, 'more time')}" if len(locked) > 4 else "") + ".")
        elif not lock_boundaries(events):
            out.append("No lock or unlock records are available for this period.")

        human = [e for e in events if e.provider == SECURITY_AUDITING and e.event_id == 4624
                 and e.fields.get("LogonType", "").isdigit() and int(e.fields["LogonType"]) in HUMAN_LOGON_TYPES]
        failed = [e for e in events if e.provider == SECURITY_AUDITING and e.event_id == 4625]
        session_starts = [e for e in events if (e.provider == "Microsoft-Windows-Winlogon" and e.event_id == 7001)
                          or (e.channel.endswith("LocalSessionManager/Operational") and e.event_id in (21, 25))]
        if human or failed:
            out.append(f"The Security log shows {_plural(len(human), 'interactive sign-in')} and "
                       f"{_plural(len(failed), 'failed sign-in attempt')}.")
        if session_starts:
            out.append(f"Session sign-in or reconnect records appear {_plural(len(session_starts), 'time')}.")

        sleeps = sum(1 for iv in standby if iv.start)
        if sleeps:
            out.append(f"The computer entered sleep or Modern Standby {_plural(sleeps, 'time')}.")
        boots = sum(1 for e in events if e.provider == "Microsoft-Windows-Kernel-General" and e.event_id == 12)
        if boots:
            out.append(f"Windows started {_plural(boots, 'time')}.")
        processes = sum(1 for e in events if e.category == Category.PROCESS and not e.background)
        if processes:
            out.append(f"{_plural(processes, 'program start')} by user accounts {'was' if processes == 1 else 'were'} recorded.")
        devices = sum(1 for e in events if e.category == Category.DEVICE)
        if devices:
            out.append(f"{_plural(devices, 'USB device record')} appear{'s' if devices == 1 else ''} in this period.")
        software = sum(1 for e in events if e.category == Category.SOFTWARE and not e.background)
        if software:
            out.append(f"{_plural(software, 'software change')} appear{'s' if software == 1 else ''} in this period, such as an installation or a removal.")

        review = [f for f in findings if f.severity.rank >= 2]
        if review:
            out.append(f"{_plural(len(review), 'finding')} merit{'s' if len(review) == 1 else ''} a closer look. Each one lists the records behind it and what it cannot prove.")
        elif findings:
            out.append("The rules produced informational findings only.")
        else:
            out.append("No rule flagged anything in the available evidence. That is not proof nothing happened; "
                       "see the coverage notes.")
        out.append(f"Evidence coverage for this period: {level.lower()}.")
        return out


def _retains(name: str, first: str) -> str:
    return (f"The {name} only retains records from {first}. "
            "Earlier activity in this period cannot be reviewed from it.")


def _duration(td: timedelta) -> str:
    minutes = int(td.total_seconds() // 60)
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h {minutes:02d} min"
    return f"{hours // 24} days"


def preset_range(name: str, now: datetime | None = None) -> tuple[datetime, datetime]:
    now = now or utc_now()
    local = now.astimezone()
    if name == "hour":
        return now - timedelta(hours=1), now
    if name == "today":
        midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
        return midnight, now
    if name == "week":
        return now - timedelta(days=7), now
    return now - timedelta(hours=24), now
