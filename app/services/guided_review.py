"""Presentation evidence for a guided review. Never modify events or rule scores."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import PureWindowsPath

from app.core.timeutil import format_local, from_utc_iso
from app.forensics import plain_language as plain
from app.forensics.normalization.normalizer import HUMAN_LOGON_TYPES
from app.forensics.sources import PNP, SECURITY, SECURITY_AUDITING, SOURCE_BY_KEY, SYSMON
from app.models.event import Category, Event
from app.services.investigation import InvestigationResult
from app.storage.repository import EventFilter, Repository

CAUSES = {
    "possible_reset": "Possible reset",
    "confirmed_clear": "Confirmed clear",
    "access_denied": "Access denied",
    "not_installed": "Source unavailable",
    "clock": "Clock change",
    "legacy_restore": "Unknown origin",
    "unavailable": "Unavailable",
    "error": "Check failed",
    "capped": "Partial import",
    "interrupted": "Partial import",
    "unreadable": "Partial import",
    "partial": "Partial import",
}
ACTIVITIES = {
    "security.auth": "Sign-ins and locks",
    "security.process": "App starts",
    "security": "Sign-ins, locks and apps",
    "observer": "Lock tracking",
    "sysmon": "App starts",
    "devices": "Devices",
    "storage": "Storage",
    "defender": "Virus protection",
    "installs": "Installed programs",
    "apps": "Installed apps",
    "firewall": "Firewall",
    "powershell": "PowerShell scripts",
    "wlan": "Wi-Fi",
    "system": "Power and services",
    "sessions": "Sessions",
}


@dataclass(frozen=True)
class Gap:
    timestamp: datetime
    title: str
    detail: str


def coverage_details(repo: Repository, result: InvestigationResult) -> list[Gap]:
    """Use saved observations separately from regular-account access at review time."""
    states = {c.source_key: c.state.label for c in result.coverage}
    details = []
    for row in repo.observations(result.start, result.end, limit=120):
        key, kind = row["source_key"], row["kind"]
        activity = ACTIVITIES.get(row["spec_key"], ACTIVITIES.get(key, key))
        start, end, seen = (from_utc_iso(row[field]) for field in ("start_utc", "end_utc", "observed_utc"))
        title = f"{CAUSES.get(kind, 'Incomplete check')} · {activity} · {format_local(start, False)}"
        interval = f"Check covers {format_local(start)} to {format_local(end)}. Exact missing times are unknown."
        step = "Review a shorter period and compare the saved records."
        if kind in ("confirmed_clear", "possible_reset"):
            step = "Preserve the saved records and compare an earlier copy if available."
            if kind == "confirmed_clear":
                interval = f"Windows recorded a clear at {format_local(start)}. The extent of any loss is unknown."
        elif kind in ("access_denied", "not_installed", "unavailable", "error"):
            step = "Check source access in Settings. A one-time import can have different permissions."
        elif kind == "clock":
            step = "Compare times with another source before relying on their order."
        source = SOURCE_BY_KEY[key].name if key in SOURCE_BY_KEY else key
        detail = (f"{source} · {row['detail']}\nFirst seen for this check at {format_local(seen)}. {interval}\n"
                  f"Latest status · {states.get(key, 'Unknown')}. {step}")
        details.append(Gap(max(result.start, start), title, detail))
    # Tracking is the one source with explicit active spans. Never fill a hole between saved events.
    cursor = result.start
    for a, b in [*repo.observer_spans(result.start, result.end), (result.end, result.end)]:
        if a > cursor:
            details.append(Gap(cursor, f"Unknown tracking · {format_local(cursor, False)}",
                               f"No saved session tracking from {format_local(cursor)} to {format_local(a)}. "
                               "The reason and first detection time are unknown. Compare Windows lock records."))
        cursor = max(cursor, b)
    return details


def lead_observation(result: InvestigationResult) -> tuple[str, str, list[Event]]:
    events = result.events
    failures = [e for e in events if (e.channel, e.provider, e.event_id) == (SECURITY, SECURITY_AUDITING, 4625)]
    clears = [e for e in events if e.category == Category.AUDIT]
    if failures and not clears:
        n = len(failures)
        fact = (f"Windows Security recorded {n:,} failed sign-in {'attempt' if n == 1 else 'attempts'} "
                f"starting at {format_local(failures[0].timestamp)}. "
                "An account name cannot identify the person or program that tried to sign in.")
        selected = failures
    elif result.notable_events:
        best = max(result.notable_events, key=lambda e: e.severity.rank)
        fact = f"{plain.describe(best)} · {format_local(best.timestamp)} · {plain.source_label(best, True)}"
        selected = [best]
    else:
        fact = ("Only routine activity was saved for this period." if events else
                "No saved events match this period. Activity may still have occurred.")
        selected = []
    if result.truncated:
        limit = result.gaps[0]
    elif not any(e.category == Category.PROCESS for e in events):
        limit = "No app starts were recorded. We can't tell which apps were open or used."
    elif result.gaps:
        limit = plain.plain_text(result.gaps[0])
    else:
        limit = "App starts can be automatic. They cannot show who was at the computer."
    return fact, limit, selected


def replay_limits(result: InvestigationResult) -> str:
    limits = ["Recorded times can tie. Timing alone cannot establish cause."]
    if any(e.category == Category.DEVICE for e in result.events):
        limits.append("Device activity alone cannot confirm a fresh USB connection.")
    if any(iv.start is None or iv.end is None for iv in result.standby):
        limits.append("A sleep or wake boundary is missing. Its time is unknown.")
    if any((e.provider, e.event_id) in (("Microsoft-Windows-Kernel-General", 1), (SECURITY_AUDITING, 4616))
           for e in result.events):
        limits.append("A clock change may affect the order shown.")
    return " ".join(limits)


# Use a separate reference sample for each sensor and, for sign-ins, each account.
WINDOW = timedelta(days=28)
HISTORY_LIMIT = 50_000


def _sample(event: Event):
    fields = event.fields
    if event.channel == PNP and event.provider == "Microsoft-Windows-Kernel-PnP":
        value = fields.get("DeviceInstanceId", "")
        if value and value != "-":
            return ("devices", "Device", ""), value.casefold()
    if event.background:
        return None
    if event.channel == SECURITY and event.provider == SECURITY_AUDITING:
        if event.event_id == 4624 and event.account and event.account != "-":
            kind = fields.get("LogonType", "")
            if kind.isdigit() and int(kind) in HUMAN_LOGON_TYPES:
                return ("security", "Sign-in", event.account.casefold()), event.timestamp.astimezone().hour
        if event.event_id == 4688:
            path = PureWindowsPath(fields.get("NewProcessName", ""))
            if path.is_absolute():
                return ("security", "App path", ""), str(path).casefold()
    if (event.channel, event.provider, event.event_id) == (SYSMON, "Microsoft-Windows-Sysmon", 1):
        path = PureWindowsPath(fields.get("Image", ""))
        if path.is_absolute():
            return ("sysmon", "App path", ""), str(path).casefold()
    return None


def compare_history(repo: Repository, result: InvestigationResult) -> str:
    """Compare only local, earlier records. Missing evidence suppresses the affected comparison."""
    start = result.start - WINDOW
    scope = f"Local history · {format_local(start, False)} until before {format_local(result.start, False)}."
    skipped = scope + "\nComparison skipped. Coverage or local origin is uncertain."
    computers = {e.computer.casefold() for e in result.events}
    if result.truncated or len(computers) != 1 or computers & {"", "-", "unknown"}:
        return skipped
    with repo.read_snapshot():
        observations = repo.observations(start, result.end)
        if len(observations) > 120 or any(row["kind"] in ("confirmed_clear", "possible_reset", "legacy_restore", "clock")
                                          for row in observations):
            return skipped
        blocked = {row["source_key"] for row in observations}
        statuses = repo.source_statuses()
        history = repo.load_events(EventFilter(start=start, end=result.start - timedelta(microseconds=1),
                                              event_ids=(1, 400, 410, 420, 4624, 4688, 4616, 104, 1102)),
                                   limit=HISTORY_LIMIT + 1)
    if len(history) > HISTORY_LIMIT or any(
        e.computer.casefold() not in computers or e.category == Category.AUDIT or
        (e.provider, e.event_id) in (("Microsoft-Windows-Kernel-General", 1), (SECURITY_AUDITING, 4616))
        for e in [*history, *result.events]
    ):
        return skipped
    samples = defaultdict(list)
    for event in history:
        if item := _sample(event):
            key, value = item
            samples[key].append((event.timestamp, value))
    current = defaultdict(dict)
    for event in result.events:
        if item := _sample(event):
            key, value = item
            current[key].setdefault(value, event)
    if not current:
        return scope + "\nComparison skipped. No comparable activity in this period."
    lines = [scope]
    for key, values in current.items():
        source, kind, account = key
        rows = samples[key]
        days = len({t.astimezone().date() for t, _ in rows})
        label = f"{kind} · {account or source} · {len(rows):,} records on {days} days"
        status = statuses.get(source)
        if (source in blocked or not status or status["state"] != "available" or not status["oldest_record_utc"]
                or from_utc_iso(status["oldest_record_utc"]) > start or days < 14
                or rows[0][0] > start + timedelta(days=3) or rows[-1][0] < result.start - timedelta(days=3)
                or any(b[0] - a[0] > timedelta(days=4) for a, b in zip(rows, rows[1:], strict=False))):
            lines.append(f"{label}. Skipped because history is sparse or incomplete.")
            continue
        known = {value for _, value in rows}
        lines.append(f"{label}. Saved samples cannot prove continuous coverage.")
        count = 0
        for value, event in values.items():
            if kind == "Sign-in":
                if any(min(abs(value - hour), 24 - abs(value - hour)) <= 2 for hour in known):
                    continue
                lines.append(f"Unusual sign-in time · {format_local(event.timestamp)}. A schedule change may explain it.")
            elif value not in known:
                lines.append(f"First observed here within this window · {value} · {format_local(event.timestamp)}.")
            else:
                continue
            count += 1
            if count == 3:
                lines.append("Showing the first three differences for this sample.")
                break
        if not count:
            lines.append("No differences stood out in this sample.")
        if len(lines) >= 24:
            lines.append("Shorten the period to see more samples.")
            break
    return "\n".join(lines + ["Differences alone do not indicate harm or establish first use."])
