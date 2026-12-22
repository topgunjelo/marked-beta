"""Transparent, documented rules. Each finding names the evidence behind it and what it cannot prove."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta

from app.core.timeutil import format_local, format_local_time
from app.forensics.correlation.timeline import review_locks
from app.forensics.normalization.normalizer import HUMAN_LOGON_TYPES
from app.forensics.sources import OBSERVER, SECURITY, SYSMON
from app.forensics.sources import SECURITY_AUDITING as SEC
from app.models.event import Category, Event, Severity
from app.models.finding import Finding


@dataclass(frozen=True, slots=True)
class RuleInfo:
    rule_id: str
    name: str
    summary: str
    params: dict  # default parameters
    evaluate: Callable[[list[Event], dict], list[Finding]]


def _sign_ins(events: list[Event]) -> Iterator[tuple[str, Event]]:
    """Resolve a missing target SID only when its qualified name is unambiguous on this PC."""
    known: dict[str, set[str]] = defaultdict(set)
    attempts = []
    for event in events:
        if event.provider != SEC or event.event_id not in (4624, 4625):
            continue
        name = (event.account or "").strip().casefold()
        domain, _, user = name.rpartition("\\")
        if domain in ("", "-", "unknown") or user in ("", "-", "unknown"):
            name = ""
        sid = event.fields.get("TargetUserSid", "").strip().upper()
        if sid == "S-1-0-0" or not re.fullmatch(r"S-1-\d+(?:-\d+)+", sid):
            sid = ""
        if name and sid:
            known[name].add(sid)
        attempts.append((name, sid, event))

    for name, sid, event in attempts:
        if sid:
            yield sid, event
        elif name and len(known[name]) <= 1:
            yield next(iter(known[name]), name), event


def _logon_type(e: Event) -> int | None:
    try:
        return int(e.fields.get("LogonType", ""))
    except ValueError:
        return None


# --- R001 ---------------------------------------------------------------------------------------

def repeated_failed_logons(events: list[Event], p: dict) -> list[Finding]:
    threshold, window = int(p["threshold"]), timedelta(minutes=int(p["window_minutes"]))
    by_account: dict[str, list[Event]] = defaultdict(list)
    for key, e in _sign_ins(events):
        if e.event_id == 4625:
            by_account[key].append(e)
    findings = []
    for fails in by_account.values():
        i = 0
        while i < len(fails):
            j = i
            while j + 1 < len(fails) and fails[j + 1].timestamp - fails[i].timestamp <= window:
                j += 1
            burst = fails[i : j + 1]
            if len(burst) >= threshold:
                findings.append(Finding(
                    rule_id="R001", rule_name="Repeated failed sign-ins",
                    title=f"{len(burst)} failed sign-in attempts for {burst[0].account or 'an unknown account'}",
                    explanation=(
                        f"Windows recorded {len(burst)} failed sign-ins for the same account between "
                        f"{format_local_time(burst[0].timestamp)} and {format_local_time(burst[-1].timestamp)} "
                        f"(threshold: {threshold} within {int(p['window_minutes'])} minutes)."
                    ),
                    severity=Severity.MEDIUM, first_seen=burst[0].timestamp, last_seen=burst[-1].timestamp,
                    event_uids=[e.event_uid for e in burst],
                    limitations="Mistyped passwords, a saved password that changed, or a misconfigured app also "
                                "produce repeated failures. This is not evidence of an attack by itself.",
                    review="Check the failure reasons and whether the attempts came from this computer or the network.",
                ))
                i = j + 1
            else:
                i += 1
    return findings


# --- R002 ---------------------------------------------------------------------------------------

def success_after_failures(events: list[Event], p: dict) -> list[Finding]:
    min_failures, window = int(p["min_failures"]), timedelta(minutes=int(p["window_minutes"]))
    recent: dict[str, list[Event]] = defaultdict(list)
    findings = []
    for key, e in _sign_ins(events):
        if e.event_id == 4625:
            recent[key].append(e)
        elif e.event_id == 4624 and _logon_type(e) in HUMAN_LOGON_TYPES:
            prior = [f for f in recent.get(key, []) if e.timestamp - f.timestamp <= window]
            if len(prior) >= min_failures:
                findings.append(Finding(
                    rule_id="R002", rule_name="Sign-in after failures",
                    title=f"Successful sign-in for {e.account} after {len(prior)} failed attempts",
                    explanation=(
                        f"A successful sign-in at {format_local_time(e.timestamp)} followed {len(prior)} failed "
                        f"attempts for the same account within {int(p['window_minutes'])} minutes."
                    ),
                    severity=Severity.MEDIUM, first_seen=prior[0].timestamp, last_seen=e.timestamp,
                    event_uids=[f.event_uid for f in prior] + [e.event_uid],
                    limitations="This is commonly the account owner eventually typing the right password. "
                                "It does not show that the account was compromised.",
                    review="Confirm whether you (or someone you know) signed in at that time.",
                ))
            recent[key] = []
    return findings


# --- R003 ---------------------------------------------------------------------------------------

def log_cleared(events: list[Event], _p: dict) -> list[Finding]:
    findings = []
    for e in events:
        if e.provider == "Microsoft-Windows-Eventlog" and e.event_id in (1102, 104):
            findings.append(Finding(
                rule_id="R003", rule_name="Event log cleared",
                title=e.description,
                explanation="Windows recorded that an event log was cleared. Records from before this moment "
                            "in that log are no longer available.",
                severity=Severity.HIGH if e.event_id == 1102 else Severity.MEDIUM,
                first_seen=e.timestamp, last_seen=e.timestamp, event_uids=[e.event_uid],
                limitations="Administrators and some maintenance tools clear logs legitimately.",
                review="Confirm who cleared the log and why. Evidence for the period before it may be missing.",
            ))
    return findings


# --- R004 ---------------------------------------------------------------------------------------

def _notable_while_locked(e: Event) -> bool:
    if e.background:
        return False
    if e.category in (Category.AUTHENTICATION, Category.PROCESS, Category.DEVICE, Category.SERVICE, Category.AUDIT):
        return True
    if e.category == Category.SESSION:
        # the lock/unlock records themselves are the interval boundaries
        return not ((e.channel == SECURITY and e.event_id in (4800, 4801)) or e.channel == OBSERVER)
    return False


def locked_session_activity(events: list[Event], _p: dict) -> list[Finding]:
    findings = []
    times = [e.timestamp for e in events]  # events arrive sorted (see evaluate)
    for iv in review_locks(events)[0]:
        lo = bisect_right(times, iv.start) if iv.start else 0
        hi = bisect_left(times, iv.end) if iv.end else len(events)
        inside = events[lo:hi]
        notable = [e for e in inside if _notable_while_locked(e)]
        if not notable:
            continue
        background = len(inside) - len(notable)
        start = format_local(iv.start, seconds=False) if iv.start else "before the available records"
        end = format_local_time(iv.end) if iv.end else "the end of the available records"
        kinds = sorted({e.category.label.lower() for e in notable})
        findings.append(Finding(
            rule_id="R004", rule_name="Activity while locked",
            title=f"{len(notable)} notable record{'s' if len(notable) != 1 else ''} while the workstation was locked",
            explanation=(
                f"The workstation was recorded as locked from {start} to {end}. During that time Windows "
                f"recorded {', '.join(kinds)} activity. "
                + (f"{background} further record{'s' if background != 1 else ''} were routine background "
                   "activity and are not counted." if background else "")
            ),
            severity=Severity.MEDIUM, first_seen=notable[0].timestamp, last_seen=notable[-1].timestamp,
            event_uids=[u for u in (iv.start_uid, iv.end_uid) if u] + [e.event_uid for e in notable],
            limitations="Scheduled tasks, updates and other software run while a computer is locked. "
                        "A record during a locked period does not mean a person used the computer.",
            review="Review each listed record and whether it matches something you expected.",
        ))
    return findings


# --- R005 ---------------------------------------------------------------------------------------

_WRITABLE = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\", "\\downloads\\",
             "\\$recycle.bin\\", "\\perflogs\\")


def unusual_process_location(events: list[Event], _p: dict) -> list[Finding]:
    by_path: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.category != Category.PROCESS:
            continue
        path = e.fields.get("NewProcessName") if e.channel == SECURITY else e.fields.get("Image") if e.channel == SYSMON else None
        if path and any(marker in path.lower() for marker in _WRITABLE):
            by_path[path].append(e)
    findings = []
    for path, runs in by_path.items():
        findings.append(Finding(
            rule_id="R005", rule_name="Program run from a user-writable folder",
            title=f"{runs[0].process_name or path} ran from a user-writable folder",
            explanation=f"{path} was started {len(runs)} time{'s' if len(runs) != 1 else ''}. Programs in temporary, "
                        "download or public folders are worth a second look because any process can write there.",
            severity=Severity.LOW, first_seen=runs[0].timestamp, last_seen=runs[-1].timestamp,
            event_uids=[e.event_uid for e in runs],
            limitations="Installers and many legitimate tools run from these folders. The location alone does "
                        "not make a program malicious.",
            review="Check whether you recognise the program. If not, scan the file with your security software.",
        ))
    return findings


# --- R006 ---------------------------------------------------------------------------------------

def device_activity(events: list[Event], p: dict) -> list[Finding]:
    boot_window = timedelta(minutes=int(p["startup_minutes"]))
    boots = sorted(e.timestamp for e in events if e.provider == "Microsoft-Windows-Kernel-General" and e.event_id == 12)
    devices = [e for e in events if e.category == Category.DEVICE]
    if not devices:
        return []

    def after_boot(t: datetime) -> bool:
        i = bisect_right(boots, t) - 1  # latest boot at or before t
        return i >= 0 and t - boots[i] <= boot_window

    at_startup = [e for e in devices if after_boot(e.timestamp)]
    startup_uids = {e.event_uid for e in at_startup}
    running = [e for e in devices if e.event_uid not in startup_uids]
    findings = []
    if running:
        findings.append(Finding(
            rule_id="R006", rule_name="Device activity",
            title=f"{len(running)} USB device record{'s' if len(running) != 1 else ''} while Windows was running",
            explanation="USB devices were configured, started, removed from configuration, or reported as storage "
                        "outside the first minutes after startup.",
            severity=Severity.INFO, first_seen=running[0].timestamp, last_seen=running[-1].timestamp,
            event_uids=[e.event_uid for e in running],
            limitations="Device records also appear when a device wakes, is reset by its driver, or after a "
                        "driver update. They are not proof that someone physically connected a device.",
            review="Check whether the device names match hardware you use.",
        ))
    if at_startup:
        findings.append(Finding(
            rule_id="R006", rule_name="Device activity",
            title=f"{len(at_startup)} USB device record{'s' if len(at_startup) != 1 else ''} during startup",
            explanation="These were recorded shortly after Windows started, which usually means already-attached "
                        "devices being detected, not new connections.",
            severity=Severity.INFO, first_seen=at_startup[0].timestamp, last_seen=at_startup[-1].timestamp,
            event_uids=[e.event_uid for e in at_startup],
            limitations="Startup timing is a heuristic.",
        ))
    return findings


# --- R007 ---------------------------------------------------------------------------------------

def service_installed(events: list[Event], _p: dict) -> list[Finding]:
    by_name: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.provider == "Service Control Manager" and e.event_id == 7045:
            by_name[e.fields.get("ServiceName") or "unknown service"].append(e)
    findings = []
    for name, installs in by_name.items():
        last = installs[-1]
        times = f"{len(installs)} times" if len(installs) > 1 else "once"
        findings.append(Finding(
            rule_id="R007", rule_name="New service installed",
            title=f"Service installed: {name}" + (f" ({len(installs)} times)" if len(installs) > 1 else ""),
            explanation=f"Windows recorded the installation of the service '{name}' {times}. "
                        f"Image path: {last.fields.get('ImagePath', 'not recorded')}. "
                        f"Runs as: {last.fields.get('AccountName', 'not recorded')}.",
            severity=Severity.LOW, first_seen=installs[0].timestamp, last_seen=last.timestamp,
            event_uids=[e.event_uid for e in installs],
            limitations="Software installers and updates install services routinely; updaters often re-install "
                        "their service on each update.",
            review="Check that the service belongs to software you installed.",
        ))
    return findings


# --- R008 ---------------------------------------------------------------------------------------

def unexpected_shutdown(events: list[Event], _p: dict) -> list[Finding]:
    hits = [e for e in events if (e.provider == "Microsoft-Windows-Kernel-Power" and e.event_id == 41)
            or (e.provider == "EventLog" and e.event_id == 6008)]
    if not hits:
        return []
    return [Finding(
        rule_id="R008", rule_name="Unexpected shutdown",
        title="Windows did not shut down cleanly",
        explanation=f"{len(hits)} record{'s' if len(hits) != 1 else ''} show a restart without a clean shutdown.",
        severity=Severity.INFO, first_seen=hits[0].timestamp, last_seen=hits[-1].timestamp,
        event_uids=[e.event_uid for e in hits],
        limitations="Power loss, a crash, a forced power-off or a drained battery all produce this record. "
                    "Activity just before an unclean shutdown may not have been logged.",
    )]


RULES: tuple[RuleInfo, ...] = (
    RuleInfo("R001", "Repeated failed sign-ins", "Several failed sign-ins for one account within a short window.",
             {"threshold": 5, "window_minutes": 10}, repeated_failed_logons),
    RuleInfo("R002", "Sign-in after failures", "A successful interactive sign-in shortly after failed attempts.",
             {"min_failures": 3, "window_minutes": 30}, success_after_failures),
    RuleInfo("R003", "Event log cleared", "Security log cleared (1102) or another log cleared (104).", {}, log_cleared),
    RuleInfo("R004", "Activity while locked", "Sign-in, process, device or service records inside a locked period.",
             {}, locked_session_activity),
    RuleInfo("R005", "Program run from a user-writable folder", "Process starts from Temp, Downloads, Public or the Recycle Bin.",
             {}, unusual_process_location),
    RuleInfo("R006", "Device activity", "USB device records, separated into startup and running.",
             {"startup_minutes": 3}, device_activity),
    RuleInfo("R007", "New service installed", "Service installation records (7045).", {}, service_installed),
    RuleInfo("R008", "Unexpected shutdown", "Kernel-Power 41 or EventLog 6008.", {}, unexpected_shutdown),
)
RULE_BY_ID = {r.rule_id: r for r in RULES}


def evaluate(events: list[Event], config: dict | None = None) -> list[Finding]:
    """Run every enabled rule over chronologically ordered events."""
    config = config or {}
    # Older stores can contain records restored from other machines. Never use
    # one machine's lock, boot or sign-in as context for another machine.
    by_computer: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in sorted(events, key=lambda e: e.timestamp):
        host = event.computer.strip().casefold()
        unknown = host in ("", "-", "unknown")
        by_computer[host, event.event_uid if unknown else ""].append(event)
    findings: list[Finding] = []
    for rule in RULES:
        rc = config.get(rule.rule_id, {})
        if not rc.get("enabled", True):
            continue
        params = {**rule.params, **{k: v for k, v in rc.items() if k in rule.params}}
        for group in by_computer.values():
            findings.extend(rule.evaluate(group, params))
    findings.sort(key=lambda f: (-f.severity.rank, f.first_seen))
    return findings

