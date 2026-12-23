"""Transparent, documented rules. Each finding names the evidence behind it and what it cannot prove."""

from __future__ import annotations

import ntpath
import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta

from app.core.timeutil import format_local, format_local_time
from app.forensics.correlation.timeline import review_locks
from app.forensics.normalization.normalizer import (
    HUMAN_LOGON_TYPES,
    THREAT_ACTIONS,
    THREAT_HANDLED,
    defender_setting,
    describe_usb_id,
    firewall_networks,
    firewall_switch,
    is_service_account,
    threat_file,
)
from app.forensics.sources import DEFENDER_PROVIDER, FIREWALL_PROVIDER, OBSERVER, SECURITY, SYSMON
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


def _sid(event: Event) -> str:
    sid = event.fields.get("TargetUserSid", "").strip().upper()
    return "" if sid == "S-1-0-0" or not re.fullmatch(r"S-1-\d+(?:-\d+)+", sid) else sid


def _sign_ins(events: list[Event]) -> Iterator[tuple[str, Event]]:
    """Resolve a missing target SID only when its qualified name is unambiguous on this PC.

    The key is empty when the record names no account, or one that cannot be told from another.
    """
    known: dict[str, set[str]] = defaultdict(set)
    attempts = []
    for event in events:
        if event.provider != SEC or event.event_id not in (4624, 4625):
            continue
        name = (event.account or "").strip().casefold()
        domain, _, user = name.rpartition("\\")
        if domain in ("", "-", "unknown") or user in ("", "-", "unknown"):
            name = ""
        sid = _sid(event)
        if name and sid:
            known[name].add(sid)
        attempts.append((name, sid, event))

    for name, sid, event in attempts:
        if sid:
            yield sid, event
        elif name and len(known[name]) <= 1:
            yield next(iter(known[name]), name), event
        else:
            yield "", event


def _until(first: datetime, last: datetime) -> str:
    """The end of a stretch of time. The date is repeated when it ended on another day."""
    same_day = first.astimezone().date() == last.astimezone().date()
    return format_local_time(last) if same_day else format_local(last)


def _when(first: datetime, last: datetime) -> str:
    return f"at {format_local(first)}" if first == last else f"between {format_local(first)} and {_until(first, last)}"


def _listed(items: Iterable[str], limit: int = 4) -> str:
    names = list(dict.fromkeys(items))
    shown = names[:limit]
    if len(names) > limit:
        shown.append(f"{len(names) - limit} more")
    return shown[0] if len(shown) == 1 else ", ".join(shown[:-1]) + " and " + shown[-1]


def _logon_type(e: Event) -> int | None:
    try:
        return int(e.fields.get("LogonType", ""))
    except ValueError:
        return None


# --- R001 ---------------------------------------------------------------------------------------

_Attempt = tuple[str, Event]


def _runs(attempts: list[_Attempt], window: timedelta, need: int, *, distinct: bool = False) -> Iterator[list[_Attempt]]:
    """Runs of attempts that once reach `need` within `window`, whole until a pause longer than `window`.

    With `distinct`, different account names are counted instead of attempts.
    """
    counts: Counter[str] = Counter()
    first = i = 0
    while i < len(attempts):
        key, event = attempts[i]
        counts[key if distinct else ""] += 1
        while event.timestamp - attempts[first][1].timestamp > window:
            old = attempts[first][0] if distinct else ""
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
            first += 1
        reached = sum(1 for k in counts if k) if distinct else counts[""]
        if reached >= need:
            while i + 1 < len(attempts) and attempts[i + 1][1].timestamp - attempts[i][1].timestamp <= window:
                i += 1
            yield attempts[first : i + 1]
            first = i + 1
            counts.clear()
        i += 1


def _origins(failures: list[Event]) -> list[str]:
    found = (e.fields.get("IpAddress", "").strip() for e in failures)
    return list(dict.fromkeys(ip for ip in found if ip not in ("", "-", "127.0.0.1", "::1")))


def _failed_finding(run: list[_Attempt], title: str, detail: str, **changes) -> Finding:
    events = [e for _, e in run]
    first, last = events[0].timestamp, events[-1].timestamp
    origins = _origins(events)
    where = f" The attempts came from {_listed(origins)}." if origins else ""
    return Finding(**{
        "rule_id": "R001", "rule_name": "Repeated failed sign-ins", "title": title,
        "explanation": f"Windows recorded {len(events)} failed sign-ins {detail} between "
                       f"{format_local_time(first) if _until(first, last) == format_local_time(last) else format_local(first)} "
                       f"and {_until(first, last)}.{where}",
        "severity": Severity.MEDIUM, "first_seen": first, "last_seen": last,
        "event_uids": [e.event_uid for e in events],
        "limitations": "Mistyped passwords, a saved password that changed, or a misconfigured app also "
                       "produce repeated failures. This is not evidence of an attack by itself.",
        "review": "Check the failure reasons and whether the attempts came from this computer or the network.",
    } | changes)


def _many_names(run: list[_Attempt], signed_in: list[Event], window: timedelta) -> Finding:
    """One password tried on many accounts leaves few failures on each, so the names are counted instead."""
    events = [e for _, e in run]
    names = {key for key, _ in run if key}
    finding = _failed_finding(run, f"{len(run)} failed sign-in attempts across {len(names)} account names",
                              f"for {len(names)} different account names",
                              limitations="A shared computer, a misconfigured app or a scan of the network can also try "
                                          "many names. The records do not show who made the attempts or whether a person did.",
                              review="Check whether these account names and addresses are known to you.")
    origins = set(_origins(events))
    entered = [e for e in signed_in if e.fields.get("IpAddress", "").strip() in origins
               and events[0].timestamp <= e.timestamp <= events[-1].timestamp + window]
    if entered:
        first = entered[0]
        finding.severity = Severity.HIGH
        finding.last_seen = max(finding.last_seen, entered[-1].timestamp)
        finding.event_uids += [e.event_uid for e in entered]
        finding.explanation += (f" A sign-in for {_listed(e.account or 'an unknown account' for e in entered)} from the same "
                                f"address succeeded at {_until(events[0].timestamp, first.timestamp)}.")
        finding.review = "Confirm that you recognise the sign-in that succeeded. If you do not, change that password."
    return finding


def repeated_failed_logons(events: list[Event], p: dict) -> list[Finding]:
    threshold, window = int(p["threshold"]), timedelta(minutes=int(p["window_minutes"]))
    attempts = list(_sign_ins(events))
    failures = [(key, e) for key, e in attempts if e.event_id == 4625]
    if len(failures) < threshold:
        return []
    signed_in = [e for _, e in attempts if e.event_id == 4624 and not is_service_account(e.account)]
    rule = f" (threshold: {threshold} within {int(p['window_minutes'])} minutes)"
    findings, used = [], set()
    # One happening is one finding: whatever a wider run already covers is not reported again.
    for run in _runs(failures, window, max(2, threshold), distinct=True):
        findings.append(_many_names(run, signed_in, window))
        used.update(e.event_uid for _, e in run)
    by_account: dict[str, list[_Attempt]] = defaultdict(list)
    for key, e in failures:
        if e.event_uid not in used:
            by_account[key].append((key, e))
    for key, group in by_account.items():
        for run in _runs(group, window, threshold):
            if key:
                findings.append(_failed_finding(
                    run, f"{len(run)} failed sign-in attempts for {run[0][1].account or 'an unknown account'}",
                    f"for the same account{rule}"))
            else:
                findings.append(_failed_finding(
                    run, f"{len(run)} failed sign-in attempts without a confirmed account",
                    f"that do not name an account Marked can confirm{rule}",
                    limitations="They may concern one account or several. Windows leaves the name out when it was never "
                                "sent or could not be checked, which also happens with mistyped names and some apps."))
    return findings


# --- R002 ---------------------------------------------------------------------------------------

def success_after_failures(events: list[Event], p: dict) -> list[Finding]:
    min_failures, window = int(p["min_failures"]), timedelta(minutes=int(p["window_minutes"]))
    recent: dict[str, list[Event]] = defaultdict(list)
    findings = []
    for key, e in _sign_ins(events):
        if not key:
            continue  # without a confirmed account, a failure and a success cannot be joined
        if e.event_id == 4625:
            recent[key].append(e)
        elif e.event_id == 4624 and _logon_type(e) in HUMAN_LOGON_TYPES:
            prior = [f for f in recent.get(key, []) if e.timestamp - f.timestamp <= window]
            if len(prior) >= min_failures:
                findings.append(Finding(
                    rule_id="R002", rule_name="Sign-in after failures",
                    title=f"Successful sign-in for {e.account} after {len(prior)} failed attempts",
                    explanation=(
                        f"A successful sign-in at {_until(prior[0].timestamp, e.timestamp)} followed {len(prior)} failed "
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

_BOUNDARY = timedelta(seconds=10)  # Windows writes the unlocking sign-in up to a few seconds before the unlock
_WAKE = timedelta(minutes=2)


def _notable_while_locked(e: Event) -> bool:
    if e.background:
        return False
    if e.category in (Category.AUTHENTICATION, Category.PROCESS, Category.DEVICE, Category.SERVICE, Category.AUDIT):
        return True
    if e.category == Category.PROTECTION:
        return e.severity.rank >= Severity.MEDIUM.rank  # a detection, or protection turned off
    if e.category == Category.SESSION:
        # the lock/unlock records themselves are the interval boundaries
        return not ((e.channel == SECURITY and e.event_id in (4800, 4801)) or e.channel == OBSERVER)
    return False


def _same_person(a: Event, b: Event) -> bool | None:
    """None when the records cannot settle it, for example an online account against its local name."""
    if _sid(a) and _sid(b):
        return _sid(a) == _sid(b)
    names = [(e.account or "").strip().casefold() for e in (a, b)]
    if not all(names) or any(n.startswith(("microsoftaccount\\", "azuread\\")) for n in names):
        return None
    return names[0] == names[1]


def _belongs_to_boundary(e: Event, start: Event, end: Event) -> bool:
    """The sign-in that performed the unlock, or the owner's own session leaving and coming back.

    Only close to the boundary, only on this computer, and never for a different account.
    """
    leaving = e.timestamp - start.timestamp <= _BOUNDARY
    returning = end.timestamp - e.timestamp <= _BOUNDARY
    if e.channel == SECURITY and e.event_id in (4624, 4634) and returning:
        if _origins([e]):
            return False
        same = _same_person(e, end)
        return same is not False if _logon_type(e) in (7, 13) else bool(same) and _logon_type(e) in (2, 11)
    if e.channel.endswith("LocalSessionManager/Operational") and e.fields.get("Address", "LOCAL") in ("", "LOCAL"):
        return (e.event_id == 24 and leaving or e.event_id == 25 and returning) and _same_person(e, end) is not False
    return False


def _device(e: Event) -> str:
    return (e.fields.get("DeviceInstanceId") or e.fields.get("ParentId") or "").casefold()


def locked_session_activity(events: list[Event], _p: dict) -> list[Finding]:
    findings = []
    times = [e.timestamp for e in events]  # events arrive sorted (see evaluate)
    by_uid = {e.event_uid: e for e in events}
    wakes = [e.timestamp for e in events if (e.provider, e.event_id) in (
        ("Microsoft-Windows-Kernel-Power", 107), ("Microsoft-Windows-Kernel-Power", 507),
        ("Microsoft-Windows-Power-Troubleshooter", 1))]
    first_seen: dict[str, datetime] = {}
    for e in events:
        if e.category == Category.DEVICE and _device(e):
            first_seen.setdefault(_device(e), e.timestamp)

    def found_again(e: Event) -> bool:
        """Waking makes Windows announce every attached device again."""
        i = bisect_right(wakes, e.timestamp) - 1
        return (e.category == Category.DEVICE and i >= 0 and e.timestamp - wakes[i] <= _WAKE
                and first_seen.get(_device(e), e.timestamp) < wakes[i])

    for iv in review_locks(events)[0]:
        begin, end_record = by_uid[iv.start_uid], by_uid[iv.end_uid]
        inside = events[bisect_right(times, iv.start) : bisect_left(times, iv.end)]
        candidates = [e for e in inside if _notable_while_locked(e) and not _belongs_to_boundary(e, begin, end_record)]
        again = [e for e in candidates if found_again(e)]
        notable = [e for e in candidates if not found_again(e)]
        if not notable:
            continue
        background = sum(1 for e in inside if e.background)
        kinds = sorted({e.category.label.lower() for e in notable})
        # Updates install services at night, when the computer is locked. On its own that is ordinary.
        only_services = all(e.category == Category.SERVICE for e in notable)
        findings.append(Finding(
            rule_id="R004", rule_name="Activity while locked",
            title=f"{len(notable)} notable record{'s' if len(notable) != 1 else ''} while the workstation was locked",
            explanation=(
                f"The workstation was recorded as locked from {format_local(iv.start, seconds=False)} to "
                f"{_until(iv.start, iv.end)}. During that time Windows "
                f"recorded {', '.join(kinds)} activity. "
                + (f"{background} further record{'s' if background != 1 else ''} were routine background "
                   "activity and are not counted. " if background else "")
                + (f"{len(again)} device record{'s' if len(again) != 1 else ''} right after the computer woke "
                   "came from devices seen earlier and are not counted." if again else "")
            ).strip(),
            severity=Severity.LOW if only_services else Severity.MEDIUM,
            first_seen=notable[0].timestamp, last_seen=notable[-1].timestamp,
            event_uids=[iv.start_uid, iv.end_uid] + [e.event_uid for e in notable],
            limitations="Scheduled tasks, updates and other software run while a computer is locked. "
                        "A record during a locked period does not mean a person used the computer.",
            review="Review each listed record and whether it matches something you expected.",
        ))
    return findings


# --- R005 ---------------------------------------------------------------------------------------

# Places where a program is unusual, because downloads, attachments and scripts land there.
_UNUSUAL = re.compile(
    r"\\(?:appdata\\local\\temp|windows\\temp|users\\public|downloads|\$recycle\.bin|perflogs)\\"
    r"|^[a-z]:\\users\\[^\\]+\\(?:onedrive[^\\]*\\)?(?:desktop|documents|pictures|music|videos)\\"
    r"|\\start menu\\programs\\startup\\"
    r"|^[a-z]:\\users\\[^\\]+\\[^\\]+$"  # directly in the profile, AppData or ProgramData, not in an app's folder
    r"|\\appdata\\(?:local|locallow|roaming)\\[^\\]+$"
    r"|^[a-z]:\\programdata\\[^\\]+$")
# Places where ordinary apps live that need no administrator to be written.
_OPEN = re.compile(r"^[a-z]:\\(?:users|programdata)\\")


def _program_path(e: Event) -> str:
    if e.category != Category.PROCESS:
        return ""
    field = {SECURITY: "NewProcessName", SYSMON: "Image"}.get(e.channel)
    return (e.fields.get(field) or "").strip().strip('"') if field else ""


def unusual_process_location(events: list[Event], _p: dict) -> list[Finding]:
    paths = [(path, path.casefold(), e) for e in events if (path := _program_path(e))]
    system = Counter(low[:2] for _, low, _ in paths if low[1:3] == ":\\" and low[2:].startswith("\\windows\\"))
    system_drive = system.most_common(1)[0][0] if system else "c:"
    unusual: dict[str, list[tuple[str, Event]]] = defaultdict(list)
    ordinary: dict[str, list[tuple[str, Event]]] = defaultdict(list)
    for path, low, e in paths:
        if _UNUSUAL.search(low):
            unusual[low].append((path, e))
        elif "\\" in low and not e.background and (_OPEN.match(low) or low[:2] != system_drive):
            ordinary[low].append((path, e))
    findings = []
    for group in unusual.values():
        path, runs = group[0][0], [e for _, e in group]
        findings.append(Finding(
            rule_id="R005", rule_name="Program run from a user-writable folder",
            title=f"{runs[0].process_name or path} ran from a user-writable folder",
            explanation=f"{path} was started {len(runs)} time{'s' if len(runs) != 1 else ''}. Programs in temporary, "
                        "download, desktop or public folders are worth a second look because any process can write there.",
            severity=Severity.LOW, first_seen=runs[0].timestamp, last_seen=runs[-1].timestamp,
            event_uids=[e.event_uid for e in runs],
            limitations="Installers and many legitimate tools run from these folders. The location alone does "
                        "not make a program malicious.",
            review="Check whether you recognise the program. If not, scan the file with your security software.",
        ))
    if ordinary:
        runs = sorted((e for group in ordinary.values() for _, e in group), key=lambda e: e.timestamp)
        names = _listed((ntpath.basename(group[0][0]) for group in ordinary.values()), 6)
        n = len(ordinary)
        findings.append(Finding(
            rule_id="R005", rule_name="Program run from a user-writable folder",
            title=f"{n} program{'s' if n != 1 else ''} ran from personal app folders or another drive",
            explanation=f"{names} ran from AppData, ProgramData, a user folder or a drive other than "
                        f"{system_drive.upper()}. Many apps install there, and so can anything that has no administrator rights.",
            severity=Severity.INFO, first_seen=runs[0].timestamp, last_seen=runs[-1].timestamp,
            event_uids=[e.event_uid for e in runs],
            limitations="This is a normal place for apps. Marked lists them so the check does not hide what it skipped. "
                        "It cannot tell a wanted app from an unwanted one.",
            review="Check whether you recognise each program name.",
        ))
    return findings


# --- R006 ---------------------------------------------------------------------------------------

_DEVICE_PAUSE = timedelta(minutes=30)


def _device_name(e: Event) -> str:
    if e.fields.get("DeviceInstanceId"):
        return describe_usb_id(e.fields["DeviceInstanceId"]).replace("USB storage ", "").strip("'")
    return " ".join(x.strip() for x in (e.fields.get("Manufacturer"), e.fields.get("Model")) if x and x.strip()) or "unnamed device"


def device_activity(events: list[Event], p: dict) -> list[Finding]:
    boot_window = timedelta(minutes=int(p["startup_minutes"]))
    boots = sorted(e.timestamp for e in events if e.provider == "Microsoft-Windows-Kernel-General" and e.event_id == 12)
    groups: list[tuple[datetime | None, list[Event]]] = []  # (boot, records), or no boot while running
    latest: dict[datetime | None, int] = {}
    for e in events:
        if e.category != Category.DEVICE:
            continue
        i = bisect_right(boots, e.timestamp) - 1  # latest boot at or before the record
        started = boots[i] if i >= 0 and e.timestamp - boots[i] <= boot_window else None
        at = latest.get(started)
        if at is None or (started is None and e.timestamp - groups[at][1][-1].timestamp > _DEVICE_PAUSE):
            latest[started] = len(groups)
            groups.append((started, [e]))
        else:
            groups[at][1].append(e)
    findings = []
    for started, records in groups:
        count = f"{len(records)} USB device record{'s' if len(records) != 1 else ''}"
        names = f" Devices: {_listed(map(_device_name, records))}."
        common = {"rule_id": "R006", "rule_name": "Device activity", "severity": Severity.INFO,
                  "first_seen": records[0].timestamp, "last_seen": records[-1].timestamp,
                  "event_uids": [e.event_uid for e in records]}
        if started is None:
            findings.append(Finding(
                title=f"{count} while Windows was running",
                explanation="USB devices were configured, started, removed from configuration, or reported as storage "
                            f"outside the first minutes after startup.{names}",
                limitations="Device records also appear when a device wakes, is reset by its driver, or after a "
                            "driver update. They are not proof that someone physically connected a device.",
                review="Check whether the device names match hardware you use.", **common))
        else:
            findings.append(Finding(
                title=f"{count} during startup",
                explanation="These were recorded shortly after Windows started, which usually means already-attached "
                            f"devices being detected, not new connections.{names}",
                limitations="Startup timing is a heuristic.", **common))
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

_ONE_RESTART = timedelta(minutes=10)


def unexpected_shutdown(events: list[Event], _p: dict) -> list[Finding]:
    """Windows writes up to two records about one unclean restart. They are one finding, two restarts are two."""
    restarts: list[list[Event]] = []
    booted = None
    for e in events:
        if e.provider == "Microsoft-Windows-Kernel-General" and e.event_id == 12:
            booted = e.timestamp
        elif (e.provider, e.event_id) in (("Microsoft-Windows-Kernel-Power", 41), ("EventLog", 6008)):
            last = restarts[-1] if restarts else None
            if (last and e.timestamp - last[0].timestamp <= _ONE_RESTART
                    and e.event_id not in {x.event_id for x in last}
                    and not (booted and booted > last[0].timestamp)):
                last.append(e)
            else:
                restarts.append([e])
    findings = []
    for records in restarts:
        reported = next((e.description for e in records if e.event_id == 6008 and " at " in e.description), "")
        findings.append(Finding(
            rule_id="R008", rule_name="Unexpected shutdown",
            title="Windows did not shut down cleanly",
            explanation=f"{len(records)} record{'s' if len(records) != 1 else ''} describe{'s' if len(records) == 1 else ''} "
                        f"one restart without a clean shutdown, written at {format_local(records[0].timestamp)}."
                        + (f" {reported}." if reported else ""),
            severity=Severity.INFO, first_seen=records[0].timestamp, last_seen=records[-1].timestamp,
            event_uids=[e.event_uid for e in records],
            limitations="Power loss, a crash, a forced power-off or a drained battery all produce this record. "
                        "Activity just before an unclean shutdown may not have been logged.",
        ))
    return findings


# --- R009 ---------------------------------------------------------------------------------------

def _number(text: str | None) -> int | None:
    try:
        return int(text or "", 0)
    except ValueError:
        return None


def defender_detection(events: list[Event], _p: dict) -> list[Finding]:
    """One finding per named threat, with what Defender reported about every detection of it."""
    by_name: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.provider == DEFENDER_PROVIDER and e.event_id in (1006, 1015, 1116, 1117, 1118, 1119):
            by_name[e.fields.get("Threat Name") or "an unnamed item"].append(e)
    findings = []
    for name, records in by_name.items():
        latest: dict[str, Event | None] = {}  # the last action Defender recorded for each detection
        for e in records:
            detection = e.fields.get("Detection ID") or e.event_uid
            latest[detection] = e if e.event_id in (1117, 1118, 1119) else latest.get(detection)
        outcomes = Counter()
        for e in latest.values():
            action = _number(e.fields.get("Action ID")) if e else None
            if e is None:
                outcomes["no action recorded"] += 1
            elif e.event_id != 1117 or _number(e.fields.get("Error Code")):
                outcomes["action failed"] += 1
            else:
                outcomes[THREAT_ACTIONS.get(action, "unnamed action")] += 1
        handled = {THREAT_ACTIONS[a] for a in THREAT_HANDLED}
        open_cases = sum(n for outcome, n in outcomes.items() if outcome not in handled)
        chosen = set(outcomes) - handled <= {"allowed"}
        severity = Severity.HIGH if open_cases and not chosen else Severity.MEDIUM
        files = [f for e in records if (f := threat_file(e.fields))]
        result = ", ".join(outcome if len(latest) == 1 else f"{n} {outcome}" for outcome, n in outcomes.most_common())
        findings.append(Finding(
            rule_id="R009", rule_name="Defender detection",
            title=f"Microsoft Defender detected {name}" + (f" ({len(latest)} times)" if len(latest) > 1 else ""),
            explanation=f"Defender recorded {len(latest)} detection{'s' if len(latest) != 1 else ''} of '{name}' "
                        f"{_when(records[0].timestamp, records[-1].timestamp)}. "
                        f"{f'Files: {_listed(files)}. ' if files else ''}Last recorded result: {result}.",
            severity=severity, first_seen=records[0].timestamp, last_seen=records[-1].timestamp,
            event_uids=[e.event_uid for e in records],
            limitations="A detection can be wrong, and it does not show whether the file was opened before Defender saw it. "
                        "A missing action record does not prove that nothing was done.",
            review="Compare the file and time with what you were doing, then open Protection history in Windows Security.",
        ))
    return findings


# --- R010 ---------------------------------------------------------------------------------------

_BRIEF = timedelta(minutes=5)


def protection_reduced(events: list[Event], _p: dict) -> list[Finding]:
    """Real-time protection or the firewall turned off, and exclusions added. Each kind is one finding."""
    findings = []

    def add(title: str, explanation: str, records: list[Event], severity: Severity, limits: str) -> None:
        findings.append(Finding(
            rule_id="R010", rule_name="Protection reduced", title=title, explanation=explanation, severity=severity,
            first_seen=records[0].timestamp, last_seen=records[-1].timestamp, event_uids=[e.event_uid for e in records],
            limitations=limits, review="Check whether you, an installer or whoever manages this computer made the change.",
        ))

    def periods(switches: list[tuple[Event, bool]]) -> tuple[list[str], list[Event], bool]:
        """Every 'off' with the 'on' that ended it. The last value says whether each one ended within minutes."""
        spans, used, brief, off = [], [], True, None
        for e, on in switches:
            if not on and off is None:
                off = e
                used.append(e)
            elif on and off is not None:
                spans.append(f"{format_local(off.timestamp)} to {format_local(e.timestamp)}")
                brief &= e.timestamp - off.timestamp <= _BRIEF
                used.append(e)
                off = None
        if off is not None:
            spans.append(f"{format_local(off.timestamp)}, with no later record of it being turned on")
            brief = False
        return spans, used, brief

    shield = [(e, e.event_id == 5000) for e in events if e.provider == DEFENDER_PROVIDER and e.event_id in (5000, 5001)]
    spans, used, brief = periods(shield)
    if spans:
        add("Microsoft Defender real-time protection was off", f"Off from {_listed(spans)}.", used,
            Severity.LOW if brief else Severity.MEDIUM,
            "Another antivirus product, an update or an administrator can cause this. The record does not name who did it.")
    by_network: dict[str, list[tuple[Event, bool]]] = defaultdict(list)
    for e in events:
        if e.provider == FIREWALL_PROVIDER and (on := firewall_switch(e.event_id, e.fields)) is not None:
            by_network[firewall_networks(e.fields.get("Profiles"))].append((e, on))
    for network, switches in by_network.items():
        spans, used, brief = periods(switches)
        if spans:
            who = _listed(e.account or "an unknown account" for e in used)
            add(f"Windows Firewall was off for {network}", f"Off from {_listed(spans)}. Changed by {who}.", used,
                Severity.LOW if brief else Severity.MEDIUM,
                "Another security product can turn this firewall off and use its own. The account does not show who was "
                "at the keyboard.")
    excluded = []
    for e in events:
        if e.provider == DEFENDER_PROVIDER and e.event_id == 5007:
            setting = defender_setting(e.fields)
            if setting and setting[0] == "exclusion" and setting[3]:
                excluded.append((e, f"{setting[2]} ({setting[1]})"))
    if excluded:
        n = len(excluded)
        add(f"Microsoft Defender was told to skip {n} item{'s' if n != 1 else ''}",
            f"Exclusions added: {_listed(what for _, what in excluded)}.", [e for e, _ in excluded], Severity.MEDIUM,
            "Developer tools, games and backup programs add exclusions too. The record does not name who did it.")
    return findings


# --- R011 ---------------------------------------------------------------------------------------

def recording_interrupted(events: list[Event], _p: dict) -> list[Finding]:
    """Quit tried without the owner, and Marked ended from outside. Both leave a record, and both can be innocent."""
    findings = []
    own = [e for e in events if e.channel == OBSERVER and e.event_id > 100]

    def add(title: str, explanation: str, records: list[Event], severity: Severity, limits: str) -> None:
        findings.append(Finding(
            rule_id="R011", rule_name="Marked interrupted", title=title, explanation=explanation, severity=severity,
            first_seen=records[0].timestamp, last_seen=records[-1].timestamp, event_uids=[e.event_uid for e in records],
            limitations=limits, review="Check whether it was you. Compare the time with sign-ins and unlocks around it.",
        ))

    # A shared computer is not a shared Marked session. Never join anonymous observers.
    def owner(e: Event) -> str:
        return (e.account or "").strip().casefold() or e.event_uid

    tries: list[list[Event]] = []
    recent: dict[str, list[Event]] = {}
    for e in own:
        if e.event_id == 104:
            group = recent.get(owner(e))
            if not group or e.timestamp - group[0].timestamp > timedelta(hours=1):
                group = recent[owner(e)] = []
                tries.append(group)
            group.append(e)
    for group in tries:
        n = len(group)
        add(f"Quit Marked was tried {n} time{'s' if n != 1 else ''} without Windows verification",
            f"Windows did not verify the owner {_when(group[0].timestamp, group[-1].timestamp)}. Marked declined to quit.", group, Severity.MEDIUM,
            "Cancelling the Windows question is recorded the same way as a wrong PIN. The record does not show who was "
            "at the keyboard.")
    next_lifecycle: dict[str, Event] = {}
    next_power_loss = None
    for e in reversed(events):
        if (e.provider, e.event_id) in (("Microsoft-Windows-Kernel-Power", 41), ("EventLog", 6008)):
            next_power_loss = e.timestamp
        if e.channel != OBSERVER or e.event_id not in (101, 102, 103, 105, 106, 107):
            continue
        later = next_lifecycle.get(owner(e))
        next_lifecycle[owner(e)] = e
        if e.event_id != 105:
            continue
        opened = later if later and later.event_id == 101 else None
        if opened and next_power_loss and next_power_loss <= opened.timestamp:
            continue  # the computer itself went down, which has a finding of its own
        same_run = e.fields.get("same_windows_run") == "yes"
        add("Marked stopped without being quit",
            f"Marked was last working at {format_local(e.timestamp)}"
            + (f" and was opened again at {format_local(opened.timestamp)}" if opened else "") + ". "
            + ("The Windows boot identifier was unchanged. " if same_run else "")
            + "Session tracking may have a gap.",
            [e, *([opened] if opened else [])], Severity.MEDIUM if same_run else Severity.LOW,
            "Task Manager, a crash or a power cut can cause this. The last check-in is not an exact stop time. Sleep or a clock change can affect it.")
    return findings


RULES: tuple[RuleInfo, ...] = (
    RuleInfo("R001", "Repeated failed sign-ins", "Several failed sign-ins for one account, or across many accounts, within a short window.",
             {"threshold": 5, "window_minutes": 10}, repeated_failed_logons),
    RuleInfo("R002", "Sign-in after failures", "A successful interactive sign-in shortly after failed attempts.",
             {"min_failures": 3, "window_minutes": 30}, success_after_failures),
    RuleInfo("R003", "Event log cleared", "Security log cleared (1102) or another log cleared (104).", {}, log_cleared),
    RuleInfo("R004", "Activity while locked", "Sign-in, process, device or service records inside a locked period.",
             {}, locked_session_activity),
    RuleInfo("R005", "Program run from a user-writable folder", "Process starts from Temp, Downloads, Desktop, Documents, Public and similar. "
             "Personal app folders and other drives are listed together as information.",
             {}, unusual_process_location),
    RuleInfo("R006", "Device activity", "USB device records, separated into startup and running.",
             {"startup_minutes": 3}, device_activity),
    RuleInfo("R007", "New service installed", "Service installation records (7045).", {}, service_installed),
    RuleInfo("R008", "Unexpected shutdown", "Kernel-Power 41 or EventLog 6008.", {}, unexpected_shutdown),
    RuleInfo("R009", "Defender detection", "Microsoft Defender detections, with the last action it recorded for each.", {},
             defender_detection),
    RuleInfo("R010", "Protection reduced", "Real-time protection or the firewall turned off, or a Defender exclusion added.",
             {}, protection_reduced),
    RuleInfo("R011", "Marked interrupted", "Quit Marked chosen without Windows verification, or Marked ended without Quit.",
             {}, recording_interrupted),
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

