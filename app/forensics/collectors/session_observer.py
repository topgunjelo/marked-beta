"""First-party evidence: session notifications Windows delivers to marked while it runs.

Uses WTSRegisterSessionNotification so the main window receives WM_WTSSESSION_CHANGE. This works
without administrator rights and without audit policy, but only covers time when marked is running.
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import platform
import sys
import time
import uuid
from datetime import datetime, timedelta
from functools import cache

from app import COLLECTOR_VERSION
from app.core.timeutil import to_utc_iso, utc_now
from app.forensics.sources import CHANNEL_SOURCE_NAME, OBSERVER
from app.models.event import Category, Event, Severity
from app.storage.repository import Repository

log = logging.getLogger(__name__)

WM_WTSSESSION_CHANGE = 0x02B1
NOTIFY_FOR_THIS_SESSION = 0

WTS_EVENTS = {
    0x1: ("Console connected", "WTS_CONSOLE_CONNECT"),
    0x2: ("Console disconnected", "WTS_CONSOLE_DISCONNECT"),
    0x3: ("Remote session connected", "WTS_REMOTE_CONNECT"),
    0x4: ("Remote session disconnected", "WTS_REMOTE_DISCONNECT"),
    0x5: ("User signed in", "WTS_SESSION_LOGON"),
    0x6: ("User signed out", "WTS_SESSION_LOGOFF"),
    0x7: ("Workstation locked", "WTS_SESSION_LOCK"),
    0x8: ("Workstation unlocked", "WTS_SESSION_UNLOCK"),
}

_GAP = timedelta(minutes=3)


@cache
def boot_identifier() -> str | None:
    """Windows SYSTEM_BOOT_ENVIRONMENT_INFORMATION starts with the boot instance GUID."""
    if sys.platform != "win32":
        return None
    buffer = ctypes.create_string_buffer(32)
    try:
        status = ctypes.windll.ntdll.NtQuerySystemInformation(90, buffer, len(buffer), None)
    except (AttributeError, OSError):
        return None
    if status == 0:
        identifier = uuid.UUID(bytes_le=buffer.raw[:16])
        if identifier.int:
            return str(identifier)
    return None


def register(hwnd: int) -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.wtsapi32.WTSRegisterSessionNotification(ctypes.c_void_p(hwnd), NOTIFY_FOR_THIS_SESSION))
    except OSError:
        log.exception("WTSRegisterSessionNotification failed")
        return False


def unregister(hwnd: int) -> None:
    if sys.platform == "win32":
        try:
            ctypes.windll.wtsapi32.WTSUnRegisterSessionNotification(ctypes.c_void_p(hwnd))
        except OSError:
            pass


def build_event(code: int, session_id: int, when: datetime | None = None, *, tracking_span: int | None = None) -> Event | None:
    if code not in WTS_EVENTS:
        return None
    current = when is None
    when = when or utc_now()
    label, constant = WTS_EVENTS[code]
    user = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}".strip("\\") or None
    context = {"provenance": "wts", "session_id": str(session_id), "constant": constant}
    if tracking_span is not None:
        context["tracking_span"] = str(tracking_span)
    if current:
        context.update(boot_id=boot_identifier() or "unknown", monotonic_seconds=str(time.monotonic()))
    raw = json.dumps({
        **context,
        "observer": "marked session observer",
        "notification": "WM_WTSSESSION_CHANGE",
        "wParam": code,
        "constant": constant,
        "session_id": session_id,
        "received_utc": to_utc_iso(when),
        "observed_by_user": user,
    }, sort_keys=True)
    category = Category.SESSION
    return Event(
        source=CHANNEL_SOURCE_NAME[OBSERVER],
        channel=OBSERVER,
        provider="marked",
        event_id=code,
        record_id=None,
        computer=platform.node(),
        timestamp=when,
        category=category,
        severity=Severity.INFO,
        description=f"{label} (observed by Marked, session {session_id})",
        raw_event=raw,
        account=user,
        fields=context,
        collector_version=COLLECTOR_VERSION,
        collected_at=when,
    )


# --- coverage: when was marked actually running? -----------------------------------------------

def extend_coverage(repo: Repository, now: datetime | None = None) -> None:
    """Called periodically while marked runs, so investigations can say whether it was watching."""
    repo.extend_observer_span(now or utc_now(), _GAP, boot_identifier(), time.monotonic() if now is None else None)


def start_coverage(repo: Repository) -> None:
    repo.start_observer_span(utc_now(), boot_identifier(), time.monotonic())


def coverage_within(repo: Repository, start: datetime, end: datetime) -> timedelta:
    total = timedelta(0)
    covered_until = start
    for a, b in repo.observer_spans(start, end):
        s, e = max(a, covered_until), min(b, end)
        covered_until = max(covered_until, e)
        if e > s:
            total += e - s
    return total
