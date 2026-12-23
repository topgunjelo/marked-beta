"""Timestamp handling. Everything is stored in UTC; local time is derived per instant so DST is correct."""

from __future__ import annotations

import re
from datetime import UTC, datetime

_FRACTION = re.compile(r"\.(\d+)")


def parse_system_time(value: str) -> datetime:
    """Parse an Event Log SystemTime such as '2026-11-20T13:12:06.5000000Z' into an aware UTC datetime.

    Windows emits up to 7 fractional digits (100 ns ticks); Python keeps microseconds, so extra
    digits are truncated, not rounded, to avoid moving an event into the next second.
    """
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = _FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], text, count=1)
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def to_utc_iso(dt: datetime) -> str:
    """Fixed-width, lexically sortable UTC string used as the storage format."""
    if dt.tzinfo is None:
        raise ValueError("naive datetimes are not accepted; attach a timezone first")
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def from_utc_iso(text: str) -> datetime:
    return parse_system_time(text)


def to_local_iso(dt: datetime) -> str:
    """Local wall-clock time with the UTC offset that applied at that instant."""
    return dt.astimezone().isoformat(timespec="seconds")


def utc_now() -> datetime:
    return datetime.now(UTC)


def format_local(dt: datetime, seconds: bool = True) -> str:
    local = dt.astimezone()
    return local.strftime("%d %b %Y  %H:%M:%S" if seconds else "%d %b %Y  %H:%M")


def utc_offset(dt: datetime) -> str:
    """The offset that applied at that instant, such as 'UTC+08:00'."""
    text = dt.astimezone().strftime("%z")
    return f"UTC{text[:3]}:{text[3:5]}"


def format_period(start: datetime, end: datetime) -> str:
    """Both ends as they are used. Seconds appear when leaving them out would hide something."""
    seconds = any(t.astimezone().second or t.microsecond for t in (start, end))
    return f"{format_local(start, seconds)} to {format_local(end, seconds)}"


def format_local_time(dt: datetime) -> str:
    return dt.astimezone().strftime("%H:%M:%S")


def xpath_time(dt: datetime) -> str:
    """Format for Event Log XPath TimeCreated comparisons."""
    return to_utc_iso(dt)
