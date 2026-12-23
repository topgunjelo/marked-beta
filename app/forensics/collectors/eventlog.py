"""Read the Windows Event Log through the native Evt* API (wevtapi via pywin32).

Queries are incremental: each spec remembers the highest EventRecordID it has stored and asks
Windows only for newer records, so the full log is never rescanned.
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime

from app.core.timeutil import xpath_time
from app.forensics.parsers.event_xml import EventParseError, parse_event_xml
from app.forensics.sources import SourceSpec
from app.models.source import SourceState

log = logging.getLogger(__name__)

ERROR_ACCESS_DENIED = 5
ERROR_EVT_CHANNEL_NOT_FOUND = 15007
ERROR_NO_MORE_ITEMS = 259

if sys.platform == "win32":
    import pywintypes
    import win32evtlog
else:  # pragma: no cover - Marked only collects on Windows
    pywintypes = None
    win32evtlog = None


class EventLogUnavailable(Exception):
    def __init__(self, state: SourceState, message: str, winerror: int | None = None):
        super().__init__(message)
        self.state = state
        self.winerror = winerror


def _classify(exc: Exception, channel: str) -> EventLogUnavailable:
    code = getattr(exc, "winerror", None)
    if code == ERROR_ACCESS_DENIED:
        return EventLogUnavailable(
            SourceState.ACCESS_DENIED,
            f"Marked cannot read the {channel} log. Additional permissions are required.",
            code,
        )
    if code == ERROR_EVT_CHANNEL_NOT_FOUND:
        return EventLogUnavailable(SourceState.NOT_INSTALLED, f"The {channel} log does not exist on this computer.", code)
    return EventLogUnavailable(SourceState.ERROR, f"Reading the {channel} log failed: {exc}", code)


def build_xpath(spec: SourceSpec, after_record: int | None = None,
                start: datetime | None = None, end: datetime | None = None) -> str:
    ids = " or ".join(f"EventID={i}" for i in spec.event_ids)
    parts = [f"Provider[@Name='{spec.provider}']", f"({ids})"]
    if after_record is not None:
        parts.append(f"EventRecordID > {int(after_record)}")
    if start is not None:
        parts.append(f"TimeCreated[@SystemTime >= '{xpath_time(start)}']")
    if end is not None:
        parts.append(f"TimeCreated[@SystemTime <= '{xpath_time(end)}']")
    return f"*[System[{' and '.join(parts)}]]"


@dataclass(frozen=True, slots=True)
class UnreadableRecord:
    channel: str


def read_entries(channel: str, xpath: str, max_records: int, reverse: bool = False, *,
                 file: bool = False) -> Iterator[str | UnreadableRecord]:
    """Keep an unreadable row in the stream so bounded queries and coverage count it. With file, channel is the
    path of a copy that Windows made."""
    if win32evtlog is None:
        raise EventLogUnavailable(SourceState.ERROR, "Windows Event Log is only available on Windows.")
    flags = (win32evtlog.EvtQueryFilePath if file else win32evtlog.EvtQueryChannelPath) | (
        win32evtlog.EvtQueryReverseDirection if reverse else win32evtlog.EvtQueryForwardDirection
    )
    try:
        handle = win32evtlog.EvtQuery(channel, flags, xpath, None)
    except pywintypes.error as exc:
        raise _classify(exc, "copied" if file else channel) from exc
    produced = 0
    while produced < max_records:
        try:
            batch = win32evtlog.EvtNext(handle, min(256, max_records - produced), -1, 0)
        except pywintypes.error as exc:
            if exc.winerror == ERROR_NO_MORE_ITEMS:
                return
            raise _classify(exc, channel) from exc
        if not batch:
            return
        for evt in batch:
            produced += 1
            try:
                xml = win32evtlog.EvtRender(evt, win32evtlog.EvtRenderEventXml)
            except pywintypes.error as exc:
                log.warning("Could not render a record from %s: %s", channel, exc)
                yield UnreadableRecord(channel)
                continue
            yield xml


def read_records(channel: str, xpath: str, max_records: int, reverse: bool = False) -> Iterator[str]:
    for entry in read_entries(channel, xpath, max_records, reverse):
        if isinstance(entry, UnreadableRecord):
            raise EventLogUnavailable(SourceState.ERROR, f"Windows could not provide the contents of a record in {channel}.")
        yield entry


def probe_channel(channel: str) -> tuple[SourceState, str, datetime | None]:
    """Check whether a channel is readable and how far back it reaches."""
    try:
        oldest = next(read_records(channel, "*", 1), None)
    except EventLogUnavailable as exc:
        return exc.state, str(exc), None
    if oldest is None:
        return SourceState.EMPTY, "The log is readable but currently holds no records.", None
    try:
        when = parse_event_xml(oldest).time_created
    except EventParseError:
        when = None
    return SourceState.AVAILABLE, "", when
