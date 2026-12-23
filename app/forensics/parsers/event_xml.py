"""Parse Windows Event Log XML (as rendered by EvtRender) into a flat, validated structure."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime

from app.core.text import storable
from app.core.timeutil import parse_system_time

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


# Windows writes names into the log as they are, and XML does not allow these characters. A record nobody can
# read is a good place to hide, so they are carried past the parser and put back.
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
_CARRIER = 0xF0000  # a private plane: control character 7 travels as U+F0007
_CARRIED = re.compile("[\U000f0000-\U000f001f\U000ffffe\U000fffff]")


class EventParseError(ValueError):
    """The XML is not a usable Windows event record."""


@dataclass(slots=True)
class ParsedEvent:
    provider: str
    event_id: int
    record_id: int | None
    channel: str
    computer: str
    time_created: datetime
    level: int | None
    execution_pid: int | None
    user_sid: str | None
    data: dict[str, str] = field(default_factory=dict)
    raw_xml: str = ""


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _int(text: str | None) -> int | None:
    if text is None or text == "":
        return None
    try:
        return int(text, 0) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def _plain(text: str | None) -> str:
    return (text or "").strip()


def _carried(text: str | None) -> str:
    return _CARRIED.sub(lambda m: chr(ord(m[0]) - _CARRIER), text or "").strip()


def parse_event_xml(xml_text: str) -> ParsedEvent:
    if not xml_text or not xml_text.strip():
        raise EventParseError("empty event XML")
    xml_text = storable(xml_text)
    readable, value = xml_text, _plain
    if _CONTROL.search(xml_text) and not _CARRIED.search(xml_text):
        readable = _CONTROL.sub(lambda m: chr(_CARRIER + ord(m[0])), xml_text)
        value = _carried
    try:
        root = ET.fromstring(readable)
    except ET.ParseError as exc:
        raise EventParseError(f"malformed event XML: {exc}") from exc
    if _local(root.tag) != "Event":
        raise EventParseError(f"unexpected root element <{_local(root.tag)}>")

    system = root.find(f"{_NS}System")
    if system is None:
        raise EventParseError("event has no <System> element")

    provider_el = system.find(f"{_NS}Provider")
    provider = (provider_el.get("Name") if provider_el is not None else None) or ""
    if provider_el is not None and not provider:
        provider = provider_el.get("EventSourceName", "")

    event_id = _int(system.findtext(f"{_NS}EventID"))
    if event_id is None:
        raise EventParseError("event has no numeric <EventID>")

    time_el = system.find(f"{_NS}TimeCreated")
    system_time = time_el.get("SystemTime") if time_el is not None else None
    if not system_time:
        raise EventParseError("event has no TimeCreated/@SystemTime")
    try:
        created = parse_system_time(system_time)
    except ValueError as exc:
        raise EventParseError(f"unreadable timestamp {system_time!r}") from exc

    execution = system.find(f"{_NS}Execution")
    security = system.find(f"{_NS}Security")

    data: dict[str, str] = {}
    event_data = root.find(f"{_NS}EventData")
    if event_data is not None:
        unnamed = 0
        for item in event_data:
            if _local(item.tag) != "Data":
                continue
            name = item.get("Name")
            if not name:
                name = f"Data{unnamed}"
                unnamed += 1
            data[name] = value(item.text)
    user_data = root.find(f"{_NS}UserData")
    if user_data is not None:
        # UserData schemas vary by provider; keep leaf elements by local name.
        for item in user_data.iter():
            if len(item) == 0 and item is not user_data:
                data.setdefault(_local(item.tag), value(item.text))

    return ParsedEvent(
        provider=provider,
        event_id=event_id,
        record_id=_int(system.findtext(f"{_NS}EventRecordID")),
        channel=system.findtext(f"{_NS}Channel") or "",
        computer=system.findtext(f"{_NS}Computer") or "",
        time_created=created,
        level=_int(system.findtext(f"{_NS}Level")),
        execution_pid=_int(execution.get("ProcessID")) if execution is not None else None,
        user_sid=security.get("UserID") if security is not None else None,
        data=data,
        raw_xml=xml_text,
    )
