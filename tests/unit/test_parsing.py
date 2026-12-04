from datetime import UTC, datetime

import pytest

from app.core.timeutil import parse_system_time, to_utc_iso
from app.forensics.parsers.event_xml import EventParseError, parse_event_xml
from tests.fixtures import BASE, event_xml


def test_parse_system_time_truncates_100ns_ticks():
    dt = parse_system_time("2026-11-20T13:12:06.5999999Z")
    assert dt == datetime(2026, 11, 20, 13, 12, 6, 599999, tzinfo=UTC)


def test_parse_system_time_without_fraction_and_offset():
    assert parse_system_time("2026-01-01T00:00:00+02:00") == datetime(2025, 12, 31, 22, tzinfo=UTC)


def test_utc_storage_format_is_sortable_and_rejects_naive():
    assert to_utc_iso(datetime(2026, 3, 1, 9, 5, tzinfo=UTC)) == "2026-03-01T09:05:00.000000Z"
    with pytest.raises(ValueError):
        to_utc_iso(datetime(2026, 3, 1))


def test_parse_named_event_data():
    p = parse_event_xml(event_xml("Microsoft-Windows-Winlogon", 7001, 42, BASE, {"TSId": "1", "UserSid": "S-1-5-21-1"}))
    assert (p.provider, p.event_id, p.record_id, p.channel) == ("Microsoft-Windows-Winlogon", 7001, 42, "System")
    assert p.data == {"TSId": "1", "UserSid": "S-1-5-21-1"}
    assert p.time_created == BASE
    assert p.execution_pid == 4


def test_parse_unnamed_data_and_user_data():
    p = parse_event_xml(event_xml("EventLog", 6008, 1, BASE, unnamed=["11:33:58 PM", "11/12/2026"]))
    assert p.data == {"Data0": "11:33:58 PM", "Data1": "11/12/2026"}
    p = parse_event_xml(event_xml("Microsoft-Windows-TerminalServices-LocalSessionManager", 21, 2, BASE,
                                  user_data={"User": "PC\\alex", "SessionID": "1", "Address": "LOCAL"}))
    assert p.data["User"] == "PC\\alex" and p.data["SessionID"] == "1"


@pytest.mark.parametrize("xml", [
    "",
    "<Event>",
    "<NotAnEvent/>",
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"></Event>',
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>x</EventID></System></Event>',
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1</EventID>'
    '<TimeCreated SystemTime="not a time"/></System></Event>',
])
def test_malformed_xml_raises_parse_error(xml):
    with pytest.raises(EventParseError):
        parse_event_xml(xml)
