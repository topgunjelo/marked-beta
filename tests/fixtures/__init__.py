"""TEST FIXTURES ONLY.

Everything here builds synthetic Windows event records for automated tests. These records are never
written to a real marked database: tests use temporary databases, and every synthetic record carries
the computer name FIXTURE-PC so it cannot be mistaken for collected evidence.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from xml.sax.saxutils import escape

from app.forensics.normalization.normalizer import normalize
from app.forensics.parsers.event_xml import parse_event_xml
from app.forensics.sources import SECURITY_AUDITING as SEC
from app.models.event import Event

FIXTURE_COMPUTER = "FIXTURE-PC"
BASE = datetime(2026, 3, 14, 14, 0, 0, tzinfo=UTC)

CHANNEL_OF = {
    SEC: "Security",
    "Microsoft-Windows-TerminalServices-LocalSessionManager": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-Kernel-PnP": "Microsoft-Windows-Kernel-PnP/Configuration",
    "Microsoft-Windows-Partition": "Microsoft-Windows-Partition/Diagnostic",
    "Microsoft-Windows-Sysmon": "Microsoft-Windows-Sysmon/Operational",
}


def event_xml(provider: str, event_id: int, record_id: int, when: datetime, data: dict | None = None,
              channel: str | None = None, user_data: dict | None = None, unnamed: list[str] | None = None,
              level: int = 0, user: str | None = None) -> str:
    channel = channel or CHANNEL_OF.get(provider, "System")
    stamp = when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
    if data is not None or unnamed is not None:
        items = "".join(f'<Data Name="{k}">{escape(str(v))}</Data>' for k, v in (data or {}).items())
        items += "".join(f"<Data>{escape(v)}</Data>" for v in (unnamed or []))
        body = f"<EventData>{items}</EventData>"
    elif user_data is not None:
        items = "".join(f"<{k}>{escape(str(v))}</{k}>" for k, v in user_data.items())
        body = f'<UserData><EventXML xmlns="Event_NS">{items}</EventXML></UserData>'
    else:
        body = ""
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        f'<Provider Name="{provider}"/><EventID>{event_id}</EventID><Level>{level}</Level>'
        f'<TimeCreated SystemTime="{stamp}"/><EventRecordID>{record_id}</EventRecordID>'
        f'<Execution ProcessID="4" ThreadID="8"/><Channel>{channel}</Channel><Computer>{FIXTURE_COMPUTER}</Computer>'
        + (f'<Security UserID="{user}"/>' if user else "") +
        f"</System>{body}</Event>"
    )


_record = iter(range(1000, 10_000_000))


def make(provider: str, event_id: int, minutes: float, data: dict | None = None, **kw) -> Event:
    """Build a normalized Event at BASE + minutes. Raises if the normalizer drops it."""
    xml = event_xml(provider, event_id, kw.pop("record_id", next(_record)), BASE + timedelta(minutes=minutes), data, **kw)
    event = normalize(parse_event_xml(xml), resolve_sid=lambda sid: "FIXTURE\\alex")
    assert event is not None, f"fixture {provider}/{event_id} was not normalized"
    return event




def logon(minutes: float, user: str = "alex", logon_type: int = 2) -> Event:
    return make(SEC, 4624, minutes, {"TargetUserName": user, "TargetDomainName": "FIXTURE", "LogonType": logon_type,
                                     "IpAddress": "-", "ProcessName": r"C:\Windows\System32\svchost.exe", "ProcessId": "0x2bc"})


def failed(minutes: float, user: str = "alex", substatus: str = "0xC000006A") -> Event:
    return make(SEC, 4625, minutes, {"TargetUserName": user, "TargetDomainName": "FIXTURE", "LogonType": 2,
                                     "Status": "0xC000006D", "SubStatus": substatus, "IpAddress": "-"})


def lock(minutes: float, locked: bool = True, session: str = "0x41") -> Event:
    return make(SEC, 4800 if locked else 4801, minutes,
                {"TargetUserName": "alex", "TargetDomainName": "FIXTURE", "TargetLogonId": session})


def process(minutes: float, path: str, user: str = "alex") -> Event:
    return make(SEC, 4688, minutes, {"NewProcessName": path, "NewProcessId": "0x1a4", "ParentProcessName":
                                     r"C:\Windows\explorer.exe", "SubjectUserName": user, "SubjectDomainName": "FIXTURE",
                                     "TargetUserName": "-", "CommandLine": ""})


def boot(minutes: float) -> Event:
    return make("Microsoft-Windows-Kernel-General", 12, minutes, {"StartTime": "x"})


def usb(minutes: float, instance: str = r"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C530001", event_id: int = 410) -> Event:
    return make("Microsoft-Windows-Kernel-PnP", event_id, minutes, {"DeviceInstanceId": instance})


def service(minutes: float, name: str = "Updater") -> Event:
    return make("Service Control Manager", 7045, minutes, {"ServiceName": name, "ImagePath": r"C:\x\svc.exe",
                                                           "StartType": "auto start", "AccountName": "LocalSystem"})


def cleared(minutes: float) -> Event:
    return make("Microsoft-Windows-Eventlog", 1102, minutes, channel="Security",
                user_data={"SubjectUserName": "admin", "SubjectDomainName": "FIXTURE"})
