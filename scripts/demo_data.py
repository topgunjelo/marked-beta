"""DEMO DATA for screenshots only. Never used by the app.

Builds clearly labelled fixture records (computer FIXTURE-PC, account FIXTURE\\alex) around the current
time so screenshots show realistic screens without exposing anything about the machine that renders them.
Story: the laptop is locked and left at a library desk; while it is locked there are failed sign-ins,
a successful sign-in, a USB drive and a program started from Downloads.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from app.core.timeutil import utc_now
from app.forensics.collectors.usb_registry import RecognisedDevice
from app.models.source import SourceState, SourceStatus
from app.storage.repository import Repository
from tests.fixtures import BASE, SEC, failed, lock, logon, make, process, service

DEMO_DEVICES = [
    RecognisedDevice(r"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C530001", "SanDisk Ultra USB Device", False),
    RecognisedDevice(r"USBSTOR\Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00\001A2B", "Kingston DataTraveler USB Device", False),
]


def _m(when: datetime) -> float:
    """Fixture offset in minutes after BASE for an absolute time."""
    return (when - BASE).total_seconds() / 60


def seed(repo: Repository, now: datetime | None = None) -> tuple[datetime, datetime]:
    """Insert the demo records. Returns the (start, end) of the 'left unattended' period."""
    now = now or utc_now()
    day = now - timedelta(hours=30)
    start = now - timedelta(hours=7)
    events = []

    # a normal morning: boot, sign-in, some program starts, background service sign-ins
    events.append(make("Microsoft-Windows-Kernel-General", 12, _m(day), {"StartTime": "x"}))
    events.append(make("Microsoft-Windows-Winlogon", 7001, _m(day + timedelta(seconds=40)), {"TSId": "1", "UserSid": "S-1-5-21-1-2-3-1001"}))
    events.append(make("Microsoft-Windows-TerminalServices-LocalSessionManager", 21, _m(day + timedelta(seconds=42)),
                       user_data={"User": "FIXTURE\\alex", "SessionID": "1", "Address": "LOCAL"}))
    events.append(logon(_m(day + timedelta(seconds=41))))
    for i, exe in enumerate((r"C:\Program Files\Mozilla Firefox\firefox.exe", r"C:\Windows\System32\notepad.exe",
                             r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE")):
        events.append(process(_m(day + timedelta(minutes=5 + i * 37)), exe))
    for h in range(0, 30, 3):
        events.append(logon(_m(day + timedelta(hours=h, minutes=7)), user="SYSTEM", logon_type=5))
    events.append(service(_m(day + timedelta(hours=4)), "Contoso Update Service"))

    # sleep / wake through the day
    for h in (6, 9, 12, 20, 23):
        t = day + timedelta(hours=h)
        events.append(make("Microsoft-Windows-Kernel-Power", 506, _m(t), {"Reason": "12"}))
        events.append(make("Microsoft-Windows-Kernel-Power", 507, _m(t + timedelta(minutes=48)), {"Reason": "31"}))

    # the afternoon at the library
    events.append(lock(_m(start)))
    for i in range(6):
        events.append(failed(_m(start + timedelta(minutes=34, seconds=i * 25))))
    events.append(make(SEC, 4624, _m(start + timedelta(minutes=37)),
                       {"TargetUserName": "alex", "TargetDomainName": "FIXTURE", "LogonType": 2, "IpAddress": "-",
                        "ProcessName": r"C:\Windows\System32\svchost.exe", "ProcessId": "0x2bc"}))
    events.append(make("Microsoft-Windows-Kernel-PnP", 400, _m(start + timedelta(minutes=41)),
                       {"DeviceInstanceId": DEMO_DEVICES[0].instance_id}))
    events.append(make("Microsoft-Windows-Kernel-PnP", 410, _m(start + timedelta(minutes=41, seconds=2)),
                       {"DeviceInstanceId": DEMO_DEVICES[0].instance_id}))
    events.append(make("Microsoft-Windows-Partition", 1006, _m(start + timedelta(minutes=41, seconds=3)),
                       {"BusType": "7", "Manufacturer": "SanDisk", "Model": "Ultra", "Capacity": "32017047552"}))
    events.append(process(_m(start + timedelta(minutes=44)), r"C:\Users\alex\Downloads\photo_viewer_setup.exe"))
    events.append(lock(_m(start + timedelta(minutes=121)), locked=False))
    repo.insert_events(events)

    oldest = now - timedelta(days=45)
    for key, name, channel, state in (
        ("security", "Windows Security log", "Security", SourceState.AVAILABLE),
        ("system", "Windows System log", "System", SourceState.AVAILABLE),
        ("sessions", "Local Session Manager log", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
         SourceState.AVAILABLE),
        ("devices", "Device configuration log", "Microsoft-Windows-Kernel-PnP/Configuration", SourceState.AVAILABLE),
        ("storage", "Storage partition log", "Microsoft-Windows-Partition/Diagnostic", SourceState.AVAILABLE),
        ("sysmon", "Sysmon", "Microsoft-Windows-Sysmon/Operational", SourceState.NOT_INSTALLED),
    ):
        detail = "Optional. Not installed on this computer." if state == SourceState.NOT_INSTALLED else ""
        repo.save_source_status(SourceStatus(key, name, channel, state, detail,
                                             None if state != SourceState.AVAILABLE else oldest))
    for key in ("security.auth", "system.kernel"):
        repo.set_collector_state(key, 1000, now)
    return start - timedelta(minutes=10), start + timedelta(minutes=130)
