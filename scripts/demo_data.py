"""DEMO DATA for screenshots only. Never used by the app.

Builds clearly labelled fixture records (computer FIXTURE-PC, account FIXTURE\\alex) around the current
time so screenshots show realistic screens without exposing anything about the machine that renders them.
Story: three failed sign-ins and device configuration between a lock and unlock.
No process evidence is available for this interval.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from app.core.timeutil import utc_now
from app.forensics.collectors.usb_registry import RecognisedDevice
from app.forensics.sources import SOURCE_BY_KEY
from app.models.source import SourceState, SourceStatus
from app.storage.repository import Repository
from tests.fixtures import BASE, failed, lock, logon, make, process, protection, service

_NOW = utc_now()
DEMO_DEVICES = [
    RecognisedDevice(r"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C530001", "SanDisk Ultra USB Device", False,
                     _NOW - timedelta(days=210), _NOW - timedelta(days=1), _NOW - timedelta(hours=22)),
    RecognisedDevice(r"USBSTOR\Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00\001A2B", "Kingston DataTraveler USB Device", False,
                     _NOW - timedelta(days=400), _NOW - timedelta(days=96)),
]


def _m(when: datetime) -> float:
    """Fixture offset in minutes after BASE for an absolute time."""
    return (when - BASE).total_seconds() / 60


def seed(repo: Repository, now: datetime | None = None) -> tuple[datetime, datetime]:
    """Insert the demo records. Returns the (start, end) of the 'left unattended' period."""
    now = now or utc_now()
    # Yesterday's local afternoon, even when the demo runs before lunch.
    date = now.astimezone().date() - timedelta(days=1)
    start = datetime(date.year, date.month, date.day, 14, 14).astimezone()
    end = start + timedelta(minutes=138)
    day = start - timedelta(hours=24)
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
    for h in range(0, 24, 3):
        events.append(logon(_m(day + timedelta(hours=h, minutes=7)), user="SYSTEM", logon_type=5))
    events.append(service(_m(day + timedelta(hours=4)), "Contoso Update Service"))

    # an ordinary installation, with what it changed
    owner = day + timedelta(hours=4)
    events.append(protection.msi(1033, _m(owner), "Contoso Update Service"))
    events.append(protection.package(3, _m(owner + timedelta(minutes=50))))
    events.append(protection.firewall_rule(2097, _m(owner + timedelta(minutes=1)), "Contoso Update Service"))

    # sleep / wake through the day
    for h in (6, 9, 12, 20, 23):
        t = day + timedelta(hours=h)
        events.append(make("Microsoft-Windows-Kernel-Power", 506, _m(t), {"Reason": "12"}))
        events.append(make("Microsoft-Windows-Kernel-Power", 507, _m(t + timedelta(minutes=48)), {"Reason": "31"}))

    # the afternoon at the library
    events.append(lock(_m(start)))
    for second in (0, 20, 40):
        events.append(failed(_m(start + timedelta(minutes=27, seconds=second))))
    events.append(make("Microsoft-Windows-Kernel-PnP", 400, _m(start + timedelta(minutes=58)),
                       {"DeviceInstanceId": DEMO_DEVICES[0].instance_id}))
    events.append(lock(_m(end), locked=False))
    repo.observe("security", "security.process", "unavailable", start, end,
                 "Process records were unavailable for this check.")
    repo.insert_events(events)

    oldest = now - timedelta(days=45)
    for key, name, channel, state in (
        ("security", "Windows Security log", "Security", SourceState.AVAILABLE),
        ("system", "Windows System log", "System", SourceState.AVAILABLE),
        ("sessions", "Local Session Manager log", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
         SourceState.AVAILABLE),
        ("devices", "Device configuration log", "Microsoft-Windows-Kernel-PnP/Configuration", SourceState.AVAILABLE),
        ("storage", "Storage partition log", "Microsoft-Windows-Partition/Diagnostic", SourceState.AVAILABLE),
        *((key, SOURCE_BY_KEY[key].name, SOURCE_BY_KEY[key].channel, SourceState.AVAILABLE)
          for key in ("defender", "installs", "apps", "firewall")),
        ("powershell", SOURCE_BY_KEY["powershell"].name, SOURCE_BY_KEY["powershell"].channel, SourceState.OFF),
        ("wlan", "Windows Wi-Fi connection history", SOURCE_BY_KEY["wlan"].channel, SourceState.EMPTY),
        ("sysmon", "Sysmon", "Microsoft-Windows-Sysmon/Operational", SourceState.NOT_INSTALLED),
    ):
        detail = "Optional. Not installed on this computer." if state == SourceState.NOT_INSTALLED else ""
        repo.save_source_status(SourceStatus(key, name, channel, state, detail,
                                             None if state != SourceState.AVAILABLE else oldest))
    for key in ("security.auth", "system.kernel"):
        repo.set_collector_state(key, 1000, now)
    return start, end
