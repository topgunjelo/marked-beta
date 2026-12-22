"""Catalogue of the evidence sources Marked reads, and what each one requires.

Each SourceSpec is one (channel, provider, event IDs) query. Specs that share a channel are
grouped into an EvidenceSource for coverage reporting.
"""

from __future__ import annotations

from dataclasses import dataclass

SECURITY = "Security"
SYSTEM = "System"
LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
PNP = "Microsoft-Windows-Kernel-PnP/Configuration"
PARTITION = "Microsoft-Windows-Partition/Diagnostic"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
WLAN_PROVIDER = "Microsoft-Windows-WLAN-AutoConfig"
WLAN = WLAN_PROVIDER + "/Operational"
OBSERVER = "marked/SessionObserver"
SECURITY_AUDITING = "Microsoft-Windows-Security-Auditing"


@dataclass(frozen=True, slots=True)
class EvidenceSource:
    key: str
    name: str
    channel: str
    covers: str  # what it tells you, in plain words
    requirement: str  # what is needed to read it
    guidance: str  # how to enable it if unavailable
    optional: bool = False


@dataclass(frozen=True, slots=True)
class SourceSpec:
    key: str
    source_key: str
    channel: str
    provider: str
    event_ids: tuple[int, ...]


EVIDENCE_SOURCES: tuple[EvidenceSource, ...] = (
    EvidenceSource(
        key="security",
        name="Windows Security log",
        channel=SECURITY,
        covers="Successful and failed sign-ins, sign-outs, lock and unlock, process creation, audit log clearing.",
        requirement="Administrator rights or membership of the local 'Event Log Readers' group. "
        "Lock/unlock needs the 'Audit Other Logon/Logoff Events' policy; process creation needs "
        "'Audit Process Creation'.",
        guidance="Use Import Security log once to check current access. The optional reader is separate from this beta. "
        "For ongoing access, ask an administrator about adding "
        "your account to the 'Event Log Readers' group (Computer Management > Local Users and Groups), "
        "then sign out and back in. Marked never changes audit policy itself.",
    ),
    EvidenceSource(
        key="system",
        name="Windows System log",
        channel=SYSTEM,
        covers="Startup, shutdown, restarts, sleep and wake, unexpected shutdowns, service installation, "
        "sign-in notifications, log clearing.",
        requirement="Readable by standard users.",
        guidance="This log is normally always available. If it is not, Windows Event Log may be disabled.",
    ),
    EvidenceSource(
        key="sessions",
        name="Local Session Manager log",
        channel=LSM,
        covers="Session sign-in, sign-out, disconnect and reconnect (including fast user switching and Remote Desktop).",
        requirement="Readable by standard users.",
        guidance="Enabled by default on Windows 10 and 11.",
    ),
    EvidenceSource(
        key="devices",
        name="Device configuration log",
        channel=PNP,
        covers="USB devices being configured, started or removed from the device configuration.",
        requirement="Readable by standard users.",
        guidance="Enabled by default on Windows 10 and 11.",
    ),
    EvidenceSource(
        key="storage",
        name="Storage partition log",
        channel=PARTITION,
        covers="Disk arrival records, including USB storage manufacturer, model and capacity.",
        requirement="Readable by standard users.",
        guidance="Enabled by default on Windows 10 (1903+) and 11.",
    ),
    EvidenceSource(
        key="wlan",
        name="Windows Wi-Fi connection history",
        channel=WLAN,
        covers="Wi-Fi connections and disconnections recorded by WLAN AutoConfig.",
        requirement="A readable WLAN AutoConfig Operational log with retained Wi-Fi activity.",
        guidance="Windows can record these changes when a wireless adapter is in use. Wired connections "
        "and websites visited are outside this log's scope.",
        optional=True,
    ),
    EvidenceSource(
        key="sysmon",
        name="Sysmon",
        channel=SYSMON,
        covers="Detailed process creation with command lines, network connections, file creation and DNS queries.",
        requirement="Microsoft Sysinternals Sysmon must be installed with a configuration. Reading its log "
        "needs administrator rights or 'Event Log Readers' membership.",
        guidance="Sysmon is optional. Marked does not install it. See Microsoft Learn: "
        "learn.microsoft.com/sysinternals/downloads/sysmon",
        optional=True,
    ),
    EvidenceSource(
        key="observer",
        name="Marked session observer",
        channel=OBSERVER,
        covers="Lock, unlock, sign-in and sign-out notifications that Windows delivers to Marked while it is running.",
        requirement="Marked must be running (it can stay in the system tray).",
        guidance="Recorded only while Marked runs. It cannot see anything that happened while it was closed.",
    ),
)

SOURCE_BY_KEY = {s.key: s for s in EVIDENCE_SOURCES}

SOURCE_SPECS: tuple[SourceSpec, ...] = (
    SourceSpec("security.auth", "security", SECURITY, SECURITY_AUDITING,
               (4624, 4625, 4634, 4647, 4800, 4801)),
    SourceSpec("security.process", "security", SECURITY, SECURITY_AUDITING, (4688,)),
    SourceSpec("security.clock", "security", SECURITY, SECURITY_AUDITING, (4616,)),
    SourceSpec("security.cleared", "security", SECURITY, "Microsoft-Windows-Eventlog", (1102,)),
    SourceSpec("system.winlogon", "system", SYSTEM, "Microsoft-Windows-Winlogon", (7001, 7002)),
    SourceSpec("system.kernel", "system", SYSTEM, "Microsoft-Windows-Kernel-General", (12, 13)),
    SourceSpec("system.clock", "system", SYSTEM, "Microsoft-Windows-Kernel-General", (1,)),
    SourceSpec("system.eventlog", "system", SYSTEM, "EventLog", (6005, 6006, 6008)),
    SourceSpec("system.cleared", "system", SYSTEM, "Microsoft-Windows-Eventlog", (104,)),
    SourceSpec("system.power", "system", SYSTEM, "Microsoft-Windows-Kernel-Power", (41, 42, 107, 506, 507)),
    SourceSpec("system.wake", "system", SYSTEM, "Microsoft-Windows-Power-Troubleshooter", (1,)),
    SourceSpec("system.shutdown", "system", SYSTEM, "User32", (1074,)),
    SourceSpec("system.services", "system", SYSTEM, "Service Control Manager", (7045,)),
    SourceSpec("sessions.lsm", "sessions", LSM, "Microsoft-Windows-TerminalServices-LocalSessionManager",
               (21, 23, 24, 25)),
    SourceSpec("devices.pnp", "devices", PNP, "Microsoft-Windows-Kernel-PnP", (400, 410, 420)),
    SourceSpec("storage.partition", "storage", PARTITION, "Microsoft-Windows-Partition", (1006,)),
    SourceSpec("sysmon.events", "sysmon", SYSMON, "Microsoft-Windows-Sysmon", (1, 3, 11, 22)),
    SourceSpec("wlan.connections", "wlan", WLAN, WLAN_PROVIDER, (8001, 8003)),
)

CHANNEL_SOURCE_NAME = {s.channel: s.name for s in EVIDENCE_SOURCES}
