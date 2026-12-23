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
DEFENDER_PROVIDER = "Microsoft-Windows-Windows Defender"
DEFENDER = DEFENDER_PROVIDER + "/Operational"
APPLICATION = "Application"
APPX_PROVIDER = "Microsoft-Windows-AppXDeployment-Server"
APPX = "Microsoft-Windows-AppXDeploymentServer/Operational"
FIREWALL_PROVIDER = "Microsoft-Windows-Windows Firewall With Advanced Security"
FIREWALL = FIREWALL_PROVIDER + "/Firewall"
POWERSHELL_PROVIDER = "Microsoft-Windows-PowerShell"
POWERSHELL = POWERSHELL_PROVIDER + "/Operational"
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
    choice: str = ""  # the preference that must be on before Marked reads this source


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
        guidance="Import Security log once asks Windows for permission and reads the records of that moment. "
        "For ongoing access, an administrator can add "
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
        key="defender",
        name="Microsoft Defender log",
        channel=DEFENDER,
        covers="Detections and what Defender did about them, protection turned off or on, exclusions added or removed, "
        "detection history removed. Defender's routine updates of its own settings are left out.",
        requirement="Readable by standard users who are signed in at the computer.",
        guidance="Another antivirus product usually switches Defender off. Its own detections are not in this log.",
        optional=True,
    ),
    EvidenceSource(
        key="installs",
        name="Windows Installer records",
        channel=APPLICATION,
        covers="Programs installed or removed through Windows Installer (MSI), from the Application log.",
        requirement="Readable by standard users.",
        guidance="Many programs use their own setup and leave no record here.",
        optional=True,
    ),
    EvidenceSource(
        key="apps",
        name="App package log",
        channel=APPX,
        covers="Microsoft Store and other packaged apps being added, updated, registered or removed.",
        requirement="Readable by standard users.",
        guidance="Enabled by default on Windows 10 and 11. Windows also updates its own apps here.",
        optional=True,
    ),
    EvidenceSource(
        key="firewall",
        name="Windows Firewall log",
        channel=FIREWALL,
        covers="The firewall turned off or on, settings changed, and rules added, changed or deleted.",
        requirement="Readable by standard users.",
        guidance="Enabled by default. The log is small, so busy computers keep only recent changes.",
        optional=True,
    ),
    EvidenceSource(
        key="powershell",
        name="PowerShell script log",
        channel=POWERSHELL,
        covers="Script text that Windows chose to record because it contains commands worth a closer look. "
        "Scripts recorded only because full logging is on are left out.",
        requirement="Readable by standard users.",
        guidance="Turned off until you choose it in Settings, because script text can hold passwords and other private "
        "information. When it is on, the text stays on this computer as part of the saved record.",
        optional=True,
        choice="read_scripts",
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
        covers="Lock, unlock, sign-in and sign-out notifications that Windows delivers to Marked while it is running. "
               "Also when Marked itself was opened, quit, kept open or cut off.",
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
    SourceSpec("defender.threats", "defender", DEFENDER, DEFENDER_PROVIDER, (1006, 1015, 1116, 1117, 1118, 1119)),
    SourceSpec("defender.protection", "defender", DEFENDER, DEFENDER_PROVIDER,
               (1013, 5000, 5001, 5007, 5010, 5012, 5013)),
    SourceSpec("installs.msi", "installs", APPLICATION, "MsiInstaller", (1033, 1034)),
    SourceSpec("apps.packages", "apps", APPX, APPX_PROVIDER, (400,)),
    # Newer Windows 11 builds write 206x-209x in place of 2003-2033.
    SourceSpec("firewall.settings", "firewall", FIREWALL, FIREWALL_PROVIDER, (2003, 2032, 2033, 2059, 2060, 2082)),
    SourceSpec("firewall.rules", "firewall", FIREWALL, FIREWALL_PROVIDER,
               (2004, 2005, 2006, 2052, 2071, 2073, 2097, 2099)),
    SourceSpec("powershell.scripts", "powershell", POWERSHELL, POWERSHELL_PROVIDER, (4104,)),
    SourceSpec("sysmon.events", "sysmon", SYSMON, "Microsoft-Windows-Sysmon", (1, 3, 11, 22)),
    SourceSpec("wlan.connections", "wlan", WLAN, WLAN_PROVIDER, (8001, 8003)),
)

CHANNEL_SOURCE_NAME = {s.channel: s.name for s in EVIDENCE_SOURCES}
