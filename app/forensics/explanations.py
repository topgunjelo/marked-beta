"""Plain-language explanations and limits for each record type shown in the evidence inspector."""

from __future__ import annotations

from app.forensics.sources import (
    APPX_PROVIDER,
    DEFENDER_PROVIDER,
    FIREWALL_PROVIDER,
    OBSERVER,
    POWERSHELL_PROVIDER,
    WLAN_PROVIDER,
)
from app.forensics.sources import SECURITY_AUDITING as SEC

_EXPLAIN: dict[tuple[str, int], tuple[str, str]] = {
    (WLAN_PROVIDER, 8001): (
        "WLAN AutoConfig recorded a successful connection to a Wi-Fi network.",
        "Windows can connect automatically. Internet access, sites visited and the person using the computer are unknown.",
    ),
    (WLAN_PROVIDER, 8003): (
        "WLAN AutoConfig recorded a disconnection from a Wi-Fi network. Windows may include a disconnect reason.",
        "This record alone cannot identify who initiated the change or establish how long the connection lasted.",
    ),
    (SEC, 4624): (
        "Windows accepted credentials and created a logon session. The logon type says how: 2 is at the keyboard, "
        "7 is an unlock, 10 is Remote Desktop, 3 is a network connection, 5 is a service starting.",
        "Service and network logons happen constantly without anyone at the computer. Only types 2, 7, 10, 11, 12 "
        "and 13 normally involve a person.",
    ),
    (SEC, 4625): (
        "Windows rejected a sign-in attempt. The status code gives the reason, for example a wrong password or an "
        "unknown user name.",
        "A single failure is usually a typo. Saved credentials that are out of date can produce repeated failures.",
    ),
    (SEC, 4634): ("A logon session ended.", "Windows may log this well after the person actually left, or not at all if the computer lost power."),
    (SEC, 4647): ("The user started a sign-out.", "Not recorded when the computer is shut down without signing out first."),
    (SEC, 4800): ("The workstation was locked.", "Only recorded when the 'Audit Other Logon/Logoff Events' policy is enabled."),
    (SEC, 4801): ("The workstation was unlocked.", "Only recorded when the 'Audit Other Logon/Logoff Events' policy is enabled."),
    (SEC, 4688): (
        "A new process started. The record names the program, its parent and the account it ran under.",
        "Requires 'Audit Process Creation'. The command line is empty unless a separate policy enables it.",
    ),
    ("Microsoft-Windows-Eventlog", 1102): (
        "The Security audit log was cleared. Everything recorded in it before this moment is gone.",
        "Administrators clear logs for legitimate reasons too.",
    ),
    ("Microsoft-Windows-Eventlog", 104): ("An event log was cleared.", "Administrators and some maintenance tools clear logs legitimately."),
    ("Microsoft-Windows-Winlogon", 7001): (
        "Winlogon recorded a user sign-in notification for a session.",
        "Recorded at sign-in, not at unlock. The account is given as a SID, which Marked resolves when it can.",
    ),
    ("Microsoft-Windows-Winlogon", 7002): ("Winlogon recorded a user sign-out notification.", "Missing if the computer lost power or crashed."),
    ("Microsoft-Windows-Kernel-General", 12): ("The operating system started.", "The time is when the kernel started, slightly after power-on."),
    ("Microsoft-Windows-Kernel-General", 13): ("The operating system began shutting down.", "Missing after a crash or power loss."),
    ("EventLog", 6005): ("The Event Log service started, which happens at boot.", "Corroborates a startup; it is not a separate event."),
    ("EventLog", 6006): ("The Event Log service stopped cleanly, which happens at shutdown.", "Missing after an unclean shutdown."),
    ("EventLog", 6008): ("Windows noticed at startup that the previous shutdown was not clean.", "The reported time is the last time Windows recorded as running, not necessarily the exact moment of shutdown."),
    ("Microsoft-Windows-Kernel-Power", 41): ("Windows restarted without shutting down cleanly first.", "Power loss, a crash, a forced power-off or a flat battery all cause this."),
    ("Microsoft-Windows-Kernel-Power", 42): ("The computer entered sleep.", "Some laptops use Modern Standby instead and log 506 rather than 42."),
    ("Microsoft-Windows-Kernel-Power", 107): ("The computer resumed from sleep.", "Resume can be triggered by a timer or device as well as by a person."),
    ("Microsoft-Windows-Kernel-Power", 506): (
        "The computer entered Modern Standby, usually because the screen turned off or the lid closed.",
        "Modern Standby keeps some background activity running.",
    ),
    ("Microsoft-Windows-Kernel-Power", 507): (
        "The computer left Modern Standby.",
        "Exits happen for background maintenance and notifications too, not only when someone uses the computer.",
    ),
    ("Microsoft-Windows-Power-Troubleshooter", 1): ("The computer woke from a low-power state; the record may name the wake source.", "The wake source is often reported as unknown."),
    ("User32", 1074): ("A program asked Windows to shut down or restart, on behalf of the named account.", "Windows Update and installers request restarts too."),
    ("Service Control Manager", 7045): ("A new service was registered with Windows.", "Installers and updaters do this routinely."),
    ("Microsoft-Windows-Kernel-PnP", 400): ("Windows configured a driver for the device.", "Also logged at startup for devices already attached, and after driver updates."),
    ("Microsoft-Windows-Kernel-PnP", 410): ("The device was started by its driver.", "Also logged at startup and when a device wakes or resets."),
    ("Microsoft-Windows-Kernel-PnP", 420): ("The device was removed from Windows' device configuration.", "This is a configuration change, not necessarily a physical unplug."),
    ("Microsoft-Windows-Partition", 1006): ("Windows read the partition information of a removable disk.", "Logged on arrival and some state changes. Capacity 0 usually means no media or removal."),
    ("Microsoft-Windows-Sysmon", 1): ("Sysmon recorded a process creation with its command line and hashes.", "Depends on the Sysmon configuration in use."),
    ("Microsoft-Windows-Sysmon", 3): ("Sysmon recorded a network connection.", "Disabled in many Sysmon configurations."),
    ("Microsoft-Windows-Sysmon", 11): ("Sysmon recorded a file being created or overwritten.", "Usually filtered heavily by configuration."),
    ("Microsoft-Windows-Sysmon", 22): ("Sysmon recorded a DNS lookup.", "Depends on the Sysmon configuration in use."),
}

_DETECTION = (
    "Microsoft Defender recorded a detection, or the action it took on one. Records of one detection share a Detection ID.",
    "A detection can be a false positive, and it does not show whether the file ran first. Names beginning with %% are "
    "Defender's own codes. The number beside each one gives the meaning.",
)
_PROTECTION = "Another antivirus product, an update, policy or an administrator can cause this. The record does not name who did it."
_FIREWALL_RULES = (
    "The Windows Firewall rule list changed. The record names the rule and the account and program that changed it.",
    "Installers, packaged apps and Windows change rules routinely. A rule that allows connections does not prove that one was made.",
)
_EXPLAIN |= {
    **{(DEFENDER_PROVIDER, i): _DETECTION for i in (1006, 1015, 1116, 1117, 1118, 1119)},
    (DEFENDER_PROVIDER, 1013): ("Defender removed entries from its detection history.",
                                "Defender does this on a schedule. The removed entries are not in this record."),
    (DEFENDER_PROVIDER, 5000): ("Real-time protection was turned on.", _PROTECTION),
    (DEFENDER_PROVIDER, 5001): ("Real-time protection was turned off.", _PROTECTION),
    (DEFENDER_PROVIDER, 5007): (
        "A Defender setting that decides what is checked was changed. The record holds the old and the new value.", _PROTECTION),
    (DEFENDER_PROVIDER, 5010): ("Scanning for unwanted software was turned off.", _PROTECTION),
    (DEFENDER_PROVIDER, 5012): ("Scanning for viruses was turned off.", _PROTECTION),
    (DEFENDER_PROVIDER, 5013): ("Tamper Protection blocked or ignored a change to Defender's settings.",
                                "Management tools and other security products can trigger this too."),
    ("MsiInstaller", 1033): ("Windows Installer finished installing a product. Status 0 means success.",
                             "Only MSI-based setups appear. Repairs and updates can write the same record."),
    ("MsiInstaller", 1034): ("Windows Installer finished removing a product. Status 0 means success.",
                             "Updates remove the old version first, so a removal is not always a person's choice."),
    (APPX_PROVIDER, 400): ("Windows finished one step in adding, updating, registering or removing an app package.",
                           "One installation has several steps. Windows and the Microsoft Store update apps without being asked."),
    **{(FIREWALL_PROVIDER, i): _FIREWALL_RULES for i in (2004, 2005, 2006, 2052, 2071, 2073, 2097, 2099)},
    **{(FIREWALL_PROVIDER, i): (
        "A Windows Firewall setting changed for the named network types, or a whole set of rules was deleted or reset.",
        "Another security product, policy or Windows itself can do this. The account does not show who was at the keyboard.",
    ) for i in (2003, 2032, 2033, 2059, 2060, 2082)},
    (POWERSHELL_PROVIDER, 4104): (
        "Windows recorded the text of a PowerShell script because it contains commands from its list of suspicious terms.",
        "Installers, developer tools and administrators use the same commands. Long scripts are split into parts. The text can "
        "hold passwords or other private information. The record does not show what the script achieved.",
    ),
}

_LSM = (
    "Windows' Local Session Manager recorded a change to a user session.",
    "Disconnect and reconnect also occur with fast user switching. 'LOCAL' means at this computer.",
)
_OBSERVER = (
    "Windows notified Marked of a session change while Marked was running. Marked recorded it at the moment it "
    "was delivered.",
    "Only covers time when Marked was running. It does not record who was at the keyboard.",
)
_OWN = (
    "Marked wrote this down about itself, so that a gap in its own records has a reason beside it.",
    "It does not show who was at the keyboard. Anyone who can use this Windows account can end Marked in Task Manager "
    "or change its database. When Marked stopped without Quit, the time is its last sign of life, up to a minute earlier.",
)


def explain(provider: str, event_id: int, channel: str = "") -> tuple[str, str]:
    """Return (what it means, its limits)."""
    if channel == OBSERVER:
        return _OWN if event_id > 100 else _OBSERVER
    if provider == "Microsoft-Windows-TerminalServices-LocalSessionManager":
        return _LSM
    return _EXPLAIN.get((provider, event_id), ("A Windows event record.", "No specific guidance is available for this record type."))
