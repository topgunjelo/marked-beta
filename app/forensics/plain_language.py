"""Plain-language wording for Simple mode.

Presentation only: nothing here changes what is collected, stored, hashed or exported. Every function
derives its text from the stored record (provider, event ID, parsed fields), so the original evidence
and its technical description stay untouched and are still shown in Advanced mode.

Tone: calm, specific, honest. No scare words. Limits are always stated in plain words.
"""

from __future__ import annotations

import ntpath
import re

from app.forensics.normalization.normalizer import (
    FAILURE_REASONS,
    defender_setting,
    firewall_networks,
    firewall_rule_name,
    firewall_switch,
    threat_file,
)
from app.forensics.sources import (
    APPLICATION,
    APPX,
    APPX_PROVIDER,
    DEFENDER,
    DEFENDER_PROVIDER,
    FIREWALL,
    FIREWALL_PROVIDER,
    OBSERVER,
    POWERSHELL,
    POWERSHELL_PROVIDER,
    SECURITY_AUDITING,
    WLAN,
    WLAN_PROVIDER,
)
from app.models.event import Category, Event, Severity

SIMPLE, ADVANCED = "simple", "advanced"

CATEGORY = {
    Category.AUTHENTICATION: "Sign-ins",
    Category.SESSION: "Sign-in, lock and unlock",
    Category.PROCESS: "Programs started",
    Category.DEVICE: "USB drives and devices",
    Category.SYSTEM: "Power, sleep and restarts",
    Category.SERVICE: "New background programs",
    Category.AUDIT: "Activity history cleared",
    Category.NETWORK: "Network activity",
    Category.FILE: "Files created or overwritten",
    Category.SOFTWARE: "Programs and apps installed",
    Category.PROTECTION: "Virus protection and firewall",
    Category.SCRIPT: "PowerShell scripts",
}

SEVERITY = {
    Severity.INFO: "Normal",
    Severity.LOW: "Worth a look",
    Severity.MEDIUM: "Check this",
    Severity.HIGH: "Important",
}

COVERAGE = {"Broad": "Good", "Partial": "Some gaps", "Limited": "Big gaps"}

SOURCE = {
    "defender": "Virus protection history",
    "installs": "Installed programs",
    "apps": "Installed apps",
    "firewall": "Firewall changes",
    "powershell": "PowerShell scripts",
    "wlan": "Wi-Fi history",
    "security": "Windows sign-in records",
    "system": "Windows system records",
    "sessions": "Windows session records",
    "devices": "Device records",
    "storage": "Storage device records",
    "sysmon": "Sysmon (optional add-on)",
    "observer": "Marked's session tracking",
}
SOURCE_BY_CHANNEL = {
    DEFENDER: SOURCE["defender"],
    APPLICATION: SOURCE["installs"],
    APPX: SOURCE["apps"],
    FIREWALL: SOURCE["firewall"],
    POWERSHELL: SOURCE["powershell"],
    WLAN: SOURCE["wlan"],
    "Security": "Windows sign-in records",
    "System": "Windows system records",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": "Windows session records",
    "Microsoft-Windows-Kernel-PnP/Configuration": "Device records",
    "Microsoft-Windows-Partition/Diagnostic": "Storage device records",
    "Microsoft-Windows-Sysmon/Operational": "Sysmon",
    OBSERVER: "Marked's session tracking",
}

SOURCE_COVERS = {
    "defender": "Files Microsoft Defender detected and what it did, and times its protection was turned off or told to skip something.",
    "installs": "Programs added or removed with Windows' own installer. Many programs use a different one and won't appear.",
    "apps": "Apps from the Microsoft Store and similar apps being added, updated or removed.",
    "firewall": "The firewall being turned off or on, and changes to what it allows.",
    "powershell": "Scripts that Windows saved because they contain commands worth a closer look. The text can hold private information.",
    "wlan": "When this computer joined or left a Wi-Fi network.",
    "security": "Sign-in attempts, sign-outs and history clearing. Windows can also record locks, unlocks and program starts if the relevant settings are on.",
    "system": "Startup, shutdown, sleep, wake, service installations, sign-in notices and history clearing.",
    "sessions": "When a session signed in, signed out, disconnected or reconnected.",
    "devices": "When Windows set up, started or removed USB devices from its device list.",
    "storage": "USB drives and memory cards that Windows noticed, with their make, model and size when available.",
    "sysmon": "Program starts, network and file activity, depending on how Sysmon is set up.",
    "observer": "Locks, unlocks and other session changes reported to Marked while it was running. "
                "Also when Marked itself was opened, closed, kept open or cut off.",
}

SOURCE_STATE = {
    "available": "Readable",
    "empty": "No records available",
    "access_denied": "Needs permission",
    "not_installed": "Source unavailable",
    "error": "Couldn't be read",
    "off": "Turned off",
    "unknown": "Not checked yet",
}

SOURCE_HELP = {
    "powershell": "This is off until you choose it below, because a script can hold a password or other private text.",
    "security": "Windows shows its sign-in records only with an administrator's permission. “Check sign-in history…” "
                "asks for it, once for each check.",
    "sysmon": "Sysmon is an optional free tool from Microsoft. Marked works without it and never installs it.",
}

PLAIN_SEARCH_ALIASES = {
    # what people type in Simple mode -> words in the stored (technical) descriptions
    "woke": ["exited Modern Standby", "resumed from sleep", "woke"],
    "wake": ["exited Modern Standby", "resumed from sleep", "woke"],
    "sleep": ["entered Modern Standby", "entered sleep"],
    "program": ["Process started", "service installed"],
    "app": ["Process started"],
    "drive": ["USB storage"],
    "usb drive": ["USB storage", "USB drive"],
    "usb": ["USB"],
    "password": ["wrong password", "Failed"],
    "wrong": ["Failed"],
    "restart": ["restart", "rebooted", "Windows started"],
    "turned off": ["shut down", "unexpected"],
    "shutdown": ["shut down", "unexpected"],
    "sign in": ["sign-in", "Sign-in", "logon"],
    "signed in": ["sign-in", "Sign-in"],
    "locked": ["locked"],
    "unlocked": ["unlocked"],
    "cleared": ["cleared"],
    "background program": ["Service installed"],
    "installed": ["installed"],
    "virus": ["Microsoft Defender"],
    "antivirus": ["Microsoft Defender"],
    "script": ["PowerShell script"],
}


def search_terms(text: str) -> list[str]:
    """Extra search terms so plain words find technical descriptions (event IDs still work as typed)."""
    t = text.strip().lower()
    extra: list[str] = []
    for key, alts in PLAIN_SEARCH_ALIASES.items():
        if key == t:
            extra.extend(alts)
    return extra


# --- small helpers --------------------------------------------------------------------------------

def _int(value: str | None) -> int | None:
    if value is None or value in ("", "-"):
        return None
    try:
        return int(value, 0) if value.lower().startswith("0x") else int(value)
    except ValueError:
        return None


_BUILT_IN_ACCOUNTS = {
    "system": "the Windows SYSTEM account", "nt authority\\system": "the Windows SYSTEM account",
    "s-1-5-18": "the Windows SYSTEM account", "s-1-5-19": "the Local Service account",
    "s-1-5-20": "the Network Service account",
}


def person(account: str | None) -> str:
    """Display the recorded account, including built-in accounts used by Windows."""
    value = (account or "").strip()
    if value.lower() in _BUILT_IN_ACCOUNTS:
        return _BUILT_IN_ACCOUNTS[value.lower()]
    if not value or value == "-" or value.upper().startswith("S-1-"):
        return "an unknown account"
    name = value.split("\\")[-1]
    if name.lower() == "anonymous logon":
        return "an anonymous account"
    return name


def _exe(path: str | None) -> str:
    if not path or path == "-":
        return "a program"
    return ntpath.basename(path.strip('"')) or "a program"


def device_name(instance_id: str, friendly: str = "") -> str:
    storage = re.search(r"(?:^|[#\\])USBSTOR[#\\]([^#\\]+)", instance_id, re.I)
    kind = "A USB drive" if storage else "A USB device"
    if friendly.strip() not in ("", "-"):
        return f"{kind} ({' '.join(friendly.split())})"
    if storage:
        parts = re.findall(r"(?:^|&)(?:Ven|Prod)_([^&]+)", storage[1], re.I)
        name = " ".join(" ".join(parts).replace("_", " ").split())
        return f"{kind} ({name})" if name else kind
    m = re.search(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", instance_id, re.I)
    if m:
        return f"A USB device (ID {m.group(1).upper()}:{m.group(2).upper()})"
    return "A USB device"


def _size(capacity: str | None) -> str:
    n = _int(capacity) or 0
    if n >= 10**9:
        return f"{n / 1e9:.3g} GB"
    if n >= 10**6:
        return f"{n / 1e6:.3g} MB"
    return _n(n, "byte") if n > 0 else ""


# --- record descriptions --------------------------------------------------------------------------

_FAILURE_DETAILS = {
    "wrong password": "the password was wrong",
    "unknown user name": "Windows didn't recognise the user name",
    "bad user name or authentication information": "Windows didn't accept the sign-in details",
    "outside permitted sign-in hours": "the account couldn't sign in at that hour",
    "workstation not permitted": "the account couldn't sign in on this computer",
    "password expired": "the password had expired",
    "account disabled": "the account was disabled",
    "account expired": "the account had expired",
    "password must be changed": "the password needed to be changed",
    "account locked out": "the account was locked",
    "sign-in type not granted": "the account couldn't use that kind of sign-in",
    "no sign-in servers available": "no sign-in server was available",
}


def describe(event: Event) -> str:
    """One calm sentence saying what the record shows. Falls back to the stored description."""
    try:
        text = _describe(event)
    except Exception:  # noqa: BLE001 - wording must never break a screen
        text = None
    return text or event.description


def _describe(e: Event) -> str | None:  # noqa: C901 - one branch per record type, kept flat on purpose
    d, p, i = e.fields, e.provider, e.event_id
    who = person(e.account)
    if (p, i) in ((SECURITY_AUDITING, 4616), ("Microsoft-Windows-Kernel-General", 1)):
        return "The computer clock changed"
    if e.channel == OBSERVER:
        return {
            1: "A session connected at this computer",
            2: "A session disconnected at this computer",
            3: "A Remote Desktop session connected",
            4: "A Remote Desktop session disconnected",
            5: "Marked received a sign-in notice",
            6: "Marked received a sign-out notice",
            7: "The computer was locked",
            8: "The computer was unlocked",
            101: "Marked was opened",
            102: "Marked was closed with Quit" + (", after Windows checked who it was" if d.get("verified") == "yes" else ""),
            103: "Marked was closed by Windows or an update",
            104: "Someone tried to close Marked, and Windows did not confirm who it was",
            105: "Marked stopped without being closed properly",
            106: "Marked's own record of locks and unlocks was turned off",
            107: "Marked's own record of locks and unlocks was turned on",
        }.get(i)
    if p == SECURITY_AUDITING:
        ltype = _int(d.get("LogonType"))
        ip = d.get("IpAddress")
        remote = f" from {ip}" if ip and ip not in ("-", "127.0.0.1", "::1") else ""
        if i == 4624:
            if ltype == 5:
                return f"A background service signed in as {who}"
            if ltype == 4:
                return f"A background task signed in as {who}"
            if ltype == 0:
                return f"Windows recorded a system sign-in for {who}"
            if ltype in (7, 13):
                return f"Windows recorded an unlock for {who}"
            if ltype in (10, 12):
                return f"{who} signed in over Remote Desktop{remote}"
            if ltype in (3, 8):
                return f"{who} connected over the network{remote}"
            if ltype == 9:
                return f"A session for {who} used separate sign-in details for network access"
            return f"Windows accepted a sign-in for {who}{remote}"
        if i == 4625:
            code = _int(d.get("SubStatus")) or _int(d.get("Status")) or 0
            reason = _FAILURE_DETAILS.get(FAILURE_REASONS.get(code, ""))
            if ltype in (2, 11) and reason == "the password was wrong":
                return f"Someone tried to sign in as {who}{remote} with the wrong password"
            kind = {3: "network ", 4: "background task ", 5: "service ", 8: "network ",
                    10: "Remote Desktop ", 12: "Remote Desktop "}.get(ltype, "")
            return f"A {kind}sign-in attempt for {who}{remote} failed" + (f" because {reason}" if reason else "")
        if i == 4634:
            return "A background sign-in session ended" if e.background else f"{who}'s session ended"
        if i == 4647:
            return f"A sign-out began for {who}"
        if i == 4800:
            return "The computer was locked"
        if i == 4801:
            return "The computer was unlocked"
        if i == 4688:
            return f"{_exe(d.get('NewProcessName'))} was started"
    if p == "Microsoft-Windows-Eventlog":
        if i == 1102:
            return f"The Windows security history was cleared under {who}"
        if i == 104:
            log = d.get("Channel")
            history = f"The {SOURCE_BY_CHANNEL.get(log, log)} history" if log else "A Windows activity history"
            return f"{history} was cleared under {who}"
    if p == "Microsoft-Windows-Winlogon":
        return {7001: f"Windows reported a sign-in for {who}", 7002: f"Windows reported a sign-out for {who}"}.get(i)
    if p == "Microsoft-Windows-Kernel-General":
        return {12: "Windows started up", 13: "Windows began shutting down"}.get(i)
    if p == "EventLog":
        if i == 6005:
            return "Windows started its record-keeping service"
        if i == 6006:
            return "Windows stopped its record-keeping service cleanly"
        if i == 6008:
            # The normalizer preserves the reported local date and time and strips direction marks.
            return e.description
    if p == "Microsoft-Windows-Kernel-Power":
        return {
            41: "The computer restarted without shutting down properly",
            42: "The computer went to sleep",
            107: "The computer woke from sleep",
            506: "The computer entered a low-power standby mode",
            507: "The computer woke up",
        }.get(i)
    if p == "Microsoft-Windows-Power-Troubleshooter" and i == 1:
        src = d.get("WakeSourceText") or ""
        return "The computer woke up" + (f" ({src})" if src and src != "Unknown" else "")
    if p == "User32" and i == 1074:
        action = (d.get("param5") or "").lower()
        verb = {"restart": "restart", "shutdown": "shut down", "power off": "shut down"}.get(action, "shut down or restart")
        proc = _exe((d.get("param1") or "").split(" (")[0])
        acct = d.get("param7")
        return f"{proc} asked Windows to {verb}" + (f" on behalf of {person(acct)}" if acct and acct != "-" else "")
    if p == "Service Control Manager" and i == 7045:
        return f"A new background program was installed: {d.get('ServiceName') or 'unknown'}"
    if p == "Microsoft-Windows-TerminalServices-LocalSessionManager":
        user = person(d.get("User"))
        addr = d.get("Address")
        origin = f" from {addr}" if addr and addr not in ("LOCAL", "-") else ""
        return {
            21: f"{user} signed in{origin}",
            23: f"{user} signed out",
            24: f"The session for {user} disconnected",
            25: f"The session for {user} reconnected{origin}",
        }.get(i)
    if p == "Microsoft-Windows-Kernel-PnP":
        name = device_name(d.get("DeviceInstanceId") or "", d.get("FriendlyName") or "")
        return {
            400: f"{name} was set up by Windows",
            410: f"{name} was connected or woke up",
            420: f"{name} was removed from Windows' device list",
        }.get(i)
    if p == "Microsoft-Windows-Partition" and i == 1006:
        model = " ".join((d.get("Manufacturer", "") + " " + d.get("Model", "")).replace("_", " ").split())
        size = _size(d.get("Capacity"))
        kind = {12: "An SD card", 13: "A memory card"}.get(_int(d.get("BusType")), "A USB drive")
        what = f"{kind} ({model})" if model else kind
        return f"{what} was reported" + (f" with a capacity of {size}" if size else " without a capacity")
    if p == WLAN_PROVIDER and i in (8001, 8003):
        action = "joined" if i == 8001 else "left"
        ssid = d.get("SSID")
        return f"This computer {action} " + (f"the Wi-Fi network '{ssid}'" if ssid else "a Wi-Fi network")
    if p == DEFENDER_PROVIDER:
        return _describe_defender(e)
    if p == "MsiInstaller":
        name = d.get("Data0") or "a program"
        if _int(d.get("Data3")):
            return f"{name} couldn't be {'installed' if i == 1033 else 'removed'}"
        return f"{name} was {'installed' if i == 1033 else 'removed'}"
    if p == APPX_PROVIDER:
        return e.description.split(" (")[0]
    if p == FIREWALL_PROVIDER:
        return _describe_firewall(e)
    if p == POWERSHELL_PROVIDER:
        file = ntpath.basename(d.get("Path") or "")
        return f"Windows saved a PowerShell script ({file})" if file else "Windows saved a PowerShell script"
    if p == "Microsoft-Windows-Sysmon":
        image = _exe(d.get("Image"))
        if i == 1:
            return f"{image} was started"
        if i == 3:
            incoming = d.get("Initiated", "").lower() == "false"
            side = "Source" if incoming else "Destination"
            host = next((v for v in (d.get(side + "Hostname"), d.get(side + "Ip")) if v and v != "-"), "")
            if incoming:
                return f"{image} received a network connection" + (f" from {host}" if host else "")
            return f"Windows recorded a network connection for {image}" + (f" to {host}" if host else "")
        if i == 11:
            name = ntpath.basename(d.get("TargetFilename") or "")
            return f"{image} created or overwrote " + (name if name and name != "-" else "a file")
        if i == 22:
            return f"{image} looked up {d.get('QueryName') or 'a network name'}"
    return None


def _describe_defender(e: Event) -> str | None:
    d, i = e.fields, e.event_id
    if i in (1006, 1015, 1116, 1117, 1118, 1119):
        file = threat_file(d)
        what = f"{file} ({d.get('Threat Name') or 'no name given'})" if file else d.get("Threat Name") or "a file"
        if i in (1118, 1119) or i == 1117 and _int(d.get("Error Code")):
            return f"Virus protection couldn't finish dealing with {what}"
        if i == 1117:
            action = _int(d.get("Action ID"))
            done = {1: "cleaned", 2: "put away", 3: "removed", 6: "was told to allow", 9: "left alone", 10: "blocked"}.get(
                action, "acted on")
            return f"Virus protection {done} {what}"
        return f"Virus protection flagged {what}"
    if i == 5007 and (setting := defender_setting(d)):
        kind, _name, value, on = setting
        if kind == "exclusion":
            return f"Virus protection was told to {'skip' if on else 'check'} {value}{'' if on else ' again'}"
        return f"A part of virus protection was turned {'off' if on else 'back on'}"
    return {
        1013: "Virus protection emptied its list of past detections",
        5000: "Virus protection was turned on",
        5001: "Virus protection was turned off",
        5010: "Virus protection stopped checking for unwanted programs",
        5012: "Virus protection stopped checking for viruses",
        5013: "Windows stopped or ignored a change to virus protection",
    }.get(i)


def _describe_firewall(e: Event) -> str:
    d, i = e.fields, e.event_id
    networks = firewall_networks(d.get("Profiles"))
    on = firewall_switch(i, d)
    if on is not None:
        return f"The firewall was turned {'on' if on else 'off'} for {networks}"
    if i in (2003, 2082):
        return f"A firewall setting changed for {networks}"
    if i in (2032, 2060):
        return "The firewall went back to its original settings"
    if i in (2033, 2059):
        return "A set of firewall rules was deleted"
    verb = "added" if i in (2004, 2071, 2097) else "deleted" if i in (2006, 2052) else "changed"
    return f"A firewall rule was {verb} for {firewall_rule_name(d)}"


# --- what a record means and what it can't tell you ----------------------------------------------

_MEANING: dict[tuple[str, int], tuple[str, str]] = {
    (WLAN_PROVIDER, 8001): ("This computer joined a Wi-Fi network. Windows can do this automatically.",
                            "Wi-Fi can work even when the internet is unavailable. This record can't tell who was there or which sites were visited."),
    (WLAN_PROVIDER, 8003): ("This computer left a Wi-Fi network. Windows may give a reason.",
                            "Wi-Fi can drop on its own. This record can't tell who was there or how long the connection lasted."),
    (SECURITY_AUDITING, 4624): ("Windows accepted a password, PIN or other sign-in.",
                                "This identifies the account. Background programs can also sign in without anyone at the keyboard."),
    (SECURITY_AUDITING, 4625): ("Windows refused a sign-in attempt.",
                                "One wrong password is usually a typo. A saved password that changed can cause repeats."),
    (SECURITY_AUDITING, 4634): ("A signed-in session ended.", "Windows may record this late, or not at all after a power cut."),
    (SECURITY_AUDITING, 4647): ("Someone chose to sign out.", "Not recorded if the computer is simply turned off."),
    (SECURITY_AUDITING, 4800): ("The screen was locked, so the computer couldn't be used without signing in again.",
                                "Windows only records this if a specific setting is on."),
    (SECURITY_AUDITING, 4801): ("Someone unlocked the computer, usually with a password, PIN or Windows Hello.",
                                "Windows only records this if a specific setting is on. It shows which account, not who."),
    (SECURITY_AUDITING, 4688): ("A program was started.", "Windows starts many programs by itself. A program starting doesn't mean a person started it."),
    ("Microsoft-Windows-Eventlog", 1102): ("Windows' sign-in history was emptied. Previously saved copies may still exist.",
                                           "People who manage computers sometimes clear it on purpose."),
    ("Microsoft-Windows-Eventlog", 104): ("One of Windows' activity histories was emptied.", "Maintenance tools sometimes do this on purpose."),
    ("Microsoft-Windows-Kernel-PnP", 410): ("Windows started a USB device.",
                                            "This also happens when a device that was already plugged in wakes up or the computer starts."),
    ("Microsoft-Windows-Kernel-PnP", 400): ("Windows set up a USB device.", "This also happens at startup and after driver updates."),
    ("Microsoft-Windows-Kernel-PnP", 420): ("A device was removed from Windows' list.", "This is a settings change, not necessarily someone unplugging it."),
    ("Microsoft-Windows-Partition", 1006): ("Windows read a USB drive.", "It can't tell whether the drive was plugged in or removed at that moment."),
    ("Service Control Manager", 7045): ("A program installed a part that runs in the background.",
                                        "Installers and updates do this all the time."),
    ("User32", 1074): ("A program asked Windows to restart or shut down.", "Windows Update and installers do this too."),
    ("Microsoft-Windows-Kernel-Power", 41): ("The computer restarted without shutting down first.",
                                             "A power cut, a crash, a flat battery or holding the power button all cause this."),
}


def explain(event: Event) -> tuple[str, str]:
    """(What this means, What it can't tell you) in plain words."""
    key = (event.provider, event.event_id)
    if key in ((SECURITY_AUDITING, 4616), ("Microsoft-Windows-Kernel-General", 1)):
        return ("Windows recorded a change to the computer clock.",
                "Windows can set the time automatically. Times around the change may appear out of order.")
    if key in _MEANING:
        return _MEANING[key]
    if event.provider == DEFENDER_PROVIDER:
        if event.event_id in (1006, 1015, 1116, 1117, 1118, 1119):
            return ("Windows' own virus protection flagged a file or an action, or dealt with one it had flagged.",
                    "It can be wrong about a file. This doesn't show whether the file was opened first.")
        return ("Windows' virus protection, or what it checks, was changed.",
                "Updates and other security programs change this too. The event doesn't say who did it.")
    if event.category == Category.SOFTWARE:
        return ("A program or app was added, updated or removed.",
                "Updates do this by themselves. Programs with their own installer may not appear at all.")
    if event.provider == FIREWALL_PROVIDER:
        return ("What the Windows firewall allows was changed.",
                "Apps and Windows change this by themselves, often when something is installed.")
    if event.category == Category.SCRIPT:
        return ("Windows saved the text of a script because it contains commands worth a closer look.",
                "Installers and tools use the same commands. It doesn't show who ran it or whether it did any harm.")
    if event.channel == OBSERVER and event.event_id > 100:
        return ("Marked writes this down about itself, so a gap in its records has a reason next to it.",
                "It can't tell who was at the keyboard. Someone who can use your Windows account can still end Marked.")
    if event.channel == OBSERVER:
        return ("Marked noticed this itself, because it was open at the time.",
                "It only knows about times when Marked was open. It can't tell who was at the keyboard.")
    if event.category == Category.SYSTEM:
        return ("Windows recorded a change in power: starting, shutting down, sleeping or waking.",
                "Computers also wake up on their own, for example for updates.")
    if event.category in (Category.SESSION, Category.AUTHENTICATION):
        return ("Windows recorded someone signing in, signing out or switching users.",
                "It shows which account was used, not who was sitting at the computer.")
    if event.category in (Category.NETWORK, Category.FILE, Category.PROCESS):
        return ("A program on this computer did this.", "Many programs do this by themselves, without anyone using the computer.")
    return ("Windows recorded this activity.", "Records show what Windows noticed, not who did it.")


# --- findings -------------------------------------------------------------------------------------

RULES = {
    "R001": "Several failed sign-in attempts",
    "R002": "A sign-in after failed attempts",
    "R003": "Activity history was cleared",
    "R004": "Activity while the computer was locked",
    "R005": "A program started from a folder users can write to",
    "R006": "USB devices",
    "R007": "New background programs",
    "R008": "The computer turned off unexpectedly",
    "R009": "Files flagged by virus protection",
    "R010": "Virus protection or firewall turned down",
    "R011": "Someone tried to close Marked, or it was cut off",
}

RULE_SENTENCES = {
    # {threshold} etc. are replaced by inline number fields in Settings
    "R001": "Tell me after {threshold} failed sign-ins within {window_minutes} minutes",
    "R002": "Tell me when someone signs in after {min_failures} failed tries within {window_minutes} minutes",
    "R003": "Tell me when Windows' activity history is cleared",
    "R004": "Tell me about sign-ins, programs, USB devices or new background programs while the computer was locked",
    "R005": "Tell me when a program starts from Downloads, the desktop, a temporary folder or a similar place",
    "R006": "Show USB devices, and treat ones seen in the first {startup_minutes} minutes after startup as already plugged in",
    "R007": "Tell me when a new background program is installed",
    "R008": "Tell me when the computer turned off without shutting down properly",
    "R009": "Tell me when Windows' virus protection flags a file",
    "R010": "Tell me when virus protection or the firewall is turned off, or told to skip something",
    "R011": "Tell me when someone tries to close Marked without my Windows PIN, or when it is cut off",
}

_RULE_LIMITS = {
    "R001": "Mistyped or out-of-date saved passwords cause this too. It doesn't prove anyone was trying to get in.",
    "R002": "This doesn't show who signed in. Someone may have retried their own account.",
    "R003": "People who manage computers sometimes clear histories on purpose. Earlier events may still be in saved copies.",
    "R004": "This doesn't prove someone used your computer. Background programs can run while the screen is locked.",
    "R005": "Installers often run from Downloads. Where a program runs from doesn't make it harmful.",
    "R006": "Devices also show up when they wake up or reset. It doesn't prove someone plugged one in.",
    "R007": "Installers and updates add background programs all the time.",
    "R008": "A power cut, a flat battery or holding the power button can cause this too. The events alone don't identify the cause.",
    "R009": "Virus protection can be wrong about a file. This doesn't show whether the file was opened first.",
    "R010": "Another security program, an update or an installer can do this too. The events don't show who did it.",
    "R011": "You can cause this too, by cancelling the Windows question, or with a crash or a power cut. "
            "It doesn't show who was at the computer.",
}

_RULE_REVIEW = {
    "R001": "Check whether you or someone you know mistyped a password around then.",
    "R002": "Check whether you signed in at that time.",
    "R003": "Ask whoever manages this computer whether they cleared it.",
    "R004": "Look at each event and see if it matches something you expected.",
    "R005": "Check whether you recognise the program. If not, scan it with your security software.",
    "R006": "Check whether the device names match things you own.",
    "R007": "Check that it belongs to software you installed.",
    "R008": None,
    "R009": "Think about where the file came from, then open Protection history in Windows Security.",
    "R010": "Check whether you or something you installed changed it. Windows Security shows how it is set now.",
    "R011": "Check whether it was you. If not, look at what else happened around then, and lock Windows when you walk away.",
}


def _hm(dt) -> str:
    return dt.astimezone().strftime("%H:%M")


def _n(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


_LOCKED_KINDS = {
    "authentication": "sign-in activity", "sign-in & lock": "sign-ins", "process": "programs starting",
    "device": "USB devices", "service": "new background programs", "audit log": "history being cleared",
    "network": "internet connections", "file": "files being created", "power & startup": "power changes",
    "protection": "virus protection or firewall activity",
}


_MANY_NAMES = re.compile(r"(\d+) failed sign-in attempts across (\d+) account names$")
_NO_NAME = re.compile(r"(\d+) failed sign-in attempts without a confirmed account$")
_PERSONAL = re.compile(r"\d+ programs? ran from personal app folders or another drive$")


def finding_title(f) -> str:  # noqa: C901 - one branch per rule
    """A short plain title, built from the finding's own technical title and times (nothing new is stored)."""
    n = len(f.event_uids)
    t = f.title or ""
    if f.rule_id == "R001":
        m = re.match(r"(\d+) failed sign-in attempts for (.+)$", t)
        if m:
            return f"{m.group(1)} failed attempts to sign in as {person(m.group(2))}"
        if m := _MANY_NAMES.match(t):
            return f"{m.group(1)} failed attempts to sign in, using {m.group(2)} different names"
        if m := _NO_NAME.match(t):
            return f"{m.group(1)} failed sign-in attempts with no clear account name"
    if f.rule_id == "R002":
        m = re.match(r"Successful sign-in for (.+) after (\d+) failed attempts$", t)
        if m:
            return f"{person(m.group(1))} signed in after {_n(int(m.group(2)), 'failed try', 'failed tries')}"
    if f.rule_id == "R003":
        return "Windows' sign-in history was cleared" if f.severity.rank >= 3 else "A Windows activity history was cleared"
    if f.rule_id == "R004":
        m = re.match(r"(\d+) notable record", t)
        count = int(m.group(1)) if m else n
        return f"Windows recorded {_n(count, 'event')} while the computer was locked"
    if f.rule_id == "R005":
        m = re.match(r"(.+) ran from a user-writable folder$", t)
        if m:
            return f"{_exe(m.group(1))} was started from a folder users can write to"
        if _PERSONAL.match(t):
            return t
    if f.rule_id == "R006":
        m = re.match(r"(\d+) USB device record", t)
        count = int(m.group(1)) if m else n
        if "during startup" in t:
            return f"USB activity at startup ({_n(count, 'event')})"
        return f"USB activity during the session ({_n(count, 'event')})"
    if f.rule_id == "R007":
        m = re.match(r"Service installed: (.+?)(?: \((\d+) times\))?$", t)
        if m:
            return f"New background program: {m.group(1)}"
    if f.rule_id == "R008":
        return "The computer turned off without shutting down properly"
    if f.rule_id == "R009":
        m = re.match(r"Microsoft Defender detected (.+?)(?: \((\d+) times\))?$", t)
        if m:
            return "Virus protection flagged " + (f"{m.group(2)} items as {m.group(1)}" if m.group(2) else m.group(1))
    if f.rule_id == "R010":
        if m := re.match(r"Windows Firewall was off for (.+)$", t):
            return f"The firewall was off for {m.group(1)}"
        if m := re.match(r"Microsoft Defender was told to skip (.+)$", t):
            return f"Virus protection was told to skip {m.group(1)}"
        return "Virus protection was off for a while"
    if f.rule_id == "R011":
        if m := re.match(r"Quit Marked was tried (\d+) time", t):
            return "Someone tried to close Marked" + ("" if m.group(1) == "1" else f" {m.group(1)} times")
        return "Marked was cut off"
    return RULES.get(f.rule_id, t)


def finding_explanation(f) -> str:  # noqa: C901 - one branch per rule
    """One or two plain sentences: what Marked saw, with the times."""
    n = len(f.event_uids)
    a, b = _hm(f.first_seen), _hm(f.last_seen)
    span = f"at {a}" if a == b else f"between {a} and {b}"
    t, x = f.title or "", f.explanation or ""
    if f.rule_id == "R001":
        if m := _MANY_NAMES.match(t):
            tried = re.search(r" between (.+?):\d\d and (.+?):\d\d\.", x)
            when = f"between {tried.group(1)} and {tried.group(2)}" if tried else span
            out = f"Windows rejected {_n(int(m.group(1)), 'sign-in')} for {m.group(2)} different account names {when}."
            if entered := re.search(r"A sign-in for (.+) from the same address succeeded at (.+)\.$", x):
                names = person(entered.group(1)) if "," not in entered.group(1) else entered.group(1)
                out += f" Then a sign-in from the same address worked, for {names} at {entered.group(2)}."
            return out
        if m := _NO_NAME.match(t):
            return (f"Windows rejected {_n(int(m.group(1)), 'sign-in')} {span}, but didn't clearly say for which account. "
                    "It could be one account or several.")
        m = re.match(r"(\d+) failed sign-in attempts for (.+)$", t)
        who = person(m.group(2)) if m else "one account"
        return f"Windows rejected {_n(int(m.group(1)) if m else n, 'sign-in')} for {who} {span}."
    if f.rule_id == "R002":
        m = re.match(r"Successful sign-in for (.+) after (\d+) failed attempts$", t)
        who = person(m.group(1)) if m else "The account"
        tries = _n(int(m.group(2)), "failed try", "failed tries") if m else "some failed tries"
        return f"{who} signed in at {b}, after {tries} starting at {a}."
    if f.rule_id == "R003":
        return f"At {a}, a Windows activity history was emptied. Earlier entries are no longer in that history."
    if f.rule_id == "R004":
        m = re.search(r"locked from (.+?) to (.+?)\. During that time Windows recorded (.+?) activity\.", x)
        if m:
            kinds = list(dict.fromkeys(_LOCKED_KINDS.get(k.strip(), k.strip()) for k in m.group(3).split(",")))
            what = kinds[0] if len(kinds) == 1 else ", ".join(kinds[:-1]) + " and " + kinds[-1]
            start = m.group(1).replace("before the available records", "before Marked's records start")
            end = m.group(2).replace("the end of the available records", "the latest record")
            return f"The computer was locked from {start} to {end}. During that time Windows noticed {what}."
        return f"Windows noticed activity {span} while the computer was locked."
    if f.rule_id == "R005":
        m = re.match(r"(.+?) was started (\d+) time", x)
        if m:
            folder = ntpath.dirname(m.group(1))
            return f"It was started {_n(int(m.group(2)), 'time')} from {folder}, {span}."
        if m := re.match(r"(.+) ran from AppData, ProgramData, a user folder or a drive other than", x):
            return f"{m.group(1)} started {span} from folders that don't need administrator rights. Many normal apps live there."
        return f"A program was started from a folder anyone can write to, {span}."
    if f.rule_id == "R006":
        devices = re.search(r" Devices: .+\.$", x)
        named = re.sub(r"VID (\w+) / PID (\w+)", r"(ID \1:\2)", devices.group(0)) if devices else ""
        if "during startup" in t:
            return f"These were noticed just after Windows started. That usually means devices that were already plugged in.{named}"
        return f"Windows noticed USB devices being set up, started or removed {span}.{named}"
    if f.rule_id == "R007":
        m = re.match(r"Windows recorded the installation of the service '(.+?)' (once|\d+ times)\.", x)
        if m:
            times = "" if m.group(2) == "once" else f" {m.group(2)}"
            return f"Windows recorded {m.group(1)} being installed{times}, {span}."
        return f"Windows recorded a new background program {span}."
    if f.rule_id == "R008":
        return f"Windows reported an unexpected shutdown {span}. Several events can describe the same shutdown."
    if f.rule_id == "R009":
        files = re.search(r"Files: (.+?)\. Last recorded", x)
        last = re.search(r"Last recorded result: (.+)\.$", x)
        result = last.group(1) if last else ""
        for word, simple in (("quarantined", "put away where it can't run"), ("no action recorded", "nothing recorded yet")):
            result = result.replace(word, simple)
        return ((f"It flagged {files.group(1)} {span}." if files else f"This happened {span}.")
                + (f" What it did about it: {result}." if result else ""))
    if f.rule_id == "R010":
        return x.replace("Exclusions added: ", "It no longer checks: ").replace(
            "with no later record of it being turned on", "and Marked has no record of it coming back on")
    if f.rule_id == "R011":
        if t.startswith("Quit"):
            return f"Windows did not confirm who it was {span}. Marked declined to quit."
        return x.replace("The Windows boot identifier was unchanged. ", "")
    return f"Marked noticed: {RULES.get(f.rule_id, f.rule_name).lower()}, {span}."


def finding_limits(f) -> str:
    title = getattr(f, "title", "")
    if _MANY_NAMES.match(title):
        return ("A shared computer, an app or a network check can try many names too. "
                "This doesn't show who or what made the attempts.")
    if _PERSONAL.match(title):
        return "This is a normal place for apps. Marked can't tell an app you want from one you don't."
    return _RULE_LIMITS.get(f.rule_id, "This shows what Windows recorded, not who did it.")


def finding_review(f) -> str | None:
    title = getattr(f, "title", "")
    if _MANY_NAMES.match(title):
        return ("Check whether you know the sign-in that worked. If you don't, change that password." if f.severity.rank >= 3
                else "Check whether you know these account names.")
    if _PERSONAL.match(title):
        return "Check whether you recognise each program."
    return _RULE_REVIEW.get(f.rule_id)


def coverage(level: str) -> str:
    return COVERAGE.get(level, level)


# --- labels used across screens -------------------------------------------------------------------

def category_label(category: Category, simple: bool) -> str:
    return CATEGORY.get(category, category.label) if simple else category.label


def severity_label(severity: Severity, simple: bool) -> str:
    return SEVERITY[severity] if simple else severity.label


def source_label(event: Event, simple: bool) -> str:
    return SOURCE_BY_CHANNEL.get(event.channel, event.source) if simple else event.source


def source_name(key: str, technical_name: str, simple: bool) -> str:
    return SOURCE.get(key, technical_name) if simple else technical_name


def rule_name(rule_id: str, technical_name: str, simple: bool) -> str:
    return RULES.get(rule_id, technical_name) if simple else technical_name


# --- investigation summaries, gaps and coverage notes --------------------------------------------
# Rewrites of the sentences InvestigationService writes (and cases store), so saved cases read the same way.

_SOURCE_NAMES = {
    "Microsoft Defender log": "virus protection history",
    "Windows Installer records": "installed programs",
    "App package log": "installed apps",
    "Windows Firewall log": "firewall changes",
    "PowerShell script log": "PowerShell scripts",
    "Windows Wi-Fi connection history": "Wi-Fi records",
    "Windows Security log": "Windows sign-in records",
    "Windows System log": "Windows system records",
    "Local Session Manager log": "Windows session records",
    "Device configuration log": "Device records",
    "Storage partition log": "Storage device records",
    "Sysmon": "Sysmon",
    "marked session observer": "Marked's session tracking",
    "Marked session observer": "Marked's session tracking",
}

_REWRITES: list[tuple[str, str]] = [
    (r"^[Mm]arked found no stored records between (.+?) and (.+?)\. This does not mean nothing happened; check evidence coverage below\.$",
     r"Marked has no events between \1 and \2. That doesn't mean nothing happened. See how complete the picture is below."),
    (r"^[Mm]arked reviewed (\d+) records? from (\d+) sources? between (.+?) and (.+?), (\d+) of them routine background activity\.$",
     r"Marked looked at \1 events between \3 and \4. Of these, \5 were routine Windows activity."),
    (r"^[Mm]arked reviewed (\d+) records? from (\d+) sources? between (.+?) and (.+?)\.$",
     r"Marked looked at \1 events between \3 and \4."),
    (r"^The workstation was recorded as locked from (.+?)\.$", r"The computer was locked from \1."),
    (r"^No lock or unlock records are available for this period\.$",
     "Marked has no record of the computer being locked or unlocked in this period."),
    (r"^The Security log shows (\d+) interactive sign-ins? and (\d+) failed sign-in attempts?\.$",
     r"Windows recorded \1 successful sign-in(s) and \2 failed attempt(s)."),
    (r"^Session sign-in or reconnect records appear (\d+) times?\.$", r"Someone signed in or came back to a session \1 time(s)."),
    (r"^The computer entered sleep or Modern Standby (\d+) times?\.$", r"The computer went to sleep \1 time(s)."),
    (r"^Windows started (\d+) times?\.$", r"The computer started up \1 time(s)."),
    (r"^(\d+) program starts? by user accounts (?:was|were) recorded\.$", r"Programs were started \1 time(s)."),
    (r"^(\d+) USB device records? appears? in this period\.$", r"USB devices show up \1 time(s) in this period."),
    (r"^(\d+) findings? merits? a closer look\. Each one lists the records behind it and what it cannot prove\.$",
     r"\1 finding(s) to review. Each one shows the events behind it and what it can't prove."),
    (r"^The rules produced informational findings only\.$", "The checks found activity listed below. None was marked as especially important."),
    (r"^No rule flagged anything in the available evidence\. That is not proof nothing happened; see the coverage notes\.$",
     "Marked didn't find anything that needs a closer look. That doesn't prove nothing happened. "
     "See how complete the picture is below."),
    (r"^Evidence coverage for this period: (\w+)\.$", "__coverage__"),
    # gaps
    (r"^This period holds more than ([\d,]+) records; only the first ([\d,]+) were analysed\. "
     r"Choose a shorter period for a complete review\.$",
     r"This period has more than \1 events, so Marked only looked at the first \2. Choose a shorter period to see everything."),
    (r"^Marked cannot confirm when its session tracking was active during this period\.$",
     "Marked has no saved tracking times to show when it could see locks and unlocks."),
    (r"^Lock and unlock records have different session details.*$",
     "Some locks and unlocks could not be reliably paired. Marked left those times out."),
    (r"^[Mm]arked was not running during this period, so it has no lock or unlock notifications of its own for it\.$",
     "Marked has no saved tracking times for this period."),
    (r"^[Mm]arked was running for only (.+?) of the period; its own lock/unlock observations cover only that time\.$",
     r"Marked was only open for \1 of this period, so its own lock tracking covers just that time."),
    (r"^The (.+?) only retains records from (.+?)\. Earlier activity in this period cannot be reviewed from it\.$", "__retains__"),
    (r"^The Windows Security log could not be read just now\. Previously saved events.*$",
     "Saved Windows activity is included. Marked can't check for new entries right now. See Settings for access details."),
    (r"^The Windows Security log could not be read just now\..*$",
     "Marked couldn't check sign-in history. See Settings for access details."),
    (r"^No sign-in attempts were found in the selected period\..*$",
     "No sign-in attempts appear here. Marked can't tell whether Windows recorded every attempt."),
    (r"^No program starts were found in the selected period\..*$",
     "No program starts appear here. Marked can't tell whether Windows was saving them."),
    (r"^The (.+?) could not be read just now\..*$", "__unreadable__"),
    (r"^(\d+) software changes? appears? in this period, .+$", r"Programs or apps were added, updated or removed \1 time(s)."),
    (r"^Some optional sources begin inside this period: (.+)\. Earlier activity in this period cannot be reviewed from them\.$",
     "__late__"),
    (r"^These sources currently hold no records: (.+)\.$", "__empty__"),
    (r"^The (.+?) currently holds no records\.$", "__empty__"),
    (r"^No workstation lock records exist in the Security log.*$",
     "Windows may not be recording locks and unlocks. Marked's session tracking fills in while it's open."),
    (r"^No process creation records exist.*$",
     "Windows may not be saving program starts in its sign-in history. Other sources can still show them."),
    # coverage notes
    (r"^[Mm]arked was not running during this period\.$", "Marked wasn't open during this period."),
    (r"^[Mm]arked was running for (.+?) of this (.+?) period\.$", r"Marked was open for \1 of this \2 period."),
    (r"^This log only goes back to (.+?); older records were overwritten\.$", r"The earliest available event is from \1."),
    (r"^The earliest record still available in this log is from (.+?)\.$", r"The earliest available event is from \1."),
    (r"^Readable for the whole period\.$", "The earliest available event reaches the start of this period."),
    (r"^Readable now\. The oldest retained record predates or matches the start of this period\.$",
     "Marked can read this source now. Its earliest available event reaches the start of this period."),
    (r"^Records from an earlier collection with administrator rights are included\. Newer records need permission again\.$",
     "Includes events from an earlier check with administrator rights. Newer ones need your permission again."),
    (r"^Turned off\. You can turn it on in Settings\.$", "Turned off. You can turn this on in Settings."),
    (r"^Optional\. Not installed on this computer\.$", "Optional. Not installed on this PC."),
    (r"^Not checked yet\. Run a collection first\.$", "Not checked yet. Check for new activity first."),
    (r"^The log is readable but currently holds no records\.$", "Readable, but Windows hasn't recorded anything here yet."),
]
_REWRITES_C = [(re.compile(a), b) for a, b in _REWRITES]
_AUDIT_NOTE = re.compile(r"\s*Note: (?:no lock records|no process creation records).*$")


def _plain_source(name: str) -> str:
    return _SOURCE_NAMES.get(name, name)


def plain_text(sentence: str) -> str:
    """Rewrite one investigation sentence in plain words. Unknown sentences are returned unchanged."""
    s = _AUDIT_NOTE.sub("", sentence.strip())
    observation = re.match(r"^(\w+) · (\w+) · (\S+) to (\S+Z)\. ", s)
    if observation:
        from app.core.timeutil import format_local, from_utc_iso

        source, kind, start, end = observation.groups()
        try:
            first, last = (format_local(from_utc_iso(t), seconds=False) for t in (start, end))
        except ValueError:
            return s
        causes = {
            "confirmed_clear": "Windows reported that an activity log was cleared.",
            "access_denied": "Marked needed more permission to check this source.",
            "not_installed": "This source was unavailable on this PC.",
            "interrupted": "The activity check stopped early.",
            "possible_reset": "Marked lost its saved place. The reason is unknown.",
            "capped": "The check reached its limit before it could review every event.",
            "unreadable": "Some events could not be read.",
            "clock": "The computer clock changed between checks.",
            "unavailable": "Marked could not start tracking session changes.",
        }
        period = first if first == last else f"{first} to {last}"
        return f"{SOURCE.get(source, 'Activity history')} ({period}). " + causes.get(kind, "Marked could not finish this check.")
    for rx, repl in _REWRITES_C:
        m = rx.match(s)
        if not m:
            continue
        if repl == "__coverage__":
            return f"How complete is this picture: {coverage(m.group(1).capitalize()).lower()}."
        if repl == "__retains__":
            return f"Earliest available for {_plain_source(m.group(1))}: {m.group(2)}. Marked can't check earlier activity from that source."
        if repl == "__late__":
            starts = [part.rpartition(" from ") for part in m.group(1).split("; ")]
            return ("Some histories start later than this period: "
                    + "; ".join(f"{_plain_source(name)} from {first}" for name, _, first in starts)
                    + ". Marked can't check earlier activity there.")
        if repl == "__empty__":
            return f"Nothing is saved in: {', '.join(_plain_source(name) for name in m.group(1).split(', '))}."
        if repl == "__unreadable__":
            return f"Marked couldn't read {_plain_source(m.group(1))} just now."
        out = re.sub(r"\b1 time\(s\)", "once", m.expand(repl)).replace("Of these, 1 were", "One of them was")
        out = re.sub(r"\b1 (finding|sign-in attempt)\(s\)", r"1 \1", out).replace("(s)", "s")
        return re.sub(r"\b1 (events|successful sign-ins|failed attempts)\b", lambda m: m[0][:-1], out)
    for channel, name in SOURCE_BY_CHANNEL.items():
        if s.startswith("Windows could not provide ") and f" from {channel}. Activity" in s:
            amount = re.search(r"provide ([\d,]+)", s)
            if amount:
                count = amount.group(1)
                return f"{name} could not supply {count} {'event' if count == '1' else 'events'}. This period has a gap."
        if s == f"Marked could not check the latest record number in {channel}.":
            return f"Marked could not verify its saved place in {name}."
        if s.startswith((f"{channel}: possible log reset.", f"{channel}: record numbering restarted")):
            return (f"Marked could no longer use its saved place in {name}. It checks again within your "
                    "import period. The reason for the change is unknown.")
        if s.startswith(f"Activity collection from {channel} was interrupted."):
            return f"Marked couldn't finish checking {name}. Previously saved events are still available."
    return s


def plain_note(note: str, state: str) -> str:
    """A coverage note for one source. Permission problems are explained in human terms."""
    if state == "access_denied" and "earlier collection" not in note and "Previously saved" not in note:
        return "Access is unavailable. Check the source details in Settings."
    if state == "error":
        return "Marked couldn't read this just now. It will try again next time."
    if state == "not_installed":
        return "This source is unavailable on this PC."
    return plain_text(note) if note else SOURCE_STATE.get(state, "")


def report_summary(summary: list[str], findings: list) -> list[str]:
    """The plain-language block printed at the top of a PDF made in Simple mode."""
    out = [plain_text(line) for line in summary]
    worth = [f for f in findings if f.severity.rank >= 1]
    if worth:
        out.append("Worth checking: " + "; ".join(finding_title(f) for f in worth[:8])
                   + (f"; and {len(worth) - 8} more" if len(worth) > 8 else "") + ".")
    return out
