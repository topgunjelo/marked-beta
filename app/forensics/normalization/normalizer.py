"""Turn parsed Windows events into normalized, human-readable evidence records.

Descriptions state what the record says, not what it might mean. Interpretation belongs to rules.
"""

from __future__ import annotations

import ntpath
import re
from collections.abc import Callable

from app import COLLECTOR_VERSION
from app.core.timeutil import utc_now
from app.forensics.parsers.event_xml import ParsedEvent
from app.forensics.sources import (
    APPX_PROVIDER,
    CHANNEL_SOURCE_NAME,
    DEFENDER_PROVIDER,
    FIREWALL_PROVIDER,
    POWERSHELL_PROVIDER,
    WLAN,
    WLAN_PROVIDER,
)
from app.forensics.sources import SECURITY_AUDITING as SEC
from app.models.event import Category, Event, Severity

SidResolver = Callable[[str], str | None]

LOGON_TYPES = {
    0: "system",
    2: "interactive",
    3: "network",
    4: "batch",
    5: "service",
    7: "unlock",
    8: "network (cleartext)",
    9: "new credentials (RunAs /netonly)",
    10: "Remote Desktop",
    11: "cached interactive",
    12: "cached Remote Desktop",
    13: "cached unlock",
}
# Logon types that represent a person at the keyboard or over Remote Desktop.
HUMAN_LOGON_TYPES = frozenset({2, 7, 10, 11, 12, 13})

FAILURE_REASONS = {
    0xC0000064: "unknown user name",
    0xC000006A: "wrong password",
    0xC000006D: "bad user name or authentication information",
    0xC000006F: "outside permitted sign-in hours",
    0xC0000070: "workstation not permitted",
    0xC0000071: "password expired",
    0xC0000072: "account disabled",
    0xC0000193: "account expired",
    0xC0000224: "password must be changed",
    0xC0000234: "account locked out",
    0xC000015B: "sign-in type not granted",
    0xC000005E: "no sign-in servers available",
}

_SERVICE_ACCOUNTS = {"system", "local service", "network service", "anonymous logon", "-", ""}
_LRM = dict.fromkeys(map(ord, "‎‏‪‬"), None)
_USB_PREFIXES = ("USB\\", "USBSTOR\\", "SWD\\WPDBUSENUM\\")
_REMOVABLE_BUS = {7: "USB", 12: "SD card", 13: "MMC"}


def _int(value: str | None) -> int | None:
    if value is None or value in ("", "-"):
        return None
    try:
        return int(value, 0) if value.lower().startswith("0x") else int(value)
    except ValueError:
        return None


def _account(domain: str | None, user: str | None) -> str | None:
    user = (user or "").strip()
    if not user or user == "-":
        return None
    domain = (domain or "").strip()
    return f"{domain}\\{user}" if domain and domain != "-" else user


def is_service_account(user: str | None) -> bool:
    if user is None:
        return True
    name = user.split("\\")[-1].lower()
    return (
        name in _SERVICE_ACCOUNTS
        or name.endswith("$")
        or name.startswith(("dwm-", "umfd-"))
    )


def _exe(path: str | None) -> str | None:
    if not path or path == "-":
        return None
    return ntpath.basename(path.strip('"'))


def _sid_name(sid: str | None, resolve: SidResolver | None) -> str | None:
    if not sid:
        return None
    if resolve:
        try:
            name = resolve(sid)
        except Exception:  # noqa: BLE001 - resolution is best effort
            name = None
        if name:
            return name
    return sid


def describe_usb_id(instance_id: str) -> str:
    """Make a device instance ID readable without inventing information."""
    if instance_id.upper().startswith("USBSTOR\\"):
        parts = instance_id.split("\\")
        if len(parts) > 1:
            m = re.search(r"Ven_([^&]*)&Prod_([^&]*)", parts[1], re.I)
            if m:
                name = f"{m.group(1)} {m.group(2)}".replace("_", " ").strip()
                if name:
                    return f"USB storage '{name}'"
    m = re.search(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", instance_id, re.I)
    if m:
        return f"USB device VID {m.group(1).upper()} / PID {m.group(2).upper()}"
    return instance_id


def normalize(parsed: ParsedEvent, resolve_sid: SidResolver | None = None) -> Event | None:
    """Return a normalized Event, or None when the record is outside marked's scope."""
    handler = _HANDLERS.get((parsed.provider, parsed.event_id))
    if handler is None:
        return None
    built = handler(parsed, resolve_sid)
    if built is None:
        return None
    category, severity, description, extra = built
    channel = parsed.channel
    return Event(
        source=CHANNEL_SOURCE_NAME.get(channel, channel),
        channel=channel,
        provider=parsed.provider,
        event_id=parsed.event_id,
        record_id=parsed.record_id,
        computer=parsed.computer,
        timestamp=parsed.time_created,
        category=category,
        severity=severity,
        description=description,
        raw_event=parsed.raw_xml,
        account=extra.get("account"),
        process_id=extra.get("process_id"),
        process_name=extra.get("process_name"),
        background=bool(extra.get("background", False)),
        fields=dict(parsed.data),
        collector_version=COLLECTOR_VERSION,
        collected_at=utc_now(),
    )


# --- Security log -------------------------------------------------------------------------------

def _logon(p: ParsedEvent, _r):
    d = p.data
    ltype = _int(d.get("LogonType"))
    kind = LOGON_TYPES.get(ltype, f"type {ltype}") if ltype is not None else "unknown type"
    account = _account(d.get("TargetDomainName"), d.get("TargetUserName"))
    background = ltype in (0, 4, 5) or is_service_account(account)
    where = ""
    ip = d.get("IpAddress")
    if ip and ip not in ("-", "127.0.0.1", "::1"):
        where = f" from {ip}"
    category = Category.SESSION if ltype in (7, 13) else Category.AUTHENTICATION
    desc = f"Successful {kind} sign-in for {account or 'an unknown account'}{where}"
    return category, Severity.INFO, desc, {
        "account": account,
        "background": background,
        "process_name": _exe(d.get("ProcessName")),
        "process_id": _int(d.get("ProcessId")),
    }


def _logon_failed(p: ParsedEvent, _r):
    d = p.data
    ltype = _int(d.get("LogonType"))
    kind = LOGON_TYPES.get(ltype, "unknown type") if ltype is not None else "unknown type"
    account = _account(d.get("TargetDomainName"), d.get("TargetUserName"))
    code = _int(d.get("SubStatus"))
    if not code:
        code = _int(d.get("Status"))
    reason = FAILURE_REASONS.get(code or 0)
    reason_text = f" ({reason})" if reason else (f" (status 0x{code:08X})" if code else "")
    ip = d.get("IpAddress")
    where = f" from {ip}" if ip and ip not in ("-", "127.0.0.1", "::1") else ""
    desc = f"Failed {kind} sign-in attempt for {account or 'an unknown account'}{where}{reason_text}"
    return Category.AUTHENTICATION, Severity.LOW, desc, {
        "account": account,
        "process_name": _exe(d.get("ProcessName")),
        "process_id": _int(d.get("ProcessId")),
    }


def _logoff(p: ParsedEvent, _r):
    d = p.data
    account = _account(d.get("TargetDomainName"), d.get("TargetUserName"))
    if p.event_id == 4647:
        return Category.SESSION, Severity.INFO, f"{account or 'A user'} signed out", {"account": account}
    ltype = _int(d.get("LogonType"))
    kind = LOGON_TYPES.get(ltype, "unknown type") if ltype is not None else "unknown type"
    background = ltype in (0, 3, 4, 5) or is_service_account(account)
    return Category.SESSION, Severity.INFO, f"{kind.capitalize()} logon session ended for {account or 'an unknown account'}", {
        "account": account,
        "background": background,
    }


def _lock(p: ParsedEvent, _r):
    d = p.data
    account = _account(d.get("TargetDomainName"), d.get("TargetUserName"))
    verb = "locked" if p.event_id == 4800 else "unlocked"
    return Category.SESSION, Severity.INFO, f"Workstation {verb} ({account or 'unknown account'})", {"account": account}


def _process_4688(p: ParsedEvent, _r):
    d = p.data
    target = _account(d.get("TargetDomainName"), d.get("TargetUserName"))
    account = target or _account(d.get("SubjectDomainName"), d.get("SubjectUserName"))
    exe = _exe(d.get("NewProcessName"))
    parent = _exe(d.get("ParentProcessName"))
    desc = f"Process started: {exe or 'unknown executable'}" + (f" (parent {parent})" if parent else "")
    return Category.PROCESS, Severity.INFO, desc, {
        "account": account,
        "process_name": exe,
        "process_id": _int(d.get("NewProcessId")),
        "background": is_service_account(account),
    }


def _security_cleared(p: ParsedEvent, _r):
    d = p.data
    account = _account(d.get("SubjectDomainName"), d.get("SubjectUserName"))
    return Category.AUDIT, Severity.HIGH, f"The Security audit log was cleared by {account or 'an unknown account'}", {
        "account": account
    }


# --- System log ---------------------------------------------------------------------------------

def _log_cleared(p: ParsedEvent, _r):
    d = p.data
    account = _account(d.get("SubjectDomainName"), d.get("SubjectUserName"))
    which = d.get("Channel") or "an event"
    return Category.AUDIT, Severity.MEDIUM, f"The {which} log was cleared by {account or 'an unknown account'}", {
        "account": account
    }


def _winlogon(p: ParsedEvent, r):
    name = _sid_name(p.data.get("UserSid"), r)
    verb = "Sign-in" if p.event_id == 7001 else "Sign-out"
    return Category.SESSION, Severity.INFO, f"{verb} notification for {name or 'an unknown user'}", {
        "account": name,
        "background": is_service_account(name) if name and not name.startswith("S-1-") else False,
    }


def _kernel_general(p: ParsedEvent, _r):
    if p.event_id == 12:
        return Category.SYSTEM, Severity.INFO, "Windows started", {}
    return Category.SYSTEM, Severity.INFO, "Windows shut down", {}


def _clock_change(p: ParsedEvent, _r):
    return Category.SYSTEM, Severity.INFO, "Windows recorded a system clock change", {}


def _eventlog_service(p: ParsedEvent, _r):
    if p.event_id == 6005:
        return Category.SYSTEM, Severity.INFO, "Event Log service started (recorded at boot)", {"background": True}
    if p.event_id == 6006:
        return Category.SYSTEM, Severity.INFO, "Event Log service stopped (recorded at clean shutdown)", {"background": True}
    t = (p.data.get("Data0") or "").translate(_LRM).strip()
    day = (p.data.get("Data1") or "").translate(_LRM).strip()
    when = f" at {t} on {day}" if t and day else ""
    return Category.SYSTEM, Severity.LOW, f"The previous shutdown{when} was unexpected", {}


def _kernel_power(p: ParsedEvent, _r):
    text = {
        41: ("Windows restarted without a clean shutdown (crash, power loss or forced power-off)", Severity.LOW),
        42: ("System entered sleep", Severity.INFO),
        107: ("System resumed from sleep", Severity.INFO),
        506: ("System entered Modern Standby (screen off or idle)", Severity.INFO),
        507: ("System exited Modern Standby", Severity.INFO),
    }[p.event_id]
    return Category.SYSTEM, text[1], text[0], {}


def _wake(p: ParsedEvent, _r):
    source = p.data.get("WakeSourceText") or ""
    desc = "System woke from a low-power state" + (f" (wake source: {source})" if source and source != "Unknown" else "")
    return Category.SYSTEM, Severity.INFO, desc, {}


def _user32(p: ParsedEvent, _r):
    d = p.data
    proc = (d.get("param1") or "").split(" (")[0]
    action = d.get("param5") or "shutdown"
    account = d.get("param7") or None
    reason = d.get("param3") or ""
    desc = f"{_exe(proc) or 'A process'} requested a {action}" + (f" on behalf of {account}" if account else "")
    if reason and not reason.lower().startswith("no title"):
        desc += f" — {reason}"
    return Category.SYSTEM, Severity.INFO, desc, {"account": account, "process_name": _exe(proc)}


def _service_installed(p: ParsedEvent, _r):
    d = p.data
    name = d.get("ServiceName") or "unknown service"
    start = d.get("StartType") or "unknown start type"
    desc = f"Service installed: {name} ({start}, runs as {d.get('AccountName') or 'unknown account'})"
    return Category.SERVICE, Severity.LOW, desc, {"process_name": _exe(d.get("ImagePath"))}


# --- Session manager ----------------------------------------------------------------------------

def _lsm(p: ParsedEvent, _r):
    d = p.data
    user = d.get("User") or None
    sid = d.get("SessionID")
    addr = d.get("Address")
    verb = {21: "Session sign-in", 23: "Session sign-out", 24: "Session disconnected", 25: "Session reconnected"}[p.event_id]
    origin = "" if not addr or addr == "LOCAL" else f" from {addr}"
    desc = f"{verb} for {user or 'unknown user'} (session {sid}){origin}"
    return Category.SESSION, Severity.INFO, desc, {"account": user}


# --- Devices ------------------------------------------------------------------------------------

def _pnp(p: ParsedEvent, _r):
    instance = p.data.get("DeviceInstanceId") or ""
    if not instance.upper().startswith(_USB_PREFIXES) or "ROOT_HUB" in instance.upper():
        return None  # internal and non-USB devices are out of scope; they are re-enumerated every boot
    name = describe_usb_id(instance)
    verb = {400: "configured", 410: "started", 420: "removed from the device configuration"}[p.event_id]
    return Category.DEVICE, Severity.INFO, f"{name} {verb}", {}


def _partition(p: ParsedEvent, _r):
    d = p.data
    bus = _int(d.get("BusType"))
    if bus not in _REMOVABLE_BUS:
        return None  # internal disks are reported at every boot
    model = " ".join(x for x in (d.get("Manufacturer"), d.get("Model")) if x and x.strip()).strip()
    capacity = _int(d.get("Capacity")) or 0
    size = f", {capacity / 1e9:.1f} GB" if capacity else ", no capacity reported (media absent or device removed)"
    desc = f"{_REMOVABLE_BUS[bus]} storage reported: {model or 'unnamed device'}{size}"
    return Category.DEVICE, Severity.INFO, desc, {}


# --- Sysmon -------------------------------------------------------------------------------------

def _sysmon(p: ParsedEvent, _r):
    d = p.data
    image = _exe(d.get("Image"))
    user = d.get("User") or None
    extra = {"account": user, "process_name": image, "process_id": _int(d.get("ProcessId"))}
    if p.event_id == 1:
        parent = _exe(d.get("ParentImage"))
        desc = f"Process started: {image or 'unknown'}" + (f" (parent {parent})" if parent else "")
        extra["background"] = is_service_account(user)
        return Category.PROCESS, Severity.INFO, desc, extra
    if p.event_id == 3:
        dest = d.get("DestinationHostname") or d.get("DestinationIp") or "unknown host"
        return Category.NETWORK, Severity.INFO, f"{image or 'A process'} connected to {dest}:{d.get('DestinationPort', '?')}", extra
    if p.event_id == 11:
        return Category.FILE, Severity.INFO, f"{image or 'A process'} created {d.get('TargetFilename', 'a file')}", extra
    return Category.NETWORK, Severity.INFO, f"{image or 'A process'} looked up {d.get('QueryName', 'a name')}", extra


def _wlan(p: ParsedEvent, _r):
    if p.channel != WLAN:
        return None
    action = "connected to" if p.event_id == 8001 else "disconnected from"
    ssid = p.data.get("SSID")
    network = f"Wi-Fi network '{ssid}'" if ssid else "a Wi-Fi network"
    return Category.NETWORK, Severity.INFO, f"This computer {action} {network}", {}


# --- Microsoft Defender --------------------------------------------------------------------------
# Defender writes names such as "Quarantine" as %%809, so everything here is decided by the number beside the name.

_THREAT_SEVERITY = {1: Severity.LOW, 2: Severity.MEDIUM, 4: Severity.HIGH, 5: Severity.HIGH}
THREAT_ACTIONS = {1: "cleaned", 2: "quarantined", 3: "removed", 6: "allowed", 9: "left in place", 10: "blocked"}
THREAT_HANDLED = frozenset({1, 2, 3, 10})
_PROTECTION_OFF = re.compile(r"\\(?:Real-Time Protection\\(Disable\w+)|(DisableAntiSpyware|DisableAntiVirus))\s*=\s*(\w+)", re.I)
_EXCLUSION = re.compile(r"\\Exclusions\\(Paths|Extensions|Processes|IpAddresses|TemporaryPaths)\\(.+?)(?:\s*=\s*\w+)?$", re.I)
EXCLUSION_KINDS = {"paths": "folder or file", "temporarypaths": "folder or file", "extensions": "file type",
                   "processes": "program", "ipaddresses": "network address"}


def threat_file(d: dict[str, str]) -> str | None:
    """The first file of a detection. Defender joins several places with '; ' and puts a kind before each."""
    first = (d.get("Path") or d.get("Path Found") or "").split("; ")[0]
    m = re.match(r"(?:container)?file:_?(.+)", first, re.I)
    return ntpath.basename(m[1].split("->")[0]) or None if m else None


def _defender_threat(p: ParsedEvent, _r):
    d = p.data
    name = d.get("Threat Name") or "an unnamed item"
    file = threat_file(d)
    where = f" in {file}" if file else ""
    severity = _THREAT_SEVERITY.get(_int(d.get("Severity ID")), Severity.MEDIUM)
    process = _exe(d.get("Process Name"))
    extra = {
        "account": d.get("Detection User") or _account(d.get("Domain"), d.get("User")),
        "process_name": None if process and process.lower() == "unknown" else process,
    }
    if p.event_id in (1118, 1119):
        return Category.PROTECTION, Severity.HIGH, (
            f"Microsoft Defender could not finish acting on {name}{where} (error {d.get('Error Code') or 'not recorded'})"), extra
    if p.event_id == 1117:
        action = _int(d.get("Action ID"))
        done = THREAT_ACTIONS.get(action, "recorded an action on")
        text = f"Microsoft Defender left {name}{where} in place" if action == 9 else f"Microsoft Defender {done} {name}{where}"
        if error := _int(d.get("Error Code")):
            return Category.PROTECTION, Severity.HIGH, f"{text} (error 0x{error:08X})", extra
        return Category.PROTECTION, Severity.INFO if action in THREAT_HANDLED else max(
            severity, Severity.MEDIUM, key=lambda s: s.rank), text, extra
    verb = "detected suspicious behaviour" if p.event_id == 1015 else "detected"
    return Category.PROTECTION, severity, f"Microsoft Defender {verb}{':' if p.event_id == 1015 else ''} {name}{where}", extra


def defender_setting(d: dict[str, str]) -> tuple[str, str, str, bool] | None:
    """(kind, name, value, now in force) for the settings that matter. Defender changes hundreds of others by itself."""
    new, old = d.get("New Value") or "", d.get("Old Value") or ""
    if m := _EXCLUSION.search(new) or _EXCLUSION.search(old):
        return "exclusion", EXCLUSION_KINDS[m[1].lower()], m[2], bool(_EXCLUSION.search(new))
    if m := _PROTECTION_OFF.search(new):
        return "switch", m[1] or m[2], m[3], bool(_int(m[3]))
    if m := _PROTECTION_OFF.search(old):
        return "switch", m[1] or m[2], m[3], False  # the value was removed, so Windows' default applies again
    return None


def _defender_setting(p: ParsedEvent, _r):
    setting = defender_setting(p.data)
    if setting is None:
        return None
    kind, name, value, on = setting
    if kind == "exclusion":
        text = (f"Microsoft Defender exclusion added: {value} ({name})" if on
                else f"Microsoft Defender exclusion removed: {value} ({name})")
    else:
        text = f"Microsoft Defender protection setting changed: {name} = {value if on else '0x0'}"
    return Category.PROTECTION, Severity.MEDIUM if on else Severity.INFO, text, {}


def _defender_protection(p: ParsedEvent, _r):
    if p.event_id == 5000:
        return Category.PROTECTION, Severity.INFO, "Microsoft Defender real-time protection was turned on", {}
    if p.event_id == 5013:
        return Category.PROTECTION, Severity.LOW, "Tamper Protection acted on a change to Microsoft Defender", {}
    if p.event_id == 1013:
        account = _account(p.data.get("Domain"), p.data.get("User"))
        routine = is_service_account(account)
        return Category.PROTECTION, Severity.INFO if routine else Severity.LOW, (
            f"Microsoft Defender detection history was removed by {account or 'an unknown account'}"), {
            "account": account, "background": routine}
    what = {5001: "real-time protection", 5010: "scanning for unwanted software", 5012: "scanning for viruses"}[p.event_id]
    return Category.PROTECTION, Severity.MEDIUM, f"Microsoft Defender {what} was turned off", {}


# --- Installed software --------------------------------------------------------------------------

def _msi(p: ParsedEvent, r):
    d = p.data
    name = d.get("Data0") or "an unnamed product"
    version = d.get("Data1") or ""
    text = f"Program {'installed' if p.event_id == 1033 else 'removed'}: {name}" + (f" {version}" if version else "")
    failed = _int(d.get("Data3"))
    if failed:
        text = f"Program {'installation' if p.event_id == 1033 else 'removal'} failed: {name} (error {failed})"
    return Category.SOFTWARE, Severity.INFO, text, {"account": _sid_name(p.user_sid, r)}


_PACKAGE_STEPS = {
    1: "App installed", 2: "App removed", 3: "App updated", 28: "App installed", 30: "App installed", 31: "App updated",
    6: "App registered for an account", 10: "App registered for an account", 20: "App registered for an account",
    27: "App registered for an account", 32: "App registered for an account",
    4: "App files prepared", 5: "Unused app files removed",
    29: "App offered to every account", 33: "App no longer offered to new accounts",
}
_ROUTINE_STEPS = frozenset({4, 5, 27, 29, 32, 33})
_FRAMEWORK = 0x2


def _app_package(p: ParsedEvent, r):
    d = p.data
    step = _int(d.get("DeploymentOperation"))
    if step not in _PACKAGE_STEPS:
        return None
    name, _, rest = (d.get("PackageFullName") or "an unnamed package").partition("_")
    version = rest.split("_")[0]
    account = _sid_name(p.user_sid, r)
    return Category.SOFTWARE, Severity.INFO, f"{_PACKAGE_STEPS[step]}: {name}" + (f" {version}" if version else ""), {
        "account": account,
        "background": step in _ROUTINE_STEPS or p.user_sid in _SERVICE_SIDS or _int(d.get("PackageType")) == _FRAMEWORK,
    }


# --- Windows Firewall ----------------------------------------------------------------------------

_SERVICE_SIDS = frozenset({"S-1-5-18", "S-1-5-19", "S-1-5-20"})
_FIREWALL_SETTINGS = {
    1: "Firewall", 2: "Stealth mode off", 3: "Block every incoming connection", 4: "Multicast replies off",
    5: "Log dropped packets", 6: "Log successful connections", 7: "Log ignored rules", 8: "Log size", 9: "Log location",
    10: "Notifications off", 11: "Accept app rules from users", 12: "Accept port rules from users",
    13: "Accept local rules", 14: "Accept local IPsec rules", 15: "Interfaces left out", 16: "Default for outgoing connections",
    17: "Default for incoming connections", 18: "Stealth mode exception off",
}
_RULE_VERBS = {2004: "added", 2071: "added", 2097: "added", 2005: "changed", 2073: "changed", 2099: "changed",
               2006: "deleted", 2052: "deleted"}


def firewall_networks(profiles: str | None) -> str:
    bits = (_int(profiles) or 0) & 0xFFFFFFFF
    names = [n for bit, n in ((1, "domain"), (2, "private"), (4, "public")) if bits & bit]
    if len(names) == 3 or not names:
        return "all networks"
    return " and ".join(names) + " networks"


def firewall_switch(event_id: int, d: dict[str, str]) -> bool | None:
    """True or False when the record turned the firewall itself on or off."""
    value = (d.get("SettingValue") or "").removeprefix("0x")
    if event_id not in (2003, 2082) or _int(d.get("SettingType")) != 1 or not re.fullmatch(r"[0-9A-Fa-f]+", value):
        return None
    return value.strip("0") != ""


def _firewall_by(d: dict[str, str], r: SidResolver | None) -> dict:
    sid = d.get("ModifyingUser") or ""
    program = _exe(d.get("ModifyingApplication"))
    return {
        "account": _sid_name(sid, r), "process_name": program,
        # The firewall service itself keeps app rules up to date all day.
        "background": (program or "").lower() == "svchost.exe" and (sid in _SERVICE_SIDS or sid.startswith("S-1-5-80")),
    }


def _firewall_setting(p: ParsedEvent, r):
    d = p.data
    by = _firewall_by(d, r)
    on = firewall_switch(p.event_id, d)
    if on is not None:
        return Category.PROTECTION, Severity.INFO if on else Severity.MEDIUM, (
            f"Windows Firewall was turned {'on' if on else 'off'} for {firewall_networks(d.get('Profiles'))}"), {**by, "background": False}
    if p.event_id in (2032, 2060):
        return Category.PROTECTION, Severity.LOW, "Windows Firewall was reset to its default settings", by
    if p.event_id in (2033, 2059):
        local = _int(d.get("Store Type")) == 2
        return Category.PROTECTION, Severity.INFO if by["background"] or not local else Severity.MEDIUM, (
            "All firewall rules on this computer were deleted" if local else "All rules in one firewall rule store were deleted"), by
    name = _FIREWALL_SETTINGS.get(_int(d.get("SettingType")), "unnamed setting")
    return Category.PROTECTION, Severity.INFO, f"Firewall setting changed for {firewall_networks(d.get('Profiles'))}: {name}", by


def firewall_rule_name(d: dict[str, str]) -> str:
    """Rules of packaged apps carry a resource address in place of a name."""
    name = d.get("RuleName") or ""
    if package := re.match(r"@\{([^_}?]+)", name):
        return package[1]
    if not name or name.startswith("@"):
        return _exe(d.get("ApplicationPath")) or "a built-in Windows rule"
    return name


def _firewall_rule(p: ParsedEvent, r):
    d = p.data
    allow = {1: "allows", 2: "blocks", 3: "allows"}.get(_int(d.get("Action")))
    way = {1: "incoming", 2: "outgoing"}.get(_int(d.get("Direction")))
    detail = f" ({allow} {way} connections)" if allow and way else ""
    return Category.PROTECTION, Severity.INFO, f"Firewall rule {_RULE_VERBS[p.event_id]}: {firewall_rule_name(d)}{detail}", _firewall_by(d, r)


# --- PowerShell ----------------------------------------------------------------------------------

def _script(p: ParsedEvent, r):
    if p.level is not None and p.level > 3:
        return None  # recorded only because someone switched on full logging: every prompt and module, all day
    d = p.data
    part, parts = _int(d.get("MessageNumber")) or 1, _int(d.get("MessageTotal")) or 1
    file = ntpath.basename(d.get("Path") or "")
    text = f"PowerShell script recorded by Windows: {file or 'typed or created by a program'}"
    return Category.SCRIPT, Severity.INFO, text + (f" (part {part} of {parts})" if parts > 1 else ""), {
        "account": _sid_name(p.user_sid, r),
        "process_id": p.execution_pid,
        "background": part > 1 or p.user_sid in _SERVICE_SIDS,
    }


_HANDLERS = {
    **{(DEFENDER_PROVIDER, i): _defender_threat for i in (1006, 1015, 1116, 1117, 1118, 1119)},
    **{(DEFENDER_PROVIDER, i): _defender_protection for i in (1013, 5000, 5001, 5010, 5012, 5013)},
    (DEFENDER_PROVIDER, 5007): _defender_setting,
    ("MsiInstaller", 1033): _msi,
    ("MsiInstaller", 1034): _msi,
    (APPX_PROVIDER, 400): _app_package,
    **{(FIREWALL_PROVIDER, i): _firewall_setting for i in (2003, 2032, 2033, 2059, 2060, 2082)},
    **{(FIREWALL_PROVIDER, i): _firewall_rule for i in _RULE_VERBS},
    (POWERSHELL_PROVIDER, 4104): _script,
    (SEC, 4616): _clock_change,
    ("Microsoft-Windows-Kernel-General", 1): _clock_change,
    (WLAN_PROVIDER, 8001): _wlan,
    (WLAN_PROVIDER, 8003): _wlan,
    (SEC, 4624): _logon,
    (SEC, 4625): _logon_failed,
    (SEC, 4634): _logoff,
    (SEC, 4647): _logoff,
    (SEC, 4800): _lock,
    (SEC, 4801): _lock,
    (SEC, 4688): _process_4688,
    ("Microsoft-Windows-Eventlog", 1102): _security_cleared,
    ("Microsoft-Windows-Eventlog", 104): _log_cleared,
    ("Microsoft-Windows-Winlogon", 7001): _winlogon,
    ("Microsoft-Windows-Winlogon", 7002): _winlogon,
    ("Microsoft-Windows-Kernel-General", 12): _kernel_general,
    ("Microsoft-Windows-Kernel-General", 13): _kernel_general,
    ("EventLog", 6005): _eventlog_service,
    ("EventLog", 6006): _eventlog_service,
    ("EventLog", 6008): _eventlog_service,
    **{("Microsoft-Windows-Kernel-Power", i): _kernel_power for i in (41, 42, 107, 506, 507)},
    ("Microsoft-Windows-Power-Troubleshooter", 1): _wake,
    ("User32", 1074): _user32,
    ("Service Control Manager", 7045): _service_installed,
    **{("Microsoft-Windows-TerminalServices-LocalSessionManager", i): _lsm for i in (21, 23, 24, 25)},
    **{("Microsoft-Windows-Kernel-PnP", i): _pnp for i in (400, 410, 420)},
    ("Microsoft-Windows-Partition", 1006): _partition,
    **{("Microsoft-Windows-Sysmon", i): _sysmon for i in (1, 3, 11, 22)},
}
