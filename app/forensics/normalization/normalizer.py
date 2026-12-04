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
from app.forensics.sources import CHANNEL_SOURCE_NAME, WLAN, WLAN_PROVIDER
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


_HANDLERS = {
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
