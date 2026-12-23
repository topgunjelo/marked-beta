"""TEST FIXTURES ONLY. A labelled reference set: what a careful examiner would say about each scenario.

The expected answers are written by hand from what the records mean. They are never copied from the
engine, so the engine can be wrong here. Each scenario names its records with short aliases.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.models.event import Event
from tests.fixtures import SEC, boot, failed, lock, logon, make, process, service, usb

OWNER_SID = "S-1-5-21-1-2-3-1001"
OTHER_SID = "S-1-5-21-1-2-3-1002"
ATTACKER = "203.0.113.9"
SECOND = 1 / 60
DAY = 24 * 60
LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager"
MOUSE = r"USB\VID_046D&PID_C52B\5&2A1B3C4D&0&2"
STICK = r"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C530001"


@dataclass(frozen=True)
class Expected:
    rule: str
    severity: str
    cites: tuple[str, ...]
    says: tuple[str, ...] = ()  # in the title, explanation or limits
    never: tuple[str, ...] = ()


@dataclass(frozen=True)
class Scenario:
    name: str
    records: dict[str, Event]
    findings: tuple[Expected, ...] = ()
    config: dict = field(default_factory=dict)


def sign_in(minutes: float, kind: int, *, name: str = "alex", domain: str = "FIXTURE", sid: str = OWNER_SID,
            ip: str = "127.0.0.1", ok: bool = True, code: str = "0xC000006A") -> Event:
    data = {"TargetUserSid": sid, "TargetUserName": name, "TargetDomainName": domain, "LogonType": kind, "IpAddress": ip}
    if not ok:
        data |= {"Status": "0xC000006D", "SubStatus": code}
    return make(SEC, 4624 if ok else 4625, minutes, data)


def boundary(minutes: float, locked: bool) -> Event:
    return make(SEC, 4800 if locked else 4801, minutes, {
        "TargetUserSid": OWNER_SID, "TargetUserName": "alex", "TargetDomainName": "FIXTURE", "TargetLogonId": "0x41"})


def session(event_id: int, minutes: float, address: str = "LOCAL", user: str = r"FIXTURE\alex") -> Event:
    return make(LSM, event_id, minutes, user_data={"User": user, "SessionID": "1", "Address": address})


def crash(minutes: float) -> tuple[Event, Event]:
    return (make("Microsoft-Windows-Kernel-Power", 41, minutes, {"BugcheckCode": "0"}),
            make("EventLog", 6008, minutes + 0.3, unnamed=["14:02:11", "14/03/2026"]))


def _ordinary_day() -> dict[str, Event]:
    """Twenty unlocks, a sleep, an update that installs a service, and the owner's own mouse."""
    day = {"boot": boot(-30), "mouse": usb(-29.5, MOUSE)}
    for n in range(20):
        at = n * 25
        day[f"lock{n}"] = boundary(at, True)
        if n == 7:
            day["sleep"] = make("Microsoft-Windows-Kernel-Power", 42, at + 1)
            day["wake"] = make("Microsoft-Windows-Kernel-Power", 107, at + 9)
            day["mouse again"] = usb(at + 9.2, MOUSE)
        if n == 12:
            day["update"] = service(at + 5, "Contoso Update Service")
        day[f"signin{n}"] = sign_in(at + 10 - 1.4 * SECOND, 7)
        day[f"signin elevated{n}"] = sign_in(at + 10 - 1.4 * SECOND, 7)
        day[f"unlock{n}"] = boundary(at + 10, False)
    return day


def _folders(*paths: str) -> dict[str, Event]:
    return {path: process(n, path) for n, path in enumerate(paths)}


def _all(prefix: str, count: int) -> tuple[str, ...]:
    return tuple(f"{prefix}{n}" for n in range(count))


_crash_a, _crash_b = crash(1), crash(5 * DAY)
_loop_a, _loop_b = crash(1), crash(4)

SCENARIOS = (
    Scenario("an ordinary day", _ordinary_day(), (
        # the update is worth a low note of its own; nothing else on this day may stand out
        Expected("R007", "low", ("update",)),
        Expected("R004", "low", ("lock12", "unlock12", "update"), never=("sign-in",)),
        Expected("R006", "info", ("mouse",), says=("startup",)),
        Expected("R006", "info", ("mouse again",)),
    )),
    Scenario("owner unlocks", {
        "lock": boundary(0, True), "signin": sign_in(10 - SECOND, 7), "unlock": boundary(10, False)}),
    Scenario("owner unlocks with a Microsoft account", {
        "lock": boundary(0, True),
        "signin": sign_in(10 - SECOND, 11, name="alex@example.com", domain="MicrosoftAccount"),
        "unlock": boundary(10, False)}),
    Scenario("owner returns from another account", {
        "lock": boundary(0, True), "away": session(24, 2 * SECOND), "back": session(25, 10 - SECOND),
        "unlock": boundary(10, False)}),
    Scenario("a stick while locked overnight", {
        "lock": boundary(0, True), "stick": usb(200, STICK), "unlock": boundary(26 * 60, False)}, (
        Expected("R004", "medium", ("lock", "stick", "unlock")),
        Expected("R006", "info", ("stick",)),)),
    Scenario("unlock sign-in without an unlock", {
        "lock": boundary(0, True), "signin": sign_in(6, 7), "unlock": boundary(10, False)}, (
        Expected("R004", "medium", ("lock", "signin", "unlock")),)),
    Scenario("another account signs in just before the unlock", {
        "lock": boundary(0, True), "signin": sign_in(10 - SECOND, 7, name="sam", sid=OTHER_SID),
        "unlock": boundary(10, False)}, (Expected("R004", "medium", ("lock", "signin", "unlock")),)),
    Scenario("remote session joins just before the unlock", {
        "lock": boundary(0, True), "back": session(25, 10 - SECOND, ATTACKER), "unlock": boundary(10, False)}, (
        Expected("R004", "medium", ("lock", "back", "unlock")),)),
    Scenario("wrong password at the lock screen", {
        "lock": boundary(0, True), "wrong": sign_in(9, 2, ok=False), "signin": sign_in(10 - SECOND, 7),
        "unlock": boundary(10, False)}, (
        Expected("R004", "medium", ("lock", "wrong", "unlock"), says=("1 notable record",)),)),
    Scenario("a new stick right after waking, still locked", {
        "lock": boundary(0, True), "sleep": make("Microsoft-Windows-Kernel-Power", 42, 1),
        "wake": make("Microsoft-Windows-Kernel-Power", 107, 8), "stick": usb(8.5, STICK), "unlock": boundary(10, False)}, (
        Expected("R004", "medium", ("lock", "stick", "unlock")),
        Expected("R006", "info", ("stick",), says=("SanDisk Ultra",)),)),

    Scenario("one password tried on many names", {
        f"try{n}": sign_in(n * 0.1, 3, name=f"user{n}", sid="S-1-0-0", ip=ATTACKER, ok=False) for n in range(20)}, (
        Expected("R001", "medium", _all("try", 20), says=("20 account names", ATTACKER)),)),
    Scenario("many names, many tries is still one event", {
        f"try{n}": sign_in(n * 0.1, 3, name=f"user{n % 6}", sid="S-1-0-0", ip=ATTACKER, ok=False) for n in range(60)}, (
        Expected("R001", "medium", _all("try", 60), says=("6 account names",)),)),
    Scenario("one of the tried names gets in from the same address", {
        **{f"try{n}": sign_in(n * 0.1, 3, name=f"user{n}", sid="S-1-0-0", ip=ATTACKER, ok=False) for n in range(20)},
        "in": sign_in(3, 3, name="user4", sid=OTHER_SID, ip=ATTACKER)}, (
        Expected("R001", "high", (*_all("try", 20), "in"), says=("user4", "same address")),)),
    Scenario("a sign-in from elsewhere is not joined to it", {
        **{f"try{n}": sign_in(n * 0.1, 3, name=f"user{n}", sid="S-1-0-0", ip=ATTACKER, ok=False) for n in range(20)},
        "in": sign_in(3, 3, name="user4", sid=OTHER_SID, ip="192.0.2.20")}, (
        Expected("R001", "medium", _all("try", 20), never=("same address",)),)),
    Scenario("four names are below the threshold", {
        f"try{n}": sign_in(n * 0.1, 3, name=f"user{n}", sid="S-1-0-0", ok=False) for n in range(4)}),
    Scenario("five names, one second outside the window", {
        f"try{n}": sign_in(m, 3, name=f"user{n}", sid="S-1-0-0", ok=False)
        for n, m in enumerate((0, 1, 2, 3, 10 + SECOND))}),
    Scenario("five names exactly inside the window", {
        f"try{n}": sign_in(m, 3, name=f"user{n}", sid="S-1-0-0", ok=False) for n, m in enumerate((0, 1, 2, 3, 10))}, (
        Expected("R001", "medium", _all("try", 5), says=("5 account names",)),)),
    Scenario("failures that name nobody", {
        f"try{n}": sign_in(n * 0.1, 3, name="", domain="", sid="S-1-0-0", ok=False) for n in range(20)}, (
        Expected("R001", "medium", _all("try", 20), says=("one account or several",), never=("same account",)),)),
    Scenario("one attack for an hour is one finding", {f"try{n}": failed(n * 0.5) for n in range(120)}, (
        Expected("R001", "medium", _all("try", 120), says=("120 failed",)),)),
    Scenario("two attacks an hour apart are two", {
        **{f"a{n}": failed(n * 0.5) for n in range(6)}, **{f"b{n}": failed(60 + n * 0.5) for n in range(6)}}, (
        Expected("R001", "medium", _all("a", 6)), Expected("R001", "medium", _all("b", 6)),)),

    Scenario("programs in places that deserve a look", _folders(
        r"C:\Users\alex\Desktop\invoice.exe", r"C:\Users\alex\OneDrive\Documents\invoice.exe",
        r"C:\Users\alex\AppData\Roaming\x.exe", r"C:\ProgramData\x.exe", r"C:\Users\alex\x.exe",
        r"D:\Downloads\x.exe"), tuple(
        Expected("R005", "low", (path,)) for path in (
            r"C:\Users\alex\Desktop\invoice.exe", r"C:\Users\alex\OneDrive\Documents\invoice.exe",
            r"C:\Users\alex\AppData\Roaming\x.exe", r"C:\ProgramData\x.exe", r"C:\Users\alex\x.exe",
            r"D:\Downloads\x.exe"))),
    Scenario("apps in ordinary folders that need no administrator", _folders(
        r"C:\Users\alex\AppData\Local\Programs\Editor\editor.exe", r"C:\Users\alex\AppData\Roaming\Chat\chat.exe",
        r"C:\ProgramData\Contoso\agent.exe", r"D:\Games\game.exe", r"\\server\share\tool.exe"), (
        Expected("R005", "info", (
            r"C:\Users\alex\AppData\Local\Programs\Editor\editor.exe", r"C:\Users\alex\AppData\Roaming\Chat\chat.exe",
            r"C:\ProgramData\Contoso\agent.exe", r"D:\Games\game.exe", r"\\server\share\tool.exe"),
            says=("5 programs", "game.exe")),)),
    Scenario("programs in protected folders", _folders(
        r"C:\Windows\notepad.exe", r"C:\Program Files\App\app.exe", r"C:\Program Files (x86)\App\app.exe")),
    Scenario("one path written two ways", {
        "a": process(0, r"C:\Users\alex\Downloads\Setup.exe"), "b": process(1, r"c:\users\alex\downloads\SETUP.EXE")}, (
        Expected("R005", "low", ("a", "b"), says=("2 times",)),)),

    Scenario("one crash", {"boot": boot(0.9), "power": _crash_a[0], "log": _crash_a[1]}, (
        Expected("R008", "info", ("power", "log"), says=("one restart",), never=("2 restarts",)),)),
    Scenario("two crashes five days apart", {
        "power1": _crash_a[0], "log1": _crash_a[1], "power2": _crash_b[0], "log2": _crash_b[1]}, (
        Expected("R008", "info", ("power1", "log1")), Expected("R008", "info", ("power2", "log2")),)),
    Scenario("two crashes three minutes apart", {
        "power1": _loop_a[0], "log1": _loop_a[1], "power2": _loop_b[0], "log2": _loop_b[1]}, (
        Expected("R008", "info", ("power1", "log1")), Expected("R008", "info", ("power2", "log2")),)),
    Scenario("the same stick on two days", {"monday": usb(0), "monday again": usb(2), "friday": usb(4 * DAY)}, (
        Expected("R006", "info", ("monday", "monday again"), says=("SanDisk Ultra",)),
        Expected("R006", "info", ("friday",)),)),
    Scenario("nothing but a sign-in", {"signin": logon(0), "lock": lock(5), "unlock": lock(9, locked=False)}),
)
