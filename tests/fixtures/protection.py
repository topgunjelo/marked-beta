"""Synthetic Defender, installer, app package, firewall and PowerShell records.

The field names come from the event templates that ship with Windows 11 (build 26300) and Defender platform
4.18.26110. Every name, path and account is invented.
"""

from __future__ import annotations

from app.forensics.sources import (
    APPLICATION,
    APPX,
    APPX_PROVIDER,
    DEFENDER,
    DEFENDER_PROVIDER,
    FIREWALL,
    FIREWALL_PROVIDER,
    POWERSHELL,
    POWERSHELL_PROVIDER,
)
from app.models.event import Event
from tests.fixtures import make

OWNER = "S-1-5-21-1-2-3-1001"
SYSTEM = "S-1-5-18"
THREAT = "Virus:DOS/EICAR_Test_File"


def defender(event_id: int, minutes: float, **data: object) -> Event:
    return make(DEFENDER_PROVIDER, event_id, minutes, {"Product Name": "%%827", "Product Version": "4.18.26110.10", **data},
                channel=DEFENDER)


def threat(event_id: int, minutes: float, *, detection: str = "{D-1}", action: int = 9, error: str = "0x00000000",
           severity: int = 5, name: str = THREAT, path: str = r"file:_C:\Users\alex\Downloads\eicar.com") -> Event:
    old = event_id in (1006, 1015)
    return defender(event_id, minutes, **{
        "Detection ID": detection, "Threat Name": name, "Severity ID": severity, "Severity Name": "%%857",
        "Path Found" if old else "Path": path, "Process Name": "Unknown", "Action ID": action, "Action Name": "%%887",
        "Error Code": error, "Detection User": r"FIXTURE\alex", "Domain": "FIXTURE", "User": "alex",
    })


def setting(minutes: float, new: str = "", old: str = "") -> Event:
    root = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\"
    return defender(5007, minutes, **{"Old Value": old and root + old, "New Value": new and root + new})


def msi(event_id: int, minutes: float, name: str = "Contoso Notes", status: str = "0") -> Event:
    return make("MsiInstaller", event_id, minutes, unnamed=[name, "2.1.0", "1033", status, "Contoso", "(NULL)"], channel=APPLICATION)


def package(step: int, minutes: float, *, user: str = OWNER, kind: str = "0x1",
            name: str = "Contoso.Paint_11.2.0.0_x64__8wekyb3d8bbwe") -> Event:
    return make(APPX_PROVIDER, 400, minutes, {"DeploymentOperation": step, "PackageFullName": name, "PackageType": kind},
                channel=APPX, user=user)


def firewall(event_id: int, minutes: float, *, user: str = OWNER, program: str = r"C:\Windows\System32\dllhost.exe",
             **data: object) -> Event:
    return make(FIREWALL_PROVIDER, event_id, minutes, {**data, "ModifyingUser": user, "ModifyingApplication": program}, channel=FIREWALL)


def firewall_switch(minutes: float, on: bool, profiles: int = 4, event_id: int = 2082) -> Event:
    return firewall(event_id, minutes, Profiles=profiles, SettingType=1, SettingValueSize=4,
                    SettingValue="01000000" if on else "00000000", SettingValueString="Yes" if on else "No")


def firewall_rule(event_id: int, minutes: float, name: str = "Contoso Chat", **kw: object) -> Event:
    data = {"RuleId": "{R-1}", "RuleName": name}
    if event_id not in (2006, 2052):
        data |= {"ApplicationPath": r"C:\Program Files\Contoso\chat.exe", "Direction": 1, "Action": 3, "Profiles": 7}
    return firewall(event_id, minutes, **data, **kw)


def script(minutes: float, part: int = 1, parts: int = 1, *, level: int = 3, path: str = "", text: str = "Get-Fixture") -> Event:
    return make(POWERSHELL_PROVIDER, 4104, minutes, {
        "MessageNumber": part, "MessageTotal": parts, "ScriptBlockText": text, "ScriptBlockId": "{S-1}", "Path": path},
        channel=POWERSHELL, user=OWNER, level=level)


def every_type() -> list[Event]:
    """One record for every event ID the new sources collect."""
    return [
        *(threat(i, n) for n, i in enumerate((1006, 1015, 1116, 1118, 1119))), threat(1117, 6, action=2),
        *(defender(i, 7 + n) for n, i in enumerate((1013, 5000, 5001, 5010, 5012, 5013))),
        setting(14, r"Exclusions\Paths\C:\Tools = 0x0"),
        msi(1033, 15), msi(1034, 16), package(1, 17),
        *(firewall_switch(18 + n, False, event_id=i) for n, i in enumerate((2003, 2082))),
        *(firewall(i, 20 + n, **{"Store Type": 2}) for n, i in enumerate((2032, 2033, 2059, 2060))),
        *(firewall_rule(i, 24 + n) for n, i in enumerate((2004, 2005, 2006, 2052, 2071, 2073, 2097, 2099))),
        script(33, path=r"C:\Users\alex\setup.ps1"),
    ]
