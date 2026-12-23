"""Defender, installers, app packages, the firewall and PowerShell: what each record says, and when it matters."""

import re
from datetime import timedelta

import pytest

from app.forensics import plain_language as plain
from app.forensics.normalization.normalizer import firewall_networks, normalize
from app.forensics.parsers.event_xml import parse_event_xml
from app.forensics.rules import engine
from app.forensics.sources import DEFENDER, DEFENDER_PROVIDER, POWERSHELL, POWERSHELL_PROVIDER, SOURCE_SPECS
from app.models.event import Category, Severity
from app.models.source import SourceState, SourceStatus
from app.services.investigation import InvestigationService
from tests.fixtures import BASE, boot, event_xml, lock, process, usb
from tests.fixtures.protection import (
    SYSTEM,
    THREAT,
    defender,
    every_type,
    firewall,
    firewall_rule,
    firewall_switch,
    msi,
    package,
    script,
    setting,
    threat,
)


def findings(rule: str, *events):
    return [f for f in engine.evaluate(list(events)) if f.rule_id == rule]


def test_every_new_event_id_is_read_and_described():
    seen = {(e.provider, e.event_id) for e in every_type()}
    keys = {"defender", "installs", "apps", "firewall", "powershell"}
    assert seen == {(s.provider, i) for s in SOURCE_SPECS if s.source_key in keys for i in s.event_ids}
    for e in every_type():
        for text in (e.description, plain.describe(e)):
            assert "%%" not in text and "None" not in text, text
        assert e.category in (Category.PROTECTION, Category.SOFTWARE, Category.SCRIPT)


@pytest.mark.parametrize(("event", "technical", "simple", "severity"), [
    (threat(1116, 0), f"Microsoft Defender detected {THREAT} in eicar.com",
     f"Virus protection flagged eicar.com ({THREAT})", Severity.HIGH),
    (threat(1117, 0, action=2), f"Microsoft Defender quarantined {THREAT} in eicar.com",
     f"Virus protection put away eicar.com ({THREAT})", Severity.INFO),
    (threat(1117, 0, action=6, severity=1), f"Microsoft Defender allowed {THREAT} in eicar.com",
     f"Virus protection was told to allow eicar.com ({THREAT})", Severity.MEDIUM),
    (threat(1117, 0, action=2, error="0x80508023"), f"Microsoft Defender quarantined {THREAT} in eicar.com (error 0x80508023)",
     f"Virus protection couldn't finish dealing with eicar.com ({THREAT})", Severity.HIGH),
    (threat(1116, 0, path=r"containerfile:_C:\a\pack.zip; file:_C:\a\pack.zip->x.exe", severity=1),
     f"Microsoft Defender detected {THREAT} in pack.zip", f"Virus protection flagged pack.zip ({THREAT})", Severity.LOW),
    (threat(1116, 0, path=r"regkey:_HKLM\Software\Run"), f"Microsoft Defender detected {THREAT}",
     f"Virus protection flagged {THREAT}", Severity.HIGH),
    (setting(0, r"Exclusions\Paths\C:\Tools = 0x0"), r"Microsoft Defender exclusion added: C:\Tools (folder or file)",
     r"Virus protection was told to skip C:\Tools", Severity.MEDIUM),
    (setting(0, "", r"Exclusions\Extensions\iso = 0x0"), "Microsoft Defender exclusion removed: iso (file type)",
     "Virus protection was told to check iso again", Severity.INFO),
    (setting(0, r"Real-Time Protection\DisableRealtimeMonitoring = 0x1"),
     "Microsoft Defender protection setting changed: DisableRealtimeMonitoring = 0x1",
     "A part of virus protection was turned off", Severity.MEDIUM),
    (setting(0, "", r"Real-Time Protection\DisableRealtimeMonitoring = 0x1"),
     "Microsoft Defender protection setting changed: DisableRealtimeMonitoring = 0x0",
     "A part of virus protection was turned back on", Severity.INFO),
    (msi(1033, 0), "Program installed: Contoso Notes 2.1.0", "Contoso Notes was installed", Severity.INFO),
    (msi(1034, 0, status="1603"), "Program removal failed: Contoso Notes (error 1603)", "Contoso Notes couldn't be removed", Severity.INFO),
    (package(2, 0), "App removed: Contoso.Paint 11.2.0.0", "App removed: Contoso.Paint 11.2.0.0", Severity.INFO),
    (firewall_switch(0, False, 4), "Windows Firewall was turned off for public networks",
     "The firewall was turned off for public networks", Severity.MEDIUM),
    (firewall_switch(0, True, 7, 2003), "Windows Firewall was turned on for all networks",
     "The firewall was turned on for all networks", Severity.INFO),
    (firewall_rule(2097, 0, "@{Contoso.Chat_1.0_x64__abc?ms-resource://Contoso.Chat/r/Name}"),
     "Firewall rule added: Contoso.Chat (allows incoming connections)", "A firewall rule was added for Contoso.Chat", Severity.INFO),
    (firewall_rule(2099, 0, "@FirewallAPI.dll,-25000"), "Firewall rule changed: chat.exe (allows incoming connections)",
     "A firewall rule was changed for chat.exe", Severity.INFO),
    (firewall_rule(2052, 0, ""), "Firewall rule deleted: a built-in Windows rule",
     "A firewall rule was deleted for a built-in Windows rule", Severity.INFO),
    (script(0, path=r"C:\x\setup.ps1"), "PowerShell script recorded by Windows: setup.ps1",
     "Windows saved a PowerShell script (setup.ps1)", Severity.INFO),
    (script(0, 2, 3), "PowerShell script recorded by Windows: typed or created by a program (part 2 of 3)",
     "Windows saved a PowerShell script", Severity.INFO),
])
def test_wording_and_weight(event, technical, simple, severity):
    assert (event.description, plain.describe(event), event.severity) == (technical, simple, severity)


def test_routine_records_stay_out_of_the_way():
    def read(provider, event_id, channel, data, **kw):
        return normalize(parse_event_xml(event_xml(provider, event_id, 1, BASE, data, channel=channel, **kw)))

    # Defender rewrites its own settings thousands of times. Full script logging records every prompt.
    assert read(DEFENDER_PROVIDER, 5007, DEFENDER, {"Old Value": "", "New Value": r"HKLM\X\SignatureUpdates\Count = 0x4"}) is None
    assert read(POWERSHELL_PROVIDER, 4104, POWERSHELL, {"ScriptBlockText": "prompt"}, level=5) is None
    service = r"C:\Windows\System32\svchost.exe"
    assert firewall_rule(2097, 0, user=SYSTEM, program=service).background
    assert not firewall_rule(2097, 0, user=SYSTEM, program=r"C:\setup\installer.exe").background
    assert firewall(2059, 0, user=SYSTEM, program=service, **{"Store Type": 2}).severity == Severity.INFO
    assert not firewall_switch(0, False).background
    assert package(1, 0, user=SYSTEM).background and package(4, 0).background and package(1, 0, kind="0x2").background
    assert not package(1, 0).background and not msi(1033, 0).background
    assert script(0, 2, 2).background and not script(0, 1, 2).background
    assert defender(1013, 0, Domain="NT AUTHORITY", User="SYSTEM").background


def test_scripts_are_read_only_after_the_owner_asks(repo):
    from app.services.collection import CollectionService
    from app.services.preferences import Preferences

    asked = []

    def reader(channel, xpath, limit, reverse):
        asked.append(channel)
        return [event_xml(POWERSHELL_PROVIDER, 4104, 1, BASE, {"ScriptBlockText": "secret"}, channel=POWERSHELL, level=3)
                ] if channel == POWERSHELL else []

    def check():
        asked.clear()
        return CollectionService(repo, reader, lambda channel: (asked.append(channel), (SourceState.AVAILABLE, "", BASE))[1],
                                 lambda sid: None).collect_range(BASE, BASE + timedelta(hours=1))

    result = check()
    assert POWERSHELL not in asked and result.inserted == 0 and result.ok and "powershell" not in result.unavailable
    assert repo.source_state("powershell") == SourceState.OFF
    review = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    line = next(c for c in review.coverage if c.source_key == "powershell")
    assert line.state == SourceState.OFF and "turn it on in Settings" in line.note
    assert not any("PowerShell" in gap for gap in review.gaps)
    Preferences(repo).set("read_scripts", True)
    assert check().inserted == 1 and POWERSHELL in asked
    Preferences(repo).set("read_scripts", False)
    assert check().inserted == 0 and POWERSHELL not in asked


def test_networks_are_named():
    assert [firewall_networks(v) for v in ("1", "3", "6", "7", "2147483647", "2147483649", "", None)] == [
        "domain networks", "domain and private networks", "private and public networks", "all networks", "all networks",
        "domain networks", "all networks", "all networks"]


@pytest.mark.parametrize(("records", "severity", "result"), [
    ([threat(1116, 0), threat(1117, 1, action=2)], Severity.MEDIUM, "quarantined"),
    ([threat(1116, 0)], Severity.HIGH, "no action recorded"),
    ([threat(1116, 0), threat(1118, 1)], Severity.HIGH, "action failed"),
    ([threat(1116, 0), threat(1118, 1), threat(1117, 2, action=3)], Severity.MEDIUM, "removed"),
    ([threat(1116, 0), threat(1117, 1, action=6)], Severity.MEDIUM, "allowed"),
    ([threat(1116, 0), threat(1117, 1, action=9)], Severity.HIGH, "left in place"),
])
def test_a_detection_reports_the_last_recorded_result(records, severity, result):
    (found,) = findings("R009", *records)
    assert (found.severity, found.event_uids) == (severity, [e.event_uid for e in records])
    assert found.explanation.endswith(f"Last recorded result: {result}.") and "eicar.com" in found.explanation


def test_detections_of_one_threat_are_one_finding():
    records = [threat(1116, 0), threat(1117, 1, action=2), threat(1116, 60, detection="{D-2}"), threat(1116, 70, detection="{D-3}", name="Other")]
    two, one = sorted(findings("R009", *records), key=lambda f: -len(f.event_uids))
    assert two.title == f"Microsoft Defender detected {THREAT} (2 times)" and "1 quarantined, 1 no action recorded" in two.explanation
    assert one.title == "Microsoft Defender detected Other"
    assert plain.finding_title(two) == f"Virus protection flagged 2 items as {THREAT}"


def test_protection_turned_off_says_for_how_long():
    (brief,) = findings("R010", defender(5001, 0), defender(5000, 3))
    (long,) = findings("R010", defender(5001, 0), defender(5000, 90))
    (still,) = findings("R010", defender(5000, 0), defender(5001, 10), defender(5001, 20))
    assert [f.severity for f in (brief, long, still)] == [Severity.LOW, Severity.MEDIUM, Severity.MEDIUM]
    assert len(long.event_uids) == 2 and long.last_seen - long.first_seen == timedelta(minutes=90)
    assert "with no later record of it being turned on" in still.explanation and len(still.event_uids) == 1
    assert not findings("R010", defender(5000, 0), firewall_switch(1, True), setting(2, "", r"Exclusions\Paths\C:\a = 0x0"))


def test_each_kind_of_reduced_protection_is_its_own_finding():
    found = findings("R010", firewall_switch(0, False, 2), firewall_switch(1, False, 4), firewall_switch(60, True, 4),
                     setting(2, r"Exclusions\Paths\C:\Tools = 0x0"), setting(3, r"Exclusions\Processes\C:\Tools\a.exe = 0x0"))
    assert {f.title for f in found} == {
        "Windows Firewall was off for private networks", "Windows Firewall was off for public networks",
        "Microsoft Defender was told to skip 2 items"}
    assert all(r"FIXTURE\alex" in f.explanation for f in found if "Firewall" in f.title)


def test_protection_changes_inside_a_locked_period_are_noticed():
    records = [lock(0), firewall_switch(5, False), defender(5001, 6), firewall_rule(2097, 7), msi(1033, 8), lock(30, locked=False)]
    (found,) = findings("R004", *records)
    assert set(found.event_uids) >= {records[1].event_uid, records[2].event_uid}
    assert not {records[3].event_uid, records[4].event_uid} & set(found.event_uids)
    assert "virus protection or firewall activity" in plain.finding_explanation(found)


def test_short_optional_histories_share_one_line(repo):
    repo.insert_events([msi(1033, 10), package(1, 11), package(4, 12)])
    for key, name in (("defender", "Microsoft Defender log"), ("firewall", "Windows Firewall log"), ("apps", "App package log")):
        repo.save_source_status(SourceStatus(key, name, key, SourceState.AVAILABLE, "", BASE + timedelta(minutes=5)))
    for key, name in (("installs", "Windows Installer records"), ("powershell", "PowerShell script log"), ("wlan", "Wi-Fi")):
        repo.save_source_status(SourceStatus(key, name, key, SourceState.EMPTY))
    result = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    late = [g for g in result.gaps if "optional sources begin" in g]
    assert len(late) == 1 and "Microsoft Defender log from" in late[0] and "App package log from" in late[0]
    assert sum("hold no records" in g for g in result.gaps) == 1
    assert "virus protection history from" in plain.plain_text(late[0])
    assert "2 software changes appear in this period, such as an installation or a removal." in result.summary
    assert "Programs or apps were added, updated or removed 2 times." in [plain.plain_text(s) for s in result.summary]
    assert result.activity["Programs and apps installed"].startswith("Saved 3")


def test_one_of_each_reads_as_one(repo):
    """A quiet hour with a single record of each kind, in both wordings."""
    repo.insert_events([boot(1), process(20, r"C:\Users\alex\Downloads\setup.exe"), usb(30), msi(1033, 40),
                        threat(1116, 45)])
    result = InvestigationService(repo).investigate(BASE, BASE + timedelta(hours=1))
    text = " ".join(result.summary)
    for sentence in ("1 program start by user accounts was recorded.", "1 USB device record appears in this period.",
                     "1 software change appears in this period"):
        assert sentence in text
    assert re.search(r"\b1 finding merits a closer look\.", text) or re.search(r"\b[2-9] findings merit a closer look\.", text)
    simple = " ".join(plain.plain_text(s) for s in result.summary)
    for words in ("Programs were started once.", "USB devices show up once in this period.", "The computer started up once.",
                  "Programs or apps were added, updated or removed once."):
        assert words in simple
    assert "(s)" not in text + simple and not re.search(r"\b1 (?:times|records|events|findings|USB device records)\b", text + simple)
