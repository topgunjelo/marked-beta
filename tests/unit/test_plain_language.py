"""Simple mode wording (0.1.3): every category, severity, rule and record type has plain words, and none of
them leaks technical jargon. Presentation only: these tests also check that nothing stored changes."""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import timedelta

import pytest

from app.forensics import plain_language as plain
from app.forensics.collectors.session_observer import OWN_EVENTS, WTS_EVENTS, build_event, own_event
from app.forensics.rules import engine
from app.forensics.sources import EVIDENCE_SOURCES, SOURCE_SPECS
from app.forensics.sources import SECURITY_AUDITING as SEC
from app.models.event import Category, Severity
from app.models.source import SourceState, SourceStatus
from app.services.investigation import InvestigationService
from app.storage.repository import EventFilter
from tests.fixtures import BASE, boot, cleared, failed, lock, logon, make, process, protection, service, usb

# Event IDs marked reads, and the technical words Simple mode must never show.
_IDS = sorted({i for spec in SOURCE_SPECS for i in spec.event_ids if i >= 100})
JARGON = re.compile(
    r"(?<![\d:.,])\b(?:" + "|".join(map(str, _IDS)) + r")\b(?![\d:])"
    r"|\bprovider\b|\bchannel\b|SHA-?256|\bhash(?:es)?\b|\bevent ID\b|\bLogonType\b|\blogon\b|USBSTOR|Kernel-|"
    r"Security-Auditing|Modern Standby|\bXML\b|record ID|Event UID|audit polic|\bPnP\b|\bSID\b|S-1-5-|"
    r"Service Control Manager|LocalSessionManager|Winlogon|\bWTS_|\bEventLog\b|interactive",
    re.IGNORECASE,
)


def assert_plain(text: str, where: str = "") -> None:
    assert text and text.strip(), f"empty Simple-mode text {where}"
    hit = JARGON.search(text)
    assert hit is None, f"jargon {hit.group(0)!r} in Simple-mode text {where}: {text!r}"


def test_jargon_pattern_catches_the_obvious_cases():
    for bad in ("Event 4624 was logged", "Provider: x", "Log channel", "SHA-256 matches", "logon type 2"):
        assert JARGON.search(bad), bad
    for ok in ("At 19:05, 6 sign-ins", "The computer woke up", "21 Nov 2026 10:06"):
        assert JARGON.search(ok) is None, ok


# --- vocabulary tables ---------------------------------------------------------------------------

def test_every_category_has_plain_wording():
    assert set(plain.CATEGORY) == set(Category)
    expected = {
        Category.AUTHENTICATION: "Sign-ins", Category.SESSION: "Sign-in, lock and unlock",
        Category.PROCESS: "Programs started", Category.DEVICE: "USB drives and devices",
        Category.SYSTEM: "Power, sleep and restarts", Category.SERVICE: "New background programs",
        Category.AUDIT: "Activity history cleared",
    }
    for c, text in expected.items():
        assert plain.category_label(c, True) == text
    for c in Category:
        assert_plain(plain.category_label(c, True), c)
        assert plain.category_label(c, False) == c.label  # Advanced keeps today's words


def test_every_severity_has_plain_wording():
    assert {s: plain.severity_label(s, True) for s in Severity} == {
        Severity.INFO: "Normal", Severity.LOW: "Worth a look", Severity.MEDIUM: "Check this", Severity.HIGH: "Important"}
    assert [plain.severity_label(s, False) for s in Severity] == [s.label for s in Severity]


def test_coverage_levels():
    assert [plain.coverage(x) for x in ("Broad", "Partial", "Limited")] == ["Good", "Some gaps", "Big gaps"]


def test_every_source_and_state_has_plain_wording():
    for src in EVIDENCE_SOURCES:
        assert src.key in plain.SOURCE and src.key in plain.SOURCE_COVERS
        assert_plain(plain.source_name(src.key, src.name, True), src.key)
        assert_plain(plain.SOURCE_COVERS[src.key], src.key)
        assert plain.source_name(src.key, src.name, False) == src.name
    for state in SourceState:
        assert_plain(plain.SOURCE_STATE[state.value], state)
    for text in plain.SOURCE_HELP.values():
        assert_plain(text)


def test_every_rule_has_a_plain_name_sentence_limit_and_matching_numbers():
    for rule in engine.RULES:
        rid = rule.rule_id
        assert_plain(plain.RULES[rid], rid)
        assert_plain(plain.finding_limits(type("F", (), {"rule_id": rid})()), rid)
        sentence = plain.RULE_SENTENCES[rid]
        assert set(re.findall(r"\{(\w+)\}", sentence)) == set(rule.params), rid  # every number field is in the sentence
        assert_plain(sentence.format(**rule.params), rid)
    assert set(plain.RULES) == {r.rule_id for r in engine.RULES}


def test_rule_sentence_example_from_the_spec():
    assert plain.RULE_SENTENCES["R001"].format(threshold=5, window_minutes=10) == \
        "Tell me after 5 failed sign-ins within 10 minutes"


# --- record descriptions -------------------------------------------------------------------------

def _all_record_types():
    """One normalized record for every (provider, event ID) marked collects, plus the session observer."""
    acct = {"SubjectUserName": "alex", "SubjectDomainName": "FIXTURE"}
    events = [
        *(make("Microsoft-Windows-WLAN-AutoConfig", event_id, 0, {"SSID": "Fixture Network"},
               channel="Microsoft-Windows-WLAN-AutoConfig/Operational") for event_id in (8001, 8003)),
        logon(1), logon(2, logon_type=7), logon(3, logon_type=10), logon(4, logon_type=3), logon(5, logon_type=5),
        failed(6), failed(7, substatus="0xC0000064"), lock(8), lock(9, locked=False),
        process(10, r"C:\Users\alex\Downloads\setup.exe"), cleared(11),
        make(SEC, 4634, 12, {"TargetUserName": "alex", "TargetDomainName": "FIXTURE", "LogonType": 2}),
        make(SEC, 4647, 13, {"TargetUserName": "alex", "TargetDomainName": "FIXTURE"}),
        make("Microsoft-Windows-Eventlog", 104, 14, channel="System", user_data={**acct, "Channel": "Application"}),
        make("Microsoft-Windows-Winlogon", 7001, 15, {"UserSid": "S-1-5-21-1-2-3-1001", "TSId": "1"}),
        make("Microsoft-Windows-Winlogon", 7002, 16, {"UserSid": "S-1-5-21-1-2-3-1001", "TSId": "1"}),
        make(SEC, 4616, 17, {"PreviousTime": "2026-01-01", "NewTime": "2026-01-02"}),
        make("Microsoft-Windows-Kernel-General", 1, 18, channel="System"),
        boot(17), make("Microsoft-Windows-Kernel-General", 13, 18, {"StopTime": "x"}),
        make("EventLog", 6005, 19, unnamed=[]), make("EventLog", 6006, 20, unnamed=[]),
        make("EventLog", 6008, 21, unnamed=["10:00:00", "14/03/2026"]),
        make("Microsoft-Windows-Kernel-Power", 41, 22, {"BugcheckCode": "0", "PowerButtonTimestamp": "0"}),
        make("Microsoft-Windows-Kernel-Power", 42, 23, {"TargetState": "4", "Reason": "7"}),
        make("Microsoft-Windows-Kernel-Power", 107, 24, {}),
        make("Microsoft-Windows-Kernel-Power", 506, 25, {"Reason": "12"}),
        make("Microsoft-Windows-Kernel-Power", 507, 26, {"Reason": "31"}),
        make("Microsoft-Windows-Power-Troubleshooter", 1, 27, {"WakeSourceText": "Power Button", "WakeSourceType": "5"}),
        make("User32", 1074, 28, {"param1": r"C:\Windows\System32\svchost.exe (PC)", "param2": "PC", "param3": "Update",
                                  "param4": "0x80020010", "param5": "restart", "param6": "", "param7": r"NT AUTHORITY\SYSTEM"}),
        service(29, "Contoso Update Service"),
        *[make("Microsoft-Windows-TerminalServices-LocalSessionManager", i, 30 + i,
               user_data={"User": r"FIXTURE\alex", "SessionID": "1", "Address": "LOCAL"}) for i in (21, 23, 24, 25)],
        usb(60, event_id=400), usb(61), usb(62, event_id=420),
        make("Microsoft-Windows-Partition", 1006, 63, {"BusType": "7", "Manufacturer": "SanDisk", "Model": "Ultra", "Capacity": "32000000000",
                                                       "DiskNumber": "1", "SerialNumber": "4C53"}),
        make("Microsoft-Windows-Sysmon", 1, 64, {"Image": r"C:\Tools\app.exe", "CommandLine": "app.exe", "User": r"FIXTURE\alex"}),
        make("Microsoft-Windows-Sysmon", 3, 65, {"Image": r"C:\Tools\app.exe", "DestinationIp": "203.0.113.5",
                                                 "DestinationHostname": "example.org", "User": r"FIXTURE\alex"}),
        make("Microsoft-Windows-Sysmon", 11, 66, {"Image": r"C:\Tools\app.exe", "TargetFilename": r"C:\Temp\a.txt",
                                                  "User": r"FIXTURE\alex"}),
        make("Microsoft-Windows-Sysmon", 22, 67, {"Image": r"C:\Tools\app.exe", "QueryName": "example.org",
                                                  "User": r"FIXTURE\alex"}),
    ]
    events += protection.every_type()
    events += [build_event(code, 1, BASE + timedelta(minutes=70 + code)) for code in WTS_EVENTS]
    events += [own_event(code, BASE + timedelta(minutes=code)) for code in OWN_EVENTS]
    return events


@pytest.fixture(scope="module")
def record_types():
    return _all_record_types()


def test_fixture_covers_every_collected_record_type(record_types):
    seen = {(e.provider, e.event_id) for e in record_types}
    for spec in SOURCE_SPECS:
        for event_id in spec.event_ids:
            assert (spec.provider, event_id) in seen, (spec.provider, event_id)


def test_every_record_type_has_a_plain_description(record_types):
    for e in record_types:
        text = plain._describe(e)  # None would mean "fell back to the technical description"
        assert text, f"no plain description for {e.provider} {e.event_id}"
        assert_plain(text, f"{e.provider} {e.event_id}")
        assert plain.describe(e) == text


def test_every_record_type_has_a_plain_meaning_and_limit(record_types):
    for e in record_types:
        meaning, limits = plain.explain(e)
        assert_plain(meaning, f"meaning {e.provider} {e.event_id}")
        assert_plain(limits, f"limits {e.provider} {e.event_id}")


@pytest.mark.parametrize(("event", "expected"), [
    (lambda: failed(1), "Someone tried to sign in as alex with the wrong password"),
    (lambda: lock(1), "The computer was locked"),
    (lambda: make("Microsoft-Windows-Kernel-Power", 507, 1, {"Reason": "31"}), "The computer woke up"),
    (lambda: usb(1), "A USB drive (SanDisk Ultra) was connected or woke up"),
    (lambda: service(1, "Contoso Update Service"), "A new background program was installed: Contoso Update Service"),
])
def test_spec_examples(event, expected):
    assert plain.describe(event()) == expected


def test_describe_never_changes_the_stored_record(record_types):
    for e in record_types:
        before = (e.description, e.raw_event, e.raw_event_hash, e.event_uid, dict(e.fields))
        plain.describe(e)
        plain.explain(e)
        assert (e.description, e.raw_event, e.raw_event_hash, e.event_uid, dict(e.fields)) == before


# --- findings ------------------------------------------------------------------------------------

def _scenario():
    """Records that make every rule produce at least one finding."""
    events = [boot(0), usb(1)]                                            # R006 (startup)
    events += [failed(10 + i * 0.5) for i in range(6)] + [logon(14)]    # R001, R002
    events += [cleared(20)]                                             # R003
    events += [lock(30), usb(35), process(36, r"C:\Users\alex\Downloads\photo_viewer_setup.exe"),
               service(37, "Contoso Update Service"), lock(50, locked=False)]  # R004, R005, R006, R007
    events += [make("Microsoft-Windows-Kernel-Power", 41, 60, {"BugcheckCode": "0"})]  # R008
    events += [protection.threat(1116, 70), protection.threat(1117, 71, action=2)]  # R009
    events += [protection.defender(5001, 75), protection.firewall_switch(76, False)]  # R010
    events += [replace(own_event(code, BASE + timedelta(minutes=code)), computer=events[0].computer)
               for code in (104, 105)]  # R011
    return events


def test_every_rule_produces_a_plain_finding():
    findings = engine.evaluate(_scenario())
    assert {f.rule_id for f in findings} == {r.rule_id for r in engine.RULES}
    for f in findings:
        title, explanation = plain.finding_title(f), plain.finding_explanation(f)
        assert title != f.title or f.rule_id == "R008", f.rule_id
        for text in (title, explanation, plain.finding_limits(f)):
            assert_plain(text, f.rule_id)
        review = plain.finding_review(f)
        if review:
            assert_plain(review, f.rule_id)


def test_plain_findings_stay_honest_and_calm():
    scare = re.compile(r"\b(attack|attacker|intrusion|intruder|compromise[ds]?|hack(?:ed|er)?|malware|breach)\b", re.I)
    for f in engine.evaluate(_scenario()):
        for text in (plain.finding_title(f), plain.finding_explanation(f), plain.finding_limits(f)):
            assert not scare.search(text), text
    # the honesty example from the spec: a locked-period finding still says what it cannot prove
    assert "doesn't prove someone used your computer" in plain._RULE_LIMITS["R004"]
    for rid in plain.RULES:
        limits = plain._RULE_LIMITS[rid].lower()
        assert any(w in limits for w in ("doesn't", "don't", "too", "on purpose", "all the time", "usually", "cause")), rid


def test_findings_are_not_changed_by_simple_wording():
    findings = engine.evaluate(_scenario())
    before = [f.to_dict() for f in findings]
    for f in findings:
        plain.finding_title(f), plain.finding_explanation(f), plain.finding_limits(f)
    assert [f.to_dict() for f in findings] == before


# --- investigation summaries, gaps and coverage notes ---------------------------------------------

def test_every_investigation_sentence_is_rewritten(repo):
    repo.insert_events(_scenario())
    for src in EVIDENCE_SOURCES[:-1]:  # every Windows source; the observer has no stored status
        state = SourceState.ACCESS_DENIED if src.key in ("security", "sysmon") else SourceState.AVAILABLE
        repo.save_source_status(SourceStatus(src.key, src.name, src.channel, state, "Access is denied." if state ==
                                             SourceState.ACCESS_DENIED else "", BASE + timedelta(minutes=5)))
    result = InvestigationService(repo).investigate(BASE - timedelta(minutes=5), BASE + timedelta(hours=2))
    lines = result.summary + result.gaps
    assert len(lines) >= 8
    for line in lines:
        out = plain.plain_text(line)
        assert out != line, f"no plain rewrite for: {line!r}"
        assert_plain(out, line)
    for c in result.coverage:
        if c.note:
            assert_plain(plain.plain_note(c.note, c.state.value), c.note)
    assert "Saved Windows activity is included. Marked can't check for new entries right now. See Settings for access details." in \
        [plain.plain_text(g) for g in result.gaps]


def test_report_summary_is_plain():
    findings = engine.evaluate(_scenario())
    out = plain.report_summary(["Windows started 1 time.", "Evidence coverage for this period: partial."], findings)
    assert out[:2] == ["The computer started up once.", "How complete is this picture: some gaps."]
    for line in out:
        assert_plain(line)


# --- search ------------------------------------------------------------------------------------

def test_event_id_and_plain_word_search(repo):
    repo.insert_events([*[failed(i) for i in range(3)], logon(5), usb(6),
                        make("Microsoft-Windows-Kernel-Power", 507, 7, {"Reason": "31"})])
    rows = repo.query_events(EventFilter(text="4625"), limit=50)
    assert len(rows) == 3 and {r["event_id"] for r in rows} == {4625}
    woke = repo.query_events(EventFilter(text="woke", text_alternatives=tuple(plain.search_terms("woke"))), limit=50)
    assert [r["event_id"] for r in woke] == [507]
    drive = repo.query_events(EventFilter(text="usb drive", text_alternatives=tuple(plain.search_terms("usb drive"))), limit=50)
    assert [r["event_id"] for r in drive] == [410]
    # without the plain-word alternatives the technical search behaves exactly as before
    assert repo.query_events(EventFilter(text="woke"), limit=50) == []


def test_findings_count_records_without_assigning_causes_or_identity():
    events = [failed(i, substatus="0xC0000072") for i in range(6)]
    events += [make("Microsoft-Windows-Kernel-Power", 41, 10, {}), make("EventLog", 6008, 11, {})]
    findings = {f.rule_id: f for f in engine.evaluate(events)}
    assert "failed attempts" in plain.finding_title(findings["R001"])
    assert "password" not in plain.finding_title(findings["R001"])
    assert "same shutdown" in plain.finding_explanation(findings["R008"])
    assert "2 times" not in plain.finding_explanation(findings["R008"])
    assert plain.search_terms("happy") == []
