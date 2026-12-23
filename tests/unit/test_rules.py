from app.forensics.collectors.session_observer import build_event
from app.forensics.rules.engine import evaluate
from app.models.event import Severity
from tests.fixtures import BASE, SEC, boot, cleared, failed, lock, logon, make, process, service, usb


def ids(findings):
    return [f.rule_id for f in findings]


def test_repeated_failures_need_the_threshold():
    four = [failed(i) for i in range(4)]
    assert "R001" not in ids(evaluate(four))
    five = [failed(i) for i in range(5)]
    found = [f for f in evaluate(five) if f.rule_id == "R001"]
    assert len(found) == 1 and len(found[0].event_uids) == 5
    assert "not evidence of an attack" in found[0].limitations


def test_failures_spread_beyond_the_window_do_not_count():
    spread = [failed(i * 4) for i in range(5)]  # 16 minutes total, window is 10
    assert "R001" not in ids(evaluate(spread))


def test_threshold_is_configurable_and_rules_can_be_disabled():
    events = [failed(i) for i in range(3)]
    assert "R001" in ids(evaluate(events, {"R001": {"threshold": 3}}))
    assert "R001" not in ids(evaluate([failed(i) for i in range(6)], {"R001": {"enabled": False}}))


def test_success_after_failures_links_all_supporting_records():
    events = [failed(0), failed(1), failed(2), logon(3)]
    f = next(f for f in evaluate(events) if f.rule_id == "R002")
    assert f.event_uids == [e.event_uid for e in events]
    assert "does not show that the account was compromised" in f.limitations


def test_sign_in_rules_do_not_link_names_across_domains():
    failures = [failed(i) for i in range(3)]
    other = {"TargetUserName": "alex", "TargetDomainName": "OTHER", "LogonType": 2}
    events = failures + [make(SEC, 4625, i, other) for i in (3, 4)] + [make(SEC, 4624, 5, other)]
    assert ids(evaluate(events)) == []
    success = logon(6, user="ALEX")
    finding, = evaluate([*events, success])
    assert finding.rule_id == "R002"
    assert finding.event_uids == [e.event_uid for e in [*failures, success]]


def test_unknown_or_conflicting_identities_do_not_imply_the_same_account():
    for name in ("-", "", "unknown"):
        # Reported, because twenty silent failures would hide an attempt, but never as one account's.
        finding, = evaluate([failed(i, user=name) for i in range(5)] + [logon(6, user=name)])
        assert finding.rule_id == "R001" and "without a confirmed account" in finding.title
        assert "one account or several" in finding.limitations and "same account" not in finding.explanation
        assert not evaluate([failed(i, user=name) for i in range(4)] + [logon(6, user=name)])

    def account(sid):
        return {"TargetUserName": "alex", "TargetDomainName": "FIXTURE", "LogonType": 2,
                "TargetUserSid": sid}

    first = [make(SEC, 4625, i, account("S-1-5-21-1-2-3-1001")) for i in range(3)]
    second = account("S-1-5-21-1-2-3-1002")
    assert not evaluate(first + [make(SEC, 4625, i, second) for i in (3, 4)] + [make(SEC, 4624, 5, second)])
    # Failed attempts can have a null SID even when the successful sign-in has one.
    failures = [make(SEC, 4625, i, account("S-1-0-0")) for i in range(3)]
    assert ids(evaluate(failures + [make(SEC, 4624, 30, second)])) == ["R002"]
    assert not evaluate(failures + [make(SEC, 4624, 31, second)])


def test_service_logon_after_failures_is_not_flagged():
    events = [failed(0), failed(1), failed(2), logon(3, logon_type=5)]
    assert "R002" not in ids(evaluate(events))


def test_log_cleared_is_important():
    f = evaluate([cleared(0)])[0]
    assert f.rule_id == "R003" and f.severity == Severity.HIGH


def test_rules_never_join_activity_from_different_computers():
    failures = [failed(i) for i in range(3)]
    for event in failures:
        event.computer = "SECOND-PC"
    events = [lock(-1), *failures, lock(3, locked=False), logon(4)]
    assert ids(evaluate(events)) == []


def test_activity_while_locked_ignores_background():
    events = [lock(0), logon(10, user="SYSTEM", logon_type=5), process(20, r"C:\Windows\notepad.exe"), lock(30, locked=False)]
    f = next(f for f in evaluate(events) if f.rule_id == "R004")
    assert events[2].event_uid in f.event_uids
    assert events[1].event_uid not in f.event_uids  # service logon is background
    assert "does not mean a person used the computer" in f.limitations


def test_marked_observer_events_define_lock_intervals(monkeypatch):
    from datetime import timedelta
    # The observer and the USB fixture must describe the same PC.
    monkeypatch.setattr("app.forensics.collectors.session_observer.platform.node", lambda: "FIXTURE-PC")
    lock_obs = build_event(7, 1, BASE)
    unlock_obs = build_event(8, 1, BASE + timedelta(hours=2))
    events = [lock_obs, usb(30), unlock_obs]
    f = next(f for f in evaluate(events) if f.rule_id == "R004")
    assert lock_obs.event_uid in f.event_uids and unlock_obs.event_uid in f.event_uids


def test_nothing_flagged_when_unlocked():
    assert "R004" not in ids(evaluate([process(5, r"C:\Windows\notepad.exe")]))


def test_user_writable_process_location_is_a_low_heuristic():
    f = next(f for f in evaluate([process(0, r"C:\Users\alex\AppData\Local\Temp\x.exe")]) if f.rule_id == "R005")
    assert f.severity == Severity.LOW
    assert "does not make a program malicious" in f.limitations


def test_device_records_after_boot_are_classified_as_startup():
    findings = [f for f in evaluate([boot(0), usb(1), usb(30)]) if f.rule_id == "R006"]
    titles = " ".join(f.title for f in findings)
    assert "during startup" in titles and "while Windows was running" in titles


def test_service_installs_are_grouped_by_name():
    findings = [f for f in evaluate([service(0), service(5), service(9, "Other")]) if f.rule_id == "R007"]
    assert len(findings) == 2
    assert any("(2 times)" in f.title for f in findings)


def test_findings_are_sorted_by_severity():
    findings = evaluate([cleared(0)] + [failed(i) for i in range(5)])
    assert findings[0].severity.rank >= findings[-1].severity.rank
