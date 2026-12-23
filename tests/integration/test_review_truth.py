"""The engine against answers written by hand (tests/fixtures/review_truth.py)."""

from __future__ import annotations

import re

import pytest

from app.core.timeutil import format_local, format_local_time
from app.forensics import plain_language as plain
from app.forensics.rules.engine import evaluate
from tests.fixtures.review_truth import SCENARIOS

# What a worried person must never be told: Marked reads records, not intentions.
ACCUSES = re.compile(r"\b(attacker|hacker|hacked|intruder|break-in|broke in|stolen|malicious activity|virus)\b", re.I)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.name)
def test_the_engine_agrees_with_the_examiner(scenario):
    alias = {e.event_uid: name for name, e in scenario.records.items()}
    found = [(f, tuple(sorted(alias[u] for u in f.event_uids))) for f in
             evaluate(list(scenario.records.values()), scenario.config)]
    assert sorted((f.rule_id, f.severity.value, cited) for f, cited in found) == sorted(
        (x.rule, x.severity, tuple(sorted(x.cites))) for x in scenario.findings)
    for expected in scenario.findings:
        finding = next(f for f, cited in found if (f.rule_id, cited) == (expected.rule, tuple(sorted(expected.cites))))
        text = " ".join((finding.title, finding.explanation, finding.limitations))
        for phrase in expected.says:
            assert phrase.casefold() in text.casefold(), (phrase, text)
        for phrase in expected.never:
            assert phrase.casefold() not in text.casefold(), (phrase, text)
            simple = " ".join((plain.finding_title(finding), plain.finding_explanation(finding), plain.finding_limits(finding)))
            assert phrase.casefold() not in simple.casefold(), (phrase, simple)


def test_the_times_of_the_failures_are_not_stretched_to_the_sign_in():
    scenario = next(s for s in SCENARIOS if s.name.startswith("one of the tried names"))
    finding, = evaluate(list(scenario.records.values()))
    first, last = (format_local_time(scenario.records[k].timestamp) for k in ("try0", "try19"))
    entered = format_local_time(scenario.records["in"].timestamp)
    simple = plain.finding_explanation(finding)
    assert f"between {first} and {last}" in finding.explanation and f"at {entered}" in finding.explanation
    assert f"between {first[:5]} and {last[:5]}" in simple and f"user4 at {entered}" in simple


def test_a_lock_that_ends_on_another_day_says_which_day():
    scenario = next(s for s in SCENARIOS if s.name == "a stick while locked overnight")
    finding = next(f for f in evaluate(list(scenario.records.values())) if f.rule_id == "R004")
    assert format_local(scenario.records["unlock"].timestamp) in finding.explanation


def test_several_names_are_never_called_one_account():
    for name in ("one password tried on many names", "failures that name nobody"):
        scenario = next(s for s in SCENARIOS if s.name == name)
        for f in evaluate(list(scenario.records.values())):
            simple = plain.finding_title(f) + plain.finding_explanation(f)
            assert "for one account" not in simple and "for the same account" not in f.explanation


@pytest.mark.parametrize("scenario", [s for s in SCENARIOS if s.findings], ids=lambda s: s.name)
def test_both_wordings_carry_the_same_facts(scenario):
    for f in evaluate(list(scenario.records.values()), scenario.config):
        assert f.limitations and f.explanation and len(set(f.event_uids)) == len(f.event_uids)
        for text in (f.title, f.explanation, f.limitations, plain.finding_title(f), plain.finding_explanation(f),
                     plain.finding_limits(f)):
            assert not ACCUSES.search(text), text
        counts = re.findall(r"\d+", f.title)
        for number in counts:  # a count in one wording is never lost or changed in the other
            assert number in plain.finding_title(f) + plain.finding_explanation(f), (f.title, plain.finding_title(f))
