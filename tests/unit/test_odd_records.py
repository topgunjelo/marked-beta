"""Every event ID Marked reads, with fields missing, empty, misspelled or absurd. Nothing may stop a check."""

import random

import pytest

from app.forensics import plain_language as plain
from app.forensics.explanations import explain
from app.forensics.normalization.normalizer import normalize
from app.forensics.parsers.event_xml import parse_event_xml
from app.forensics.rules import engine
from app.forensics.sources import SOURCE_SPECS
from app.models.event import Severity
from tests.fixtures import BASE, event_xml
from tests.unit.test_plain_language import _all_record_types

VALUES = ("", "-", "0", "-1", "abc", "0x", "0xZZ", "99999999999999999999", "%%809", "@{", "@{}", "\\", "file:_", "; ; ",
          "\u202e", "x" * 5000, "S-1-5-21-0", "\\Exclusions\\Paths\\", "= 0x0", "2147483649", "(", "'", "\n")


def _fields() -> dict[tuple[str, int], tuple[str, set[str]]]:
    known: dict[tuple[str, int], tuple[str, set[str]]] = {}
    for e in _all_record_types():
        known.setdefault((e.provider, e.event_id), (e.channel, set()))[1].update(e.fields)
    return known


def _check(events) -> None:
    for e in events:
        assert e.description and plain.describe(e) and all(plain.explain(e)) and all(explain(e.provider, e.event_id, e.channel))
        assert e.severity in Severity
    for f in engine.evaluate(events):
        assert f.title and f.explanation and f.first_seen <= f.last_seen
        assert set(f.event_uids) <= {e.event_uid for e in events}
        assert plain.finding_title(f) and plain.finding_explanation(f) and plain.finding_limits(f)


@pytest.mark.parametrize("seed", range(4))
def test_odd_values_never_stop_a_check(seed):
    rng = random.Random(seed)
    known = _fields()
    assert set(known) >= {(s.provider, i) for s in SOURCE_SPECS for i in s.event_ids}
    events = []
    for n, ((provider, event_id), (channel, names)) in enumerate(sorted(known.items()) * 5):
        kept = [name for name in sorted(names) if rng.random() < 0.8]
        unnamed = [rng.choice(VALUES) for name in kept if name.startswith("Data")]
        data = {name: rng.choice(VALUES) for name in kept if not name.startswith("Data")}
        parsed = parse_event_xml(event_xml(provider, event_id, n + 1, BASE, data, channel=channel, unnamed=unnamed,
                                           level=rng.choice((0, 3, 5)), user=rng.choice((None, "S-1-5-18", "S-1-5-21-9"))))
        event = normalize(parsed, lambda sid: None)
        if event is not None:
            events.append(event)
    assert len(events) > len(known)
    _check(events)


def test_records_without_any_field():
    events = []
    for n, ((provider, event_id), (channel, _names)) in enumerate(sorted(_fields().items())):
        if event := normalize(parse_event_xml(event_xml(provider, event_id, n + 1, BASE, channel=channel)), None):
            events.append(event)
    _check(events)
