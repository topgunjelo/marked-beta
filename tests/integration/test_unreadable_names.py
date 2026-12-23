"""A strange name in one record must not hide that record, or any other. TEST FIXTURES ONLY."""

from __future__ import annotations

from datetime import timedelta

import pytest

from app.forensics.parsers.event_xml import parse_event_xml
from app.forensics.sources import SECURITY_AUDITING as SEC
from app.models.source import SourceState
from app.services.collection import CollectionService
from app.storage.repository import EventFilter
from app.ui.components.inspector import compare_source_fields
from tests.fixtures import BASE, event_xml

STRANGE = {
    "control character": ("ev\x07il\x00.exe", "ev\x07il\x00.exe"),
    "not a character": ("ev\uffffil.exe", "ev\uffffil.exe"),
    "half a character": ("ev\ud800il.exe", "ev[U+D800]il.exe"),  # no text store can hold it, so it is spelled out
    "both": ("\ud800a\x1b", "[U+D800]a\x1b"),
    "the carrier itself": ("a\U000f0007b", "a\U000f0007b"),
}


@pytest.mark.parametrize(("name", "kept"), STRANGE.values(), ids=STRANGE.keys())
def test_one_strange_name_hides_nothing(repo, name, kept):
    log = [event_xml(SEC, 4688, i, BASE + timedelta(minutes=i), {"NewProcessName": n, "SubjectUserName": "alex"})
           for i, n in ((1, r"C:\before.exe"), (2, name), (3, r"C:\after.exe"))]

    def reader(channel, query, _limit, _newest=False, **_kw):
        return iter(log) if channel == "Security" and "4688" in query else iter(())

    result = CollectionService(repo, reader=reader, prober=lambda _c: (SourceState.AVAILABLE, "", BASE)).collect()
    assert (result.inserted, result.malformed, result.errors) == (3, 0, [])
    stored = {e.record_id: e for e in repo.load_events(EventFilter())}
    assert stored[2].fields["NewProcessName"] == kept
    full = repo.get_event(stored[2].event_uid)
    assert full.raw_event.count("<Event") >= 1 and compare_source_fields(full)[0]


def test_a_record_that_is_not_xml_is_still_refused():
    with pytest.raises(ValueError, match="malformed"):
        parse_event_xml("<Event\x07")
