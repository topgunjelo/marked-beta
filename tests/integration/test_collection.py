"""Collection pipeline against a fake Event Log that evaluates marked's XPath subset (TEST FIXTURES)."""

from __future__ import annotations

import re
from datetime import timedelta

from app.core.timeutil import parse_system_time, utc_now
from app.forensics.collectors import eventlog
from app.forensics.collectors.eventlog import EventLogUnavailable
from app.forensics.parsers.event_xml import parse_event_xml
from app.forensics.sources import EVIDENCE_SOURCES
from app.models.source import SourceState
from app.services.collection import CollectionService
from app.services.investigation import InvestigationService
from app.storage.repository import EventFilter
from tests.fixtures import event_xml


class FakeEventLog:
    def __init__(self):
        self.channels: dict[str, list[str]] = {"System": [], "Security": [],
                                               "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": [],
                                               "Microsoft-Windows-Kernel-PnP/Configuration": [],
                                               "Microsoft-Windows-Partition/Diagnostic": []}
        self.denied = {"Security"}
        self.missing = {"Microsoft-Windows-Sysmon/Operational"}
        self.next_id = {name: 1 for name in self.channels}
        self.queries: list[str] = []

    def add(self, channel: str, provider: str, event_id: int, when, data=None, raw: str | None = None) -> None:
        rid = self.next_id[channel]
        self.next_id[channel] += 1
        self.channels[channel].append(raw if raw is not None else event_xml(provider, event_id, rid, when, data, channel=channel))

    def clear(self, channel: str) -> None:
        self.channels[channel] = []
        self.next_id[channel] = 1

    def _check(self, channel: str) -> None:
        if channel in self.denied:
            raise EventLogUnavailable(SourceState.ACCESS_DENIED, f"marked cannot read the {channel} log.", 5)
        if channel in self.missing or channel not in self.channels:
            raise EventLogUnavailable(SourceState.NOT_INSTALLED, f"The {channel} log does not exist.", 15007)

    def reader(self, channel: str, xpath: str, max_records: int, reverse: bool):
        self._check(channel)
        self.queries.append(xpath)
        records = list(reversed(self.channels[channel])) if reverse else list(self.channels[channel])
        out = []
        for xml in records:
            try:
                p = parse_event_xml(xml)
            except Exception:
                if xpath == "*":
                    continue
                out.append(xml)  # malformed records are returned as-is, like a corrupted log
                continue
            if xpath != "*":
                prov = re.search(r"Provider\[@Name='([^']+)'\]", xpath).group(1)
                ids = {int(i) for i in re.findall(r"EventID=(\d+)", xpath)}
                if p.provider != prov or p.event_id not in ids:
                    continue
                after = re.search(r"EventRecordID > (\d+)", xpath)
                if after and p.record_id <= int(after.group(1)):
                    continue
                start = re.search(r"@SystemTime >= '([^']+)'", xpath)
                if start and p.time_created < parse_system_time(start.group(1)):
                    continue
                end = re.search(r"@SystemTime <= '([^']+)'", xpath)
                if end and p.time_created > parse_system_time(end.group(1)):
                    continue
            out.append(xml)
            if len(out) >= max_records:
                break
        return out

    def prober(self, channel: str):
        try:
            self._check(channel)
        except EventLogUnavailable as exc:
            return exc.state, str(exc), None
        if not self.channels[channel]:
            return SourceState.EMPTY, "empty", None
        return SourceState.AVAILABLE, "", parse_event_xml(self.channels[channel][0]).time_created


def service(log: FakeEventLog, repo, **kw) -> CollectionService:
    return CollectionService(repo, reader=log.reader, prober=log.prober, resolver=lambda s: "FIXTURE\\alex", **kw)


def test_first_collection_respects_lookback_and_reports_unavailable_sources(repo):
    log = FakeEventLog()
    now = utc_now()
    log.add("System", "Microsoft-Windows-Kernel-General", 12, now - timedelta(days=60), {"StartTime": "x"})
    log.add("System", "Microsoft-Windows-Kernel-General", 12, now - timedelta(days=2), {"StartTime": "x"})
    log.add("System", "Microsoft-Windows-Kernel-Power", 42, now - timedelta(days=1), {})
    result = service(log, repo, lookback_days=30).collect()
    assert result.inserted == 2  # the 60-day-old record is outside the initial import
    # This computer has only a System log. Every other source is named instead of being skipped in silence.
    assert set(result.unavailable) == {s.key for s in EVIDENCE_SOURCES} - {"system", "sessions", "devices", "storage", "observer",
                                                                              "powershell"}  # off until chosen
    assert repo.source_state("security") == SourceState.ACCESS_DENIED
    assert repo.source_state("sysmon") == SourceState.NOT_INSTALLED
    assert repo.source_state("system") == SourceState.AVAILABLE


def test_incremental_collection_reads_only_new_records(repo):
    log = FakeEventLog()
    now = utc_now()
    log.add("System", "Microsoft-Windows-Kernel-Power", 42, now - timedelta(hours=3), {})
    svc = service(log, repo)
    assert svc.collect().inserted == 1
    log.add("System", "Microsoft-Windows-Kernel-Power", 107, now - timedelta(hours=1), {})
    log.queries.clear()
    second = svc.collect()
    assert second.inserted == 1
    assert any("EventRecordID > 1" in q for q in log.queries if "Kernel-Power" in q)
    assert svc.collect().inserted == 0  # nothing new, nothing duplicated
    assert repo.count_events(EventFilter()) == 2


def test_log_clear_and_record_number_restart_is_detected(repo):
    log = FakeEventLog()
    now = utc_now()
    for i in range(5):
        log.add("System", "Microsoft-Windows-Kernel-Power", 42, now - timedelta(hours=10 - i), {})
    svc = service(log, repo)
    svc.collect()
    log.clear("System")
    log.add("System", "Microsoft-Windows-Kernel-Power", 107, now - timedelta(minutes=20), {})
    result = svc.collect()
    assert any("possible log reset" in n and "last 30 days" in n for n in result.notes)
    assert repo.count_events(EventFilter()) == 6  # earlier evidence is kept, the new record is added


def test_partial_signin_import_counts_only_committed_rows(repo, monkeypatch):
    log = FakeEventLog()
    log.denied.clear()
    now = utc_now()
    provider = "Microsoft-Windows-Security-Auditing"
    log.add("Security", provider, 4625, now, {"TargetUserName": "fixture"})
    log.add("Security", provider, 4634, now, {"TargetUserName": "fixture"})
    insert = repo.insert_events

    def interrupt(events):
        events = list(events)
        if any(e.event_id == 4634 for e in events):
            raise OSError("fixture write interrupted")
        return insert(events)

    monkeypatch.setattr(repo, "insert_events", interrupt)
    svc = service(log, repo, one_time_import=True)
    result = svc.collect()
    assert result.errors
    assert result.inserted == result.new_signins == result.per_source["security"] == repo.count_events(EventFilter()) == 1
    monkeypatch.setattr(repo, "insert_events", insert)
    retry = svc.collect()
    assert retry.inserted == 1 and retry.new_signins == 0 and repo.count_events(EventFilter()) == 2


def test_malformed_records_are_skipped_without_stopping_collection(repo):
    log = FakeEventLog()
    now = utc_now()
    log.add("System", "Microsoft-Windows-Kernel-Power", 42, now - timedelta(minutes=5), {})
    log.add("System", "Microsoft-Windows-Kernel-Power", 42, now, {}, raw="<Event><broken")
    result = service(log, repo).collect()
    assert result.malformed >= 1
    assert result.inserted == 1
    assert result.ok


def test_unreadable_windows_row_keeps_neighbors_and_becomes_a_case_gap(repo, monkeypatch):
    from types import SimpleNamespace

    now = utc_now()
    log = FakeEventLog()
    for minute in (3, 2, 1):
        log.add("System", "Microsoft-Windows-Kernel-Power", 42, now - timedelta(minutes=minute))
    rows = iter(log.channels["System"])

    def render(xml, _format):
        if parse_event_xml(xml).record_id == 2:
            raise OSError("fixture render failure")
        return xml

    api = SimpleNamespace(EvtQueryChannelPath=1, EvtQueryForwardDirection=2, EvtQueryReverseDirection=4,
                          EvtRenderEventXml=7, EvtQuery=lambda *_: rows,
                          EvtNext=lambda handle, *_: list(handle), EvtRender=render)
    monkeypatch.setattr(eventlog, "win32evtlog", api)
    monkeypatch.setattr(eventlog, "pywintypes", SimpleNamespace(error=OSError))
    entries = list(eventlog.read_entries("System", "*", 3))
    assert isinstance(entries[1], eventlog.UnreadableRecord)
    def reader(channel, xpath, count, reverse):
        if channel == "System" and "Kernel-Power" in xpath:
            return entries[:count]
        return []
    svc = CollectionService(repo, reader=reader, prober=log.prober)
    period = InvestigationService(repo).investigate_period(now - timedelta(hours=1), now, svc)
    assert [e.record_id for e in period.events] == [1, 3]
    assert any("1 matching record from System" in gap for gap in period.gaps)
    case = repo.create_case("Interrupted source", coverage_gaps=period.gaps)
    assert repo.get_case(case).coverage_gaps == period.gaps


def test_one_failing_source_does_not_stop_the_others(repo):
    log = FakeEventLog()
    now = utc_now()
    log.add("System", "Microsoft-Windows-Kernel-Power", 42, now - timedelta(hours=1), {})
    log.add("Microsoft-Windows-Kernel-PnP/Configuration", "Microsoft-Windows-Kernel-PnP", 410, now - timedelta(hours=1),
            {"DeviceInstanceId": r"USB\VID_0781&PID_5581\1"})
    original = log.reader

    def flaky(channel, xpath, n, rev):
        if channel == "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational":
            raise RuntimeError("simulated interruption")
        return original(channel, xpath, n, rev)

    svc = CollectionService(repo, reader=flaky, prober=log.prober, resolver=None)
    result = svc.collect()
    assert result.inserted == 2
    assert any("interrupted" in e and "still available" in e for e in result.errors)


def test_backfill_range_is_deduplicated(repo):
    log = FakeEventLog()
    now = utc_now()
    log.add("System", "Microsoft-Windows-Kernel-Power", 42, now - timedelta(days=90), {})
    log.add("System", "Microsoft-Windows-Kernel-Power", 107, now - timedelta(days=89), {})
    svc = service(log, repo, lookback_days=30)
    assert svc.collect().inserted == 0
    assert svc.collect_range(now - timedelta(days=91), now - timedelta(days=88)).inserted == 2
    assert svc.collect_range(now - timedelta(days=91), now - timedelta(days=88)).inserted == 0
