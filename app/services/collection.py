"""Collect accessible Windows evidence into the local database, incrementally and safely."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import islice

from app.core.timeutil import format_local, from_utc_iso, utc_now
from app.forensics.collectors import eventlog
from app.forensics.collectors.accounts import resolve_sid
from app.forensics.collectors.eventlog import EventLogUnavailable, build_xpath
from app.forensics.normalization.normalizer import SidResolver, normalize
from app.forensics.parsers.event_xml import EventParseError, parse_event_xml
from app.forensics.sources import EVIDENCE_SOURCES, OBSERVER, SOURCE_SPECS, SourceSpec
from app.models.event import Event
from app.models.source import SourceState, SourceStatus
from app.services.preferences import Preferences
from app.storage.repository import EvidenceConflict, Repository
from app.storage.search import prepare_index

log = logging.getLogger(__name__)

Reader = Callable[[str, str, int, bool], Iterable[str | eventlog.UnreadableRecord]]
Prober = Callable[[str], tuple[SourceState, str, datetime | None]]

BATCH = 500
OFF_NOTE = "Turned off. You can turn it on in Settings."


def turned_off(repo: Repository) -> set[str]:
    """Keys of the sources Marked may read only after the owner asks for them, and has not been asked."""
    prefs = Preferences(repo)
    return {s.key for s in EVIDENCE_SOURCES if s.choice and not prefs.get(s.choice)}


@dataclass(frozen=True, slots=True)
class CappedSource:
    spec: SourceSpec
    limit: int
    first: datetime | None
    last: datetime | None

    def gap(self) -> str:
        span = (f"Retained matches span {format_local(self.first)} to {format_local(self.last)}."
                if self.first is not None and self.last is not None else "No usable matches were retained.")
        ids = ", ".join(map(str, self.spec.event_ids))
        return (f"The {self.spec.channel} log had more than {self.limit:,} matching records for "
                f"event IDs {ids}. {span} Choose a shorter period to review the remaining matches.")


@dataclass(slots=True)
class CollectionResult:
    inserted: int = 0
    scanned: int = 0
    malformed: int = 0
    per_source: dict[str, int] = field(default_factory=dict)
    unavailable: dict[str, str] = field(default_factory=dict)  # source key -> message
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    finished_at: datetime | None = None
    new_signins: int = 0  # newly inserted Security 4624/4625 rows in a one-time import
    capped_sources: dict[str, CappedSource] = field(default_factory=dict)  # per query within a log
    unreadable: dict[str, int] = field(default_factory=dict)

    def finish(self) -> None:
        for channel, count in self.unreadable.items():
            self.errors.append(f"Windows could not provide {count:,} matching {'record' if count == 1 else 'records'} "
                               f"from {channel}. Activity from this source may be incomplete.")
        self.finished_at = utc_now()

    @property
    def ok(self) -> bool:
        return not self.errors


class CollectionService:
    def __init__(
        self,
        repo: Repository,
        reader: Reader | None = None,
        prober: Prober | None = None,
        resolver: SidResolver | None = resolve_sid,
        lookback_days: int = 30,
        max_per_spec: int = 20_000,
        one_time_import: bool = False,
    ):
        self.repo = repo
        self.reader = reader or eventlog.read_entries
        self.prober = prober or eventlog.probe_channel
        self.resolver = resolver
        self.lookback_days = lookback_days
        self.max_per_spec = max_per_spec
        self.one_time_import = one_time_import

    # --- source availability --------------------------------------------------------------------

    def probe_sources(self, start: datetime | None = None, end: datetime | None = None) -> dict[str, SourceStatus]:
        statuses: dict[str, SourceStatus] = {}
        off = turned_off(self.repo)
        for src in EVIDENCE_SOURCES:
            if src.channel == OBSERVER:
                continue
            if src.key in off:
                statuses[src.key] = SourceStatus(src.key, src.name, src.channel, SourceState.OFF, OFF_NOTE)
                if not self.one_time_import:
                    self.repo.save_source_status(statuses[src.key])
                continue
            try:
                state, detail, oldest = self.prober(src.channel)
            except EventLogUnavailable as exc:
                state, detail, oldest = exc.state, str(exc), None
            except Exception:  # noqa: BLE001 - keep independent sources readable
                log.exception("Source probe failed for %s", src.key)
                state, detail, oldest = SourceState.ERROR, "Source check failed. The cause is unknown.", None
            if state in (SourceState.ACCESS_DENIED, SourceState.NOT_INSTALLED, SourceState.ERROR):
                now = utc_now()
                self.repo.observe(src.key, "probe", state.value, start or now, end or now,
                                  detail or state.label, observed=now)
            status = SourceStatus(src.key, src.name, src.channel, state, detail, oldest)
            # The regular account and the one-time administrator can have different access.
            if not self.one_time_import:
                self.repo.save_source_status(status)
            statuses[src.key] = status
        return statuses

    # --- collection -----------------------------------------------------------------------------

    def collect(self, cancelled: Callable[[], bool] = lambda: False) -> CollectionResult:
        """Incremental pass over every readable source."""
        result = self._run(None, None, cancelled)
        if result.inserted:
            prepare_index(self.repo.conn)
        return result

    def collect_range(self, start: datetime, end: datetime, cancelled: Callable[[], bool] = lambda: False) -> CollectionResult:
        """Read the selected period independently of the incremental collection cursor."""
        return self._run(start, end, cancelled)

    def _run(self, start: datetime | None, end: datetime | None, cancelled: Callable[[], bool]) -> CollectionResult:
        result = CollectionResult()
        statuses = self.probe_sources(start, end)
        for spec in SOURCE_SPECS:
            status = statuses[spec.source_key]
            if status.state == SourceState.OFF:
                continue
            if status.state in (SourceState.ACCESS_DENIED, SourceState.NOT_INSTALLED, SourceState.ERROR):
                result.unavailable[spec.source_key] = status.detail
                continue
            if cancelled():
                message = "Collection stopped before every source in this period was read."
                if message not in result.notes:
                    result.notes.append(message)
                now = utc_now()
                self.repo.observe(spec.source_key, spec.key, "interrupted", start or now, end or now, message)
                continue
            self._collect_spec(spec, result, cancelled, start, end)
        result.finish()
        return result

    def _collect_spec(self, spec: SourceSpec, result: CollectionResult, cancelled: Callable[[], bool],
                      start: datetime | None, end: datetime | None) -> None:
        incremental = start is None
        state = self.repo.get_collector_state(spec.key) if incremental else None
        last_record = state["last_record_id"] if state else None
        until = end or utc_now()
        since = start or (from_utc_iso(state["last_time_utc"]) if state and state["last_time_utc"] else
                          until - timedelta(days=self.lookback_days))
        unreadable = result.unreadable.get(spec.channel, 0)
        malformed = result.malformed

        def observe(kind: str, detail: str) -> None:
            self.repo.observe(spec.source_key, spec.key, kind, since, until, detail)

        try:
            if last_record is not None and self._log_was_reset(spec, last_record, result):
                message = (f"{spec.channel}: possible log reset. The log is empty or its latest record ID is "
                           f"below the saved position {last_record}. Marked will check the last {self.lookback_days} days again.")
                observe("possible_reset", message)
                result.notes.append(message)
                self.repo.reset_collector_state(spec.key)
                last_record = None
                since = until - timedelta(days=self.lookback_days)
            xpath = build_xpath(spec, after_record=last_record, start=since if last_record is None else None, end=end)
            records = iter(self.reader(spec.channel, xpath, self.max_per_spec + 1, False))
            first, last = self._ingest(spec, islice(records, self.max_per_spec), result,
                                       track=incremental, cancelled=cancelled)
            if cancelled():
                message = f"Reading {spec.key} stopped before the query finished."
                observe("interrupted", message)
                result.notes.append(message)
            elif next(records, None) is not None:
                cap = CappedSource(spec, self.max_per_spec, first, last)
                result.capped_sources[spec.key] = cap
                observe("capped", cap.gap())
        except EventLogUnavailable as exc:
            result.unavailable[spec.source_key] = str(exc)
            message = f"The {spec.channel} log could not be read for this period. {exc}"
            observe(exc.state.value, message)
            if incremental:
                self.repo.set_collector_state(spec.key, None, None, error=str(exc))
            else:
                result.errors.append(message)
        except Exception as exc:  # noqa: BLE001 - one broken source must not stop the others
            log.exception("Collector %s failed", spec.key)
            message = f"Activity collection from {spec.channel} was interrupted. Previously saved evidence is still available."
            if isinstance(exc, EvidenceConflict):
                message = str(exc)
            result.errors.append(message)
            observe("interrupted", message)
            if incremental:
                self.repo.set_collector_state(spec.key, None, None, error=f"{type(exc).__name__}: {exc}")
        finally:
            skipped = result.unreadable.get(spec.channel, 0) - unreadable + result.malformed - malformed
            if skipped:
                observe("unreadable", f"{skipped:,} matching record{'' if skipped == 1 else 's'} could not be read or interpreted.")

    def _log_was_reset(self, spec: SourceSpec, last_record: int, result: CollectionResult) -> bool:
        newest = next(iter(self.reader(spec.channel, "*", 1, True)), None)
        if newest is None:
            return True  # an emptied log is a reset too
        if isinstance(newest, eventlog.UnreadableRecord):
            message = f"Marked could not check the latest record number in {spec.channel}."
            if message not in result.errors:
                result.errors.append(message)
            return False
        try:
            newest_id = parse_event_xml(newest).record_id
        except EventParseError:
            return False
        return newest_id is not None and newest_id < last_record

    def _ingest(self, spec: SourceSpec, records: Iterable[str | eventlog.UnreadableRecord], result: CollectionResult, track: bool,
                cancelled: Callable[[], bool] = lambda: False) -> tuple[datetime | None, datetime | None]:
        max_record: int | None = None
        last_time: datetime | None = None
        batch: list[Event] = []
        first = last = None
        for event, record_id, when in self._normalize(records, result):
            if record_id is not None and (max_record is None or record_id > max_record):
                max_record = record_id
                last_time = when
            if event is not None:
                batch.append(event)
                first = event.timestamp if first is None else min(first, event.timestamp)
                last = event.timestamp if last is None else max(last, event.timestamp)
            if len(batch) >= BATCH:
                self._flush(spec, batch, result)
                if track and max_record is not None:
                    self.repo.set_collector_state(spec.key, max_record, last_time)
                if cancelled():
                    break
        self._flush(spec, batch, result)
        if track:
            self.repo.set_collector_state(spec.key, max_record, last_time)
        return first, last

    def _normalize(self, records: Iterable[str | eventlog.UnreadableRecord], result: CollectionResult) -> Iterator[tuple[Event | None, int | None, datetime | None]]:
        for xml in records:
            result.scanned += 1
            if isinstance(xml, eventlog.UnreadableRecord):
                result.unreadable[xml.channel] = result.unreadable.get(xml.channel, 0) + 1
                continue
            try:
                parsed = parse_event_xml(xml)
            except EventParseError as exc:
                result.malformed += 1
                log.warning("Skipped a malformed record: %s", exc)
                continue
            try:
                event = normalize(parsed, self.resolver)
            except Exception:  # noqa: BLE001 - an unexpected field shape must not stop collection
                result.malformed += 1
                log.exception("Could not normalize %s/%s", parsed.provider, parsed.event_id)
                event = None
            yield event, parsed.record_id, parsed.time_created

    def _flush(self, spec: SourceSpec, batch: list[Event], result: CollectionResult) -> None:
        if not batch:
            return
        if self.one_time_import and spec.key == "security.auth":
            signins = [e for e in batch if e.event_id in (4624, 4625)]
            new = self.repo.insert_events(signins)
            result.new_signins += new
            result.inserted += new
            result.per_source[spec.source_key] = result.per_source.get(spec.source_key, 0) + new
            added = self.repo.insert_events(e for e in batch if e.event_id not in (4624, 4625))
        else:
            added = self.repo.insert_events(batch)
        result.inserted += added
        result.per_source[spec.source_key] = result.per_source.get(spec.source_key, 0) + added
        batch.clear()
