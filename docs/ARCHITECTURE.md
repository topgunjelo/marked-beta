# Architecture

```text
app/
  main.py                   entry point; --collect-once mode for the opt-in elevated pass
  core/                     paths, logging, UTC time handling
  models/                   Event, Finding, SourceStatus (typed dataclasses)
  forensics/
    sources.py              catalogue of channels, providers, event IDs and requirements
    collectors/eventlog.py  Evt* API: query, render, classify failures, probe channels
    collectors/session_observer.py   WTS notifications + "was marked running" heartbeat
    collectors/usb_registry.py       USBSTOR registry artefact
    collectors/accounts.py  SID -> account name (cached)
    parsers/event_xml.py    validated Event XML parsing
    normalization/          (provider, event id) -> category, severity, plain description
    correlation/timeline.py lock and standby intervals
    rules/engine.py         ten documented rules
    explanations.py         per-record meaning and limits for the inspector
  storage/db.py, repository.py   SQLite, migrations, all SQL
  services/                 collection, investigation, monitoring, reports, preferences, elevation
  reporting/                PDF (reportlab), CSV/JSON, SHA-256 manifests
  ui/                       PySide6 presentation only
```

## Layers and rules

- **Presentation** (`app/ui`) never touches Windows APIs or SQL text. It calls the repository and
  services.
- **Services** coordinate workflows. `CollectionService` takes an injectable `reader` and `prober`,
  so the whole pipeline is tested against a fake Event Log.
- **Forensics** is pure Python apart from the collectors. Parsing, normalization, correlation and
  rules work on plain dataclasses and are unit-tested without Windows.
- **Persistence**: `Repository` holds every SQL statement. Values are always bound parameters. Column
  names come only from code.

## Collection

1. `probe_sources()` checks each channel and records readable / access denied / not installed /
   empty, plus the oldest record the log still holds.
2. For each `SourceSpec` (one provider and its event IDs), the collector builds an XPath query:
   - first run: `TimeCreated >= now - lookback_days` (default 30)
   - after that: `EventRecordID > last stored record`
3. If the channel's newest record ID is lower than the bookmark, the log was cleared or recreated.
   The bookmark is reset and the user is told.
4. Records are parsed, normalized and inserted in batches of 500 with `INSERT OR IGNORE` on a stable
   `event_uid`. The bookmark advances after each batch, so an interrupted pass resumes cleanly.
5. A source that fails is reported. It never stops the other sources.

`event_uid` = SHA-256 of channel, provider, event ID, record ID and UTC timestamp. Record IDs restart
after a log is cleared, so the timestamp keeps identities distinct. `raw_event_hash` is the SHA-256 of
the original XML exactly as Windows rendered it.

## Threads

- **UI thread**: widgets, the session observer (`nativeEvent`), the coverage heartbeat (60 s).
- **Monitor thread** (`QThread`): periodic collection with its own SQLite connection.
- **Thread pool tasks**: investigations, overview statistics and report writing. Each opens its own
  connection and returns results through queued signals.

SQLite runs in WAL mode with a 15 s busy timeout. Duplicate inserts from overlapping writers are
ignored by the unique constraint.

## Elevation

marked always runs unelevated. **Check sign-in history** first tries the current access. If Windows refuses,
`services/elevation.py` starts Windows' own `wevtutil.exe epl Security` once through `ShellExecuteEx(runas)`, which shows
the normal UAC prompt. It writes the chosen records to a private folder in the data folder. Marked reads that file like
any other log and deletes it. The separately installed reader in `native/security_reader/` is still used when it is present.

## Closing and opening

`ui/view_lock.py` decides whether Quit is allowed. `WM_ENDSESSION`, from Windows or an installer, closes Marked without a
question. `collectors/session_observer.py` keeps the setting `open_run` while Marked is open. If it is still there at the
next start, the last run ended without Quit, and the last heartbeat gives the time.

## Schema (v2)

`events` (indexed by time, category+time, channel+time, background+time; partial index on
bookmarks), `collector_state`, `source_status`, `settings`, `cases`, `case_events` (cascade on case
delete), `reports`, and `observer_spans` (periods when marked was running, added in v2). Migrations use
`PRAGMA user_version`, and a database from a newer version is refused with a clear message. Upgrading
from v1 moves the old capped span list out of `settings` and runs a one-time `VACUUM`.

## Deletion

Connections run with `secure_delete = ON` and `journal_size_limit = 0`. `Repository.scrub()` runs
`VACUUM` when asked, then `wal_checkpoint(TRUNCATE)`, and reads the result row. A busy checkpoint
(another connection reading) is not an error in SQLite, so the result is checked. If it is busy, a
`scrub_pending` flag is stored and the 60 s heartbeat retries in the background. All user-triggered
deletions and the daily retention purge run on the thread pool, never on the UI thread.

## Timeline paging

The timeline model uses keyset paging: each page continues after the `(timestamp_utc, id)` of the last
row shown, not with `OFFSET`. Deletions between pages therefore never skip rows. When it loads, the model
remembers the newest row id. On each data change it counts rows above that id (new records, shown as a
"Show N new records" button unless the reader is at the top) and compares the indexed total (to detect
deletions, which trigger a reload that keeps the scroll position and the multi-selection). Count, page
and id are read inside one read transaction.
