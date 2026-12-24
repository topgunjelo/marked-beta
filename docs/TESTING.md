# Testing

## Release checks added after the first 0.3.0 build

- Keep a portable launch from claiming or removing a different copy’s startup choice. Only an explicit preference change may select a new location. Test a Windows-disabled choice separately.
- Start a second tray copy and assert the first remains hidden. An ordinary second launch must still reopen it.
- Exercise Hello cancellation, rejection and success. Native crash tracing pauses during the Windows confirmation request because Windows can handle an exception internally. The process-wide native trace is unavailable during that request. Verification still fails closed.
- Keep rejected Quit attempts separate by account and hour. Pair interruptions only with the next matching lifecycle event. A refusal cannot prove collection continued.
- Reject local installation metadata in the payload and ZIP. Separately check for account names, absolute build paths and unexpected files.

### Independent candidate checks

The fresh Windows Qt run on a hidden desktop passed 715 tests with one layout assertion failure and seven live Windows checks excluded. The failing test assumed the final category was long enough to force a wrap. All 13 categories were measured at 880 pixels. On native Windows, the last category left 237 pixels for search, above the 210 pixel threshold. Longer labels did wrap. The new test uses the widest category and source and waits for the actual child sizes, retaining the fit and wide-window assertions. It passed individually on native and offscreen Qt, each at scale 1 and 1.5. No runtime change was required. After that correction and the setup fix, a fresh full native run on an isolated Windows desktop passed all 716 selected tests in 760.52 seconds. Seven tests that access live Windows facilities were excluded.

The focused offscreen pass covered 229 tests. The package trial exercised both ordinary and duplicate tray launches. The isolated installer trial passed with both history answers. Portable upgrade, saved notes, evidence, rollback and recovery into another database passed from both 0.1.6 and 0.2.0. Recovery on a separate computer remains unverified.

### Final Windows lifecycle checks

Windows 10 Home x64 22H2 (19045.3803), disposable offline VM, synthetic cases only. A previous installer removed part of the old runtime when Windows could not close the application. That installer was rejected. The replacement uses the same 236 program files and checks for a busy executable before changing anything.

- The final installer stopped before modifying either 0.1.6 or 0.2.0 in the tray. Both previous program inventories stayed identical. After normal Quit both upgrades succeeded. The shortcut targeted the installed copy. All 236 files matched, with no old build metadata.
- Schema 4 and 6 migrated to 7. SQLite integrity, foreign keys, case links, notes including an edit before closing, bookmarks, event bytes and hashes matched. Both pre-update copies passed the corresponding checks.
- Keeping history on removal preserved the database byte for byte. Deleting it removed the database and pre-update copy. An unrelated document and an outside copy survived. A separate install trial exercised a locked executable, a stale library, private installation metadata and both uninstall answers.
- After a real restart the installed app started once with `--tray` and no visible window. The same application payload also passed portable startup, lock and unlock, disabling startup in Windows and opening a different copy without redirecting startup. Removing the installed copy preserved a portable startup selection. This was a local Windows account without Windows Hello.
- A restored VM checkpoint contained a damaged extracted folder. A fresh extraction from the verified ZIP matched all 237 files and reopened the retained case. A repeat upgrade and removal left all 237 files unchanged.

## 0.3.0 development checks

24 December 2026, Windows 11 build 26300, Python 3.14.7, PySide6 6.12.0, offscreen Qt, synthetic profiles. **709 passed, 0 failed**, run as four parts at the same time. The seven live Windows checks were left out. Ruff passed for app, tests and scripts.

| Check | Result |
|---|---|
| Building the main window, processor time | 109 to 141 ms, or 0.27 to 0.38 of a yardstick measured in the same process. Before the launch work: 312 to 359 ms, 0.73 to 0.96. `tests/ui/test_startup_budget.py` fails above 0.55, and did fail with the fix taken out. |
| Rules over 50,000 mixed records | 0.12 s |
| The launch with real Windows windows, on a desktop that is never shown | Longest stop of the pen 93 and 91 ms. Before: 1,758 and 812 ms, because reading Windows' fonts held all Python code. Off-screen tests cannot see this. |
| The built portable ZIP, `scripts/try_package.py` | First start 9.3 s, later 2.5 and 3.5 s on a computer with little free memory. A second start, closing by an installer, the hidden start, the record after being cut off, a clean log and no file from another program: passed. |
| The installer script, `scripts/try_installer.py` | Install, update over leftovers, refusal while the program is open, removal with both answers about history. A trial copy with another identity, in a temporary folder with spaces and other scripts in its name. |
| Windows' own copy of a log against direct reading | 919 of 919 records of the System log were identical. Only counts were kept. The Security log needs a permission click. The owner made it once and reported that it worked. |
| The owner's own trial of the packages, one Windows 11 computer | Installing over 0.2.0, the viewing lock, a refused and an allowed Quit with Windows Hello, and sign-in history were reported fine. The start at sign-in was not tried. These checks predate the sign-in ownership fix. |
| 100,000 records, `scripts/perf_benchmark.py` | Text search 123 ms, all rules over 7 days 58 ms, first view of a 50,000-record case 372 ms offscreen. The version before this work took 352 ms for that last step in the same setup. Single runs. |
| Live logs of one PC, in memory | Counts, field names and status numbers only. Every record of the five new sources parsed. No Defender detection and no protection or firewall switch was there, so those rest on Windows' own templates and fixtures. |

Remaining checks include a second physical computer, a screen reader, fresh Windows 11 restart and Hello tests on the release build, and independent users.

## 0.2.0 candidate checks

The full pinned Windows run passed **326 tests in 407.61 seconds** with the native Qt Windows platform, including six read-only Windows integration checks. Python 3.14.7, PySide6 6.12.0, pytest 9.2.0, pytest-qt 4.5.0 and Ruff 0.17.6. Ruff passed for app, tests and scripts. The live checks exercise accessible sources and denial handling. They do not establish Security log access on every PC. The optional elevated reader was not installed. Focused offscreen suites ran separately.

The synthetic returning-owner check starts from Overview, opens the latest compatible lock pair, inspects supporting events when present, and checks a denied device source. It switches between identically named cases with unsaved notes, writes PDF, JSON and CSV, verifies a separate receipt, then restores the case into a second database. It checks the notes, gap and hashes and verifies the restored rows stay out of local activity. The quiet variant covers a period without a finding. Both use the real Qt screens through case reopening and service calls for export and recovery.

The focused tests also cover saved query menu actions, case-scoped periods, stale counts after editing dates, a denied unlock, disconnected or replaced backup media, a failed flush and an independent receipt from Cases. The no-tray fallback is separate from the Windows tray test. Offscreen runs simulate tray availability only for the positive notice path.

From the project root, run the separate scale boundary check with `python -B -m scripts.validate_review_limit`. With 49,999 and 50,000 records, both slices included the first finding. At 50,001, the earliest slice included only the first finding and the latest slice included only the last one. The truncated flag and gap appeared only for the last size. This checks real SQLite reads and evaluation. The Qt Overview tests separately exercise display text at a lowered cap.

### Scale run

Windows 11 x64 build 26300, Intel64 Family 6 Model 140 Stepping 2, Python 3.14.7, Qt offscreen. One synthetic run of `scripts/perf_benchmark.py --events 100000` after changing case paging to sort narrow keys first. The database and WAL totaled 158 MB. Peak resident working set including synthetic inputs was 313.7 MiB.

| Operation | Elapsed |
|---|---:|
| Insert in 5,000-row batches | 14.89 s |
| First 300 timeline rows | 2.7 ms |
| Search text / event ID | 270 / 215 ms |
| Investigate last 24 hours | 94 ms |
| Latest lock pair | 26 ms |
| Link 50,000 case events | 673 ms |
| Select case through first offscreen repaint | 1.315 s |
| Read first page again | 1.030 s |
| Prepare 50,000 records for report | 12.882 s |

The first case selection includes layout work. The report time measures the read snapshot only. A physical display, cold-cache distribution, sustained monitoring and removable drive tests remain open. A large case can still pause the UI.

### Visual checks

Generated synthetic captures with `scripts/screenshots.py --demo --detail both --narrow` in separate folders with Qt scale factors 1 and 1.5. Reviewed contact sheets for 96 main-screen combinations including 880 and 1320 logical widths, plus Rules and Privacy. The narrow rail keeps Settings visible. Timeline filters wrap and the long row descriptions are shortened in cells with the inspector available. Short windows require scrolling on Reports and Settings. This checks overall layout. Physical DPI, native dialogs, assistive technology and user readability trials remain open.

## 0.1.7 candidate checks

The six read-only checks in `tests/integration/test_windows_eventlog.py` also passed in a separate run. The live end-to-end test uses an in-memory SQLite database with temporary tables in memory. It checks two import passes against the available sources. It does not request elevation or change Windows audit settings.

To repeat the packaged migration, see [Check the packages without installing](BUILD_AND_RELEASE.md#check-the-packages-without-installing). The previous executable creates the schema 4 database. The harness seeds a synthetic event, bookmark, case, coverage gap, evidence note, case note and preferences. It checks migration to schema 6 and interrupted restart. A separate database receives a verified encrypted case copy on the same host. The rollback check opens a saved schema 4 snapshot in the old executable. It never asks the old executable to convert a newer database.

**Final fixture run** · Windows 11 x64, Python 3.14.7, Qt 6.12.0. 275 tests passed in 453.55 seconds, including all six read-only Windows tests. Run the complete suite with `python -B -m pytest -q --tb=no --disable-warnings -p no:cacheprovider`. Ruff passed for `app tests scripts`. The [packaging record](BUILD_AND_RELEASE.md) identifies the tested portable ZIP and the uninstalled candidate setup file.

Use the environment in [Build and release](BUILD_AND_RELEASE.md). Run native Windows Qt with `python -B -m pytest -q --tb=short -m "not windows"`. The marker excludes live Event Log tests. Tests point Marked at temporary databases. Avoid running the installer on a real evidence profile.

- **Session and account boundaries.** Check one period with two distinct, consecutive locked sessions. Each must cite its own lock, unlock and activity. Repeat with overlaps, a restart, clock change, absent lock, absent unlock and missing session ID. Keep the source events visible and omit unsupported R004 findings. Split account cases use the same local name across domains and machines.
- **Earlier restores.** Migrate synthetic schema 4 stores with and without a completed restore in the action history. The first warns for the historical period. Neither loses raw evidence. Check the schema 5 to 6 upgrade and repeat migration. Test a conflicting observation during one-time import and confirm the restored record survives with a partial receipt.
- **Limits.** A separate temporary SQLite run used an audit-clear event at the start, 49,998 neutral synthetic rows with unique IDs and increasing times, one more neutral row, then a second clear at the end. At 49,999 and 50,000 both review paths included the first clear with no truncation. At 50,001 Investigate flagged truncation and kept the first clear. The Overview newest-row query and rules found the last clear. This checks slice selection, not the speed of the rendered screen.
- **Reports.** Read the generated PDF via Qt PDF with the test cap set to one of two events. Verify the omitted count and companion filename for PDF alone and PDF with CSV. Point the destination at an existing file, simulate a full disk during CSV writing, compare the directory contents with the pre-export snapshot and retry. Physical media failure and Windows ACL tests remain open.
- **Scale.** Set `QT_QPA_PLATFORM=offscreen` and `QT_SCALE_FACTOR=1.5` in a test process. Run `pytest -q tests/ui/test_release_workflows_ui.py -k "signin or narrow or recovery_preview or first_check or wheel"`. Seven tests passed. This simulates scaling and does not cover moving a window between physical monitors.

## Post-beta recovery and report checks

Run the following focused tests with a temporary database. The recovery dialog test substitutes the picker and owner response.

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/integration/test_preservation_release.py tests/integration/test_investigation_and_reports.py tests/ui/test_release_workflows_ui.py::test_recovery_preview_distinguishes_recollection_and_blocks_conflicts
```

The fixtures cover independent collection before and after restore, schema 5 migration, case-specific acquisition details, conflict refusal, a cited background launch, an unavailable record, Chrome visit rows, mismatched IDs, simulated write failure, checksum failure and retry. Real removable-media and installer tests remain separate. See the [build record](BUILD_AND_RELEASE.md) for release checks.

## Standard commands

```powershell
.\.venv\Scripts\python.exe -m pytest              # includes read-only live Windows tests
.\.venv\Scripts\python.exe -m pytest -m "not windows"   # skip tests that read the real Event Log
.\.venv\Scripts\ruff.exe check app tests scripts
.\.venv\Scripts\python.exe scripts\perf_benchmark.py --events 100000
.\.venv\Scripts\python.exe scripts\screenshots.py docs\screenshots --demo --narrow --data-dir C:\Users\Public\Documents\marked-demo-fresh
```

## Suites

The November 2026 source review exercised a matched lock/unlock period, conflicting session IDs, a quiet case without findings, a missing event during case creation, a partial source read, clipboard selection, and a replaced report manifest. The UI tests cover keyboard selection of the period, stale export actions, and disabling and restarting session tracking. Use synthetic records and a temporary profile.

One local benchmark used 100,000 synthetic events. Finding the last lock pair took 0.006 s, linking 50,000 reviewed events to a case took 0.672 s, and preparing its 50,000-event report snapshot took 9.995 s. These single-run timings include local machine load and do not measure case-view first paint.

A separate Qt run opened a case containing every second event in a 100,000-event synthetic store. Opening the case and processing the offscreen paint events for its first 300 rows took 0.755 s. Selecting the next row with the keyboard and updating the inspector took 0.036 s. Fetching the next 300 rows took 0.428 s. These timings exclude fixture generation and physical display latency.

On 24 November 2026 the fixture suite passed 227 tests in 97 seconds. Six live Windows tests were deselected. Four targeted case and lock-preset UI tests also passed with Qt scale factor 1.5. Ruff and the installed Python package dependency check passed. Demo captures covered six screens across both detail modes, themes and window widths. These results apply to the development source.

| Suite | What it covers |
|---|---|
| `tests/unit/test_parsing.py` | Event XML parsing, 100 ns tick truncation, UTC storage, malformed XML |
| `tests/unit/test_normalizer.py` | Logon types and background, failure reasons, hex PIDs, USB naming, out-of-scope devices, LRM stripping, hash and UID stability |
| `tests/unit/test_rules.py` | Every rule, thresholds, windows, disabling, observer lock intervals, severity ordering |
| `tests/unit/test_plain_language.py` | Simple-mode wording: every category, severity, source, source state and rule has plain words; a record of every (provider, event ID) marked collects plus every session-observer notification gets a plain description, meaning and limit; findings from a scenario that triggers all eight rules get plain titles, explanations and limits that stay honest (no scare words, limits kept); every investigation summary, gap and coverage sentence is rewritten; nothing stored changes; a jargon pattern (every collected event ID, provider, channel, SHA-256, logon, Modern Standby, USBSTOR …) never matches; event ID and plain-word search |
| `tests/unit/test_repository.py` | Migrations, refusing newer schemas, deduplication, filters, wildcard escaping, paging, retention, cases, settings |
| `tests/integration/test_collection.py` | Fake Event Log evaluating marked's XPath: lookback, incremental bookmarks, log clear, malformed records, a failing source, backfill dedupe, access denied, not installed |
| `tests/integration/test_investigation_and_reports.py` | Scenarios: locked laptop with failures, sign-in, USB and a Downloads program; missing Security access; log retention gap; empty period; report export, manifest and tamper detection; CSV injection; case reports |
| `tests/integration/test_windows_eventlog.py` | **Real** Windows Event Log: System is readable, every XPath marked builds is accepted, missing channels, Security access denied, end-to-end collection |
| `tests/ui/test_shell_polish.py` | Sidebar expanded and collapsed, monogram reopening by mouse, Space and Enter, focus ring only for keyboard focus, hidden items out of the tab order, page, scroll, selection and unsaved text kept, remembered choice and automatic narrow-window collapse, no toolbar overlap at 900 px, logo context menu, drag and copy blocked while copying elsewhere works, emboss rendered crisply in both themes at 1x and 2x, launch fast, slow (hint appears, switches within 0.5 s of readiness), failure with retry, window-build failure with retry, quit, reduced motion, saved theme |
| `tests/unit/test_protection_sources.py` | Defender, installers, app packages, firewall and PowerShell: wording, background, rules R009 and R010, the choice for scripts, shared gap lines, singular and plural |
| `tests/unit/test_odd_records.py` | Every event ID Marked reads, with fields missing, empty, misspelled or absurd |
| `tests/unit/test_contrast.py` | Measured contrast of every text and outline colour on every surface, both themes |
| `tests/unit/test_installer_script.py` | The installer clears old program parts and nothing else, history goes only after a yes, one version number everywhere |
| `tests/ui/test_other_computers.py` | Unexpected errors, dates in other Windows languages, moved Documents, a copy that does not answer, a damaged history, help, small screens |
| `tests/integration/test_windows_copy.py` | Sign-in records through Windows' own tool: the command, refusals, leftovers, and one live check of the query |
| `tests/integration/test_own_records.py` | Marked's records about itself, rule R011, the start at sign-in with a stand-in registry |
| `tests/ui/test_view_lock.py` | The viewing lock, Quit on every route, closing by Windows, the hidden start, the line about the last closing |
| `tests/integration/test_review_truth.py` | Hand-written answers for ordinary days and for attacks (`tests/fixtures/review_truth.py`) |
| `tests/integration/test_unreadable_names.py` | Half characters and control characters in names, from the log to the report |
| `tests/integration/test_search.py` | Each identifier shown on screen is found, with and without the index |
| `tests/integration/test_pdf_report.py` | Text of any length and script, missing glyphs, time zone, a cut-off or altered PDF |
| `tests/integration/test_report_privacy.py` | A name that was left out is in no file, folder name or field |
| `tests/integration/test_upgrade_copy.py`, `tests/ui/test_upgrade_copy_ui.py` | The checked copy before an upgrade: made, compared, refused, expired, deleted |
| `tests/ui/test_saved_words.py` | Notes on every way out of the app, and a save that fails |
| `tests/ui/test_first_answer.py` | First run, the separate question about monitoring, times away |
| `tests/ui/test_open_the_finding.py` | A finding opens its own answer, the period shown is the period used, a repeated hour |
| `tests/ui/test_find_and_keep.py` | Empty searches explain themselves, view switches and held keys keep the place |
| `tests/ui/test_screen_polish.py` | Keyboard focus, room for the description, one main action, long titles and choices |
| `tests/ui/test_hostile_text.py` | Hidden and direction-changing characters are shown as codes on every screen |
| `tests/ui/test_device_dates.py` | First and latest USB dates, and what they do not say |
| `tests/ui/test_startup_budget.py` | The cost of building the main window, and why it is low |
| `tests/ui/test_version_visibility.py` | Version, channel and kind of copy, and a newer version only on request |
| `tests/ui/test_intro.py` | The launch: written logo ends on the approved artwork and never loses ink, nothing moves while the window is built, any key or click skips it, a busy PC drops frames instead of playing longer, first frame equals the canvas and last frame equals the live window (expanded, collapsed, narrow), a click during the reveal reaches its control, viewing lock before and during it, closing during a migration, a second launch cancelling a quit, window fits the screen, no stray windows, styling once gives the same pages, PDF library not loaded |
| `tests/ui/test_simple_mode_ui.py` | Simple is the default and the choice survives a restart; switching updates Timeline columns and headers, the inspector, findings, Settings rules and Cases at once while keeping the page, selection, scroll position, the technical-details toggle and unsaved notes; event ID and plain-word search in Simple mode; JSON and CSV identical in both modes; every control in Settings is at least as wide as its text at 880 px, in both modes and with 1.5× text; number fields grow with the font; every push button in the window and its dialogs is outlined or primary (pixel check in both themes) with a pointer cursor, keyboard focus and a name; narrow Timeline filters move to their own line |
| `tests/ui/test_ui.py` | pytest-qt: navigation by mouse and keyboard, theme switching, timeline search, inspector, bookmarks, background toggle, add-to-case, investigation → case → notes autosave, report creation, invalid input, close to tray |

## Fixtures

`tests/fixtures` builds synthetic records that are clearly labelled as fixtures (computer name
`FIXTURE-PC`). Tests use temporary databases, and `MARKED_DATA_DIR` points at a temporary folder for
the whole run. The real-log tests assert that no fixture record exists in a database built from real
collection.

## Launch rework

23 December 2026, Windows 11, Python 3.14.7, PySide6 6.12.0, offscreen Qt and synthetic profiles. **341 passed**, run as three parts at the same time. The six live Windows checks were left out. Before the change, the same selection gave 320 passes. Ruff reported no findings. The new launch still needs to be watched at full speed by a person, and tried on a slow PC and with two monitors.

## 0.1.3 UI and release checks

On 22 Nov 2026 the full native Windows suite passed all 187 tests in 129.18 s, including the real Windows log integration tests. Ruff reported no findings. A demo investigation exported to both PDF variants produced four pages in each. Qt PDF text extraction confirmed that both included the technical evidence, checksum and rule ID sections, and that only the Simple PDF included the plain-language summary.

The 19 Simple/Advanced UI checks passed on Windows with Qt screen scale set to 1 and scale factor set to 1.5. The suite exercises both themes and the 880-pixel-wide layout. At high scaling, the wide-layout test reserves the required logical width so the physical monitor cannot clamp the test window to the narrow breakpoint.

The screenshot run produced 72 demo images, including the six main pages at 1320 × 840 and 880 × 640, in both themes and both detail levels. Windows Event Log integration tests run separately from screenshot generation. The demo script disables the live session observer and requires a fresh database directory.

## Earlier recorded runs

- 21 Nov 2026, Windows 11 (build 26100), Python 3.14.7, PySide6 6.12.0: **144 passed** (`pytest -q`,
  about 95–110 s). Ruff: no findings. Earlier, 115 passed three times in a row with no flaky results.
- Real launches from source and from the installed build: the splash showed, the database migrated in
  the background, and the window opened 1.5–1.7 s after launch from source (3.3 s first launch of the
  installed build), with and without reduced motion.
- **Mutation check.** Each of the 18 bugs fixed after the code audit and review was re-injected into a
  throwaway copy of the code (for example: ignore a busy checkpoint, page with `OFFSET`, analyse the
  oldest records, run retention on the UI thread). In every case the matching test failed. The audit's
  own regression tests (`test_audit_fixes*.py`) also fail on the pre-fix code (15 of 18; the other
  3 cover behaviour that was already correct).
- These ran as a standard (non-admin) user, so the Security-log tests covered the *access denied* path.
  Reading Security events, lock/unlock audit records and Sysmon has **not** been exercised on a machine
  with those sources enabled.

## 0.1.3 performance check

On 22 Nov 2026, a fresh database of 100,000 synthetic events occupied 161 MB. The first page of 300 events took 1.5 ms, an event ID search took 102.4 ms, and a 24-hour investigation of 1,666 events took 29.6 ms. These are single-run timings on the development PC.

## Earlier performance measurements (100,000 synthetic records)

Measured with `scripts/perf_benchmark.py` on an Intel Core (Family 6 Model 140) laptop, Windows 11,
Python 3.14.7. The database was 161 MB on disk.

| Operation | Time (ms) | Result |
|---|---:|---|
| Insert (batches of 5,000) | 7,385 | 100,000 inserted |
| Insert again (duplicates) | 921 | 0 new of 20,000 |
| Count all | 5.9 | 100,000 |
| First timeline page (300, newest) | 2.1 | 300 rows |
| Timeline page at offset 50,000 | 5.8 | 300 rows |
| Category filter, last 7 days | 0.4 | 972 |
| Text search over all records | 158.8 | 8,334 matches |
| Event ID search | 151.1 | 16,666 matches |
| Load 7 days for analysis | 321.0 | 11,666 records |
| Run all rules over 7 days | 21.7 | 3 findings |
| Investigate 24 hours, end to end | 43.9 | 1,666 records |
| Timeline model refresh / 10 more pages | 10.8 / 69.1 | 300 / 3,300 loaded |
| Timeline new/removed check (every monitor pass) | 10.4 | — |

The first benchmark run showed the rules taking **1,758 ms** over 7 days, because *Activity while
locked* rescanned every record for every lock interval. It now uses bisection, which brought it to
18 ms. A first version of the new/removed check filtered on `id <= snapshot`, which made SQLite
scan the whole table (157 ms per refresh). It now combines an indexed count with an id-range count
(10 ms). This historical benchmark used a `LIKE` scan. The 0.1.5 results below cover indexed search.

Real collection on the development machine (non-admin): first pass 562 records in about 0.9 s, and an
incremental pass with nothing new in about 0.7 s (mostly source probing).

## 0.1.4 verification

On Windows on 23 November 2026, 189 tests passed in the full run. The subsequent 150% scale run passed all 22 detail-mode UI tests, including the additional missing/empty/zero comparison test. Ruff passed. Fixture captures cover the evidence source section at 880 and 1320 logical pixels in both themes and the comparison dialog in both themes.

The installer and portable ZIP matched the release manifest. Launching the extracted executable from a separate working directory opened the Marked main window and exited cleanly. The installer version metadata reads 0.1.4. An in-place upgrade was not exercised.

## 0.1.5 verification

Final Windows acceptance run at 150% scaling: **211 passed in 95.78 seconds**. Ruff passed for `app`, `tests` and `scripts`. Demo captures cover both themes and detail modes at 1320 and 880 logical pixels.

The packaged collector imported 80 accessible events in an isolated one-day check. The System log was readable, Security returned access denied, and Sysmon was absent. The process returned its documented partial-access exit code of 2.

The Windows suite covers wheel input with and without focus, live report preferences and draft overrides, selected-period imports, stored case gaps, comparison across searches, clearing an empty inspector, first investigation, logo interaction, and clickable rail destinations. Tests use temporary profiles. Native Windows checks read accessible event channels. A subscription test opens a real System subscription and signals its native wait handle with a simulated batch. Five channels accepted subscriptions on this machine. Security required additional permissions and Sysmon was absent.

The 200,000-event synthetic benchmark used SQLite 3.50.4. Its first 300-row Timeline page took 3.7 ms. The initial full text count took 839 ms and matched 16,667 events. Building the trigram index took 4.14 s on the same database. The indexed count took 122 ms and returned the same matches. Event ID search returned 33,334 matches in 143 ms after indexing versus 530 ms in the original run. These single-run numbers include cache and concurrent load effects. They are local observations.

The packaged portable 0.1.4 and 0.1.5 executables both opened and closed normally outside the repository using one isolated profile. Upgrading that profile preserved its case note, recovered a legacy coverage gap and retained the original evidence checksum.


## Local candidate 0.1.6

Run `python -m pytest -q -m "not windows"` for the isolated-profile suite on native Windows Qt. The six tests tagged `windows` read live Windows logs and require a separately authorized field-validation environment. The fixture suite still exercises local Windows named-pipe APIs. Its transport test replaces the UAC launch with a standard-user writer that sends fixed bytes.

The preservation suite covers case notes, source gaps, original XML hashes, recovery in a new database, mismatched local identities, modified same-ID evidence, wrong keys, interrupted writes and retention of the preceding verified copy. Browser tests use a closed synthetic Chrome WAL database, compare the input bytes after reading, and check selected and excluded domains across PDF, CSV and JSON. Qt tests exercise cancellation from all five protected controls and resuming a Timeline view with a removed comparison pin.

The 150% Qt demo capture generated 72 screenshots for both themes, detail levels, standard and narrow layouts. A visual spot check covered the narrow investigation, case actions, report privacy options and Settings privacy controls. These tests use fixture evidence. Actual Windows Hello and UAC prompts, signing, install-over-prior-version and usability with first-time participants are separate release gates.

The final native Qt fixture run passed **241 tests**, with six live-log tests deselected. Ruff passed for `app`, `tests` and `scripts`. One source-wording regression produced by a confirmed log-clear observation was caught during development and passed on the final run. The screenshot spot check preceded the final security-action label and log-clear wording changes.

On this Windows machine, a 100,000-event synthetic benchmark returned the newest 300 rows in 2.4 ms. Reviewing 24 hours (1,666 events) took 128.5 ms. The full text count took 406.9 ms. These are single-run timings with other validation work in progress.

The frozen executable reported product and file version 0.1.6. From a directory outside the repository, its version command exited successfully. With a deliberately invalid, disposable database, it created its native Marked window and reached the startup error handler. Normal investigation workflows were exercised with synthetic evidence in the source application. The shipped installer pair still needs the disposable-account lifecycle test.
