# Features

Each feature below exists in the code and is covered by the test noted.

| Feature | Where | Tested by |
|---|---|---|
| Select the last matching recorded lock and unlock, then review the period | Investigate | `test_lock_preset_to_review_and_stale_export_at_narrow_width` |
| Save the reviewed events together and browse large cases in time order | Investigate and Cases | `test_case_with_no_findings_retains_reviewed_evidence_and_rejects_incomplete_save`, `test_case_pages_only_linked_evidence_in_time_order` |
| Surface unreadable entries as gaps alongside the surviving evidence | Collection, investigation and case | `test_unreadable_windows_row_keeps_neighbors_and_becomes_a_case_gap` |
| Check exported files against the receipt saved when Marked created the report | Reports | `test_export_receipt_is_specific_to_original_manifest` |
| Incremental collection from supported Windows channels, deduplicated, resumable | `services/collection.py` | `integration/test_collection.py`, `integration/test_windows_eventlog.py` |
| Log clear / record-number restart detection | `CollectionService._log_was_reset` | `test_log_clear_and_record_number_restart_is_detected` |
| Source availability and log retention depth | `probe_sources`, investigation coverage | `test_missing_security_access_is_stated…`, `test_log_retention_gap_is_reported` |
| Session observer (lock/unlock while marked runs) | `collectors/session_observer.py`, `MainWindow.nativeEvent` | `test_marked_observer_events_define_lock_intervals` |
| USB storage recognised by Windows (registry) | `collectors/usb_registry.py` | Manual (shown on Overview) |
| Timeline: search, period, category, severity, source, background, bookmarks, lazy paging | `ui/screens/timeline.py` | `ui/test_ui.py` |
| Evidence inspector with meaning, limits, parsed fields, original XML, live SHA-256 check | `ui/components/inspector.py` | `ui/test_ui.py` |
| Investigation of a period with summary, coverage level, gaps, findings | `services/investigation.py` | `integration/test_investigation_and_reports.py` |
| Rules R001–R011, configurable and switchable | `forensics/rules/engine.py` | `unit/test_rules.py` |
| Cases: create, notes (autosave), per-record notes, status, rerun, delete | `ui/screens/cases.py`, `Repository` | `unit/test_repository.py`, `ui/test_ui.py` |
| Reports: PDF, CSV, JSON, SHA256SUMS.txt, read-back validation, re-verification | `services/reports.py`, `reporting/` | `integration/test_investigation_and_reports.py` |
| Background monitoring: start, pause, resume, stop, interval | `services/monitor.py` | Manual + exercised by UI tests |
| System tray: open, status, pause/resume, investigate, quit; close-to-tray with one-time notice | `ui/main_window.py` | `test_close_to_tray_keeps_running_with_notice` |
| Quit needs the owner while the viewing lock is on; Windows and installers are not asked | `ui/view_lock.py`, `ui/main_window.py` | `ui/test_view_lock.py` |
| Records of Marked's own openings, closings and refused Quits; last closing on Overview | `collectors/session_observer.py`, `ui/screens/overview.py` | `integration/test_own_records.py`, `ui/test_view_lock.py` |
| Optional start at sign-in, out of sight (`--tray`) | `services/sign_in_start.py`, `ui/startup.py` | `integration/test_own_records.py`, `ui/test_view_lock.py`; the real registry is not touched by tests |
| Tray notification for new *Review*/*Important* findings while monitoring | `MainWindow._notify_new_findings` | Manual |
| Light / dark / system theme, live switching, persisted, native title bar | `ui/theme.py` | `test_theme_switch_applies_everywhere_and_persists` |
| First-run onboarding with live source check | `ui/dialogs/onboarding.py` | Manual (screenshots) |
| Retention, delete history, delete cases, data folder | `ui/screens/settings.py` | `test_retention_keeps_case_evidence_and_bookmarks`, `test_delete_history_keeps_case_evidence` |
| Opt-in one-time copy of sign-in records by Windows' own tool, through UAC | `services/elevation.py` | `integration/test_windows_copy.py`; allowed once for real by the owner |
| Single instance (second launch focuses the first, or says that it does not answer) | `ui/single.py` | `ui/test_other_computers.py` |
| Detail level: Simple (default) or Advanced, applied live to every screen, keeps page, selection, scroll and unsaved notes, persisted | `ui/context.py`, `services/preferences.py`, every screen | `ui/test_simple_mode_ui.py` |
| Plain wording for every category, severity, source, record type, rule finding and investigation sentence; technical text stays in Advanced | `forensics/plain_language.py` | `unit/test_plain_language.py` |
| Simple inspector: plain summary first, technical evidence behind *Show technical details* | `ui/components/inspector.py` | `test_simple_inspector_keeps_every_technical_detail_behind_the_toggle` |
| Event ID search in Simple mode, and plain words that find technical records | `EventFilter.text_alternatives`, `plain_language.search_terms` | `test_event_id_and_plain_word_search`, `test_event_id_search_still_works_in_simple_mode` |
| Rules as sentences with inline number fields (Simple), rule IDs with units (Advanced) | `ui/screens/settings.py` | `test_settings_switch_applies_everywhere_at_once` |
| PDF *In plain words* summary for reports made in Simple mode; JSON and CSV identical in both modes | `reporting/pdf_report.py`, `ui/dialogs/report_dialog.py` | `test_exports_are_identical_in_both_modes_and_only_the_pdf_gains_a_plain_summary` |
| One outlined secondary button style, no borderless buttons; pointer cursor, focus and accessible name on every button | `ui/theme.py`, `widgets.button` | `test_every_button_is_outlined_or_primary_with_cursor_focus_and_name` |
| Number and date fields sized from font metrics, units as separate labels | `widgets.NumberBox`, `widgets.DateTimeBox` | `test_settings_controls_are_never_narrower_than_their_text`, `test_number_fields_size_from_font_metrics` |

## Rules

| ID | Name (Advanced) | Name (Simple) | Severity (Simple) | Default parameters |
|---|---|---|---|---|
| R001 | Repeated failed sign-ins | Several failed sign-in attempts | Review (Check this), Important when a tried address then signs in | 5 failures in 10 min for one account, 5 different account names in 10 min, or 5 failures without a confirmed account. A run stays one finding until it pauses for longer than the window |
| R002 | Sign-in after failures | A sign-in after failed attempts | Review (Check this) | interactive 4624 after ≥3 failures in 30 min |
| R003 | Event log cleared | Activity history was cleared | Important (1102) / Review (104) | — |
| R004 | Activity while locked | Activity while the computer was locked | Review (Check this), Low when only services were installed | non-background auth/process/device/service/session/audit records inside a paired lock and unlock. The sign-in that performed the unlock (same account, local, within 10 s) and devices announced again after waking are not counted, and the explanation says so |
| R005 | Program run from a user-writable folder | A program started from a folder users can write to | Low (Worth a look), Info for ordinary app folders | Low: Temp, Windows\Temp, Downloads, Desktop, Documents, Pictures, Music, Videos, Public, Startup, Recycle Bin, PerfLogs, or directly in the profile, AppData or ProgramData. Info, one finding for all: apps inside AppData, ProgramData or a user folder, and other drives |
| R006 | Device activity | USB devices | Info (Normal) | per startup (≤3 min after boot), and per stretch of activity while running (a pause of 30 min starts a new one). Names the devices |
| R007 | New service installed | New background programs | Low (Worth a look) | grouped per service name |
| R008 | Unexpected shutdown | The computer turned off unexpectedly | Info (Normal) | Kernel-Power 41 and EventLog 6008. Records about the same restart are one finding |
| R009 | Defender detection | Files flagged by virus protection | Review (Check this), Important while no action is recorded | one finding per threat, with the last action Defender recorded |
| R010 | Protection reduced | Virus protection or firewall turned down | Review (Check this), Low when it was back on within 5 min | real-time protection off, a firewall network off, or an exclusion added |
| R011 | Marked interrupted | Someone tried to close Marked, or it was cut off | Review (Check this), Low when Windows itself restarted | Quit without Windows verification, tries within an hour together; a run that ended without Quit, unless a crash record explains it |

Every finding carries its rule ID, an explanation, the supporting event UIDs, its limitations and a
suggested review step. There are no confidence percentages. In Simple mode the same finding is shown
with a plain title, a one- or two-sentence explanation, a plain version of its limitation ("This doesn't
prove someone used your computer. Windows also does things on its own while it's locked.") and a
suggested next step; the stored finding is not changed.


## Comparing two records in Advanced mode

In Timeline, select two rows with Ctrl+click or extend the selection with Shift+Arrow. Choose **Compare records**. The columns follow the order of the selected rows in the current Timeline sort. The comparison includes source metadata, identifiers, UTC time, raw evidence hashes, and the union of parsed data fields. It starts with differences and can show all fields. Select a row to read and copy both complete values. An absent field and a recorded empty string have distinct labels. Comparing records does not infer a relationship between them.

## Investigation and export workflow in 0.1.5

First run is one screen with one action, **Check this computer**. It reads once and turns nothing on. Overview then shows the saved count and points to **While I was away**, which names the lock and unlock it will open. **Choose another time** lists recent periods when the computer was locked, asleep or off. After the first review Overview asks once whether to keep checking while Marked is open. Settings tracks the most recent one-time sign-in import independently of current Windows access. **View saved sign-ins** opens all retained Security 4624/4625 records, including routine sign-ins.

Timeline **Find related events** narrows results to the same account, the same executable name/path or a one-hour window. **Back to results** restores the previous filters and selection. Advanced users can pin A before finding B. The comparison identifies each record by local time, channel and record number.

Investigate and Reports read the requested period and surface capped sources. Saving a case keeps its coverage gaps. A report preview describes the snapshot that will be exported. Changing a draft setting requires a fresh preview. The computer-name preference controls the dedicated fields; notes and event details can still contain identifying text.
