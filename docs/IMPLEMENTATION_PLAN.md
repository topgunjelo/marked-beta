# Implementation plan and status

| Phase | Status | Evidence |
|---|---|---|
| 1. Discovery: environment, skills, readable channels, schema checks | Done | Channel probe on the dev machine; Microsoft Learn check of 4624/4625/4688; SKILLS_USED.md |
| 2. Foundation: project, PySide6 shell, themes, SQLite + migrations, logging, fonts | Done | `app/`, `pyproject.toml` |
| 3. First real workflow: collect → normalize → store → timeline → inspect | Done | 562 real records collected; `test_real_collection_end_to_end` |
| 4. Collectors: auth, lock/unlock, system, process, devices, Sysmon, session observer | Done in code | Security and Sysmon paths are only tested with fixtures and the access-denied path |
| 5. Investigation engine: range, cross-source timeline, rules, summary, coverage, cases | Done | integration and UI tests |
| 6. Reporting: PDF, CSV, JSON, checksums, validation | Done | `test_report_export_all_formats_and_verification` |
| 7. Desktop: tray, monitoring, notifications, settings, privacy, onboarding, keyboard, themes | Done | UI tests and screenshots |
| 8. Tests, performance, packaging | Built locally | Windows automated tests, 100k benchmark, demo screenshots and Inno Setup installer. See TESTING.md and BUILD_AND_RELEASE.md |

## 0.1.6 implementation and qualification · 26 November 2026

This table gives the current status of the proposals and historical audit below.

| Workflow | Implemented in the local candidate | Qualification outstanding |
|---|---|---|
| Protect destructive actions | One fresh Windows verification request per destructive operation, bounded local security history, scope checks and transactional deletes. Refusal preserves the selected records. | Test physical Windows Hello approval, cancellation, unenrolled hardware and alternate accounts. The Windows 10 desktop path denies protected requests. An owner-authorized maintenance alternative still requires implementation and Windows 10 testing. |
| Privileged import | Try ordinary permissions first. The optional native reader has an administrator-owned install path, fixed Security queries, bounded IPC and peer identity checks. The ordinary process owns all evidence writes. | Cross-account UAC and real authorized Security and Sysmon fixtures on an isolated Windows machine. |
| Recover evidence | Preserve a reviewed period or case to an authenticated encrypted file, verify with the recovery key, compare retained rows against the local store and restore into a separate case. Settings shows the last verified copy. A surviving profile marker can flag a replaced database. | Restore from removable media on a second physical PC. The owner must keep the media and key available. |
| Understand gaps | Saved coverage includes dated failures, capped reads, possible resets, confirmed clear records and WTS tracking spans. Clock changes, reboots and incompatible tracking spans constrain lock pairing. Original XML fields can be checked in the inspector. | Clock and restart observations in a long-running field installation. |
| Resume and trace a case | Recent cases, case-scoped Timeline bookmark, restored filters and comparison pin, missing-reference notices and grouped app launches with supporting records. | Observe first-time users tracing a finding and a gap within two minutes. |
| Browser pilot | One explicit closed Chrome History file, period-limited domain preview, selected case entries and separate report opt-in. | Pilot with consenting owners of supported Chrome versions. Use synthetic profiles in automated tests. |
| Distribution | Pinned environment, separate per-user and privileged installers, portable archive, dependency and native inventories, release checksums. | Trusted publisher signing and an exact-installer upgrade, rollback and uninstall on disposable Windows accounts. |

Candidate checks passed on native Windows Qt: 241 fixture tests, Ruff, a 100,000-record benchmark and the packaged startup-error path. Six live Windows-log tests were excluded in this pass. The installer lifecycle harness was syntax-checked and its disposable-account guard was exercised. A live Windows Hello approval, a separate-admin Security import and the full installer lifecycle still need a suitable test account. [Test evidence](TESTING.md)

Automated backup, cloud accounts, always-on browser observation, search-term capture and a separate app PIN remain deferred product ideas. The implemented recovery workflow requires an owner-initiated copy.

## Future improvements

### Cross-platform support

**Planned.** Bring Marked's local investigation workflow to Windows, Linux and macOS. Reuse the PySide6 interface, Timeline, cases, recovery and reports. Move activity collection, paths, permission checks and owner verification behind OS-specific interfaces. Show which evidence each platform can collect, how far its records go back and when additional access is needed.

1. **Linux first.** Pilot on one Linux distribution. Verify which native records are available for sign-ins, session changes, restarts and app starts. Add permission-aware collectors and package the app for that distribution before expanding to others.
2. **macOS next.** Evaluate which native activity records are available to a normal user. Add macOS collectors and an installer, with coverage notes for sources that are restricted or unavailable.
3. **Expand as platforms are verified.** Track supported OS versions and evidence sources in a compatibility matrix. Evaluate other operating systems separately based on their available records and access rules.

**Acceptance check.** On a clean installation of each supported OS, collect activity from that host, investigate a known time window, open a supporting record, and save and export a case. Verify that missing permissions and unavailable sources produce clear coverage gaps. Test installation and uninstall on each listed platform.

## 0.1.5 implementation status

The next-release changes below are implemented. The original audit and acceptance criteria are retained here for reference.

| Workflow | Implementation |
|---|---|
| Settings | Scroll-safe fields, live defaults and interval, stale investigation handling, scheduled retention with retry status |
| Sign-ins | Count and completion time for each one-time import, separate regular-access status, direct Timeline filter and a first-review action |
| Investigations and exports | Shared period collection, explicit limits and retained time ranges, case gap migration and snapshot preview |
| Investigator tools | Related-event filters with a return path, pinned comparison across searches and a selection-aware inspector |
| Branding and layout | Approved artwork on launch and in the guide, clickable icon rail including Settings, shared Windows icon, wrapping case actions |
| Evidence and large stores | Wi-Fi connection history, native subscription wakeups with polling fallback, optional FTS5 index at 100,000 event row IDs |

Windows field validation and distribution checks are tracked at the end of this plan.

## Evidence protection and product direction

### Sidebar decision and Wazuh workflow review · 24 November 2026

**Implemented in the development source.** From Timeline with a different case open, reopening a familiar case from yesterday's investigation period took two activations through Cases and its list. The expanded sidebar took one activation. The full Cases page remains useful for older cases and the active case can already be resumed through Cases. Keep the shortcut for up to three previously opened cases. It uses vertical space below Reports and exposes case titles while sharing the expanded window. Settings → Appearance hides them. The compact rail has no case titles. [Before](screenshots/changes/recent-cases-before.png) · [After](screenshots/changes/recent-cases-after.png)

**Comparison evidence.** In the running Marked fixture UI, six failed sign-ins produced a finding with a stated limitation. Following its supporting events and opening technical details reached the original 4625 XML. Wazuh documents opening Threat Hunting events, filtering by rule group and expanding an alert. Marked can keep the question, the record and its limitation together for the owner of one PC. Beginner comprehension still needs observation with first-time users. [Wazuh alert investigation example](https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html)

Marked's Timeline tests exercise the account pivot, return to the original selection and comparison of two records across searches. Cases reopen by ID, but opening a case does not restore a previous Timeline pivot or comparison. Wazuh documents field-based filtering with WQL. A case-scoped return path in Marked could spare a recurring user from reconstructing those filters. [Wazuh dashboard queries](https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/queries.html)

Wazuh's file-integrity inventory and expandable alerts show changes to monitored files. Marked's report receipt checks an export, and its case coverage describes known gaps. A retained record, an observed file change and an independently recoverable copy support different questions. The Wazuh comparison uses official documentation. Only Marked workflows were exercised locally. [Interpreting Wazuh file-integrity events](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/interpreting-fim-module-analysis.html)

**Verification.** The native Windows Qt suite passed 229 fixture tests with six live Windows-log tests deselected. The offscreen run lacked the native tray notification and failed its tray test. Additional sidebar checks exercised keyboard focus and Enter, duplicate and long titles, pending edits, deletion, hiding titles and both themes at a Qt scale factor of 1.5. A separate native capture at 880 logical pixels confirmed Settings remained visible with all three recent titles. [Narrow Dark window](screenshots/changes/recent-cases-narrow-dark.png)

**Ranked product proposals.** These priorities address personal investigations. The privileged-import and destructive-action security work below retains its release priority.

| Rank and effort | User, scenario and current gap | Proposed change and acceptance test |
|---|---|---|
| 1 · Medium | A beginner reviews a locked period with failed sign-ins. Findings already link to records, but a successful later import can obscure an earlier read failure. | Save time-bounded source observations and show the relevant gap beside the finding, including an unknown cause where appropriate. After a simulated failure followed by success, the reopened case and report must still show the gap. In a first-use study, aim for four of five users to identify one recorded fact, its source and one limitation unaided within two minutes. |
| 2 · High | An owner wants to keep a case before handing a laptop over for repair. Today's receipt can detect a changed export, but recovery after loss of the local store needs an independent copy. | Implement the planned **Preserve this period** and **Verify or restore** flow. On a clean profile, restore the synthetic case from independently stored encrypted media. Match all event IDs, raw hashes, notes and gaps. A damaged package must leave the destination intact. |
| 3 · Medium | An investigator resumes yesterday's case to check a related process. The shortcut opens the correct case, while pinned records and filter history belong to the Timeline session. | Offer an explicit case bookmark for the current investigation view. After a restart, one action in the case should restore the filter, selected record and comparison pair by ID. If a record has disappeared, identify the missing side and keep the surviving selection. |

### App starts and browser history · product decisions

The question for one laptop is “What did this device record during my absence?” The following proposals extend the existing Investigate period and evidence inspector. The privileged-import and owner-verification work retains its release priority.

| Decision | User benefit and trade-off | Effort |
|---|---|---|
| Prioritize grouped app starts | A beginner can recognize a browser among many helper-process records. Security 4688 and Sysmon 1 already supply process starts when available. A presentation change can help without adding another monitor. | Medium |
| Pilot browser-history preview | An owner investigating a specific hour may want to see whether their chosen browser profile recorded a visit. The profile can contain sensitive activity unrelated to the case. Start with one explicitly selected local Chrome profile and the selected period. | Medium to high |
| Defer search-term details | A results-page URL sometimes provides useful context beyond the domain. Evaluate this only after the domain-and-time preview proves insufficient in a realistic case. Any later query disclosure needs separate choices for viewing, saving and sharing. | Medium |
| Skip continuous tab and typing capture | Knowing the contents of every open tab or unfinished search adds substantial privacy cost. The personal investigation can use records already available for a chosen period. Private browsing and deleted history stay outside recovery scope for this feature. | Excluded |

**Grouped app starts.** Add an expandable summary within Investigate. Show the executable, observed times, source record count and available account. Preserve every supporting event ID and original record. Keep different paths, accounts and sessions distinguishable. Count records as records when both sources describe the same start. A process start can be automatic, and an already-running window can be used again without another start.

**Acceptance.** In a synthetic locked interval, include a browser and its helpers, two same-name executables at different paths, overlapping source records and a background restart. From the summary, reach every original record and identify which path ran. When process auditing is unavailable, show that gap. Ask a first-time user whether the evidence establishes who interacted with the browser and record their answer.

**Browser-history pilot.** Offer **Preview browser history** in Investigate. On each request, show the profile and time range before a read-only local preview of visit times and domains. Label visits as local, synced or unknown only as supported by the source. Put approved entries beside lock, unlock and app-start records in time order and retain the source on each row. Temporal proximity alone cannot identify who used a tab. Keep the preview in memory until the owner selects entries for a case. Store only the approved fields, with their provenance, and show exactly which browser details a report will share. [Chrome history and visit metadata](https://developer.chrome.com/docs/extensions/reference/api/history)

**Acceptance.** Use disposable profiles with local, synced and unknown-origin visits, a results-page URL containing a sensitive query, and a visit just outside the period. Cancel the preview and inspect the database, diagnostic logs and exports for leaked URLs or queries. Save one domain-only entry, reopen the case and check PDF, CSV and JSON exports for exactly the approved details. Handle an unavailable profile separately from an empty result. Describe the latter as “No browser history available for this period.” If search-term details advance, attribute the term to the saved results-page URL and preserve the user's export choice.

**Earlier brainstorm decisions.** Keep the implemented Recent cases shortcut and its privacy switch as described above. Fresh Windows verification for destructive actions and independently recoverable evidence already have implementation and test criteria below. Defer an optional **Lock Marked** screen until a shared-laptop use case warrants hiding an open investigation. A mandatory separate app PIN adds credential recovery work and leaves direct loss of local files unresolved.

### Follow-up review · 24 November 2026

The source now supports one continuous investigation. Select **Investigate → Last lock to unlock**, review the activity and gaps, then save the reviewed events as a case. The preset looks for adjacent lock and unlock records from the same source, computer, account and session among the latest 128 candidate records per source. It selects a time window. The records establish neither physical absence nor who used the device. Manual dates remain available when the boundaries are missing. In Simple mode the coverage gap stays visible, while the full narrative and source breakdown expand on request.

| Confirmed in this review | Change in source | How to check |
|---|---|---|
| The application-wide clipboard listener read clipboard text after changes from other applications and could rewrite it. Shared labels also accepted automatic rich-text interpretation. | Removed the listener. Wrapped labels copy only on request and display evidence as literal text. | Select and copy a digest, a multiline note or a name containing a genuine zero-width character. Compare with the original. |
| Saving an investigation only linked records named by a finding. A quiet interval could produce a case with a summary and zero events. Two separate writes could leave a partly saved case. | One transaction links every reviewed record, including background events. A missing record rolls back the case and prompts a fresh review. Case reports disclose missing or capped references. | Save a quiet interval, run history cleanup in a disposable profile and reopen the case. Interrupt the save with a missing reference. |
| Verifying only the list in the export folder could accept a different internally consistent report. | New exports retain the manifest's SHA-256 in the local report entry. Verification checks that receipt and the files in a worker. Older reports disclose the folder-only comparison. | Compare two separately generated, valid fixture exports with their own and each other's receipts. |
| The session heartbeat could record coverage after Windows declined registration. Mixed session boundaries could produce a workstation-wide locked-activity finding. | Record time only after successful registration. Show registration failure in Overview and Settings. Withhold the global interval when records from the same source identify different sessions. Explain the gap. | Exercise failed registration on startup, heartbeat and exit. Pair locks and unlocks from different session IDs and check the findings. |
| Open folder could dispatch a file association. A schema-1 upgrade also ignored an unfinished disk checkpoint. | Verify that the target is an absolute directory and use the Explorer folder action. Commit the cleanup request during migration and reuse the busy-check and retry path. | Test missing destinations, ordinary files and directories with a stubbed shell. Exercise schema migration and busy-reader cleanup on temporary databases. |
| Unreadable Windows entries could disappear from an investigation when collection advanced past them. | Count these entries within the source read limit, carry the gap into saved results and retain readable neighbors. | Return an unreadable entry between two readable entries and check the saved case's coverage. |
| Pausing scheduled imports could leave session tracking active without a clear indication. | Give session tracking its own Settings switch and tray status. Start a fresh coverage span when enabled again. | Toggle tracking independently of imports and check coverage on shutdown. |
| Opening a large saved case read its entire event list into the UI. Switching cases before autosave could also put the old case title on the newly selected row. | Read case events in chronological pages of 300. Show the total available and keep each draft attached to its case. | In a 50,000-event fixture case, open the first page, select with the keyboard and inspect a row. Switch cases while a title edit is pending. |

#### Remaining work in priority order

| Horizon | Risk or product gap | Next change and acceptance check |
|---|---|---|
| Before distribution · high | The administrator import still starts code from a per-user location and opens the ordinary user's SQLite database with higher privileges. | Design an independently trusted, narrowly scoped reader. Keep writes in the standard-user process. Validate over-the-shoulder elevation on a disposable machine. This review traced the boundary in source. |
| Short term · high | A person at an unlocked laptop can approve destructive actions. | Gate all destructive entry points with fresh owner verification. Cancel, timeout and unsupported hardware must preserve evidence. The desktop interop API lists build 22000 as its minimum. Define and test a Windows 10 path separately. [Microsoft desktop verification](https://learn.microsoft.com/en-us/windows/win32/api/userconsentverifierinterop/nf-userconsentverifierinterop-iuserconsentverifierinterop-requestverificationforwindowasync) |
| Long term · high | Anyone with control of the local profile can remove both evidence and the stored report receipt. A Windows log cleared before collection may have no surviving copy. | Build **Preserve this period** with an authenticated, encrypted package on owner-controlled independent storage. Demonstrate restore on a clean PC after loss of the original database. Track interruption dates, source resets and confirmed clears separately. |
| Short term · medium | An unsaved investigation can lose an import warning from an earlier pass. | Persist a per-source history of read failures with time bounds. Verify that a later successful import preserves the earlier coverage gap. |
| Long term · medium | A matched pair can span a reboot, a clock change or an interval with no observations. Legacy observer spans record application uptime. | Capture boot identity and coverage provenance, identify uncertain time boundaries and allow Advanced users to compare them against preserved copies. Keep legacy spans explicitly distinguishable in a migration. |
| Release engineering | The build accepts dependency ranges and the test environment's installed Marked package metadata says 0.1.0 while source and installer config say 0.1.5. The unsigned installer predates this work. | Produce a versioned build from a clean environment, capture exact runtime and native-library inventories, verify installer metadata, upgrade and rollback, and review signing before distribution. |

The 24 November dependency check queried OSV with the exact versions of 27 public Python distributions in the development environment. OSV returned zero matching advisory IDs. Native Qt libraries, the installed executable and the Windows host require separate checks. [OSV batch query](https://google.github.io/osv.dev/post-v1-querybatch/)

This plan covers a single Windows laptop, its owner and the evidence they choose to keep. It separates the risk of another person using an unlocked session from the risk of someone who can directly control the PC or its storage. It also distinguishes data loss from suspicion of sabotage.

The review traced the app's [startup](../app/ui/startup.py), [elevated import](../app/services/elevation.py), [collection](../app/services/collection.py), [storage and cleanup](../app/storage/repository.py), [coverage](../app/services/investigation.py), [Settings actions](../app/ui/screens/settings.py), [case actions](../app/ui/screens/cases.py), [inspector](../app/ui/components/inspector.py) and [export verification](../app/reporting/exports.py). The new failure checks used synthetic records. The review did not exercise a real log clear, an elevated helper on a separate Windows account or a compromised endpoint.

### Security audit findings

| Priority | Finding | Implementation |
|---|---|---|
| P0 | History, retention and case deletion previously allowed partial writes. A failed case batch could remove notes and links from earlier cases. | Implemented single transactions for history, retention and confirmed case IDs, including the disk-cleanup retry marker. Settings shows pending disk cleanup separately. Case views drop deleted selections. |
| P0 | Someone using an unlocked session can approve destructive actions. Shortening retention can immediately schedule a purge. | Implemented cancel-by-default confirmation when enabling or shortening retention and for history and case deletion. Fresh Windows verification and a shared authorization policy for these actions and removing preserved evidence are still pending. |
| P0 | The elevated import starts a program from the per-user install or source tree and passes a database path to a process with more privileges. The trust boundary is visible in code. No exploitation or cross-account elevation was tested. | Make this a distribution gate. Read Security with the caller's existing permission where available. For elevated collection, first design and validate a narrowly scoped, trusted native helper that reads approved Windows channels and returns bounded data. Keep SQLite, preferences and report writes under the ordinary user. Validate binary location, launch configuration, caller identity and output ownership before enabling it for distribution. |
| P1 | Investigate could rate coverage Broad while System was unreadable. The time of the oldest retained record also does not establish why older records are unavailable. | Implemented the core-source coverage downgrade and revised the source wording. Add durable source interruption and log-clear observations for the selected period. |
| P1 | The inspector checks retained raw bytes against a checksum in the same database. The report verifier checks the exported files against a manifest in that same export folder. Isolated fixtures confirmed a report mismatch is caught and a different report with its own consistent manifest passes. A complete missing database is currently indistinguishable from a fresh profile at startup. | Implemented more precise UI wording. Add independently stored evidence snapshots and a comparison workflow. Compare normalized fields against the original record as well as checking the bytes. Treat local database identity or continuity checks as hints, with an explicit unverified state. |
| P1 | Clearing a Windows log can remove events Marked never collected. Marked's reset heuristic and the built-in log-cleared finding depend on readable evidence and do not prove the reason for every gap. | Persist meaningful observation times and source boundaries, including permission loss, a confirmed Windows log-clear event, a possible reset, collector interruptions and a capped read. A gap can have an unknown cause. Carry explanation and supporting records into cases and reports. |
| P2 | Build trust and recovery depend on the release channel. The current installer is unsigned, and the previous upgrade test used a portable package. | Sign releases through a trusted publisher identity when available. Include upgrade, restore and clean uninstall tests on an isolated Windows account. Verify the exact artifacts used for distribution. |

### 1. Protect destructive actions on an unlocked laptop

The follow-up review also checked import failure and retry. A one-time import now counts sign-ins already saved before another write fails. A reset warning describes the observed change in record position and the configured lookback. Only an explicit Windows clear record supports a finding that a log was cleared. Regression tests use temporary databases and synthetic events.

- Prototype Windows user verification with the desktop interop API. Verify the product's actual PySide6 window, account handoff, Windows 10 and 11 support, and devices that lack enrollment. Use the Windows-hosted prompt and keep credential handling in Windows. [Microsoft UserConsentVerifier](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier)
- Put a single policy behind history deletion, all-case deletion, single-case deletion, removal from a preserved case and any retention change that reduces protection. Show the estimated number of affected items, exemptions and whether a backup exists. Cancel by default. Tie each approval to its one request. On cancellation, failure or unsupported verification, keep the data and state the reason. Define a deliberate owner-authorized maintenance path for unsupported PCs before release. Test the policy from every affected UI entry point.
- Recheck the operation scope after approval. Commit records, case links and cleanup intent together. Report pending physical cleanup when SQLite cannot finish its checkpoint. Keep legitimate owner-controlled deletion and retention available. For users who already opted into a separate backup, explain which versions are still stored there and where they can manage them.
- Give users a short, local record of security-sensitive Marked actions, such as cleanup, a changed retention policy or backup creation. Keep its data minimal. State that a person with control of the PC can change or remove that local history.

### 2. Make preserved evidence recoverable

- Build **Preserve this period** from Investigate and Cases. Keep report export for sharing and add a separate recovery package for selected cases, including raw records, stable record IDs, case notes, source coverage and a versioned authenticated manifest. Use a vetted encrypted container and a portable recovery secret held by the owner. Reuse the SQLite snapshot API or a read transaction for a consistent view. Write and verify the package before reporting success. Show exactly what is included.
- Start with manual, opt-in export to a removable device that can be disconnected or storage with separate credentials and protected versions. A backup next to the SQLite file is convenient for disk or app recovery and offers no independence from that account. Show the last completed backup time and keep the latest known good version if a new write fails.
- Add **Verify or restore** in a clean application profile. Verify the package independently of the original database. If the original PC may be compromised, use a separate trusted computer. Preview the case, time range and record count, then restore into a separate case or store so an older backup cannot overwrite newer evidence. Test wrong credentials, an altered or incomplete package, an unavailable destination, interruption, conflicting IDs, and restoration when the original database is absent.
- Evaluate automated backup only after manual export and restore work. If users need stronger unattended preservation, evaluate an owner-controlled destination with delete protection or an independently administered Windows Event Collector. That setup needs its own credentials, availability and policy. A signed checksum by itself cannot restore deleted records. [Microsoft Windows Event Forwarding](https://learn.microsoft.com/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection)

### 3. Explain what survived and what remains unknown

- Reuse source probes and observer spans to show per-source bands in Investigate: records saved, source unavailable, collector offline, and Windows reported a clear. Include the time Marked first observed the condition and show uncertain start and end times as uncertain. For a missing local database, raise a warning only when an earlier installation marker or backup gives a basis for it. Offer **Restore backup** beside that state. Local markers can disappear along with the database.
- Add a comparison against a preserved copy. Show **Matches saved copy**, **Missing from this PC**, **Differs from saved copy** or **No independent copy to check**. Cover added/deleted rows, valid original bytes with inconsistent parsed fields, a corrupted package, and an old backup. Backup verification establishes what the saved package contains. It cannot establish that Windows recorded every event or that the PC was trustworthy before capture.
- In Simple mode, let users open **While I was away**, choose the last recorded lock-to-unlock interval or set it manually, then see what happened, what could not be checked, and one next action. In Advanced mode expose source times, event and record IDs, observed versus inferred findings, and comparisons to preserved evidence. Reuse the Timeline inspector and report preview.

### Product value and release order

Windows already provides Event Viewer. Sysmon provides deeper Windows telemetry, Hayabusa already builds forensic timelines and applies detection rules, and Windows Event Forwarding can preserve chosen logs on a separate collector. Filters, a timeline, basic rules and a PDF are baseline features. [Event Viewer](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/view-the-security-event-log) · [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Hayabusa](https://github.com/Yamato-Security/hayabusa) · [Windows Event Forwarding](https://learn.microsoft.com/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection)

Focus the product on one personal investigation that a beginner can finish: **What happened while I was away, what evidence is missing, and what can I still preserve?** Keep the evidence details accessible in Advanced. Keep one guided path on Overview and Investigate. Put raw evidence and comparison behind contextual actions. Defer broad rule pack imports, a cloud account and self-protection services until there is evidence they solve a user need.

1. **Safe destructive actions and privilege review.** High impact, medium effort for the delete gate and higher effort for privileged collection changes. Prevent misuse of an unlocked session before promoting Marked as an evidence-preservation tool.
2. **Preserve, verify and restore a case.** High impact, medium-to-high effort. This is the recovery layer when the local evidence is gone.
3. **While I was away with evidence coverage.** High impact, medium effort. Show a usable answer and the gaps in one view, with a direct path to preserve the result.

Demonstrate the result with synthetic evidence. A user investigates a two-hour absence, sees failed sign-ins and a source gap, preserves the period, and verifies or restores the preserved case in a clean profile. A separate test should cover a denied protected action, a policy-authorized delete and loss of the local store. Measure whether a first-time user can state one fact, one gap and one next action before using Advanced. Run live Windows verification, authorized Security collection and installer upgrade tests on a disposable profile or VM before treating these features as release-ready.

## Original release scope

### Next release priorities

1. **Make Settings safe and live.** Prevent unintended retention changes and apply report privacy defaults immediately. Verify the exported file after changing the computer-name default and preserve an explicit choice made in the current report draft.
2. **Make coverage consistent across Investigate and Reports.** Share the period collection path, calculate coverage from the selected period, and carry missing or capped evidence into the export.
3. **Make the first sign-in import easy to understand.** Show what was saved and what background monitoring can currently read. Give the user a direct link to the imported events and a short path to their first investigation.

### Sidebar and application icon

Use the [approved wordmark reference](branding/marked-wordmark-reference.png) across the app. The thicker cursive `m` connects to the Instrument Sans Medium `arked` at the lowercase letter height. Reuse one wordmark component for the sidebar, welcome guide and startup splash.

- **Expanded sidebar.** Show the full lowercase `marked` wordmark. Preserve the existing behavior that prevents dragging the logo.
- **Collapsed sidebar.** Use an icon-only rail. Keep the clickable navigation icons for Overview, Timeline, Investigate, Cases and Reports. Keep the clickable Settings gear in its own bottom position. Hide the text labels and show the destination names in tooltips and to screen readers. Keep the active page indicator and keyboard focus visible. At the top, show the standalone cursive `m` in white in Dark mode and black in Light mode, without a tile or border at rest. The `m` reopens the sidebar by click or keyboard, ignores drag gestures and retains the accessible name **Expand sidebar**.
- **Welcome intro and guide.** Show the full updated lowercase wordmark on first run and when the introduction is reopened from Settings. Disable dragging on this logo too.
- **Startup splash.** Show the full updated lowercase wordmark when Marked opens, including launches after first run. Preserve the theme-aware fade, reduced-motion behavior and readiness-based transition to the main window. Disable dragging on the splash logo.
- **Windows app icon.** Use the same cursive `m` for the application executable icon and its Windows shortcuts. Update the window, taskbar and tray icon artwork and the installer icon. Redraw the end of the connecting stroke as a clean terminal where the monogram stands alone.
- **Acceptance checks.** Verify the wordmark in both themes, both sidebar states, both ways of opening the welcome guide and on the startup splash with reduced motion on and off. Test dragging and reopen the sidebar with the mouse and keyboard. In the collapsed rail, test every navigation icon, including Settings, at the narrowest window width. Check the monogram's theme colors, borderless resting state and keyboard focus. Check the rebuilt `.ico` and packaged app at common Windows icon sizes, including 16, 24, 32 and 48 pixels.

### Settings and Windows sign-in records

1. **Prevent accidental changes while scrolling.** Wheel and touchpad scroll gestures over Settings controls should scroll the page. They must leave values alone, including in number fields and closed dropdowns. Keep deliberate input through typing, keyboard arrows, button clicks and selecting an item from an open dropdown. Check the retention dropdown in particular because choosing a shorter period can start deleting old records. Test both scroll directions with a number field focused and unfocused, and verify that a scroll cannot schedule a retention cleanup.
2. **Refresh sign-in records and explain Windows access.** After the one-time administrator check, show the number of newly imported sign-in records and when the import finished. Show that result separately from whether regular background monitoring can currently read the Security log. Refresh the source panel and Timeline on completion. If active filters hide the imported records, offer a direct way to view them. Refresh an open investigation for its selected period or show that new evidence is available. Cover successful imports, zero matching records, cancellation, partial failure and denied access. Test the full flow on Windows with a readable Security log.
3. **Apply preferences to the views that use them.** A saved rules change should update open findings without restarting or mark the investigation as needing a refresh. The Reports page should pick up the current computer-name default and report folder, while preserving any explicit choices for the draft. The audit confirmed that an already-built report form kept the old checked value and included the computer name in JSON after the default was turned off. Test changing the default in Settings, switching to Reports, and checking the resulting files. Monitor interval changes should update the sidebar and next collection schedule. Label launch-only and initial-import preferences with when they take effect. Test changes made while a worker is running and check that an older result cannot overwrite the latest view.

### Additional findings from the 0.1.4 review

| Priority | Finding | What to change |
|---|---|---|
| High | Investigation can show **Broad** coverage when the oldest Security record is later than the entire selected period. Reproduced with a synthetic investigation whose session tracking covered the full hour. | Base the rating on overlap with the selected period. Preserve the gap in both modes and in reports. |
| High | A historical backfill can reach the per-source record cap without telling the user. The collection result carries no truncation marker, so an investigation can miss part of the selected range. | Surface capped sources and the time range actually imported. Page through the range or let the user narrow it. |
| High | A custom-period report runs the regular incremental check but skips the historical backfill used by Investigate. Case reports carry gap text in the summary and leave the dedicated coverage-gap list empty. | Use the same period collection path for reports and Investigate. Save and export a structured gap list for new cases, with a fallback for earlier cases. |
| Medium | The Timeline inspector can keep displaying a selected record and its actions after a search returns zero matches. | Clear the inspector when the current record is absent from the refreshed results. Test empty results and confirm that a surviving selection stays selected. |
| Medium | The Cases evidence pane clips **Remove from case** at 880 logical pixels and 150% scaling with a long case title. | Wrap the evidence actions and let the narrow layout give the evidence pane enough width. Verify both themes and detail modes, including long names. |
| Medium | Some Settings instructions use tertiary text with about 2.6:1 contrast against their panel in either theme. | Use the secondary text color for functional instructions such as retention exceptions and privacy details. |
| Medium | Scheduled retention is checked at launch and after collection. If Marked stays open with monitoring paused or off, old events can age past the limit while the app still records session activity. | Run the existing once-a-day retention check from the heartbeat as well. Show when cleanup completed or is waiting to retry. |
| Medium | A long PDF created without CSV or JSON claims the complete list is in those exports. | Mention only the selected formats that were written. For PDF-only exports, say how many records the PDF omits. |

The local review confirmed that an earlier import can leave saved sign-in records while the latest regular Security probe reports that permission is needed. Verification covered source-code review, a read-only aggregate check, and synthetic checks for scroll behavior and the coverage rating. End-to-end validation on another Windows installation is pending.

### Product upgrades from the audit

| Upgrade | Use case | Impact / effort |
|---|---|---|
| Guided first investigation | A beginner sees what the first check imported, which sources need permission, and a **Review the last hour** action. Longer setup instructions are available on demand. | High / Medium |
| Find related events | An investigator pivots from a Timeline record to events for the same account, process, or nearby time. Show the applied filter and provide a way back to the original results. | High / Medium |
| Compare across searches | An investigator pins record A, finds record B with different Timeline filters, and compares them. Identify both sides by time and source, including when the Event IDs match. | Medium / Medium |
| Report preview | Before exporting, a user sees the period, record count, coverage gaps and whether the computer name will be included. | High / Medium |

### External validation still open

- Capture and anonymize representative Windows Security and Sysmon XML on an authorized machine with both sources enabled. The current setup allows provider-template checks, readable-channel tests and fixture-based imports.
- Exercise the distributed installer over the prior version on a disposable Windows account. The installed profile on the development machine contains existing user evidence.
- Publisher signing requires a trusted signing identity. The private local package is unsigned.
