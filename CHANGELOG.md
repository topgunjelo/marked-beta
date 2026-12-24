# Changelog

## 0.3.0

- Setup checks for an open copy before replacing files and retires obsolete components only after installation. Quit Marked from the tray before updating.
- Packages exclude local build metadata. We withdrew the 0.1.6 and 0.2.0 installers and archives after finding a build path in the older ZIPs.

The database version rises to 7, so an older Marked cannot open it. Marked keeps one checked copy from before the update. The packages are not signed.

**Quit protection and recording gaps**

- With the viewing lock on, Quit asks for Windows verification: in the tray, in the window, on the lock screen and with Ctrl+Q. An open window locks before it asks. So does turning off session tracking or the start at sign-in.
- Marked writes down each refused Quit, how it was closed, when it opened again, and when its tracking was turned off. The records appear in Timeline, Investigate, cases and reports. A new rule, R011, points to refused attempts and to a Marked that was cut off, for example with Task Manager.
- Overview shows the last recorded interruption when available. A missing clean exit does not establish who stopped the app. R011 keeps accounts separate and treats the last check-in as an observation, not an exact stop time.
- *Open Marked beside the clock when I sign in to Windows* is a new choice in Settings, off by default. Marked observes session changes only while running. A different portable copy cannot take over startup just by opening. Select the new location explicitly after moving it.

**Installation and troubleshooting**

- **Check sign-in history** works without extra software. Windows' own event log tool asks for permission and copies the records once. No part of Marked runs as administrator.
- An unexpected error is shown once, with details that hold no names, folders or records. Help with F1 answers the usual questions and works offline.
- Marked closes when an installer or Windows asks it to, unless notes cannot be saved. A second start says so when the first copy does not answer.
- A damaged history can be set aside for a fresh start. The damaged file is kept.
- The uninstaller waits until Marked is closed, asks whether to delete the saved history, and keeps it unless the answer is yes.
- Reports go to the Documents folder that File Explorer shows, also when OneDrive moved it. Dates read the same in every Windows language. Windows fit small and scaled screens.

**Findings and evidence**

- A normal unlock is no longer reported as activity while locked. Repeated failures across many accounts, failures without a name, and programs in more folders are now reported. One crash is one finding, and separate events stay separate.
- Each finding on Overview opens its own period, with its own answer and records first.
- Five more Windows logs that a normal account can read: Microsoft Defender, installed programs, installed apps, the Windows Firewall and, only if you turn it on, PowerShell scripts. Two new rules, R009 and R010, use them.
- USB history shows setup, arrival and removal dates when Windows supplies them.

**Saving notes and exporting reports**

- Marked tries to save pending case notes on normal exit and offers a choice if saving fails.
- Long notes continue on the next page. Reports use Windows fonts for additional scripts and print codes for unsupported characters. Every time carries its UTC offset. The finished PDF is read back before it is called verified.
- A name with a broken character no longer stops a whole check.
- A computer name that you leave out of a report is replaced everywhere, not only in one column.

**Easier to use**

- First run is one screen and one button. Watching from now on is a separate question, asked once, after the first review.
- Search finds paths, folders, devices, logon IDs, record numbers and fingerprints. An empty result says what was searched and which filter hides a match.
- Text, outlines and the keyboard focus are visible on every surface in both themes. The smallest window shows what happened instead of cutting it off.
- About names the version, the channel and the kind of copy. *See if there is a newer version* opens the release page in your browser after showing the address. Marked itself stays offline.
- Updating removes program files of earlier versions. Saved history is not touched.

**Opening**

- New opening. Marked writes its own name, then the logo moves into the sidebar as the workspace appears. The window opens at its final place and fits smaller screens. Any key or click skips it, and Windows' reduced-motion setting turns it off.
- The logo no longer stops in the middle of a stroke while Windows' fonts are read.
- Shorter freeze while the window is built: styles are applied once, fonts load in the background, and the PDF library loads only when a PDF is made.
- The close button works while Marked is preparing. A database upgrade that is already running finishes first.

## 0.2.0 · Windows beta

Includes the protection work planned for 0.1.8. There was no separate public 0.1.8 release.

- Open the latest reliable lock period from Overview, inspect the leading observation and recorded gaps, and replay the events. Optional local history comparison skips sparse or uncertain evidence.
- Save and rerun Advanced searches. Compare time windows, follow accounts and devices, and inspect collection history. Process family links require compatible Sysmon records and a known startup.
- Opt into a Windows viewing lock. Destructive actions still need their own approval. Recheck case revisions when applying a confirmed removal.
- Review identifying information before sharing. Save a separate receipt from Cases or Reports and check a moved report without the original profile.
- Check copy freshness, confirm the saved recovery key and optionally schedule up to seven encrypted versions of a single case during the current session.
- Keep schema 6 and all 0.1.7 migration precautions. The optional privileged reader is excluded from the standard package.

## 0.1.7 · Local candidate, unpublished

- Bundle runtime and library notices. Omit unused Qt Virtual Keyboard and PDF image plugins. Add installer preflight and an isolated portable upgrade check.

- Match sign-ins within one computer and account. Keep sequential sessions separate and skip incomplete or conflicting lock intervals when making findings.
- Keep newly restored events in their cases until independently observed. Preserve case-specific collection details and explain conflicting IDs. Flag possible mixed history when an older restore is documented.
- Include supporting background events in period reports. Disclose missing evidence and PDF limits. Validate selected browser visits and stage exports before making the report folder visible.
- Explain activity coverage for the selected time. Show the latest import outcome on the first-review guide and check access before offering the optional reader.
- Upgrade SQLite to schema 6. Older app versions cannot open an upgraded database. The standard installer and ZIP omit the optional Security Reader.

## 0.1.6 — Local test build · 26 November 2026

- Preserve a case or reviewed period with a portable recovery key. Verify the package independently and restore it into a separate case.
- Windows verification protects destructive controls. A separately installable native reader handles privileged Security imports.
- Inspect dated coverage gaps and original XML field consistency. Resume a bookmarked Timeline from its case.
- Review grouped app starts and explicitly selected Chrome visits. Choose separately whether to include selected browser details in a report.

- Choose a recorded lock-to-unlock period, review gaps and save the reviewed activity in one case, including periods with no findings.
- Browse saved case evidence in chronological pages. Switching cases while editing a title now keeps the list entry and notes with the correct case.
- Separate scheduled imports and session tracking in Settings and the tray. Missing observer registration, ambiguous session boundaries and unreadable source records now have explicit coverage handling.
- Verify new report files against a locally saved export fingerprint. Older reports disclose when only the folder's list is available.
- Limit clipboard access to explicit copy actions, display evidence text literally and restrict the folder action to directories.

## 0.1.5 — 2026-11-23

- Follow the first import from Overview into a one-hour investigation. Settings shows the last one-time sign-in import separately from regular access and opens the saved sign-ins.
- Settings scroll gestures leave values alone. Report drafts follow changed defaults until the user makes an explicit choice. Retention runs while monitoring is paused, and open investigations flag changed rules.
- Investigate and Reports collect the selected period, identify capped sources and preserve coverage gaps in cases. Preview a report's record count, gaps and privacy settings before exporting the reviewed snapshot.
- Follow related Timeline records and return to the original selection. Pin a record for comparison across searches in Advanced. Case actions wrap at narrow widths.
- The connected cursive wordmark appears in the sidebar, welcome guide and splash. The collapsed rail keeps all six destinations. Windows and tray icons use the standalone cursive monogram.
- Monitor readable channels through Windows event notifications with periodic catch-up. Import recorded Wi-Fi connections and disconnections. Large stores can use a secure-delete FTS5 substring index.

## 0.1.4 — 2026-11-23

- Use Marked in product copy and keep the lowercase logo.
- Advanced Timeline can compare two records, show differing fields, and display their full values.
- Evidence sources separate status from retention metadata. Expand Access details for permission and configuration guidance.

## 0.1.3 — 2026-11-22

Plain language by default, an Advanced mode with every technical detail, and controls that look
clickable.

- **How much detail** (Settings): *Simple*, the new default, or *Advanced*. The switch applies at once
  to every screen and keeps your page, selection, scroll position and unsaved notes. It only changes
  what you see: collection, storage, checksums, rules, saved cases and the JSON and CSV exports are the
  same in both modes.
- **Simple mode** speaks plainly: "Someone tried to sign in as alex with the wrong password", "The
  computer woke up", "A USB drive (SanDisk Ultra) was connected or woke up". Categories, importance
  (*Normal / Worth a look / Check this / Important*), sources ("Windows sign-in records"), findings,
  investigation summaries, coverage (*How complete is this picture: Good / Some gaps / Big gaps*) and
  missing permissions ("marked can't see sign-in attempts on this PC yet. You can allow this in
  Settings.") are reworded. Every finding still says what it cannot prove.
- Simple mode hides the Timeline's event ID column (searching by event ID still works, and plain words
  such as "woke" or "usb drive" find the matching records). The inspector starts with *What happened*,
  *When*, *Which account*, *What this means* and *What it can't tell you*, and keeps the event ID,
  provider, channel, record ID, parsed fields, original XML, Event UID and SHA-256 behind *Show technical
  details*.
- Settings > Rules reads as sentences in Simple mode ("Tell me after 5 failed sign-ins within 10
  minutes"). Advanced keeps the rule IDs.
- PDF reports made in Simple mode start with an *In plain words* summary. Everything else in the report
  is unchanged.
- The introduction mentions that Advanced mode exists.
- **Buttons look like buttons.** One outlined style for every secondary action (1 px outline, stronger on
  hover, pressed state, like the Delete buttons) and the filled style for the main action. The
  borderless "quiet" buttons are gone: *Open data folder*, *Open log folder*, *Show the introduction
  again*, *Details and permissions*, *Investigate* on Overview findings, *Change…*, *Add selection to
  case…*, *Edit note…*, *Remove from case*, *Show all records*, *Show N supporting records*, *Copy
  details*, the Investigate period presets, *Back*, *Quit*, *Show N new records*, *Delete case…*,
  *Stop*, *Open folder* and *Close*.
- **Text fits.** Number fields size themselves from the font and show their unit as a separate label,
  so values such as *3 minutes after startup* no longer run past the border, at 100 % and 150 %
  scaling. Date fields got the same inner margins. Also fixed: clipped filter options, crowded
  Investigate controls (presets moved to their own line), the narrow Timeline (filters move to their own
  line; Type and Source columns hide), long report and case names, wrapping coverage and source lines,
  and the window's minimum height on small screens.
- Removed rows (for example when switching modes) disappear at once instead of briefly overlapping the
  new ones.

- Timeline keeps a plain-word search and its selected events when switching detail levels. Advanced keeps the category and source columns available at narrow widths.
- Sign-in, USB and shutdown findings describe what Windows recorded, including when several events can describe one shutdown. Report verification flags incomplete or unreadable checksum files.
- Release builds require a fresh output folder and preserve earlier downloads.

## 0.1.2 — 2026-11-21

- The sidebar collapses to the *m* monogram (`Ctrl+\` or the collapse button). The monogram reopens it,
  by mouse or keyboard. The choice is remembered, narrow windows collapse it automatically, and pages
  keep their state.
- Outline icons for every navigation item.
- The logo has a subtle embossed finish in both themes. It cannot be selected, dragged or copied from a
  context menu.
- A startup splash: the logo fades in (240 ms; none with reduced motion) while the database is prepared
  in the background. The window opens as soon as it is ready. A failure shows the reason with
  *Try again* and *Quit*.
- Faster start: about 1.5 s to the window instead of 2–3 s.
- Fixes: the inspector's empty state no longer clips its text, and the timeline filters no longer overlap
  the search field in narrow windows.
- A Windows installer (per-user, Inno Setup) and a portable ZIP, built and checksummed by
  `scripts\build_release.ps1`.

## 0.1.1 — 2026-11-21

Fixes from a full code audit and an adversarial review of those fixes.

- Deleting history, retention, deleting cases and editing notes now really remove the old text from the
  database files (`secure_delete`, WAL truncation, retried when the database is busy, one-time clean-up
  of databases from 0.1.0).
- Lock periods are no longer invented when both the Security log and marked's own observer record the
  same lock.
- Timeline: no duplicate or skipped rows while monitoring adds or retention removes records, no jump to
  the top. New records wait behind a "Show N new records" button, and selections survive refreshes.
- Overview and tray notifications analyse the newest records when a cap applies, and say so.
- "When marked was running" is no longer capped at 1,000 periods. It survives retention for saved
  cases, and Delete history removes it otherwise.
- A second investigation request made while one is running is queued, not dropped.
- Deletions and retention run in the background. A failed retention purge is retried.
- Results of background work are no longer delivered to windows that were closed.
- Only the Time column shows a sort arrow. Removed unused code.

## 0.1.0 — 2026-11-21

First working version.

- Incremental, deduplicated collection from the Security, System, Local Session Manager, Kernel-PnP,
  Partition and Sysmon channels, with log-clear detection and per-source error reporting.
- Session observer that records lock, unlock, sign-in and sign-out while marked runs, plus a heartbeat
  showing when it was running.
- Timeline with search, filters, lazy paging, bookmarks and an evidence inspector with SHA-256
  re-verification.
- Period investigations with summary, evidence coverage level, stated gaps and eight documented rules.
- Cases with autosaved notes and per-record notes.
- PDF, CSV and JSON reports with SHA256SUMS.txt and read-back validation.
- Background monitoring, system tray, notifications for review-level findings, retention and deletion
  controls, light, dark and system themes, first-run introduction.
- Opt-in one-time collection with administrator rights through UAC.
- PyInstaller one-folder build; Inno Setup script (not yet compiled).
