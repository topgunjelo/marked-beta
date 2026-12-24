# Marked (beta)

**Left your laptop alone? See what Windows recorded while you were away.**

Say you locked your laptop and stepped away. When you get back, open Marked and review just that stretch of time. You might see failed sign-ins, a restart, a USB device Windows noticed, or a program start if Windows recorded it.

Marked turns those records into a short explanation you can check. **“Six failed sign-ins”** takes you straight to the six records behind it. If Marked couldn’t read sign-in history for that period, it shows the gap. That helps you tell the difference between an empty timeline and a missing source.

## Get it

1. [Download Marked](https://github.com/topgunjelo/marked-beta/releases) for Windows 11, 64-bit, and choose `marked-0.3.0-setup.exe`. It installs for your account only. No administrator and no sign-up.
2. This beta has no paid publisher certificate, so Windows may show **Windows protected your PC**. [Check the file first](docs/INSTALL.md#2-check-the-file). A match does not verify the publisher. Stop if Windows blocks the file.
3. Choose **Check this computer**, then **While I was away**.

**Want to see sign-ins?** Windows shows them only with an administrator's permission. Open **Settings → Check sign-in history**. Windows' own tool copies the records once, and Marked gets no extra rights.

[Installing, updating, removing and solving problems](docs/INSTALL.md)

## What's new in 0.3.0

- A first check that needs one button, and answers that open exactly the finding you chose.
- Sign-in history on an ordinary home computer, without extra software.
- Microsoft Defender detections, installed programs and apps, firewall changes and USB dates.
- Pending notes are saved on normal exit. Reports handle longer text and more writing systems.
- Quit asks for Windows Hello when the viewing lock is on, and Marked shows when it was closed.
- Help with F1, a clear message when something goes wrong, and a clean way to update and remove Marked.

[Everything that changed](CHANGELOG.md)

## Using it

Go to **Investigate** and pick **Last lock to unlock**, or set the times yourself. Open the events under a finding and check the coverage notes. Choose **Save as case** to keep the review and add your own notes, or **Create report** to share a copy.

Use **Timeline** if you already know what to look for. Filter by time, account, program, or activity type. In **Advanced**, you can compare two records side by side and inspect the original Windows data.

Your activity stays on your computer. For a case you want to keep even if the laptop is reset or lost, use **Preserve this period** and save the encrypted copy and its recovery key separately.

![Timeline in light mode](docs/screenshots/light-timeline.png)
![Investigation in dark mode](docs/screenshots/dark-investigate.png)

More screenshots of every screen in both themes, in Simple and Advanced mode (`advanced-*`) and at the
narrowest window size (`*-narrow`), are in [docs/screenshots](docs/screenshots). They were rendered from
the real application using clearly labelled demo records (computer `FIXTURE-PC`), so they show nothing
about a real machine (`scripts/screenshots.py --demo --narrow`).

## Features

- **Simple and Advanced**: Advanced can pin a record, search for another and compare their fields. Find related events by account, executable or time, then return to the original results. Simple explains the activity in plain language. Advanced shows the supporting technical details
  (event IDs, providers, channels, rule IDs, raw XML, hashes). Switching is instant, keeps your place
  and never changes what is collected, stored or exported.
- **Timeline**: all collected records with search, period, category, severity and source filters, a
  background-activity toggle, bookmarks and lazy paging. Tested at 100,000 records.
- **Evidence inspector**: what happened, when, which account, and the limits of the evidence. View
  parsed fields, the original event XML and whether its bytes match the local SHA-256 checksum (in
  Simple mode behind *Show technical details*).
- **Investigate**: pick a period and Marked collects anything new, then shows a summary, the locked
  periods, an evidence coverage level (*Broad / Partial / Limited*, or in Simple mode *How complete is
  this picture: Good / Some gaps / Big gaps*), what the investigation cannot show, and rule findings with
  their supporting records.
- **Rules**: ten documented, configurable rules (repeated failed sign-ins, sign-in after failures,
  log cleared, activity while locked, programs run from user-writable folders, device activity, new
  services, unexpected shutdowns, Defender detections, protection turned down). No confidence percentages.
- **Cases**: save investigations, write notes (autosaved, kept separate from evidence), attach records
  with per-record notes.
- **Reports**: print-ready PDF, CSV and JSON with a `SHA256SUMS.txt` that is verified as it is written
  and can be re-verified later. Preview the period, coverage gaps, record count and computer-name setting before export.
- **Monitoring**: background collection with visible start, pause and stop controls, a system tray
  menu, and notifications for review-level findings.
- **Session observer**: records lock and unlock itself while running, so this works without
  administrator rights or audit policy.
- Light, dark and system appearance; a collapsible sidebar (`Ctrl+\`); first-run introduction;
  retention and deletion controls.

## Build from source

See [docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md).

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\pyinstaller.exe packaging\marked.spec --noconfirm
.\dist\marked\marked.exe
```

Or run directly with `.\.venv\Scripts\python.exe -m app.main`. Builds are not code-signed.

## Permissions

| You get | Without admin | With admin or *Event Log Readers* |
|---|---|---|
| Startup, shutdown, sleep, wake, crashes, service installs, log clears (System) | ✓ | ✓ |
| Session sign-in/out, disconnect/reconnect | ✓ | ✓ |
| USB devices (PnP, partition, USBSTOR registry with first and latest dates) | ✓ | ✓ |
| Defender detections, protection and firewall changes, installed programs and apps, and PowerShell scripts if you turn them on | ✓ | ✓ |
| Lock/unlock while Marked runs (session observer) | ✓ | ✓ |
| Successful/failed sign-ins, lock/unlock history, process creation (Security) | Once, each time you allow it | ✓ (lock/unlock and process creation also need audit policy) |
| Sysmon process, network, file and DNS records | — | ✓ if Sysmon is installed |

Marked never changes audit policy or installs Sysmon. *Settings > Evidence sources* explains each
requirement. **Check sign-in history** tries your current access first. If Windows refuses, its own event log tool
(`wevtutil.exe`, signed by Microsoft) asks for permission and copies the records of that moment. Marked reads the copy and
deletes it. No part of Marked runs as administrator.
Details: [docs/EVIDENCE_SOURCES.md](docs/EVIDENCE_SOURCES.md).

## Reviewing and preserving a period

In **Investigate**, open **App starts** to see recorded program launches grouped by executable path and account. Each group opens its source records. **Preview browser history** reads a selected closed Chrome history file for the reviewed period. You choose which visit times and domains to keep. The report preview asks separately before including them.

In Advanced, bookmark the current Timeline view to a case. Reopen the case to resume its filters and pinned comparison. To protect the case against loss of the local database, preserve an encrypted copy on independent storage and keep the recovery key separately. Test the key through **Cases → Verify or restore**.

## Architecture

PySide6 presentation over services (collection, investigation, monitoring, reports), a pure-Python
forensics core (parser, normalizer, correlation, rules) and a SQLite repository. Collection runs on a
worker thread with its own connection and uses incremental `EventRecordID` bookmarks.
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/DESIGN_SYSTEM.md](docs/DESIGN_SYSTEM.md).

Stack: Python 3.11+, PySide6, pywin32 (Windows Event Log API), SQLite, reportlab. Typefaces:
Instrument Sans and IBM Plex Mono (SIL OFL 1.1, bundled with their licences).

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```

The test suites cover the parser, normalizer, rules, repository, a fake Event Log, controlled forensic
scenarios, report export and tamper detection, the real Windows Event Log, and the UI (pytest-qt).
Results and performance figures are in [docs/TESTING.md](docs/TESTING.md).

## Privacy

Local only. No network code, telemetry or hidden monitoring, and no keystrokes, screens or audio are
captured. Windows' own records can hold a command line, and PowerShell scripts are read only if you turn that on. The database is not encrypted by Marked; use BitLocker for protection at
rest. See [docs/PRIVACY.md](docs/PRIVACY.md) and [docs/SECURITY.md](docs/SECURITY.md). Marked has no accounts; [docs/ACCOUNTS.md](docs/ACCOUNTS.md) explains why, and what optional sign-in would look like if backup were ever needed.

## Known limitations

- Windows only keeps what its logs keep. Logs roll over, and missing records never prove that nothing
  happened. Marked says this wherever it matters.
- Security, lock/unlock audit and Sysmon parsing was written against documented schemas but has only
  been exercised with fixtures. See the verification table in EVIDENCE_SOURCES.md.
- Windows 11 x64 is the target. We also tested upgrades, removal and startup at sign-in in a Windows 10 Home 22H2 virtual machine. Windows 10 does not support Marked’s Windows Hello checks.
- Readable event channels can wake the collector. The interval check (default 60 seconds) catches missed notifications.
- Builds (installer and portable ZIP) are not code-signed.
- Marked is not antivirus software and cannot show that a computer has not been compromised.

## Roadmap

Field validation on a Windows account with Security auditing and Sysmon enabled, publisher signing and a disposable-account install/upgrade test remain on the release checklist. [Implementation status](docs/IMPLEMENTATION_PLAN.md)

## Licence

[MIT](LICENSE). The bundled typefaces are under the SIL Open Font License 1.1; their licence files
are in `app/ui/assets/fonts/`.
