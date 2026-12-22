# Privacy

## Local 0.2.0 controls

- **Viewing lock** is optional. Windows checks your identity when you enable or disable it. When enabled, Marked hides the workspace on launch, on return from the tray, on session changes and after five minutes without input in the app. Destructive actions need separate approval.
- **Scheduled case copies** starts with a verified copy of an existing case and the owner's key. It writes a new version immediately and then hourly, up to seven versions per session plan. Revisions include saved notes, original evidence and previously approved visits. The running plan holds the key in memory. Stopping drops the plan and quitting ends scheduling. No key is saved in preferences. Earlier files remain. The local status retains the last verified path and time. An unavailable drive pauses the schedule.
- **Saved searches** keep filter text and case references locally. Forget sensitive searches from Investigator tools. A report receipt contains a checksum of the file list. Store it separately. It cannot recover a missing report.

Marked processes records of what happened on your computer. Its design follows from that.

## What it does

- Reads Windows event logs your account can access, plus the USBSTOR registry key.
- Records Windows session notifications (lock, unlock, sign-in, sign-out) delivered to its own window
  while it runs, and the periods during which Marked itself was running (so an investigation can say
  whether Marked was watching).
- Stores copies in `%LOCALAPPDATA%\marked\marked.db` (SQLite). Logs go to `%LOCALAPPDATA%\marked\logs`
  and never contain event payloads.
- Writes reports only where you choose.
- Saving a reviewed period as a case protects all events included in that review from ordinary retention and history cleanup. That includes routine events and intervals with no flagged activity. The case stays in the same local database.
- Explicit Copy actions write selected text to the clipboard. Marked does not subscribe to other clipboard activity.

## What it never does

- No network requests, telemetry, accounts, advertising or cloud services. The code has no HTTP client.
- No keystroke, screen, clipboard-history, microphone, camera or continuous browsing capture.
- No password or credential collection.
- No hidden operation. Monitoring is visible in the sidebar and tray, and closing to the tray says so
  the first time.
- No changes to audit policy, services or security settings. Elevated collection happens only after
  you confirm it in Marked and then in the UAC prompt, and runs once.

## Optional browser preview and recovery

Choosing a closed Chrome History file and confirming the displayed period opens a local preview. Only visit times, domains, source and supported origin indicators can be selected for a case. URL paths, search queries and page titles are excluded. The report form starts with browser details excluded. A recovery copy contains the selected case details, including any visits the owner chose to keep. See the SQLite guidance for reading a closed WAL-mode file through a memory snapshot. [SQLite deserialization](https://www.sqlite.org/c3ref/deserialize.html)

Recovery files use owner-held encryption keys. Keep the key separate from the package. Choose independent storage if the local disk or account may be lost. Marked records the time a copy was last verified. Deleting history or a case leaves previously exported copies under the owner's control.

## Your controls

- Start, pause, resume and stop scheduled log imports from the sidebar or tray. **Settings → Monitoring → Record session changes while Marked is open** controls session notifications separately and takes effect immediately. The tray shows both states. **Quit Marked** ends both.
- Turning on automatic cleanup or shortening its retention period requires confirmation. The available
  periods are 30, 90, 180 and 365 days. Bookmarked and case records are kept,
  as are the running periods that overlap a saved case's investigation period.
- Manual history deletion also removes bookmarks outside cases. Case evidence and the running periods
  of saved cases are kept. Deleting cases removes their notes and evidence links together and leaves
  the collected records in history. Protected removal requests require fresh Windows verification.
- Choose whether reports include the computer name.
- Uninstalling leaves your data folder in place. Delete `%LOCALAPPDATA%\marked` to remove it.

## What cleanup removes

SQLite normally only marks deleted rows as free, leaving the text readable in the file. Marked turns on
`secure_delete`, which overwrites deleted content with zeros. After every deletion (history, retention,
cases, edited notes) it also checkpoints and truncates the write-ahead log, which would otherwise keep
old copies of the pages. Deleting all history also runs `VACUUM`.

If a reader holds the database open, the checkpoint can be delayed. Marked removes the rows from the
app immediately after the delete commits, queues disk cleanup when it can't finish, and retries from
the heartbeat. Settings shows when disk cleanup is pending. The deletion count describes removal from app views. Database
cleanup does not erase copies in Windows logs, backups, or reports, and cannot guarantee physical
erasure on every storage device.

## Encryption at rest

Large stores on supported SQLite builds also index descriptions, accounts, executable names and providers. The index uses FTS5 secure deletion alongside SQLite secure deletion and the existing checkpoint retry. [SQLite FTS5 secure-delete](https://sqlite.org/fts5.html#the_secure_delete_configuration_option)

Choosing to exclude the computer name blanks the dedicated report and event computer fields. Notes, account names, paths, Wi-Fi names and other event details can still identify a person, device or location. The export preview reminds you about these fields.

Marked leaves the local SQLite database unencrypted. Access depends on Windows file permissions and the protection of the device and account. A viewing lock cannot prevent someone with file access from reading, replacing or deleting data.
