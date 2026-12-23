# Privacy

## Controls you can turn on

- **Viewing lock** is optional. Windows checks your identity when you enable or disable it. When enabled, Marked hides the workspace on launch, on return from the tray, on session changes and after five minutes without input in the app. Destructive actions need separate approval. Marked also asks before it can be quit, and writes down each attempt that Windows did not verify.
- **Open Marked beside the clock when I sign in to Windows** is off by default. It adds one value named `Marked` to `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. Turning it off or uninstalling Marked removes the value.
- **Scheduled case copies** starts with a verified copy of an existing case and the owner's key. It writes a new version immediately and then hourly, up to seven versions per session plan. Revisions include saved notes, original evidence and previously approved visits. The running plan holds the key in memory. Stopping drops the plan and quitting ends scheduling. No key is saved in preferences. Earlier files remain. The local status retains the last verified path and time. An unavailable drive pauses the schedule.
- **Saved searches** keep filter text and case references locally. Forget sensitive searches from **Tools** in the Timeline. A report receipt contains a checksum of the file list. Store it separately. It cannot recover a missing report.

Marked processes records of what happened on your computer. Its design follows from that.

## What it does

- Reads Windows event logs your account can access, plus the USBSTOR registry key and the dates Windows keeps for
  those drives. The drives and their dates are shown, not stored.
- Reads the PowerShell scripts that Windows itself chose to record **only if you turn that on** in Settings. Such text can
  include commands that were typed, and can hold passwords. While the choice is off, Marked does not open that log. Text
  saved while it was on stays in the local history until you delete it, and goes into a case, copy or report only with
  that record.
- Records Windows session notifications (lock, unlock, sign-in, sign-out) delivered to its own window
  while it runs, and the periods during which Marked itself was running (so an investigation can say
  whether Marked was watching). It also records when Marked was opened, how it was closed, each Quit that Windows did not
  verify, and when session tracking was turned off or on.
- **Check sign-in history** lets Windows' own `wevtutil.exe` write a temporary copy of the needed sign-in records into a
  private folder inside the data folder. Marked reads it and deletes it, also after a crash, at the next start.
- Stores copies in `%LOCALAPPDATA%\marked\marked.db` (SQLite). Logs go to `%LOCALAPPDATA%\marked\logs`
  and never contain event payloads.
- Writes reports only where you choose.
- Saving a reviewed period as a case protects all events included in that review from ordinary retention and history cleanup. That includes routine events and intervals with no flagged activity. The case stays in the same local database.
- Explicit Copy actions write selected text to the clipboard. Marked does not subscribe to other clipboard activity.

## What it never does

- No network requests, telemetry, accounts, advertising or cloud services. The code has no HTTP client.
  *See if there is a newer version* in Settings shows the address first and then hands it to your browser. Marked
  itself stays offline.
- No keystroke, screen, clipboard-history, microphone, camera or continuous browsing capture.
- No password or credential collection.
- No hidden operation. Monitoring is visible in the sidebar and tray, and closing to the tray says so
  the first time.
- No changes to audit policy, services or security settings. Elevated collection happens only after
  you confirm it in Marked and then in the UAC prompt, and runs once.
- No start with Windows unless you turn that on.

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
- The uninstaller asks whether to delete your history and cases. It keeps them unless you say yes. A silent removal always keeps them. The data folder is `%LOCALAPPDATA%\marked`.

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

## The copy from before an update

An older version of Marked cannot open a database that a newer one has updated. Before such an update Marked
makes one copy, `marked.before-update.db`, in the same folder and compares it with the original. If no good
copy can be made, the update stops and nothing changes. The copy holds the same records and notes and is not
encrypted either. It is deleted after 14 days, or at once when you delete history or a case, or when you choose
**Settings → Delete this copy now**. Automatic cleanup and an edited note do not change the copy, so text
you replaced can stay in it until then.

To return to the older version, close Marked, install that version, then rename `marked.before-update.db` to
`marked.db` in the data folder. Keep the newer `marked.db` until you have checked the result. Anything recorded
after the update is only in the newer file.

## Encryption at rest

Large stores on supported SQLite builds also index descriptions, accounts, executable names and providers. The index uses FTS5 secure deletion alongside SQLite secure deletion and the existing checkpoint retry. [SQLite FTS5 secure-delete](https://sqlite.org/fts5.html#the_secure_delete_configuration_option)

Choosing to leave out computer names replaces the name of every computer that recorded the events, and of the computer making the report, with `[computer]`. This covers accounts written as `PC-NAME\user`, descriptions, parsed fields, findings, coverage notes, your own notes, the title and the folder name. The records in Marked do not change. Account names and IDs, names of other devices, paths, Wi-Fi names and other event details can still identify a person, device or location. The export preview reminds you about these fields.

Marked leaves the local SQLite database unencrypted. Access depends on Windows file permissions and the protection of the device and account. A viewing lock cannot prevent someone with file access from reading, replacing or deleting data.
