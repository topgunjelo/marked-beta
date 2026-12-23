# Security

## What the protection can and cannot do

Viewing lock is an opt-in Windows 11 pilot. It covers the Qt workspace and dialogs, suppresses sensitive notification text and requires Windows verification to reopen. An unlock cannot authorize evidence removal. A changed session invalidates in-flight approvals. On a device without a usable verification method, protected actions remain unavailable. Verify Windows sign-in options before enabling this feature.

The database, local receipts and preferences belong to the Windows profile. A person with file access can change or delete them. Store a verified encrypted copy separately with its key in another location. A scheduled destination can be removed or changed by anyone who controls that storage. Marked cannot recover events that Windows discarded before import. Real Windows verification, task switcher previews and cross-account behavior require independent testing before broad deployment.

## Design decisions

| Concern | Handling |
|---|---|
| Privilege | Marked always runs as a standard user. For sign-in records, Windows' own signed `wevtutil.exe` is started once from the system folder through `ShellExecuteEx(runas)` and the UAC prompt, with a fixed query. It writes a copy that Marked reads as data and deletes. UAC is never bypassed. |
| Ending the record | With the viewing lock on, every Quit in Marked needs Windows verification. Refused attempts, the way each run ended and changes to session tracking are written down (event IDs 101 to 107 of Marked's own source). Rule R011 reports refusals and cut-off runs. |
| SQL injection | All values are bound parameters. Column names in `update_case` come from an allow-list. `LIKE` wildcards in searches are escaped. |
| XPath injection | Queries are built only from constants in `forensics/sources.py` and integers. |
| Malformed or hostile event data | XML is parsed with the standard library. Failures raise `EventParseError`, are counted and skipped, and never stop collection. |
| CSV formula injection | Cells beginning with `= + - @`, tab or CR are prefixed with `'`. Tested. |
| Integrity | The inspector compares the saved original bytes to their local SHA-256 checksum. Reports ship a `SHA256SUMS.txt` and the Reports page checks that the expected files match the list in the export folder. These checks test consistency between available copies and checksums. |
| Claims | Reports and the UI state that hashes are not legal certification or chain of custody, and that missing records do not prove inactivity. |
| Untrusted paths | Report folder names are slugged. Files are written only to the chosen folder. |
| Single instance | A per-user local socket prevents two collectors from running at once. |

## Known limitations

- **Quit protection is not tamper-proof.** Somebody who can use the Windows account can end Marked in Task Manager, restart the computer, or change the database. Marked then shows at the next start that it was cut off, unless the database was changed too. Records that Windows itself keeps are not affected. Making this stronger would need a service that runs with more rights than Marked asks for. Locking Windows is the real protection.
- Windows, a sign-out and an installer can close Marked without verification. Otherwise an update or a shutdown would hang.

New report exports store a fingerprint of the checksum list in Marked's local report history. This detects replacement of the exported files and their list together when the local receipt survives. Older exports use the list inside the export folder only. Both checks depend on the integrity of the storage used for comparison.

Shared evidence labels display literal text. Copy acts on the selected evidence. Marked no longer subscribes to clipboard changes from other applications. [Qt label text handling](https://doc.qt.io/qt-6/qlabel.html#text-prop)

- The database is not encrypted at rest (see PRIVACY.md).
- Builds are **not code-signed**, so Windows SmartScreen may warn on first run.
- Anyone with access to your Windows account can read the database, as with any per-user file.
- A person with enough access to the PC can change or remove per-user data, including the local checksum. If the Windows log is gone as well, recovery depends on a copy saved before the loss.
- Protected UI actions request fresh Windows verification on Windows 11. Cancellation, timeout, missing enrollment and unsupported Windows versions deny the operation. Operating-system credentials stay in the Windows prompt. Direct access to profile files remains outside this control.
- Owner-selected recovery files use a random Fernet key and an authenticated versioned manifest. Losing the key prevents recovery. Anyone who obtains both the file and key can read the copy and create another valid package. Archive verification establishes consistency with that copy.
- The optional native Security reader has no database argument. Marked checks the privileged executable's path and access controls and binds its named pipe to the launched process. The reader checks the requesting process and session. Cross-account UAC remains a distribution gate.
- The profile marker and last-100 action history are local continuity hints. Removal of both marker and database can look like a fresh installation.

## Reporting a vulnerability

Open a private security advisory on the repository, or contact the maintainer directly. Please do not
file public issues for vulnerabilities.
