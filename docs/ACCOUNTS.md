# Accounts: recommendation

**Keep marked account-free.**

## Why

- Everything marked does happens on one computer. It reads that computer's own event logs, stores them
  in a local SQLite database, and writes reports where you choose. No feature needs a server or a
  second device.
- The data is sensitive: when you signed in, which devices you plugged in, when the laptop was locked.
  A sign-in only makes sense if that data goes somewhere else, and keeping it on the device is one of
  marked's promises (see PRIVACY.md).
- An investigation is about a specific machine. Records from two computers merged in one account would
  mostly confuse the evidence.
- No account means no password reset, no breach exposure, nothing to maintain, and no cost.

## When optional sign-in would be worth it

Only for **backup and restore**, for example moving cases and reports to a new laptop, or keeping a
copy safe if a disk fails. If that becomes a real need:

- **Provider:** a **Microsoft account** first. marked only runs on Windows, and Windows users almost
  always have one. With Microsoft Graph, the backup can go into the user's own OneDrive app folder
  (`Apps/marked`), so marked never runs a server and never holds anyone's data. A Google account would
  only add a second identity for the same Windows users.
- **What would be backed up:** cases, notes, findings and exported reports. Raw collected event history
  is not backed up by default: it is large, and Windows can re-collect much of it.
- **Encryption:** encrypt on the device before upload, with a passphrase that marked does not store, so
  the cloud copy cannot be read without it.

## What happens to existing local data on sign-in

Nothing, until you ask. Signing in only links the account:

1. The local database stays the source of truth. Nothing is uploaded automatically.
2. *Back up now* encrypts a copy of cases and reports and uploads it to your OneDrive app folder.
3. *Restore* on another computer merges cases by their IDs. It never overwrites local records with the
   same ID without asking.
4. Signing out leaves local data untouched. A separate, clearly labelled action deletes the cloud copy.

## When sign-in should be required

Only if marked ever became a shared or team tool, for example an IT team reviewing many people's
computers. Then accounts would protect who can see whose evidence. That is a different product, and
nothing in marked today needs it.
