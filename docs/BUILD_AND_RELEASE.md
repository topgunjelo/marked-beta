# Build and release

## Development setup

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m app.main
```

`requirements.lock.txt` pins the exact versions used for the recorded build and test run. Python 3.11
or newer is required. 3.14.7 was used.

Keep the project in a short path (for example `C:\src\marked`). Some native wheels (fontTools'
compiled modules) fail to load from deeply nested paths with "The filename or extension is too long".

## 0.3.0 distribution

Use `scripts/build_release.ps1` to create the unsigned x64 setup, ZIP, two inventories and SHA-256 manifest. Do not include the optional reader. A packaging-only rebuild can reuse the verified ZIP payload after removing its portable-only `READ ME FIRST.txt` from a separate staging copy. Run ISCC with the script's version and directory definitions, regenerate the manifest and compare every installed file with that payload. Recheck the trial with the installer script and run the real installer only in an isolated account.

Before carrying the installer forward, compare the retired dependency names in `packaging/marked.iss` with the new payload. Never delete the entire runtime before copying the update. The older download inventories below are historical. We withdrew the installers and archives for 0.1.6 and 0.2.0.

## 0.2.0 beta build

Windows 11 x64, built from the local working tree based on `48cb1ef` with Python 3.14.7 and PyInstaller 6.22.3. The executable and setup product versions matched 0.2.0. Setup is unsigned. The optional privileged reader is absent. Installer preflight checks do not cover the full setup lifecycle.

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| marked-0.2.0-setup.exe | 39,656,216 | `ec4d79ea3de15fbda9e918adf3ce5ead6ee6820d43c1328d3a6f45fa563ceebe` |
| marked-0.2.0-portable-win64.zip | 55,365,840 | `4963b63c75b123eb46029a941995739ad8f5c1f8d355f4b1e409ba3b552c6e07` |
| dependencies.txt | 586 | `7106597d04066d79c700548941f7750b50e778a96f41a981134e65ec535c9ded` |
| native-components.csv | 10,542 | `7402b803f1312d7097f7a580e94e16ebde2717c5e02f9abaedd2b7d22ff237b6` |

All four hashes, ZIP CRC, the bundled fonts, selected license notices, 92 native inventory entries and 82 packaged Python modules matched the local inputs. The extracted executable reached its main window with an isolated empty schema 6 database. The 0.1.6 and 0.2.0 installers passed checksum and version preflight only. The portable upgrade harness passed migration from schema 4, interrupted restart, recovery into another database and opening the original snapshot with 0.1.6. Both profiles were on the same machine.

**For a local trial**, use a disposable Windows 11 account with no existing Marked installation or profile. Extract the portable ZIP into a short folder. Open `marked.exe` and confirm **Settings → About → 0.2.0**. A second launch can focus an existing instance. Quit older versions through their tray menu first. A migrated profile cannot be reopened by 0.1.6. Preserve a separate copy before considering an upgrade.

## Archived 0.1.7 local checks

Local Windows 11 x64 artifacts from the working tree based on `48cb1ef`. The installer reports product version 0.1.7 and is unsigned. The archive passed its CRC check. All four files matched the generated manifest. The extracted app matched all 92 native inventory hashes, the bundled typefaces and the compiled code of 75 Python modules. An offscreen launch with an isolated user and data directory reached the main window with an empty schema 6 database. No installer was run.

| Candidate | Bytes | SHA-256 |
|---|---:|---|
| `marked-0.1.7-setup.exe` | 39,580,588 | `ffc96c9e4abe916c88df0667e7afa4dc8517429076c143f4ff08993cf3ed66c2` |
| `marked-0.1.7-portable-win64.zip` | 55,295,048 | `1766cb122c123d1fc92e85c3a6777eb5c48f8360f9d455fa88edf1a22009f24c` |

These digests identify this local candidate only. Check any later rebuild against its own manifest.

The published 0.1.6 portable app opened the test profile at schema 4. The exact ZIP above opened it twice at schema 6. Evidence, case notes, linked notes, coverage gaps, bookmarks and preferences survived. Restoring the verified recovery package to a second database kept the restored event out of local activity. The beta reopened a separate pre-upgrade snapshot. This test used a single Windows machine. Both installer files passed version and checksum preflight. Setup, removal and reinstall still need a disposable account.

## Build from source

Install Python 3.14 x64 and Inno Setup 6. In PowerShell, use an empty build directory and a separate environment.

```powershell
py -3.14 -m venv C:\build\marked-env
$python = 'C:\build\marked-env\Scripts\python.exe'
& $python -m pip install -r packaging\windows-build.lock
& $python -m pip install --no-build-isolation --no-deps -e .
& $python -m pip check
.\scripts\build_release.ps1 -Python $python -Out C:\build\marked-0.3.0
```

The script checks the installed package and compiled Windows product versions. It creates the per-user installer, portable ZIP, dependency inventory, native component hashes and a SHA-256 manifest. It does not sign or upload anything.

The packager uses the license texts supplied by the Python installation and pinned wheels. Qt license texts are vendored from [Qt Base 6.12.0](https://github.com/qt/qtbase/tree/v6.12.0/LICENSES) for offline builds. The app uses Qt Widgets and ReportLab. Its package excludes the unused [Qt Virtual Keyboard](https://doc.qt.io/qt-6/qtvirtualkeyboard-index.html#licenses-and-attributions) and PDF image plugins. When updating Qt, inspect the native inventory again and test the packaged app. Before distributing, review third-party attributions and provision corresponding library sources for the exact build using the [Qt distribution guidance](https://www.qt.io/development/open-source-lgpl-obligations). Including the license texts alone does not complete this review.

The separate Security Reader installer is excluded by default. Use `-IncludeSecurityReader` only for a controlled qualification build with the Visual Studio C++ x64 build tools and Windows SDK. Hold distribution until the privileged-reader checks in the handoff pass.

The current harness checks the 0.1.6 to 0.3.0 executable upgrade. Testing a binary downgrade does not undo database migration. Both the installed and portable builds open the same profile by default. An upgraded schema 7 store cannot be opened by 0.1.6 or 0.2.0.

For a rollback trial, take a disposable VM checkpoint before upgrading the application and database. Reverting the entire checkpoint returns both to their original versions. An older executable may deliberately reject a newer database schema. Keep an independent encrypted recovery copy before testing changes to an existing installation. Signing and publishing require the owner's release approval.

### Check the packages without installing

Set the variables below to the two setup file paths, their trusted digests, the two portable archive paths and the candidate ZIP digest. The first command verifies SHA-256 and Windows product versions without launching setup. The second launches both portable apps offscreen using temporary synthetic profiles. It checks the published 0.1.6 archive against its pinned digest and runs the candidate twice to exercise recovery after an interrupted process. Run from the repository root.

```powershell
.\scripts\validate_installer.ps1 -VerifyOnly -PreviousInstaller $oldSetup -PreviousSHA256 $oldHash -CandidateInstaller $newSetup -CandidateSHA256 $newHash
& $python -B -m scripts.validate_portable_upgrade $oldZip $newZip $newZipHash
```

### Try the installer without touching Windows

```powershell
Expand-Archive C:\build\marked-0.3.0\marked-0.3.0-portable-win64.zip C:\build\unpacked
& $python -B -m scripts.try_installer C:\build\unpacked\marked
& $python -B -m scripts.try_package C:\build\marked-0.3.0\marked-0.3.0-portable-win64.zip
```

The first check compiles a trial copy of the same installer script. It has another identity, no shortcuts and no entry in Windows' list of apps, and it works in a temporary folder with made-up history. It installs, updates, refuses to remove an open program, and removes with both answers to the question about history. It does not replace the check below, which uses the real installer.

The second check starts the packaged program with real windows on a desktop that is never shown. It checks the first start, a second start, closing by an installer, the start at sign-in, the record after being cut off, the log, and that no needed file comes from another program.

### Check installation on a disposable account

This separate command installs and removes the product. The harness refuses to use an existing Marked profile or installation. It checks installed executable and registered versions, survival of a fixture file, a binary rollback and reinstall after uninstall. Test owner approval and cross-account import separately.

```powershell
.\scripts\validate_installer.ps1 -DisposableAccount -PreviousInstaller $oldSetup -PreviousSHA256 $oldHash -CandidateInstaller $newSetup -CandidateSHA256 $newHash
```

## Earlier release builds

```powershell
winget install JRSoftware.InnoSetup        # once; free, per-user
powershell -ExecutionPolicy Bypass -File scripts\build_release.ps1 -Out C:\marked-release
```

During packaging the script limits the DLL search path to the project Python and Windows system folders. An unrelated tool's ICU library has the same filename as the Windows library Qt uses and can otherwise produce an installer that compiles correctly and fails at launch.

Use a new or empty output folder for each build. The script builds the app with PyInstaller, compiles the installer with Inno Setup, zips a portable
copy and writes `SHA256SUMS.txt`. It does not upload or sign anything. Verified on 21 Nov 2026 with
version 0.1.2:

| File | Size |
|---|---|
| `marked-0.1.2-setup.exe` | 41.6 MB |
| `marked-0.1.2-portable-win64.zip` | 59.2 MB |
| `SHA256SUMS.txt` | checksums of both |

**Installer test** (silent install into a temporary folder on Windows 11):

- Exit code 0. `marked.exe`, `LICENSE.txt` and all 5 bundled fonts were installed. The Start menu
  shortcut and the *Apps* uninstall entry (marked, 0.1.2) were created. No desktop shortcut was created,
  which is opt-in.
- The installed app started through the splash and opened its window, both with animations and with
  reduced motion.
- Uninstall: exit code 0. The app folder, shortcut and uninstall entry were removed, and user data was
  kept.

The manual steps are still valid:

```powershell
.\.venv\Scripts\python.exe scripts\make_icon.py
.\.venv\Scripts\pyinstaller.exe packaging\marked.spec --noconfirm
```

The one-folder build (`dist\marked\marked.exe`) is about 140 MB unpacked. Verified on 21 Nov 2026:

- `marked.exe --collect-once --db <temp>` run from an unrelated working directory collected 562 real
  records, created a fresh database and exited with code 2 (Security log unreadable without
  administrator rights, as designed).
- `marked.exe` started the GUI with the window titled *marked*, created its database in
  `%LOCALAPPDATA%\marked` (redirected with `MARKED_DATA_DIR` for the test) and logged a clean start.

A portable release is the zipped `dist\marked` folder.

## Installer

`packaging\marked.iss` is an Inno Setup 6 script for a per-user install (`PrivilegesRequired=lowest`,
installs to `%LOCALAPPDATA%\Programs\marked`, Start menu shortcut, optional desktop shortcut). It asks a
running marked to close before replacing files. Silent install for IT use:
`marked-0.1.3-setup.exe /VERYSILENT /SUPPRESSMSGBOXES`.

## Uninstall

- Installer build: *Settings > Apps > marked > Uninstall*. Collected evidence in
  `%LOCALAPPDATA%\marked` is kept on purpose. Delete that folder to remove it.
- Portable build: quit marked from the tray, then delete the folder and `%LOCALAPPDATA%\marked`.

## Distribution options

marked is a Windows desktop app. It reads the Windows Event Log through native APIs, so a web app or PWA
cannot do its job; that option does not apply.

| | GitHub Releases (direct download) | Microsoft Store (MSIX) | Microsoft Store (EXE/MSI listing) |
|---|---|---|---|
| Publishing cost | Free | Free for individual developers who register through storedeveloper.microsoft.com [1] | Same account as MSIX |
| Signing | Unsigned today. Windows may warn about or block the unsigned installer. | The Store re-signs the package; no certificate to buy [3] | You must sign the installer yourself with a CA-issued certificate; the Store does not re-sign EXE/MSI [3] |
| Signing cost | Azure Artifact Signing $9.99/month (individuals: USA/Canada only) [2], or an OV certificate from a CA, typically $150–300/year [2] | None | Same as direct download |
| Hosting | GitHub (free) | Microsoft | You host the installer at a stable URL [3] |
| Updates | Users download new versions | Automatic through the Store | Your installer's job |
| Work left | Push the repo, create a release, upload the 3 files | MSIX manifest and packaging, check Event Log access and data-folder virtualization inside MSIX, a privacy policy URL, decide on the elevated "collect once" feature (needs the restricted `allowElevation` capability or must be left out of the Store build), certification review | Buy a certificate, sign, host, review |

A direct GitHub Release is an option once the owner approves publication. It costs nothing, and the installer is built
and tested. Then do the Store MSIX build as the next step: it is the only route that removes the
SmartScreen warning without paying for a certificate, and it adds automatic updates. If you live outside
the USA and Canada, Azure Artifact Signing is not available to you as an individual, which makes the free
Store route even more attractive.

Sources: [1] [Free developer registration for individual developers](https://learn.microsoft.com/en-us/windows/apps/publish/whats-new-individual-developer)
and the [announcement](https://blogs.windows.com/windowsdeveloper/2025/09/10/free-developer-registration-for-individual-developers-on-microsoft-store/);
[2] [Azure Artifact Signing](https://learn.microsoft.com/en-us/azure/artifact-signing/),
[Artifact Signing quickstart](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart),
[Publish your first Windows app](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/publish-first-app);
[3] [App package requirements for MSI/EXE apps](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msi/app-package-requirements)
and [Code signing options](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options).
Checked 21 Nov 2026. Fees and eligibility change, so check again before paying.

## Signing

Builds are **not code-signed**. Sign `marked.exe` and the installer with your certificate (`signtool
sign /fd sha256 /tr <timestamp-url> /td sha256 ...`) before distributing, or expect SmartScreen
warnings.

## Release checklist

- [ ] `pytest` passes, `ruff check` is clean
- [ ] `scripts\perf_benchmark.py` run and TESTING.md updated
- [ ] PyInstaller build launches outside the source folder and `--collect-once` returns 0 or 2
- [ ] Screenshots regenerated and reviewed for personal data
- [ ] Version bumped in `app/__init__.py`, `pyproject.toml`, `packaging/marked.iss`; CHANGELOG updated
- [ ] `scripts\build_release.ps1` run; installer installed, launched and uninstalled on a clean account
- [ ] Release notes include the SHA-256 lines from `SHA256SUMS.txt` and the SmartScreen note
- [ ] Binaries signed (if distributing)
## Local Windows release, 0.1.3

The unsigned installer is 42,623,313 bytes and the portable ZIP is 59,981,902 bytes. Both SHA-256 hashes were verified after copying. The portable app opened and quit from outside the repository. A one-time collection wrote a temporary database and returned 2 because the Security log required more permissions.

The installer lifecycle was exercised with the same payload and an isolated Inno Setup application ID. Installation succeeded, the installed executable matched the portable executable, the window opened and closed with reduced motion, and uninstall kept the test database. An in-place upgrade of the user's existing installation and a clean-machine install of the exact distribution executable remain untested. Public distribution requires the owner's approval.

## Local Windows release, 0.1.5

Built using the existing PyInstaller and Inno Setup pipeline. The per-user installer reports version 0.1.5. The portable application and installer matched the build manifest.

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| marked-0.1.5-setup.exe | 42,846,641 | 8f85747f7d74b830505b6d659cc2bbc8fa9e40518be15191b8aeaf4093f225d5 |
| marked-0.1.5-portable-win64.zip | 60,171,293 | e7dba3cb12d0b3112a801f6d3ca78c26b91ef9a5093cc44a82bc871d30aa4069 |

The isolated-profile upgrade test exercised the distributed portable payload. An installer upgrade on a disposable Windows account still needs verification. No trusted code-signing certificate was available in the current user's personal certificate store. The package is unsigned.


## Local candidate artifacts · 26 November 2026

| File | Bytes | SHA-256 |
|---|---:|---|
| `marked-0.1.6-setup.exe` | 45,553,910 | `c604ffd90362b3c6fdb30d16e6e0c73f36ba85a4b56af05215b870186e0269d5` |
| `marked-0.1.6-portable-win64.zip` | 64,071,373 | `6d5b53058be1d44915c7810056bc1701fada3063c9a24424b164862f55e7e4b3` |
| `marked-security-reader-setup.exe` | 2,147,982 | `f5b974ea684f3313b15435a798d3234253b4d3a743269997e300125f89504e53` |

All five entries in the copied release manifest matched. Every ZIP entry passed its CRC check, and all 102 native components matched the inventory. The archived executable matched the executable exercised in the isolated startup check. The application and installer reported product version 0.1.6. Authenticode reported an unsigned installer. These checks cover the local candidate.
