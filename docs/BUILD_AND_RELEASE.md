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

## Build the 0.1.6 local candidate

Install Python 3.14 x64, Inno Setup 6, the Visual Studio C++ x64 build tools and the Windows SDK. In PowerShell, use an empty build directory and a separate environment.

```powershell
py -3.14 -m venv C:\build\marked-env
$python = 'C:\build\marked-env\Scripts\python.exe'
& $python -m pip install -r packaging\windows-build.lock
& $python -m pip install --no-build-isolation --no-deps -e .
& $python -m pip check
.\scripts\build_release.ps1 -Python $python -Out C:\build\marked-0.1.6
```

The script checks the application's installed package version and compiled Windows product version. The output includes the per-user installer, portable ZIP, separately installable Security Reader, dependency inventory, native component hashes and a SHA-256 manifest. The native reader requires administrator installation. It is optional for ordinary Marked use.

For a rollback trial, take a disposable VM checkpoint before upgrading the application and database. Reverting the entire checkpoint returns both to their original versions. An older executable may deliberately reject a newer database schema. Keep an independent encrypted recovery copy before testing changes to an existing installation. Signing and publishing require the owner's release approval.

To exercise the exact installer pair on a fresh disposable account, run the following with trusted SHA-256 digests. This installs and removes the product in that account. The harness refuses to use an existing Marked profile or installation. It checks program versions and survival of a fixture file. Verify database migration, owner verification and cross-account import as separate checks.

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
| Signing | Unsigned today. Users see SmartScreen's *Windows protected your PC* and must choose *More info > Run anyway*. | The Store re-signs the package; no certificate to buy [3] | You must sign the installer yourself with a CA-issued certificate; the Store does not re-sign EXE/MSI [3] |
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
[2] [Azure Artifact Signing](https://azure.microsoft.com/en-us/products/artifact-signing),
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
