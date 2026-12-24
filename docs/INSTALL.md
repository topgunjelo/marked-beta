# Install Marked

Windows 11 x64 is the target. We also tested upgrades, removal and startup at sign-in in a Windows 10 Home 22H2 virtual machine. Windows 10 does not support Marked’s Windows Hello checks. You can install Marked without administrator rights or a Marked account.

## 1. Download

Open the [release page](https://github.com/topgunjelo/marked-beta/releases) and take one of these.

| File | Choose it when |
|---|---|
| `marked-0.3.0-setup.exe` | You want Marked in the Start menu. This is the usual choice |
| `marked-0.3.0-portable-win64.zip` | You do not want to install anything. Extract the whole ZIP, then open `marked.exe` in the folder `marked` |

## 2. Check the file

This beta has no paid publisher certificate, so Windows cannot tell you who made the file. The checksum shows whether you received the same file that is on the release page.

```powershell
Get-FileHash "$HOME\Downloads\marked-0.3.0-setup.exe"
```

Compare the result with the line for that file in `SHA256SUMS.txt` on the release page. Capital letters do not matter. If a single character differs, delete the file.

## 3. Install

A matching checksum checks file contents only. It does not identify the publisher. If Windows blocks this unsigned beta, stop. Do not turn protection off for Marked. Wait for a signed version.

## 4. The first five minutes

1. Choose **Check this computer**. Marked reads what Windows has already recorded. That can go back days or weeks.
2. Choose **While I was away**. It opens the latest time your screen was locked. If Windows did not record a lock, set the times yourself in **Investigate**.
3. **To see sign-ins**, open **Settings → Evidence sources → Check sign-in history**. Windows shows these records only with an administrator's permission. The window that asks comes from Windows and names *Windows Event Log Utility* by Microsoft. It asks once for each check.
4. Keep something with **Save as case**, or share it with **Create report**.

Press **F1** for help at any time.

**If you share a computer**, lock Windows with **Win + L** when you walk away. **Viewing lock** asks for Windows Hello when opening the view or quitting normally. It cannot prevent ending the process or changing local files.

**Open Marked beside the clock when I sign in to Windows** is optional. Select it in the copy you want to start. Opening a different copy leaves your choice alone. Turn it off before removing a portable folder and select it again if you move that folder. Check Windows Startup settings and the tray after signing in. Marked can only observe session changes while running.

## Update

Right-click the icon beside the clock and choose **Quit Marked** before opening the installer. Closing the window can leave Marked running. If setup reports busy files, close any other copy and retry. The update keeps your history and cases.

Replacing an old portable copy? Extract the new ZIP into a fresh folder. Once you have checked your cases, remove the old program folder and old downloads. Keep your history and any reports or backups you saved. We withdrew the 0.1.6 and 0.2.0 downloads because their portable packages included a build folder path.

The first start after an update can change the history file so that an older Marked cannot open it. Marked keeps one checked copy from before the change for 14 days. [How to go back](PRIVACY.md#the-copy-from-before-an-update)

## Remove

1. Right-click the Marked icon beside the clock and choose **Quit Marked**.
2. Open Windows **Settings → Apps → Installed apps → Marked → Uninstall**.
3. The uninstaller asks whether to delete your saved history and cases. **No** keeps them for a later installation.

For the portable copy, quit Marked and delete its folder. The history is in `%LOCALAPPDATA%\marked`. Reports and recovery copies are wherever you saved them.

## When something does not work

| What you see | What to do |
|---|---|
| Nothing happens when you open Marked | It may already be open. Look beside the clock, also behind the small arrow. If a message says that Marked does not answer, press Ctrl+Shift+Esc, select Marked and choose **End task** |
| A message about a missing file from the portable copy | It was opened inside the ZIP. Extract the whole ZIP first |
| *The saved history looks damaged* | **Start fresh** keeps the damaged file under another name and begins an empty history |
| *Marked cannot use the folder where it keeps its history* | Check that the disk is not full |
| A report cannot be written | Windows' *Controlled folder access* can block the Documents folder. Choose another folder in the report window |
| No sign-ins, or "Could not be read" | Use **Check sign-in history**. If Windows does not record sign-ins on this computer, there is nothing to show |
| No locks or program starts from before Marked was installed | Windows does not record these unless its audit policy is changed. Marked notes locks itself while it is open |
| *Something went wrong* | Choose **Copy details**, then **Help → Report a problem**. The details hold no names, folders or records |

A public problem report can be read by everybody. Do not attach reports, pictures or records from your computer. For a security problem, use the private way in [SECURITY.md](SECURITY.md#reporting-a-vulnerability).
