; Inno Setup 6 script for marked: per-user install, no administrator rights needed.
; scripts\build_release.ps1 passes the checked project version and payload directory.
; Output: marked-<version>-setup.exe (unsigned unless you sign it afterwards)

#ifndef AppVersion
  #error AppVersion is required. Use scripts\build_release.ps1
#endif
#ifndef DistDir
  #define DistDir "..\dist\marked"
#endif
#ifndef OutDir
  #define OutDir "..\dist\installer"
#endif
; scripts\try_installer.py compiles a trial copy with these. It has another identity, registers nothing with
; Windows, adds no shortcuts and works only in the folders it is given.
#ifndef DataDir
  #define DataDir "{localappdata}\marked"
#endif
#ifdef Trial
  #define OpenMark "Marked-trial-is-open"
#else
  #define OpenMark "Marked-is-open"
#endif
#ifndef SilentAnswer
  #define SilentAnswer "IDNO"
#endif

[Setup]
#ifdef Trial
AppId=Marked installer trial
CreateUninstallRegKey=no
UsePreviousAppDir=no
#else
AppId={{5B6F2E0C-8E43-4C5E-9B1D-6A4F3E1C7D20}
#endif
AppName=Marked
AppVersion={#AppVersion}
AppVerName=Marked {#AppVersion}
AppPublisher=Marked
AppPublisherURL=https://github.com/topgunjelo/marked-beta
AppSupportURL=https://github.com/topgunjelo/marked-beta/issues
AppUpdatesURL=https://github.com/topgunjelo/marked-beta/releases
; Qt 6.12 needs Windows 10 version 1809 or later. An older Windows is told so before anything is copied.
MinVersion=10.0.17763
VersionInfoVersion={#AppVersion}
VersionInfoProductVersion={#AppVersion}
VersionInfoDescription=Marked installer
DefaultDirName={localappdata}\Programs\marked
DefaultGroupName=Marked
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=lowest
OutputDir={#OutDir}
OutputBaseFilename=marked-{#AppVersion}-setup
SetupIconFile=marked.ico
UninstallDisplayIcon={app}\marked.exe
UninstallDisplayName=Marked
#ifdef Trial
Compression=none
#else
Compression=lzma2/max
SolidCompression=yes
#endif
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Ask a running marked (it may be in the tray) to close before files are replaced or removed.
CloseApplications=yes
RestartApplications=no

[InstallDelete]
; Files that an earlier version had and this one does not. Only the folder of bundled program parts, which
; the lines under [Files] fill again. Saved history is somewhere else and is never touched.
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "{#DistDir}\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

#ifndef Trial
[Icons]
Name: "{group}\Marked"; Filename: "{app}\marked.exe"
Name: "{userdesktop}\Marked"; Filename: "{app}\marked.exe"; Tasks: desktopicon

#endif
[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{app}\marked.exe"; Description: "Open Marked"; Flags: nowait postinstall skipifsilent

[Messages]
ErrorCloseApplications=Marked is still open. Right-click its icon beside the clock and choose Quit Marked, then try again.

[Code]
{ Marked's own files, by name. Anything else in that folder is somebody's own and stays. }
procedure DeleteHistory(const Folder: String);
begin
  DeleteFile(Folder + '\marked.db');
  DeleteFile(Folder + '\marked.db-wal');
  DeleteFile(Folder + '\marked.db-shm');
  DeleteFile(Folder + '\marked.db.identity');
  DelTree(Folder + '\marked.before-update.*', False, True, False);
  DelTree(Folder + '\marked.damaged-*', False, True, False);
  DelTree(Folder + '\security-copy-*', False, True, True);  { a pattern, so not one folder by name }
  DelTree(Folder + '\ui-cache', True, True, True);
  DelTree(Folder + '\logs\marked.log*', False, True, False);
  DeleteFile(Folder + '\logs\crash.log');
  RemoveDir(Folder + '\logs');
  RemoveDir(Folder);
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  while Result and CheckForMutexes('{#OpenMark}') do
    Result := SuppressibleMsgBox('Marked is still open.' + #13#10#13#10 +
      'Right-click its icon beside the clock and choose Quit Marked. Then choose Retry.',
      mbInformation, MB_RETRYCANCEL, IDCANCEL) = IDRETRY;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Folder, Command: String;
begin
#ifndef Trial
  if CurUninstallStep = usPostUninstall then
    if RegQueryStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Marked', Command) then
      if CompareText(Command, '"' + ExpandConstant('{app}\marked.exe') + '" --tray') = 0 then
        RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Marked');
#endif
  Folder := ExpandConstant('{#DataDir}');
  if (CurUninstallStep = usPostUninstall) and DirExists(Folder) then
    if SuppressibleMsgBox('Marked was removed. Delete your saved history and cases as well?' + #13#10#13#10 +
        'Choose No to keep them for a later installation. They are in ' + Folder + '.' + #13#10#13#10 +
        'Reports and recovery copies that you saved elsewhere are kept either way.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2, {#SilentAnswer}) = IDYES then
      DeleteHistory(Folder);
end;
