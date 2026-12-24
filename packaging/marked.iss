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
; Ask the user to quit explicitly. Restart Manager cannot always close an older tray copy.
CloseApplications=no
RestartApplications=no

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
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Exe: String;
  Probe: TFileStream;
begin
  Result := 'Marked is still open or its files are busy. Quit Marked from the icon beside the clock, then retry.';
  if CheckForMutexes('{#OpenMark}') then Exit;
  Exe := ExpandConstant('{app}\marked.exe');
  if FileExists(Exe) then begin
    { Older releases have no mutex. Test for a running image without writing any bytes. }
    try
      Probe := TFileStream.Create(Exe, fmOpenReadWrite or fmShareExclusive);
      Probe.Free;
    except
      Exit;
    end;
  end;
  Result := '';
end;

procedure RetireFile(const Path: String);
begin
  if FileExists(Path) and not DeleteFile(Path) then
    Log('A legacy component could not be removed: ' + ExtractFileName(Path));
end;

procedure RetireMetadata(const Folder: String);
begin
  RetireFile(Folder + '\direct_url.json');
  RetireFile(Folder + '\INSTALLER');
  RetireFile(Folder + '\METADATA');
  RetireFile(Folder + '\RECORD');
  RetireFile(Folder + '\REQUESTED');
  RetireFile(Folder + '\WHEEL');
  RetireFile(Folder + '\entry_points.txt');
  RetireFile(Folder + '\top_level.txt');
  RetireFile(Folder + '\licenses\LICENSE');
  RemoveDir(Folder + '\licenses');
  RemoveDir(Folder);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Parts, Qt: String;
begin
  { Only after the payload is installed. Never erase a working runtime before an update. }
  if CurStep <> ssPostInstall then Exit;
  Parts := ExpandConstant('{app}\_internal');
  RetireMetadata(Parts + '\marked-0.1.6.dist-info');
  RetireMetadata(Parts + '\marked-0.2.0.dist-info');
  Qt := Parts + '\PySide6';
  RetireFile(Qt + '\Qt6OpenGL.dll');
  RetireFile(Qt + '\Qt6Pdf.dll');
  RetireFile(Qt + '\Qt6Qml.dll');
  RetireFile(Qt + '\Qt6QmlMeta.dll');
  RetireFile(Qt + '\Qt6QmlModels.dll');
  RetireFile(Qt + '\Qt6QmlWorkerScript.dll');
  RetireFile(Qt + '\Qt6Quick.dll');
  RetireFile(Qt + '\Qt6VirtualKeyboard.dll');
  RetireFile(Qt + '\plugins\imageformats\qpdf.dll');
  RetireFile(Qt + '\plugins\platforminputcontexts\qtvirtualkeyboardplugin.dll');
  RemoveDir(Qt + '\plugins\platforminputcontexts');
end;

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
