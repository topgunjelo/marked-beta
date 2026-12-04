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

[Setup]
AppId={{5B6F2E0C-8E43-4C5E-9B1D-6A4F3E1C7D20}
AppName=Marked
AppVersion={#AppVersion}
AppVerName=Marked {#AppVersion}
AppPublisher=Marked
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
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Ask a running marked (it may be in the tray) to close before files are replaced or removed.
CloseApplications=yes
RestartApplications=no

[Files]
Source: "{#DistDir}\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\Marked"; Filename: "{app}\marked.exe"
Name: "{userdesktop}\Marked"; Filename: "{app}\marked.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{app}\marked.exe"; Description: "Open Marked"; Flags: nowait postinstall skipifsilent

[Messages]
UninstalledAll=Marked was removed. Your collected evidence and cases remain in %LOCALAPPDATA%\marked until you delete that folder.
