#define ReaderDir GetEnv("MARKED_BUILT_READER")
[Setup]
AppId=Marked.NativeSecurityReader
AppName=Marked Security Reader
AppVersion=1.0
DefaultDirName={commonpf64}\Marked Security Reader
DisableDirPage=yes
UsePreviousAppDir=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayName=Marked Security Reader
OutputBaseFilename=marked-security-reader-setup
Compression=lzma2
[Files]
Source: "{#ReaderDir}\MarkedSecurityReader.exe"; DestDir: "{app}"; Flags: ignoreversion
