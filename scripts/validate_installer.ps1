<# -VerifyOnly checks both packages without launching either.
   Run the installation exercise only in a fresh disposable Windows test account.
   Supply the SHA-256 digests from the release you intend to validate. #>
param(
    [Parameter(Mandatory)][string]$PreviousInstaller,
    [Parameter(Mandatory)][string]$PreviousSHA256,
    [Parameter(Mandatory)][string]$CandidateInstaller,
    [Parameter(Mandatory)][string]$CandidateSHA256,
    [switch]$DisposableAccount,
    [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
function Confirm-Artifact([string]$File, [string]$Digest, [string]$ExpectedVersion) {
    if ($Digest -notmatch '^[a-fA-F0-9]{64}$' -or (Get-FileHash -LiteralPath $File).Hash -ne $Digest) {
        throw "Installer checksum mismatch for $File"
    }
    $version = (Get-Item -LiteralPath $File).VersionInfo.ProductVersion
    if (-not $version -or $version.Trim() -ne $ExpectedVersion) {
        throw "Expected installer $ExpectedVersion, found $version."
    }
}
if ($VerifyOnly -and $DisposableAccount) { throw 'Specify only one validation mode.' }
if ($VerifyOnly) {
    Confirm-Artifact $PreviousInstaller $PreviousSHA256 '0.1.6'
    Confirm-Artifact $CandidateInstaller $CandidateSHA256 '0.3.0'
    Write-Output 'Both installer digests and product versions match. No installer was run.'
    return
}
if (-not $DisposableAccount) { throw 'Use a disposable Windows account and pass -DisposableAccount.' }
$appDir = Join-Path $env:LOCALAPPDATA 'Programs\marked'
$profileDir = Join-Path $env:LOCALAPPDATA 'marked'
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{5B6F2E0C-8E43-4C5E-9B1D-6A4F3E1C7D20}_is1'
if ((Test-Path -LiteralPath $appDir) -or (Test-Path -LiteralPath $profileDir) -or
    (Test-Path -LiteralPath $uninstallKey) -or (Get-Process marked -ErrorAction SilentlyContinue)) {
    throw 'This test requires an account without an existing Marked installation, data or running instance.'
}

function Invoke-Setup([string]$File) {
    $result = Start-Process -FilePath (Resolve-Path -LiteralPath $File).Path -WindowStyle Hidden -Wait -PassThru -ArgumentList @(
        '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/NOCLOSEAPPLICATIONS'
    )
    if ($result.ExitCode -ne 0) { throw "Setup exited with $($result.ExitCode)." }
}
function Confirm-Version([string]$Expected) {
    $display = (Get-ItemProperty -LiteralPath $uninstallKey).DisplayVersion
    $binary = (Get-Item -LiteralPath (Join-Path $appDir 'marked.exe')).VersionInfo.ProductVersion
    if ($display -ne $Expected -or $binary.Trim() -ne $Expected) {
        throw "Expected installed version $Expected, found $display with executable $binary."
    }
}

Confirm-Artifact $PreviousInstaller $PreviousSHA256 '0.1.6'
Confirm-Artifact $CandidateInstaller $CandidateSHA256 '0.3.0'
Invoke-Setup $PreviousInstaller
Confirm-Version '0.1.6'
New-Item -ItemType Directory -Path $profileDir | Out-Null
$fixture = Join-Path $profileDir 'fixture-note.txt'
$note = [guid]::NewGuid().ToString()
Set-Content -LiteralPath $fixture -Value $note
Invoke-Setup $CandidateInstaller
Confirm-Version '0.3.0'
Invoke-Setup $PreviousInstaller
Confirm-Version '0.1.6'
Invoke-Setup $CandidateInstaller
Confirm-Version '0.3.0'
function Get-InstalledFiles {
    Get-ChildItem -LiteralPath $appDir -Recurse -File | Where-Object { $_.Name -notlike 'unins*' } |
        ForEach-Object { '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName).Hash, $_.FullName.Substring($appDir.Length) } | Sort-Object
}
$afterUpgrade = Get-InstalledFiles
function Test-Removal {
    Invoke-Setup (Join-Path $appDir 'unins000.exe')
    if ((Test-Path -LiteralPath $uninstallKey) -or (Test-Path -LiteralPath (Join-Path $appDir 'marked.exe'))) {
        throw 'Uninstaller left the application or its uninstall entry.'
    }
    if ((Get-Content -LiteralPath $fixture) -ne $note) { throw 'Installer lifecycle altered the fixture profile.' }
}
Test-Removal
Invoke-Setup $CandidateInstaller
Confirm-Version '0.3.0'
$difference = Compare-Object @($afterUpgrade) @(Get-InstalledFiles)
if ($difference) { throw "An upgrade and a clean install differ: $($difference.InputObject -join ', ')" }
Test-Removal
Write-Output 'Installer upgrade, binary rollback, reinstall and uninstall preserved the fixture file.'
