<#
Build a marked release: one-folder app, Windows installer, portable ZIP and SHA256SUMS.txt.
Nothing is uploaded or signed.

  powershell -ExecutionPolicy Bypass -File scripts\build_release.ps1 [-Out C:\marked-release]

Needs: the project's .venv with the dev extras, and Inno Setup 6 (winget install JRSoftware.InnoSetup).
Builds in a short folder because deep paths can break native modules and the installer compiler.
#>
param(
    [string]$Out = "$env:TEMP\marked-release",
    [string]$Python,
    [switch]$IncludeSecurityReader
)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Py = if ($Python) { (Resolve-Path -LiteralPath $Python).Path } else { Join-Path $Root '.venv\Scripts\python.exe' }
$Version = (& $Py -I -c "import sys, runpy; print(runpy.run_path(sys.argv[1])['__version__'])" (Join-Path $Root 'app\__init__.py')).Trim()
if ($LASTEXITCODE -or $Version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid application version' }
$InstalledVersion = (& $Py -I -c "from importlib.metadata import version; print(version('marked'))").Trim()
if ($InstalledVersion -ne $Version) { throw 'Install the current project into the selected build environment.' }

$Iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
          "$env:ProgramFiles\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $Iscc) { throw 'Inno Setup 6 was not found. Install it with: winget install JRSoftware.InnoSetup' }

if ((Test-Path -LiteralPath $Out) -and (Get-ChildItem -LiteralPath $Out -Force | Select-Object -First 1)) {
    throw "Choose a new or empty release folder: $Out"
}
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path -LiteralPath $Out).Path
$Work = Join-Path $Out 'build'

Write-Host "marked $Version -> $Out"
& $Py (Join-Path $Root 'scripts\make_icon.py') | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Icon generation failed' }
# Keep DLLs from unrelated developer tools off PyInstaller's dependency search path.
$PythonBase = (& $Py -c "import sys; print(sys.base_prefix)").Trim()
$CallerPath = $env:Path
Push-Location -LiteralPath $Out
try {
    $env:Path = @((Split-Path $Py), $PythonBase, (Join-Path $PythonBase 'DLLs'), "$env:SystemRoot\System32", $env:SystemRoot) -join ';'
    & $Py -I -m PyInstaller (Join-Path $Root 'packaging\marked.spec') --noconfirm `
    --distpath (Join-Path $Work 'dist') --workpath (Join-Path $Work 'work') --log-level WARN
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed' }
} finally {
    $env:Path = $CallerPath
    Pop-Location
}

$Dist = Join-Path $Work 'dist\marked'
# Editable installation metadata can disclose the source checkout and account name.
if (Get-ChildItem -LiteralPath $Dist -Recurse -File -Filter direct_url.json) {
    throw 'Local installation metadata found in the package. Do not distribute.'
}
$PayloadVersion = (Get-Item -LiteralPath (Join-Path $Dist 'marked.exe')).VersionInfo.ProductVersion
if ($PayloadVersion -ne $Version) { throw "Payload version mismatch: $PayloadVersion" }
Copy-Item -LiteralPath (Join-Path $Root 'LICENSE') -Destination (Join-Path $Dist 'LICENSE.txt')
& $Iscc /Q "/DAppVersion=$Version" "/DDistDir=$Dist" "/DOutDir=$Out" (Join-Path $Root 'packaging\marked.iss')
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup failed' }

Get-ChildItem -LiteralPath $Dist -File -Recurse | Where-Object { $_.Extension -in '.dll', '.pyd', '.exe' } |
    ForEach-Object { [pscustomobject]@{ File = $_.FullName.Substring($Dist.Length+1); SHA256 = (Get-FileHash -LiteralPath $_.FullName).Hash; Version = $_.VersionInfo.FileVersion } } |
    Export-Csv -LiteralPath (Join-Path $Out 'native-components.csv') -NoTypeInformation
& $Py -I -m pip freeze --exclude-editable | Set-Content -LiteralPath (Join-Path $Out 'dependencies.txt') -Encoding ascii
if ($LASTEXITCODE) { throw 'Dependency inventory failed' }
if ($IncludeSecurityReader) {
    $ReaderWork = Join-Path $Work 'reader'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'scripts\build_reader.ps1') -Out $ReaderWork
    if ($LASTEXITCODE) { throw 'Optional native reader build failed' }
    Copy-Item -LiteralPath (Join-Path $ReaderWork 'marked-security-reader-setup.exe') -Destination $Out
}
Copy-Item -LiteralPath (Join-Path $Root 'packaging\READ ME FIRST.txt') -Destination $Dist  # only the portable copy needs it
$Zip = Join-Path $Out "marked-$Version-portable-win64.zip"
Compress-Archive -Path $Dist -DestinationPath $Zip -CompressionLevel Optimal

$Assets = Get-ChildItem $Out -File | Where-Object { $_.Extension -in '.exe', '.zip', '.csv', '.txt' }
$Sums = $Assets | ForEach-Object { "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name }
[IO.File]::WriteAllText((Join-Path $Out 'SHA256SUMS.txt'), ($Sums -join "`n") + "`n")  # line ends that sha256sum reads too
if ((Resolve-Path -LiteralPath $Work).Path -ne (Join-Path $Out "build")) { throw "Unexpected build directory" }
Remove-Item -LiteralPath $Work -Recurse -Force
Get-ChildItem $Out -File | Select-Object Name, @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }
