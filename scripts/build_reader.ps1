param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if (Test-Path -LiteralPath $Out) {
    if (Get-ChildItem -LiteralPath $Out -Force) { throw 'Choose an empty reader build folder.' }
} else {
    New-Item -ItemType Directory -Path $Out | Out-Null
}
$Out = (Resolve-Path -LiteralPath $Out).Path
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = (& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
if (-not $vsPath) { throw 'Install the Visual C++ x64 build tools and Windows SDK.' }
$setup = Join-Path $vsPath 'Common7\Tools\Launch-VsDevShell.ps1'
& $setup -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null
Push-Location -LiteralPath $Out
try {
    & cl.exe /nologo /std:c++17 /EHsc /MT /O2 /W4 /WX /guard:cf /DUNICODE /D_UNICODE (Join-Path $repoRoot 'native\security_reader\main.cpp') /Fe:MarkedSecurityReader.exe /link wevtapi.lib /DYNAMICBASE /NXCOMPAT
    if ($LASTEXITCODE) { throw 'Security reader compile failed.' }
    $compiler = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $compiler) { throw 'Install Inno Setup 6.' }
    $env:MARKED_BUILT_READER = $Out
    & $compiler /Q "/O$Out" (Join-Path $repoRoot 'packaging\reader.iss')
    if ($LASTEXITCODE) { throw 'Security reader installer creation failed.' }
} finally {
    Pop-Location
}
