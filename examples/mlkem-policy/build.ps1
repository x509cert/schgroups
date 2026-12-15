[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$installer = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer'
$vswhere = Join-Path $installer 'vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere)) {
    throw 'Install Visual Studio or Build Tools with the C++ toolset and a Windows SDK.'
}

$vs = & $vswhere -latest -prerelease -products '*' `
    -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if ($LASTEXITCODE -ne 0 -or -not $vs) {
    throw 'No Visual Studio installation with the x64 C++ toolset was found.'
}

$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
$outDir = Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$source = Join-Path $PSScriptRoot 'mlkem-policy.c'
$object = Join-Path $outDir 'mlkem-policy.obj'
$exe = Join-Path $outDir 'mlkem-policy.exe'
$command = 'set "PATH={0};%PATH%" && call "{1}" >nul && cl.exe /nologo /TC /std:c17 /W4 /WX /sdl /analyze /O2 /MT /DSECURITY_WIN32 /DSCHANNEL_USE_BLACKLISTS "{2}" /Fo"{3}" /Fe"{4}"' `
    -f $installer, $vcvars, $source, $object, $exe

Push-Location $outDir
try {
    & $env:ComSpec /d /c $command
    if ($LASTEXITCODE -ne 0) {
        throw "C build failed ($LASTEXITCODE)."
    }
}
finally {
    Pop-Location
}

Write-Host "Built: $exe"
