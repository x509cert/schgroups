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

$savedEnv = @{}
foreach ($item in Get-ChildItem Env:) {
    $savedEnv[$item.Name] = $item.Value
}

Push-Location $outDir
try {
    $env:PATH = "$installer;$env:PATH"
    $env:MLKEM_VCVARS = $vcvars
    $envLines = & $env:ComSpec /d /c 'call "%MLKEM_VCVARS%" >nul && set'
    if ($LASTEXITCODE -ne 0) {
        throw "vcvars64.bat failed ($LASTEXITCODE)."
    }

    foreach ($line in $envLines) {
        $eq = $line.IndexOf('=')
        if ($eq -gt 0) {
            [System.Environment]::SetEnvironmentVariable(
                $line.Substring(0, $eq),
                $line.Substring($eq + 1),
                'Process')
        }
    }

    $clArgs = @(
        '/nologo', '/TC', '/std:c17', '/W4', '/WX', '/sdl', '/analyze',
        '/guard:cf', '/O2', '/MT',
        '/DSECURITY_WIN32', '/DSCHANNEL_USE_BLACKLISTS',
        $source,
        "/Fo$object",
        "/Fe$exe",
        '/link', '/guard:cf', '/CETCOMPAT', '/DYNAMICBASE', '/NXCOMPAT', '/HIGHENTROPYVA'
    )
    & cl.exe @clArgs
    if ($LASTEXITCODE -ne 0) {
        throw "C build failed ($LASTEXITCODE)."
    }
}
finally {
    Pop-Location
    foreach ($item in Get-ChildItem Env:) {
        if (-not $savedEnv.ContainsKey($item.Name)) {
            [System.Environment]::SetEnvironmentVariable($item.Name, $null, 'Process')
        }
    }
    foreach ($entry in $savedEnv.GetEnumerator()) {
        [System.Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
    }
}

Write-Host "Built: $exe"
