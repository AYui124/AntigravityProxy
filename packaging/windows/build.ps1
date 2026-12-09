[CmdletBinding()]
param([switch]$Offline)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Build the executable on Windows.' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path

function Invoke-Checked([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program exited with code $LASTEXITCODE" }
}

Push-Location $root
$oldSeed = $env:PYTHONHASHSEED
$oldEpoch = $env:SOURCE_DATE_EPOCH
$oldCache = $env:PYINSTALLER_CONFIG_DIR
try {
    & (Join-Path $PSScriptRoot 'fetch-managed-proxy-assets.ps1') -Offline:$Offline
    $cacheMode = @()
    if ($Offline) { $cacheMode = @('--offline') }
    Invoke-Checked uv (@('--cache-dir', '.uv-cache', 'sync', '--locked', '--group', 'windows-build') + $cacheMode)
    $runPython = @('--cache-dir', '.uv-cache', 'run', '--no-sync', '--offline', 'python', '-m')
    Invoke-Checked uv ($runPython + @('pytest', '-q'))

    Push-Location (Join-Path $root 'web')
    try {
        Invoke-Checked npm.cmd (@('ci', '--cache', '.npm-cache', '--no-audit', '--no-fund') + $cacheMode)
        Invoke-Checked npm.cmd @('test', '--', '--reporter=dot')
        Invoke-Checked npm.cmd @('run', 'build')
    } finally {
        Pop-Location
    }

    # Make archive ordering and the PE timestamp independent of build time.
    $env:PYTHONHASHSEED = '0'
    $env:SOURCE_DATE_EPOCH = '946684800'
    $env:PYINSTALLER_CONFIG_DIR = Join-Path $root 'build/pyinstaller-cache'
    Invoke-Checked uv ($runPython + @('PyInstaller', '--clean', '--noconfirm', 'packaging/antigravity-proxy.spec'))
} finally {
    $env:PYTHONHASHSEED = $oldSeed
    $env:SOURCE_DATE_EPOCH = $oldEpoch
    $env:PYINSTALLER_CONFIG_DIR = $oldCache
    Pop-Location
}
