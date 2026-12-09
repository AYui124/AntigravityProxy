[CmdletBinding()]
param([switch]$Offline)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$lock = Get-Content -LiteralPath (Join-Path $root 'packaging/managed-proxy-assets.lock.json') -Raw |
    ConvertFrom-Json
if ($lock.schema -ne 1) { throw 'Unsupported managed proxy asset manifest.' }
$cache = Join-Path $root 'build/managed-proxy-assets'

foreach ($component in @('sing-box', 'wintun')) {
    $assets = @($lock.assets | Where-Object {
        $_.component -ceq $component -and $_.platform -ceq 'win32' -and $_.architecture -ceq 'amd64'
    })
    if ($assets.Count -ne 1) { throw "Expected one Windows x64 record for $component." }
    $asset = $assets[0]
    $url = [uri]$asset.url
    $name = $url.Segments[-1]
    if ($url.Scheme -cne 'https' -or $name -cnotmatch '^[a-zA-Z0-9._-]+\.zip$' -or
        $asset.archive_sha256 -cnotmatch '^[0-9a-f]{64}$') {
        throw "Invalid managed proxy archive record for $component."
    }
    $target = Join-Path $cache $name
    if ((Test-Path -LiteralPath $target -PathType Leaf) -and
        (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -eq $asset.archive_sha256) {
        continue
    }
    if ($Offline) { throw "Offline managed proxy asset missing or invalid: $name." }

    New-Item -Path $cache -ItemType Directory -Force | Out-Null
    $pending = Join-Path $cache ('.' + [guid]::NewGuid().ToString('N') + '.download')
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $pending -TimeoutSec 120
        if ((Get-FileHash -LiteralPath $pending -Algorithm SHA256).Hash -ne $asset.archive_sha256) {
            throw "Managed proxy archive checksum mismatch: $name."
        }
        Move-Item -LiteralPath $pending -Destination $target -Force
    } finally {
        if (Test-Path -LiteralPath $pending) { Remove-Item -LiteralPath $pending -Force }
    }
}
