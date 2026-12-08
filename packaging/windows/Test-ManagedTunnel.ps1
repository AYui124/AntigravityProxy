[CmdletBinding()]
param(
    [switch]$RunDestructiveGate,
    [Parameter(Mandatory)][string]$Checkpoint,
    [Parameter(Mandatory)][string]$UpstreamHost,
    [Parameter(Mandatory)][string]$UpstreamPort,
    [Parameter(Mandatory)][string]$AgyExe,
    [Parameter(Mandatory)][string]$AgySha256,
    [Parameter(Mandatory)][string]$ProxyExe,
    [Parameter(Mandatory)][string]$DataDirectory,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [string]$AdminOrigin
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (-not $RunDestructiveGate) { throw 'This disposable VM gate requires -RunDestructiveGate.' }
if ($env:OS -ne 'Windows_NT') { throw 'This gate requires Windows.' }

function Get-OrdinaryExecutable([string]$Path, [string]$Name) {
    if ($Path -notmatch '^[a-zA-Z]:\\' -or $Path -ne [IO.Path]::GetFullPath($Path)) {
        throw 'A canonical local executable path is required.'
    }
    $file = Get-Item -LiteralPath $Path
    if ($file -isnot [IO.FileInfo] -or $file.Name -ne $Name -or $file.FullName -ne $Path) {
        throw 'Unexpected executable identity.'
    }
    $entry = $file
    while ($null -ne $entry) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Reparse points are not permitted in an executable path.'
        }
        $entry = if ($entry -is [IO.FileInfo]) { $entry.Directory } else { $entry.Parent }
    }
    return $file
}

function Confirm-Observation([string]$Observation) {
    if ((Read-Host "$Observation Enter PASS when verified") -cne 'PASS') {
        throw 'The required observation was not verified.'
    }
}

function Read-PacketCount([string]$Prompt) {
    [uint64]$count = 0
    if (-not [uint64]::TryParse((Read-Host $Prompt), [ref]$count)) {
        throw 'A measured packet count is required.'
    }
    return $count
}

function Get-NetworkObservation {
    $routes = @(Get-NetRoute -PolicyStore ActiveStore)
    $adapters = @(Get-NetAdapter -IncludeHidden)
    $lines = @($routes | ForEach-Object {
        '{0}|{1}|{2}|{3}' -f $_.InterfaceIndex, $_.DestinationPrefix, $_.NextHop, $_.RouteMetric
    })
    $lines += @(Get-NetIPInterface -PolicyStore ActiveStore | ForEach-Object {
        '{0}|{1}|{2}' -f $_.InterfaceIndex, $_.AddressFamily, $_.InterfaceMetric
    })
    $hasher = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($lines | Sort-Object) -join "`n")
        $fingerprint = [BitConverter]::ToString($hasher.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally { $hasher.Dispose() }
    return [ordered]@{
        route_fingerprint = $fingerprint
        default_route_indexes = @($routes | Where-Object {
            $_.DestinationPrefix -in @('0.0.0.0/0', '::/0')
        } | ForEach-Object { [int]$_.InterfaceIndex } | Sort-Object -Unique)
        connected_indexes = @($adapters | Where-Object Status -eq 'Up' |
            ForEach-Object { [int]$_.ifIndex } | Sort-Object -Unique)
        tunnel_indexes = @($adapters | Where-Object Name -eq 'AntigravityProxy' |
            ForEach-Object { [int]$_.ifIndex })
    }
}

function Get-AdminJson([string]$Path) {
    $response = $client.GetAsync($Path).GetAwaiter().GetResult()
    try {
        if (-not $response.IsSuccessStatusCode) { throw 'Admin API request failed.' }
        return ($response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json)
    } finally { $response.Dispose() }
}

$order = @('Baseline', 'Disabled', 'PrivilegeRequired', 'Ready', 'InterfaceAdded', 'InterfaceRemoved',
    'Outage', 'Recovered', 'ProxyRestart', 'WindowsRestart', 'RouteRestoreError', 'Restored')
$Checkpoint = $order | Where-Object { $_ -eq $Checkpoint }
$unelevated = @('Baseline', 'Disabled', 'PrivilegeRequired')
$stage = 'input validation'
$client = $null
$agyLock = $null
$proxyLock = $null
try {
    # Parameter binding diagnostics can quote rejected values. Validate within
    # the fixed-error boundary, including a mistakenly supplied credential URI.
    [int]$port = 0
    if (-not $Checkpoint -or $UpstreamHost -notmatch '^[a-zA-Z0-9.:-]{1,253}$' -or
        -not [int]::TryParse($UpstreamPort, [ref]$port) -or $port -lt 1 -or $port -gt 65535 -or
        $AgySha256 -notmatch '^[a-fA-F0-9]{64}$') {
        throw 'Invalid checkpoint, upstream or executable digest.'
    }
    $agy = Get-OrdinaryExecutable $AgyExe 'agy.exe'
    $proxy = Get-OrdinaryExecutable $ProxyExe 'AntigravityProxy.exe'
    $agyLock = [IO.File]::OpenRead($agy.FullName)
    $proxyLock = [IO.File]::OpenRead($proxy.FullName)
    $agyHash = (Get-FileHash -InputStream $agyLock).Hash
    $proxyHash = (Get-FileHash -InputStream $proxyLock).Hash
    if ($agyHash -ne $AgySha256) { throw 'agy.exe does not match the trusted digest.' }
    foreach ($path in @($DataDirectory, $EvidenceDirectory)) {
        if ($path -notmatch '^[a-zA-Z]:\\' -or $path -ne [IO.Path]::GetFullPath($path)) {
            throw 'A canonical local directory path is required.'
        }
    }
    $evidence = Join-Path $EvidenceDirectory "$Checkpoint.json"
    if (Test-Path -LiteralPath $evidence) { throw 'This checkpoint has already been recorded.' }
    $previous = $null
    $index = [array]::IndexOf($order, $Checkpoint)
    if ($index -gt 0) {
        $previous = Get-Content -LiteralPath (Join-Path $EvidenceDirectory "$($order[$index - 1]).json") -Raw |
            ConvertFrom-Json
        if ($previous.checkpoint -cne $order[$index - 1] -or $previous.result -cne 'PASS' -or
            $previous.proxy_sha256 -ne $proxyHash -or $previous.agy_sha256 -ne $agyHash) {
            throw 'The prior checkpoint needs the same verified executables.'
        }
    }
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($elevated -eq ($Checkpoint -in $unelevated)) {
        throw 'Use an unelevated shell through PrivilegeRequired and an elevated shell for later checkpoints.'
    }

    $stage = 'network observation'
    $net = Get-NetworkObservation
    $os = Get-CimInstance Win32_OperatingSystem
    $boot = ([datetime]$os.LastBootUpTime).ToUniversalTime().ToString('o')
    $data = [ordered]@{
        checkpoint = $Checkpoint
        result = 'PASS'
        utc = [datetime]::UtcNow.ToString('o')
        windows_version = ([version]$os.Version).ToString()
        windows_boot_utc = $boot
        proxy_sha256 = $proxyHash.ToLowerInvariant()
        agy_sha256 = $agyHash.ToLowerInvariant()
        elevated = $elevated
        network = $net
    }
    if ($Checkpoint -eq 'Baseline') {
        if ($net.tunnel_indexes.Count) { throw 'An existing tunnel occupies the VM baseline.' }
        Confirm-Observation 'Clean disposable VM snapshot captured and Proxy stopped.'
    } else {
        $stage = 'authenticated local admin observation'
        $origin = $null
        if (-not [uri]::TryCreate($AdminOrigin, [UriKind]::Absolute, [ref]$origin) -or
            $origin.Scheme -ne 'https' -or -not $origin.IsLoopback -or
            $origin.PathAndQuery -ne '/' -or $origin.UserInfo -or $origin.Fragment) {
            throw 'Use a trusted HTTPS loopback origin with no credentials or path.'
        }
        Add-Type -AssemblyName System.Net.Http
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $handler.UseProxy = $false
        $handler.UseCookies = $false
        $client = [Net.Http.HttpClient]::new($handler)
        $client.BaseAddress = $origin
        $client.Timeout = [TimeSpan]::FromSeconds(15)
        $cookie = Read-Host 'Enter only the local admin session cookie value' -AsSecureString
        $buffer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($cookie)
        try {
            $value = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($buffer)
            if ($value -cnotmatch '^[A-Za-z0-9_-]{32,128}$') { throw 'Invalid admin session.' }
            $client.DefaultRequestHeaders.Add('Cookie', "__Host-admin_session=$value")
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($buffer)
            $cookie.Dispose()
            $value = $null
        }

        $health = Get-AdminJson '/health/live'
        $view = Get-AdminJson '/admin/api/managed-proxy'
        if ($health.status -cne 'ok' -or $view.platform -cne 'win32') { throw 'Proxy health check failed.' }
        $data.phase = switch ($Checkpoint) {
            { $_ -in @('Disabled', 'Restored') } { 'disabled' }
            { $_ -in @('PrivilegeRequired', 'Outage') } { 'suspended' }
            'RouteRestoreError' { 'error' }
            default { 'ready' }
        }
        if ($view.snapshot.phase -cne $data.phase) { throw 'Unexpected managed proxy phase.' }
        if ($Checkpoint -ne 'Disabled') {
            $configuredAddress = $suppliedAddress = $null
            $suppliedIsIp = [Net.IPAddress]::TryParse($UpstreamHost, [ref]$suppliedAddress)
            $configuredIsIp = [Net.IPAddress]::TryParse($view.config.upstream_host, [ref]$configuredAddress)
            $matches = $view.config.upstream_host -eq $UpstreamHost -or (
                $configuredIsIp -and $suppliedIsIp -and $configuredAddress.Equals($suppliedAddress))
            if (-not $matches -or $view.config.upstream_port -ne $port) {
                throw 'Proxy is not using the declared mixed upstream.'
            }
        }
        if ($data.phase -eq 'ready') {
            $installation = Get-AdminJson '/admin/api/agy/status'
            if ($installation.path -ne $agy.FullName -or $installation.state -cne 'ready' -or
                $installation.acp -ne $true -or $installation.version -cnotmatch '^\d{1,6}\.\d{1,6}\.\d{1,6}$') {
                throw 'Proxy is not serving the verified agy.exe.'
            }
            if ($view.config.enabled -ne $true -or $view.config.password_configured -ne $true -or
                $view.snapshot.helper_version -cne '1.14.8' -or $net.tunnel_indexes.Count -ne 1) {
                throw 'Verified TUN or saved upstream credential is missing.'
            }
            foreach ($check in @('helper', 'route', 'dns', 'https')) {
                if ($view.snapshot.checks.$check -ne $true) { throw 'A managed network probe did not pass.' }
            }
            $account = Get-AdminJson '/admin/api/agy/readiness'
            if ($account.runtime_ready -ne $true -or $account.auth -cne 'authenticated' -or
                $account.quota -cne 'available') {
                throw 'Authenticated agy quota is not ready.'
            }
            $data.sing_box_version = '1.14.8'
            $data.wintun_version = '0.14.1'
            $data.agy_version = $installation.version
        }
    }

    $stage = "$Checkpoint checks"
    switch ($Checkpoint) {
        'Disabled' {
            if ($view.config.enabled -ne $false -or $net.tunnel_indexes.Count -or
                $net.route_fingerprint -cne $previous.network.route_fingerprint -or
                (Test-Path -LiteralPath (Join-Path $DataDirectory 'managed-proxy-assets'))) {
                throw 'Disabled startup changed networking or extracted managed assets.'
            }
            Confirm-Observation 'Unelevated Proxy served admin setup/login without a UAC prompt or route or driver changes.'
        }
        'PrivilegeRequired' {
            if ($view.snapshot.error_code -cne 'proxy_privilege_required' -or $net.tunnel_indexes.Count -or
                $net.route_fingerprint -cne $previous.network.route_fingerprint -or
                (Test-Path -LiteralPath (Join-Path $DataDirectory 'managed-proxy-assets'))) {
                throw 'Unelevated enable did not preserve route and asset state.'
            }
            $data.error_code = 'proxy_privilege_required'
            Confirm-Observation 'An enable attempt returned proxy_privilege_required and did not extract assets or change routes.'
        }
        'Ready' {
            Confirm-Observation 'Explicit global route confirmation applied, IPv4/IPv6 target routes use Wintun, and the mixed endpoint uses a physical interface.'
            Confirm-Observation 'Official agy acp --login, fresh /usage, normal ACP and an internal network tool succeeded.'
            $data.tun_packets = Read-PacketCount 'Measured TUN packets during the managed tool request'
            if ($data.tun_packets -eq 0) { throw 'Expected traffic through Wintun.' }
        }
        { $_ -in @('InterfaceAdded', 'InterfaceRemoved') } {
            $before = @($previous.network.connected_indexes | Where-Object { $_ -notin $previous.network.tunnel_indexes })
            $after = @($net.connected_indexes | Where-Object { $_ -notin $net.tunnel_indexes })
            $delta = if ($_ -eq 'InterfaceAdded') { @($after | Where-Object { $_ -notin $before }) }
                     else { @($before | Where-Object { $_ -notin $after }) }
            if (@($delta).Count -eq 0) { throw 'No physical interface change was observed.' }
            Confirm-Observation 'The current per-program rules cover only the canonical agy.exe on all active physical interfaces.'
        }
        'Outage' {
            Confirm-Observation 'Upstream disconnected while one ACP task ran and another queued. Known process trees exited, both tasks failed and new agy work was denied.'
            Confirm-Observation 'Per-program rules continued to protect the canonical agy.exe until the known process trees exited. An unrelated application retained connectivity.'
            $data.control_packets = Read-PacketCount 'Measured physical-interface packets from the unrelated control application'
            $data.direct_agy_packets = Read-PacketCount 'Measured direct public agy or descendant packets during the outage'
            $data.direct_agy_dns_packets = Read-PacketCount 'Measured direct DNS agy or descendant packets during the outage'
            if ($data.control_packets -eq 0 -or $data.direct_agy_packets -ne 0 -or $data.direct_agy_dns_packets -ne 0) {
                throw 'The outage traffic evidence did not pass.'
            }
        }
        'Recovered' {
            Confirm-Observation 'Restored only the upstream. A new task and internal network request passed, and old tasks stayed failed without replay.'
        }
        'ProxyRestart' {
            if ($boot -cne $previous.windows_boot_utc) { throw 'Windows restarted during the Proxy-only trial.' }
            Confirm-Observation 'Proxy restarted and recovered its enabled config, saved upstream password, CLI login and fresh /usage without re-entry.'
        }
        'WindowsRestart' {
            if ($boot -ceq $previous.windows_boot_utc) { throw 'A Windows reboot was not observed.' }
            Confirm-Observation 'After Windows reboot, sign-in and elevated Proxy start, enabled config, saved upstream password, CLI login and fresh /usage recovered without re-entry.'
        }
        'RouteRestoreError' {
            if ($view.snapshot.error_code -cne 'proxy_route_failed') { throw 'The route failure code is missing.' }
            $data.error_code = 'proxy_route_failed'
            Confirm-Observation 'A deliberate physical route mismatch left managed networking in error, blocked new agy work and preserved the restoration obligation.'
        }
        'Restored' {
            if ($view.config.enabled -ne $false -or $net.tunnel_indexes.Count) { throw 'Tunnel teardown remains incomplete.' }
            Confirm-Observation 'Baseline physical route and DNS settings were restored, owned firewall rules cleared, and ordinary apps have connectivity.'
            Confirm-Observation 'Private secret scan of the executable, its unpacked contents and extracted support output found no release-test credential.'
        }
    }
    $stage = 'evidence write'
    [IO.Directory]::CreateDirectory($EvidenceDirectory) | Out-Null
    $json = [Text.Encoding]::UTF8.GetBytes(($data | ConvertTo-Json -Depth 5) + "`n")
    $pending = Join-Path $EvidenceDirectory ('.' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllBytes($pending, $json)
        [IO.File]::Move($pending, $evidence)
    } finally { [IO.File]::Delete($pending) }
    Write-Output "$Checkpoint PASS"
} catch {
    throw "Managed tunnel gate failed during $stage. See the Windows runbook."
} finally {
    if ($client) { $client.Dispose() }
    if ($agyLock) { $agyLock.Dispose() }
    if ($proxyLock) { $proxyLock.Dispose() }
}
