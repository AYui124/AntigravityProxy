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
    [string]$ProxyPort = '8000'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (-not $RunDestructiveGate) { throw 'This disposable VM gate requires -RunDestructiveGate.' }
if ($env:OS -ne 'Windows_NT') { throw 'This gate requires Windows.' }

function Get-LocalPath([string]$Path) {
    if ($Path -notmatch '^[a-zA-Z]:\\' -or $Path -ne [IO.Path]::GetFullPath($Path)) {
        throw 'A canonical local path is required.'
    }
    for ($part = $Path; $part; $part = [IO.Path]::GetDirectoryName($part)) {
        $entry = Get-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
        if ($entry -and ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Reparse points are not permitted in a trial path.'
        }
    }
    return $Path
}

function Get-OrdinaryExecutable([string]$Path, [string]$Name) {
    $file = Get-Item -LiteralPath (Get-LocalPath $Path)
    if ($file -isnot [IO.FileInfo] -or $file.Name -ne $Name -or $file.FullName -ne $Path) {
        throw 'Unexpected executable identity.'
    }
    return $file
}

function Get-TrialListener([int]$Port) {
    Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq $Port
}

function Get-VerifiedProxyProcess([int]$Port, [string]$Executable, [string]$DataPath) {
    $listeners = @(Get-TrialListener $Port)
    if ($listeners.Count -ne 1 -or $listeners[0].LocalAddress -ne '127.0.0.1') {
        throw 'Expected one verified release listener on direct IPv4 loopback.'
    }
    $ownerId = [int]$listeners[0].OwningProcess
    $process = Get-CimInstance Win32_Process -Filter "ProcessId = $ownerId"
    $exeArg = [regex]::Escape($Executable)
    $dataArg = [regex]::Escape($DataPath)
    $expected = "^(?:`"$exeArg`"|$exeArg)[ \t]+serve[ \t]+--data-dir[ \t]+(?:`"$dataArg`"|$dataArg)[ \t]+--port[ \t]+$Port$"
    if ($ownerId -le 0 -or $process.ProcessId -ne $ownerId -or -not $process.CreationDate -or
        $process.ExecutablePath -ne $Executable -or $process.CommandLine -notmatch $expected) {
        throw 'Expected the verified release listener with the declared serve data directory.'
    }
    return [ordered]@{
        pid = $ownerId
        started = ([datetime]$process.CreationDate).ToUniversalTime().ToString('o')
    }
}

# Windows PowerShell leaves JSON timestamps as strings. Newer PowerShell can
# deserialize them to date objects. Preserve the full precision in either case.
function Get-CheckpointUtcTicks($Timestamp) {
    if ($Timestamp -is [datetimeoffset]) { return $Timestamp.UtcTicks }
    if ($Timestamp -is [datetime] -and $Timestamp.Kind -ne [DateTimeKind]::Unspecified) {
        return $Timestamp.ToUniversalTime().Ticks
    }
    $parsed = [datetimeoffset]::MinValue
    if ($Timestamp -is [string] -and $Timestamp -match '(?:Z|[+-]\d{2}:\d{2})\z' -and
        [datetimeoffset]::TryParse($Timestamp, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None, [ref]$parsed)) {
        return $parsed.UtcTicks
    }
    throw 'Invalid checkpoint timestamp.'
}

function Assert-ProcessTransition([string]$Name, $Previous, $Current) {
    if (-not $Previous) { return }
    $sameStart = (Get-CheckpointUtcTicks $Previous.started) -eq (Get-CheckpointUtcTicks $Current.started)
    $same = $Previous.pid -eq $Current.pid -and $sameStart
    if ($Name -in @('Ready', 'ProxyRestart', 'WindowsRestart')) {
        if ($same) { throw 'Proxy restart was not observed.' }
    } elseif (-not $same) {
        throw 'The verified Proxy process changed outside a restart checkpoint.'
    }
}

function Assert-BootTransition([string]$Name, $Previous, $Current) {
    $rebooted = (Get-CheckpointUtcTicks $Previous) -ne (Get-CheckpointUtcTicks $Current)
    if ($rebooted -ne ($Name -eq 'WindowsRestart')) {
        throw 'Windows boot identity changed outside the reboot checkpoint or remained unchanged during it.'
    }
}

function ConvertTo-UpstreamHost([string]$Name) {
    $address = $null
    if ([Net.IPAddress]::TryParse($Name, [ref]$address)) { return $address.ToString() }
    return $Name.TrimEnd('.').ToLowerInvariant()
}

function Assert-TrialBinding($Saved, $Binding) {
    foreach ($key in $Binding.Keys) {
        if ($Saved.$key -ne $Binding[$key]) { throw 'Trial binding changed.' }
    }
}

function Read-CheckpointState([string]$Name, [string]$EvidencePath, [string]$StatePath) {
    $record = Get-Content -LiteralPath (Join-Path $EvidencePath "$Name.json") -Raw | ConvertFrom-Json
    if ($record.checkpoint -cne $Name -or $record.result -cne 'PASS' -or
        $record.trial_id -cnotmatch '^[a-f0-9]{32}$' -or $record.checkpoint_id -cnotmatch '^[a-f0-9]{32}$') {
        throw 'The prior checkpoint does not belong to the trial.'
    }
    $sealed = [IO.File]::ReadAllBytes((Get-LocalPath (Join-Path $StatePath "$($record.checkpoint_id).dpapi")))
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect(
        $sealed, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    $state = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
    if ($state.checkpoint -cne $Name -or $state.trial_id -cne $record.trial_id -or
        $state.checkpoint_id -cne $record.checkpoint_id) {
        throw 'The saved checkpoint does not match its evidence.'
    }
    return $state
}

function Write-CheckpointFile([string]$Path, [byte[]]$Bytes) {
    $pending = Join-Path (Split-Path -Path $Path -Parent) ('.' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllBytes($pending, $Bytes)
        [IO.File]::Move($pending, $Path)
    } finally { [IO.File]::Delete($pending) }
}

function Assert-GoogleProbe($View) {
    if ($View.config.probe_url -cne 'https://www.google.com/generate_204') {
        throw 'Expected the release Google probe URL.'
    }
    foreach ($check in @('helper', 'route', 'dns', 'https')) {
        if ($View.snapshot.checks.$check -ne $true) { throw 'A managed network probe did not pass.' }
    }
}

function Assert-BaselineNetwork($Network, $Baseline, [switch]$RequireUnchangedDrivers) {
    if ($Network.tunnel_indexes.Count -or $Network.route_fingerprint -cne $Baseline.route_fingerprint) {
        throw 'Physical routes or metrics changed or the managed adapter remains.'
    }
    if ($RequireUnchangedDrivers -and
        $Network.wintun_inventory_fingerprint -cne $Baseline.wintun_inventory_fingerprint) {
        throw 'Wintun inventory changed.'
    }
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

function Get-ObservationFingerprint([string[]]$Lines) {
    $hasher = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($Lines | Sort-Object) -join "`n")
        return [BitConverter]::ToString($hasher.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally { $hasher.Dispose() }
}

function Get-NetworkObservation {
    $routes = @(Get-NetRoute -PolicyStore ActiveStore)
    $adapters = @(Get-NetAdapter -IncludeHidden)
    $physical = @{}
    foreach ($adapter in $adapters | Where-Object { $_.Status -eq 'Up' -and $_.Name -ne 'AntigravityProxy' }) {
        $physical[[int]$adapter.ifIndex] = ([guid]$adapter.InterfaceGuid).ToString('D')
    }
    $lines = @(foreach ($route in $routes) {
        $guid = $physical[[int]$route.InterfaceIndex]
        if ($guid) {
            $destination, $prefix = $route.DestinationPrefix.Split('/')
            'r|{0}|{1}/{2}|{3}|{4}' -f $guid, ([ipaddress]$destination), $prefix,
                ([ipaddress]$route.NextHop.Split('%')[0]), $route.RouteMetric
        }
    })
    $lines += @(foreach ($interface in Get-NetIPInterface -PolicyStore ActiveStore) {
        $guid = $physical[[int]$interface.InterfaceIndex]
        if ($guid) {
            'm|{0}|{1}|{2}|{3}' -f $guid, $interface.AddressFamily, $interface.AutomaticMetric, $interface.InterfaceMetric
        }
    })
    $drivers = @(Get-CimInstance Win32_SystemDriver -Filter "Name LIKE '%wintun%' OR DisplayName LIKE '%wintun%' OR PathName LIKE '%wintun%'" |
        ForEach-Object { 's|{0}|{1}|{2}|{3}|{4}' -f $_.Name, $_.PathName, $_.State, $_.Started, $_.StartMode })
    $drivers += @(Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceName LIKE '%wintun%' OR DriverProviderName LIKE '%wintun%'" |
        ForEach-Object { 'p|{0}|{1}|{2}|{3}' -f $_.DeviceID, $_.InfName, $_.DriverVersion, $_.DriverProviderName })
    return [ordered]@{
        route_fingerprint = Get-ObservationFingerprint $lines
        wintun_inventory_fingerprint = Get-ObservationFingerprint $drivers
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
    [int]$listenPort = 0
    if (-not $Checkpoint -or $UpstreamHost -notmatch '^[a-zA-Z0-9.:-]{1,253}$' -or
        -not [int]::TryParse($UpstreamPort, [ref]$port) -or $port -lt 1 -or $port -gt 65535 -or
        -not [int]::TryParse($ProxyPort, [ref]$listenPort) -or $listenPort -lt 1 -or $listenPort -gt 65535 -or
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
    $stage = 'trial binding'
    $DataDirectory = Get-LocalPath $DataDirectory
    $EvidenceDirectory = Get-LocalPath $EvidenceDirectory
    $dataRoot = $DataDirectory.TrimEnd('\') + '\'
    $evidenceRoot = $EvidenceDirectory.TrimEnd('\') + '\'
    if (-not [IO.Directory]::Exists($DataDirectory) -or
        $dataRoot.StartsWith($evidenceRoot, [StringComparison]::OrdinalIgnoreCase) -or
        $evidenceRoot.StartsWith($dataRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The private data directory and shareable evidence directory must be separate.'
    }
    $statePath = Get-LocalPath (Join-Path $DataDirectory 'vm-gate-state')
    $binding = [ordered]@{
        proxy_path = $proxy.FullName
        agy_path = $agy.FullName
        data_path = $DataDirectory
        evidence_path = $EvidenceDirectory
        proxy_port = $listenPort
        upstream_host = ConvertTo-UpstreamHost $UpstreamHost
        upstream_port = $port
        proxy_sha256 = $proxyHash.ToLowerInvariant()
        agy_sha256 = $agyHash.ToLowerInvariant()
    }
    Add-Type -AssemblyName System.Security
    $evidence = Join-Path $EvidenceDirectory "$Checkpoint.json"
    if (Test-Path -LiteralPath $evidence) { throw 'This checkpoint has already been recorded.' }
    $previous = $null
    $baseline = $null
    $trialId = [guid]::NewGuid().ToString('N')
    $index = [array]::IndexOf($order, $Checkpoint)
    if ($index -gt 0) {
        $baseline = Read-CheckpointState 'Baseline' $EvidenceDirectory $statePath
        $previous = if ($index -eq 1) { $baseline }
                    else { Read-CheckpointState $order[$index - 1] $EvidenceDirectory $statePath }
        $trialId = $baseline.trial_id
        if ($previous.trial_id -cne $trialId) { throw 'The prior checkpoint is from another trial.' }
        Assert-TrialBinding $baseline.binding $binding
        Assert-TrialBinding $previous.binding $binding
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
        trial_id = $trialId
        checkpoint_id = [guid]::NewGuid().ToString('N')
        result = 'PASS'
        utc = [datetime]::UtcNow.ToString('o')
        windows_version = ([version]$os.Version).ToString()
        windows_boot_utc = $boot
        proxy_sha256 = $proxyHash.ToLowerInvariant()
        agy_sha256 = $agyHash.ToLowerInvariant()
        elevated = $elevated
        network = $net
    }
    $verifiedProcess = $null
    if ($Checkpoint -eq 'Baseline') {
        if ($net.tunnel_indexes.Count -or @(Get-TrialListener $listenPort).Count) {
            throw 'The baseline requires the declared loopback port and managed adapter to be unused.'
        }
        Confirm-Observation 'Clean disposable VM snapshot captured and Proxy stopped.'
    } else {
        $stage = 'verified Proxy listener'
        $verifiedProcess = Get-VerifiedProxyProcess $listenPort $proxy.FullName $DataDirectory
        Assert-ProcessTransition $Checkpoint $previous.process $verifiedProcess
        Assert-BootTransition $Checkpoint $previous.boot $boot
        $stage = 'authenticated local admin observation'
        Add-Type -AssemblyName System.Net.Http
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $handler.UseProxy = $false
        $handler.UseCookies = $false
        $client = [Net.Http.HttpClient]::new($handler)
        # The browser obtains the Secure session through HTTPS. This read-only
        # client sends it straight to the verified kernel listener on loopback.
        $client.BaseAddress = [uri]"http://127.0.0.1:$listenPort/"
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

        $processBeforeRequests = Get-VerifiedProxyProcess $listenPort $proxy.FullName $DataDirectory
        Assert-ProcessTransition 'same listener' $verifiedProcess $processBeforeRequests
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
            if ((ConvertTo-UpstreamHost $view.config.upstream_host) -cne $binding.upstream_host -or
                $view.config.upstream_port -ne $port) {
                throw 'Proxy is not using the declared mixed upstream.'
            }
        }
        if ($data.phase -eq 'ready') {
            Assert-GoogleProbe $view
            $installation = Get-AdminJson '/admin/api/agy/status'
            if ($installation.path -ne $agy.FullName -or $installation.state -cne 'ready' -or
                $installation.acp -ne $true -or $installation.version -cnotmatch '^\d{1,6}\.\d{1,6}\.\d{1,6}$') {
                throw 'Proxy is not serving the verified agy.exe.'
            }
            if ($view.config.enabled -ne $true -or $view.config.password_configured -ne $true -or
                $view.snapshot.helper_version -cne '1.14.8' -or $net.tunnel_indexes.Count -ne 1) {
                throw 'Verified TUN or saved upstream credential is missing.'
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
            Assert-BaselineNetwork $net $baseline.network -RequireUnchangedDrivers
            if ($view.config.enabled -ne $false -or
                (Test-Path -LiteralPath (Join-Path $DataDirectory 'managed-proxy-assets'))) {
                throw 'Disabled startup changed networking or extracted managed assets.'
            }
            Confirm-Observation 'Unelevated Proxy served admin setup/login without a UAC prompt or route or driver changes.'
        }
        'PrivilegeRequired' {
            Assert-BaselineNetwork $net $baseline.network -RequireUnchangedDrivers
            if ($view.snapshot.error_code -cne 'proxy_privilege_required' -or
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
            Confirm-Observation 'Proxy restarted and recovered its enabled config, saved upstream password, CLI login and fresh /usage without re-entry.'
        }
        'WindowsRestart' {
            Confirm-Observation 'After Windows reboot, sign-in and elevated Proxy start, enabled config, saved upstream password, CLI login and fresh /usage recovered without re-entry.'
        }
        'RouteRestoreError' {
            if ($view.snapshot.error_code -cne 'proxy_route_failed') { throw 'The route failure code is missing.' }
            $data.error_code = 'proxy_route_failed'
            Confirm-Observation 'A deliberate physical route mismatch left managed networking in error, blocked new agy work and preserved the restoration obligation.'
        }
        'Restored' {
            Assert-BaselineNetwork $net $baseline.network
            if ($view.config.enabled -ne $false) { throw 'Tunnel teardown remains incomplete.' }
            Confirm-Observation 'Baseline physical route and DNS settings were restored, owned firewall rules cleared, and ordinary apps have connectivity.'
            Confirm-Observation 'Private secret scan of the executable, its unpacked contents and extracted support output found no release-test credential.'
        }
    }
    if ($verifiedProcess) {
        $stage = 'verified Proxy listener'
        $processAfterObservation = Get-VerifiedProxyProcess $listenPort $proxy.FullName $DataDirectory
        Assert-ProcessTransition 'same listener' $verifiedProcess $processAfterObservation
    }
    $stage = 'evidence write'
    [IO.Directory]::CreateDirectory($EvidenceDirectory) | Out-Null
    [IO.Directory]::CreateDirectory($statePath) | Out-Null
    $state = [ordered]@{
        checkpoint = $Checkpoint; trial_id = $trialId; checkpoint_id = $data.checkpoint_id
        binding = $binding; boot = $boot; process = $verifiedProcess; network = $net
    }
    $stateBytes = [Text.Encoding]::UTF8.GetBytes(($state | ConvertTo-Json -Depth 6))
    $sealed = [Security.Cryptography.ProtectedData]::Protect(
        $stateBytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    # Published evidence references an already written immutable private record.
    Write-CheckpointFile (Join-Path $statePath "$($data.checkpoint_id).dpapi") $sealed
    $json = [Text.Encoding]::UTF8.GetBytes(($data | ConvertTo-Json -Depth 5) + "`n")
    Write-CheckpointFile $evidence $json
    Write-Output "$Checkpoint PASS"
} catch {
    throw "Managed tunnel gate failed during $stage. See the Windows runbook."
} finally {
    if ($client) { $client.Dispose() }
    if ($agyLock) { $agyLock.Dispose() }
    if ($proxyLock) { $proxyLock.Dispose() }
}
