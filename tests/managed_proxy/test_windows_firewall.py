import subprocess
import sys
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import Mock
from uuid import UUID

import pytest

from antigravity_proxy.managed_proxy.types import ProxyError
from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy


@pytest.mark.parametrize("port", [1, 1080, 65535])
def test_policy_partitions_all_protocols_ports_and_address_families(port):
    from antigravity_proxy.managed_proxy.windows_firewall import PinnedUpstream

    pins = tuple(map(ip_address, ["10.0.0.8", "10.0.0.9", "2001:db8::12"]))
    entries = PinnedUpstream(pins, port).filters()

    def matches(value, spans, convert):
        for span in spans:
            if span == "Any":
                return True
            lo, sep, hi = span.partition("-")
            lower, upper = convert(lo), convert(hi if sep else lo)
            if (
                getattr(value, "version", None) == getattr(lower, "version", None)
                and lower <= value <= upper
            ):
                return True
        return False

    public = tuple(
        map(
            ip_address,
            [
                "0.0.0.0",
                "10.0.0.7",
                "10.0.0.10",
                "255.255.255.255",
                "::",
                "2001:db8::11",
                "2001:db8::13",
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ],
        )
    )
    for protocol in range(256):
        for address in (*pins, *public):
            for target_port in {
                0,
                1,
                65535,
                port,
                max(port - 1, 0),
                min(port + 1, 65535),
            }:
                actions = [
                    entry["Action"]
                    for entry in entries
                    if protocol in entry["Protocols"]
                    and matches(address, entry["Addresses"], ip_address)
                    and matches(target_port, entry["Ports"], int)
                ]
                assert actions == [
                    "Allow"
                    if protocol == 6 and address in pins and target_port == port
                    else "Block"
                ]


@pytest.mark.parametrize(
    ("hosts", "port"),
    [
        ((), 80),
        (("mixed.example",), 80),
        ((ip_address("::ffff:172.19.0.2"),), 80),
        ((ip_address("fe80::1%zone"),), 80),
        ((ip_address("224.0.0.1"),), 80),
        ((ip_address("1.1.1.1"),), 0),
        ((ip_address("1.1.1.1"),), 65536),
    ],
)
def test_guard_refuses_unvalidated_pins(hosts, port):
    from antigravity_proxy.managed_proxy.windows_firewall import PinnedUpstream

    with pytest.raises(ProxyError):
        PinnedUpstream(hosts, port)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell filter checks")
def test_effective_rule_drift_and_profile_exclusions_are_rejected():
    from antigravity_proxy.managed_proxy import windows_firewall as fw

    # Run production predicates with controlled ActiveStore objects. No cmdlet
    # in this test reads or mutates the machine's firewall.
    fixture = r"""
    $ErrorActionPreference='Stop'
    $profiles = @('Domain','Private','Public') | % {
        [pscustomobject]@{Name=$_; Enabled='True'; AllowLocalFirewallRules='True';
                           DisabledInterfaceAliases=@()}
    }
    $aliases=@('Wi-Fi','Ethernet 2')
    Check-Enforcement @('ProfileInactive','Enforced','Enforced','Enforced')
    Check-Enforcement @('Full')
    $caught=$false
    try {Check-Enforcement @('Enforced','InterfaceResolutionEmpty')}
    catch {$caught=$true}
    if (!$caught) {exit 19}
    $caught=$false
    try {Check-Set @('rule-a','unexpected') @('rule-a','rule-b')} catch {$caught=$true}
    if (!$caught) {exit 20}
    Check-Profiles $profiles $aliases
    foreach ($bad in @('Wi-Fi','Ether*','*')) {
        $profiles[1].DisabledInterfaceAliases=@($bad)
        $caught=$false
        try {Check-Profiles $profiles $aliases} catch {$caught=$true}
        if (!$caught) {exit 21}
    }
    $profiles[1].DisabledInterfaceAliases=@()
    $profiles[0].Enabled='False'
    $caught=$false
    try {Check-Profiles $profiles $aliases} catch {$caught=$true}
    if (!$caught) {exit 22}
    $spec=@{Action='Block'; Addresses=@('Any'); Ports=@('Any')}
    $a=@{LocalAddress=@('Any');RemoteAddress=@('Any')}
    $p=@{Protocol='UDP';LocalPort=@('Any'); RemotePort=@('Any');IcmpType='Any';
         DynamicTarget='Any'}
    Check-Filters $spec 17 $a $p
    foreach ($change in @(
      @($a,'RemoteAddress','10.0.0.1'), @($a,'LocalAddress','10.0.0.1'),
      @($p,'Protocol','TCP'), @($p,'LocalPort','80'), @($p,'RemotePort','8080'),
      @($p,'IcmpType','8'), @($p,'DynamicTarget','ProximitySharing')
    )) {
        $item,$key,$bad=$change
        $old=$item[$key]; $item[$key]=$bad; $caught=$false
        try {Check-Filters $spec 17 $a $p} catch {$caught=$true}
        $item[$key]=$old
        if (!$caught) {exit 23}
    }
    $spec=@{Action='Allow'; Addresses=@('10.0.0.1'); Ports=@('1080')}
    $p.Protocol='TCP'; $p.RemotePort=@('1080'); $a.RemoteAddress=@('10.0.0.1')
    Check-Filters $spec 6 $a $p
    $a.RemoteAddress=@('Any')
    try {Check-Filters $spec 6 $a $p} catch {exit 0}
    exit 24
    """
    path = fw.system_directory() / "WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run(
        [
            str(path),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            fw.policy_script() + fixture,
        ],
        capture_output=True,
    )
    assert result.returncode == 0


@pytest.mark.skipif(
    sys.platform != "win32", reason="Windows PowerShell policy execution"
)
@pytest.mark.parametrize(
    "drift",
    [
        "address",
        "package",
        "platform",
        "missing-package",
        "missing-platform",
        "reserved-alias",
    ],
)
def test_native_policy_publishes_and_checks_every_disjoint_rule(monkeypatch, drift):
    from antigravity_proxy.managed_proxy import windows_firewall as fw

    native = subprocess.run
    store = r"""
    $ErrorActionPreference='Stop'
    $global:entries=@{}
    New-Module -Name FirewallFixture -ScriptBlock {
        function Get-NetFirewallProfile($PolicyStore) {
            foreach ($name in @('Domain','Private','Public')) {
                [pscustomobject]@{Name=$name;Enabled='True';AllowLocalFirewallRules='True'}
            }
        }
        function New-NetFirewallRule($PolicyStore,$Name,$DisplayName,$Group,$Direction,
                $Action,$Enabled,$Profile,$Program,$InterfaceAlias,$Protocol,
                $RemoteAddress,$RemotePort) {
            $global:entries.Add($Name,[pscustomobject]@{
                Name=$Name;InstanceID=$Name;Group=$Group;Direction=$Direction;
                Action=$Action;Enabled=$Enabled;Profile=$Profile;Program=$Program;
                InterfaceAlias=$InterfaceAlias;Protocol=$Protocol;
                LocalAddress='Any';RemoteAddress=$RemoteAddress;LocalPort='Any';
                RemotePort=$(if($RemotePort){$RemotePort}else{'Any'});
                PrimaryStatus='OK';EnforcementStatus=@('ProfileInactive','Enforced');
                IcmpType='Any';DynamicTarget='Any';Service='Any';InterfaceType='Any'
                Authentication='NotRequired';Encryption='NotRequired';OverrideBlockRules=$false;
                LocalUser='Any';RemoteUser='Any';RemoteMachine='Any'
                PackageFamilyName=$null; Platform=@()
            })
        }
        function Get-NetFirewallRule($PolicyStore,$Group) { $global:entries.Values }
        function Get-FixtureFilter([switch]$All,$PolicyStore) { $global:entries.Values }
        $classes='Application','Interface','Address','Port','Service','InterfaceType',
                 'Security'
        foreach ($name in $classes) {
            Set-Alias ('Get-NetFirewall' + $name + 'Filter') Get-FixtureFilter
        }
        Export-ModuleMember -Function * -Alias *
    } | Import-Module
    """

    def isolated(argv, **kwargs):
        # Redirect every module-qualified cmdlet to an in-memory provider.
        # Never import the system NetSecurity module in this child process.
        script = fw.policy_script().replace("NetSecurity\\", "FirewallFixture\\")
        exercise = r"""
        Invoke-ManagedPolicy
        if ($global:entries.Count -ne 258) {exit 31}
        $allow=@($global:entries.Values | Where-Object Action -eq 'Allow')
        if ($allow.Count -ne 1 -or $allow[0].Protocol -ne '6' -or
            $allow[0].RemotePort -ne '65535') {exit 32}
        Check-Set $allow[0].RemoteAddress @('10.0.0.1','2001:db8::1')
        foreach ($entry in $global:entries.Values) {
            Check-Set $entry.InterfaceAlias @('Ethernet','Wi-Fi')
            if ($entry.Program -ne 'C:\private\agy.exe') {exit 33}
        }
        $env:AG_OPERATION='check'
        switch ($env:DRIFT) {
          'address' {$allow[0].RemoteAddress='Any'}
          'package' {$allow[0].PackageFamilyName='restricted_abc123'}
          'platform' {$allow[0].Platform=@('10.0')}
          'missing-package' {$allow[0].PSObject.Properties.Remove('PackageFamilyName')}
          'missing-platform' {$allow[0].PSObject.Properties.Remove('Platform')}
          'reserved-alias' {
              $policy = ConvertFrom-Json -InputObject $env:AG_POLICY
              $policy.Aliases=@('aNy')
              $env:AG_POLICY = ConvertTo-Json $policy -Depth 10 -Compress
              $global:entries.Clear()
              $env:AG_OPERATION='add'
              try {Invoke-ManagedPolicy} catch {
                  if ($global:entries.Count) {exit 35}
                  exit 0
              }
              exit 36
          }
        }
        try {Invoke-ManagedPolicy} catch {exit 0}
        exit 34
        """
        kwargs["env"]["DRIFT"] = drift
        return native([*argv[:-1], store + script + exercise], **kwargs)

    monkeypatch.setattr(subprocess, "run", isolated)
    fw.run_rules(
        "add",
        [
            {
                "AG_GROUP": "AntigravityProxy-" + "a" * 32,
                "AG_ALIAS": alias,
                "AG_PROGRAM": r"C:\private\agy.exe",
                "AG_PINS": "10.0.0.1,2001:db8::1",
                "AG_PORT": "65535",
            }
            for alias in ("Ethernet", "Wi-Fi")
        ],
    )


def pinned():
    from antigravity_proxy.managed_proxy.windows_firewall import PinnedUpstream

    return PinnedUpstream((ip_address("192.0.2.7"),), 1080)


@pytest.mark.skipif(sys.platform != "win32", reason="native Windows directory sharing")
@pytest.mark.parametrize("junctions", [False, True], ids=["directory", "junction"])
def test_writable_entrypoint_component_rejects_spawn_and_releases_pins(
    tmp_path, junctions, windows_junction_chain
):
    import _winapi

    from antigravity_proxy.agy import process_registry

    canonical = tmp_path / "original" / "agy.exe"
    canonical.parent.mkdir()
    canonical.touch()
    intermediate = selected = canonical.parent
    if junctions:
        selected, intermediate = windows_junction_chain(canonical.parent)
    image = process_registry.AgyLaunchImage(
        selected / canonical.name, VerifiedAgy.capture(canonical)
    )
    # An existing FILE_WRITE_DATA handle may coexist with metadata-only checks.
    token = process_registry._launch_image.set(image)
    try:
        writer = _winapi.CreateFile(str(intermediate), 2, 7, 0, 3, 0x02200000, 0)
        try:
            with pytest.raises(ProxyError, match="proxy_helper_invalid"):
                with process_registry.pin_cli_image(canonical):
                    pytest.fail(
                        "native creation admitted a writable entrypoint component"
                    )
        finally:
            _winapi.CloseHandle(writer)
        with process_registry.pin_cli_image(canonical):
            with pytest.raises(PermissionError), canonical.open("r+b"):
                pass
    finally:
        process_registry._launch_image.reset(token)
    if junctions:
        selected.rmdir()
        intermediate.rmdir()
    canonical.rename(canonical.with_suffix(".released"))
    canonical.parent.rename(tmp_path / "released")


@pytest.fixture
def rules(tmp_path):
    from antigravity_proxy.managed_proxy.windows_firewall import WindowsGuard

    agy = tmp_path / "agy.exe"
    agy.touch()
    topology = {7: "Wi-Fi", 19: "Ethernet 2", 99: "AntigravityProxy"}
    calls = []
    reaped = []
    verified = VerifiedAgy.capture(agy)
    guard = WindowsGuard(
        lambda: verified,
        lambda: (99, topology.copy()),
        lambda: bool(reaped),
        UUID(int=43),
        lambda op, entries: calls.extend((op, entry) for entry in entries),
        upstream=lambda: pinned(),
    )
    return agy, topology, guard, calls, reaped


@pytest.mark.asyncio
async def test_file_replaced_after_verification_before_first_rule(tmp_path):
    from antigravity_proxy.managed_proxy.windows_firewall import WindowsGuard

    exe = tmp_path / "agy.exe"
    exe.write_bytes(b"verified")
    identity = VerifiedAgy.capture(exe)
    new = tmp_path / "replacement"
    new.write_bytes(b"other")
    new.replace(exe)
    run = Mock()
    guard = WindowsGuard(
        lambda: identity,
        lambda: (8, {8: "TUN", 6: "Ethernet"}),
        lambda: False,
        UUID(int=1),
        run,
        upstream=lambda: pinned(),
    )
    with pytest.raises(ProxyError, match="proxy_helper_invalid"):
        await guard.install(exe)
    run.assert_not_called()


@pytest.mark.asyncio
async def test_guard_blocks_only_exact_program_on_each_other_interface(rules):
    agy, _, guard, calls, reaped = rules
    await guard.install(agy)
    added = [env for op, env in calls if op == "add"]
    assert [(e["AG_ALIAS"], e["AG_PROGRAM"]) for e in added] == [
        ("Wi-Fi", str(agy)),
        ("Ethernet 2", str(agy)),
    ]
    await guard.install(agy)
    assert sum(op == "add" for op, _ in calls) == 2
    with pytest.raises(ProxyError):
        await guard.remove()
    assert all(op != "remove" for op, _ in calls)
    reaped.append(True)
    await guard.remove()
    assert calls[-1][0] == "remove"


@pytest.mark.parametrize(
    "alias",
    [
        "*",
        "Ethernet[12]",
        "Ethernet?",
        "Wi-Fi\n;whoami",
        "",
        "-All",
        "Any",
        "aNY",
        "ANY ",
    ],
)
@pytest.mark.asyncio
async def test_unrepresentable_interface_rejects_entire_batch(rules, alias):
    agy, topology, guard, calls, _ = rules
    topology[55] = alias
    with pytest.raises(ProxyError):
        await guard.install(agy)
    assert not calls


@pytest.mark.asyncio
async def test_other_program_or_unverified_same_name_never_receives_rules(rules):
    agy, _, guard, calls, _ = rules
    alt = agy.parent / "other" / "agy.exe"
    alt.parent.mkdir()
    alt.touch()
    for candidate in (alt, Path("agy.exe"), agy.with_name("other.exe")):
        with pytest.raises(ProxyError):
            await guard.install(candidate)
    assert not calls


@pytest.mark.parametrize("change", ["add", "rename", "remove"])
@pytest.mark.asyncio
async def test_live_rule_reconciliation_refuses_changed_topology(rules, change):
    agy, topology, guard, calls, _ = rules
    await guard.install(agy)
    previous = calls.copy()
    if change == "add":
        topology[9] = "USB"
    elif change == "rename":
        topology[7] = "Wireless"
    else:
        del topology[19]
    with pytest.raises(ProxyError, match="proxy_lost"):
        await guard.reconcile()
    assert calls == previous


def test_powershell_uses_system_binary_fixed_code_and_discards_output(monkeypatch):
    from antigravity_proxy.managed_proxy import windows_firewall as fw

    system = Path("C:/Windows/System32")
    monkeypatch.setattr(fw, "system_directory", lambda: system)
    run = Mock(return_value=subprocess.CompletedProcess([], 0))
    monkeypatch.setattr(subprocess, "run", run)
    fw.run_rules(
        "add",
        [
            {
                "AG_ALIAS": "Ethernet 2",
                "AG_PROGRAM": "C:/Priv/agy.exe",
                "AG_GROUP": "AntigravityProxy-" + "a" * 32,
                "AG_PINS": "192.0.2.7",
                "AG_PORT": "1080",
            }
        ],
    )
    args, kw = run.call_args
    argv = args[0]
    assert argv[0] == str(system / "WindowsPowerShell/v1.0/powershell.exe")
    assert "-NoProfile" in argv and "-NonInteractive" in argv
    cmd = " ".join(argv[argv.index("-Command") + 1 :])
    assert "New-NetFirewallRule" in cmd and "-Direction Outbound" in cmd
    assert "-Action $spec.Action" in cmd and "-Program $env:AG_PROGRAM" in cmd
    assert "-InterfaceAlias $policy.Aliases" in cmd and "Ethernet 2" not in cmd
    assert kw["stdout"] == kw["stderr"] == kw["stdin"] == subprocess.DEVNULL
    assert kw["shell"] is False
    run.return_value.returncode = 1
    with pytest.raises(ProxyError, match="^proxy_route_failed$"):
        fw.run_rules("remove", [{"AG_GROUP": "AntigravityProxy-" + "a" * 32}])


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell 5.1 parser")
@pytest.mark.parametrize("operation", ["add", "check", "remove"])
def test_native_parser_accepts_fixed_cmdlets_without_executing_them(
    operation, monkeypatch
):
    from antigravity_proxy.managed_proxy import windows_firewall as fw

    native_run = subprocess.run
    parse = (
        "$tokens=$null; $errors=$null; "
        "$null=[Management.Automation.Language.Parser]::ParseInput("
        "$env:AG_PARSE, [ref]$tokens, [ref]$errors); exit $errors.Count"
    )

    def parse_only(args, **kw):
        kw["env"]["AG_PARSE"] = args[-1]
        return native_run([*args[:-1], parse], **kw)

    monkeypatch.setattr(subprocess, "run", parse_only)
    values = {"AG_GROUP": "AntigravityProxy-" + "a" * 32}
    if operation != "remove":
        values.update(
            AG_PINS="192.0.2.7",
            AG_PORT="1080",
            AG_ALIAS="Wi-Fi",
            AG_PROGRAM=r"C:\private\agy.exe",
        )
    fw.run_rules(operation, [values])
