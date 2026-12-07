# This fixed script receives a generated rule group and validated policy as data.
function Check-Set($actual, $expected) {
    $left = @($actual | Sort-Object)
    $right = @($expected | Sort-Object)
    if ($left.Count -ne $right.Count -or
        ($left.Count -and (Compare-Object $left $right))) { throw 'policy mismatch' }
}

function Check-InterfaceAliases($aliases) {
    if ($null -eq $aliases -or @($aliases).Count -eq 0) { throw 'missing interface' }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($alias in $aliases) {
        if ($alias -isnot [string] -or $alias.Trim() -cne $alias -or
            $alias -ieq 'Any' -or $alias -cnotmatch '\A[\w(][\w .()#-]{0,254}\z' -or
            !$seen.Add($alias)) { throw 'invalid interface selector' }
    }
}

function Check-Profiles($profiles, $aliases) {
    Check-Set @($profiles | ForEach-Object Name) @('Domain', 'Private', 'Public')
    foreach ($profile in $profiles) {
        if ($profile.Enabled -ne 'True' -or $profile.AllowLocalFirewallRules -eq 'False') {
            throw 'profile unavailable'
        }
        foreach ($pattern in $profile.DisabledInterfaceAliases) {
            foreach ($alias in $aliases) {
                if ($pattern -eq 'Any' -or $alias -like $pattern) {
                    throw 'interface excluded'
                }
            }
        }
    }
}

function Check-Enforcement($states) {
    if ((@($states) -notcontains 'Enforced' -and @($states) -notcontains 'Full') -or
        @($states | Where-Object {$_ -notin @('Enforced','Full','ProfileInactive','InactiveProfile')}).Count) {
        throw 'rule unenforced'
    }
}

function Address-Key([string]$value) {
    if ($value -eq 'Any') { return 'Any' }
    if ($value.Contains('-')) {
        $lo, $hi = $value.Split('-')
        return ([ipaddress]$lo).ToString() + '-' + ([ipaddress]$hi).ToString()
    }
    if ($value.Contains('/')) {
        $ip, $length = $value.Split('/')
        $lo = ([ipaddress]$ip).GetAddressBytes()
        $hi = $lo.Clone()
        $bits = [int]$length
        if ($bits -lt 0 -or $bits -gt $lo.Length * 8) { throw 'bad prefix' }
        for ($n = $bits; $n -lt $lo.Length * 8; $n++) {
            $index = [int][Math]::Floor($n / 8)
            $mask = 1 -shl (7 - $n % 8)
            $lo[$index] = $lo[$index] -band (255 -bxor $mask)
            $hi[$index] = $hi[$index] -bor $mask
        }
        return [ipaddress]::new($lo).ToString() + '-' + [ipaddress]::new($hi).ToString()
    }
    $ip = ([ipaddress]$value).ToString()
    return $ip + '-' + $ip
}

function Check-Filters($spec, [int]$expectedProtocol, $address, $port) {
    $aliases = @{TCP=6; UDP=17; ICMPv4=1; ICMPv6=58; IGMP=2; GRE=47;
                 IPv6=41; AH=51; ESP=50; HOPOPT=0; ICMP=1}
    $protocol = [string]$port.Protocol
    if ($aliases.ContainsKey($protocol)) { $protocol = $aliases[$protocol] }
    if ($null -eq $port -or $null -eq $address -or
        $protocol -notmatch '^\d{1,3}$' -or [int]$protocol -ne $expectedProtocol) {
        throw 'protocol mismatch'
    }
    Check-Set $address.LocalAddress @('Any')
    Check-Set @($address.RemoteAddress | ForEach-Object {Address-Key $_}) @(
        $spec.Addresses | ForEach-Object {Address-Key $_}
    )
    Check-Set $port.LocalPort @('Any')
    Check-Set $port.RemotePort $spec.Ports
    Check-Set $port.IcmpType @('Any')
    Check-Set $port.DynamicTarget @('Any')
}

function Filter-Index($rows, $wanted) {
    $index = @{}
    foreach ($row in $rows) {
        if ($wanted.ContainsKey($row.InstanceID)) { $index.Add($row.InstanceID, $row) }
    }
    if ($index.Count -ne $wanted.Count) { throw 'missing filter' }
    return $index
}

function Invoke-ManagedPolicy {
    if ($env:AG_OPERATION -eq 'remove') {
        if (@(NetSecurity\Get-NetFirewallRule -PolicyStore PersistentStore |
                Where-Object Group -eq $env:AG_GROUP).Count) {
            NetSecurity\Remove-NetFirewallRule -PolicyStore PersistentStore -Group $env:AG_GROUP -Confirm:$false
        }
        foreach ($store in @('PersistentStore','ActiveStore')) {
            if (@(NetSecurity\Get-NetFirewallRule -PolicyStore $store |
                    Where-Object Group -eq $env:AG_GROUP).Count) { throw 'group remains' }
        }
        return
    }
    $policy = ConvertFrom-Json -InputObject $env:AG_POLICY
    Check-InterfaceAliases $policy.Aliases
    Check-Profiles @(NetSecurity\Get-NetFirewallProfile -PolicyStore ActiveStore) $policy.Aliases
    $wanted = @{}
    foreach ($spec in $policy.Filters) {
        foreach ($protocol in $spec.Protocols) {
            $name = $env:AG_GROUP + '-' + $spec.Key + '-' + $protocol
            $wanted.Add($name, @{Spec=$spec; Protocol=$protocol})
            if ($env:AG_OPERATION -eq 'add') {
                $options = @{Protocol=[string]$protocol; RemoteAddress=$spec.Addresses}
                if ($protocol -eq 6) { $options.RemotePort = $spec.Ports }
                NetSecurity\New-NetFirewallRule -PolicyStore PersistentStore -Name $name -DisplayName $name -Group $env:AG_GROUP -Direction Outbound -Action $spec.Action -Enabled True -Profile Any -Program $env:AG_PROGRAM -InterfaceAlias $policy.Aliases @options | Out-Null
            }
        }
    }
    $rules = @(NetSecurity\Get-NetFirewallRule -PolicyStore ActiveStore -Group $env:AG_GROUP)
    Check-Set @($rules | ForEach-Object Name) @($wanted.Keys)
    # Each ActiveStore filter has its parent rule's InstanceID. One native store
    # read per class avoids a CIM process round trip per rule per association.
    $apps = Filter-Index @(NetSecurity\Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -All) $wanted
    $interfaces = Filter-Index @(NetSecurity\Get-NetFirewallInterfaceFilter -PolicyStore ActiveStore -All) $wanted
    $addresses = Filter-Index @(NetSecurity\Get-NetFirewallAddressFilter -PolicyStore ActiveStore -All) $wanted
    $ports = Filter-Index @(NetSecurity\Get-NetFirewallPortFilter -PolicyStore ActiveStore -All) $wanted
    $services = Filter-Index @(NetSecurity\Get-NetFirewallServiceFilter -PolicyStore ActiveStore -All) $wanted
    $types = Filter-Index @(NetSecurity\Get-NetFirewallInterfaceTypeFilter -PolicyStore ActiveStore -All) $wanted
    $security = Filter-Index @(NetSecurity\Get-NetFirewallSecurityFilter -PolicyStore ActiveStore -All) $wanted
    foreach ($r in $rules) {
        $id = $r.Name
        $expected = $wanted[$id]
        $securityFilter = $security[$id]
        if ($r.InstanceID -ne $id -or $r.Group -ne $env:AG_GROUP -or
            $null -eq $r.PSObject.Properties['PackageFamilyName'] -or
            ![string]::IsNullOrEmpty($r.PackageFamilyName) -or
            $null -eq $r.PSObject.Properties['Platform'] -or
            ($null -ne $r.Platform -and @($r.Platform).Count -ne 0) -or
            $r.PrimaryStatus -ne 'OK' -or
            $r.Enabled -ne 'True' -or $r.Action -ne $expected.Spec.Action -or
            $r.Direction -ne 'Outbound' -or $r.Profile -ne 'Any' -or
            $r.RemoteDynamicKeywordAddresses -or $r.PolicyAppId -or
            $securityFilter.Authentication -ne 'NotRequired' -or
            $securityFilter.Encryption -ne 'NotRequired' -or
            [string]$securityFilter.OverrideBlockRules -ne 'False' -or
            $securityFilter.LocalUser -ne 'Any' -or $securityFilter.RemoteUser -ne 'Any' -or
            $securityFilter.RemoteMachine -ne 'Any' -or
            $apps[$id].Program -ne $env:AG_PROGRAM -or
            ($apps[$id].Package -and $apps[$id].Package -ne 'Any') -or
            $services[$id].Service -ne 'Any' -or $types[$id].InterfaceType -ne 'Any') {
            throw 'rule mismatch'
        }
        Check-Enforcement $r.EnforcementStatus
        Check-InterfaceAliases $interfaces[$id].InterfaceAlias
        Check-Set $interfaces[$id].InterfaceAlias $policy.Aliases
        Check-Filters $expected.Spec $expected.Protocol $addresses[$id] $ports[$id]
    }
    Check-Profiles @(NetSecurity\Get-NetFirewallProfile -PolicyStore ActiveStore) $policy.Aliases
}
