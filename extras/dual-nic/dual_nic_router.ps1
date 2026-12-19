#Requires -Version 5.1
<#
.SYNOPSIS
    Dual-NIC split routing for multi-homed Windows workstations.

.DESCRIPTION
    Typical scenario: the workstation is connected to an internal LAN through a
    secondary adapter and to an external uplink through a primary adapter.

    Windows picks the default route by total metric (route metric + interface
    metric). A wired secondary adapter usually has a low automatic metric, so it
    can silently take over the default route and send all traffic into the LAN.

    This script:
      1. Gives the secondary adapter a high interface metric (and optionally the
         primary adapter a low one), so the default route stays on the primary.
      2. Pins selected IPv4 host routes (/32, e.g. specific DNS resolvers) or
         subnet routes (CIDR, e.g. internal LAN ranges) to the secondary
         adapter's gateway.
      3. Optionally removes the IPv6 default route (::/0) learned on the
         secondary adapter.

    Before any change, "apply" writes a snapshot (original interface metric
    settings, routes it is about to replace, IPv6 default routes it is about to
    remove) to dual_nic_state.json next to this script, atomically. "rollback"
    reads that snapshot, removes the pinned routes, restores replaced routes,
    removed IPv6 default routes and the original metric settings, then deletes
    the snapshot.

.PARAMETER Action
    status    Show adapters, interface metrics, default routes and pinned routes (read-only).
    apply     Snapshot, then apply metrics and pinned routes.
    rollback  Undo the last apply using dual_nic_state.json.

.PARAMETER ConfigPath
    JSON config file. Defaults to dual_nic_config.json next to this script.
    Copy dual_nic_config.example.json to dual_nic_config.json and edit it.

.PARAMETER DryRun
    Print the planned changes without touching the routing table or writing state.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action status
    powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action apply -DryRun
    powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action apply
    powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action rollback
#>

[CmdletBinding()]
param(
    [ValidateSet('status', 'apply', 'rollback')]
    [string]$Action = 'status',

    [string]$ConfigPath = '',

    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $ConfigPath) { $ConfigPath = Join-Path $ScriptDir 'dual_nic_config.json' }
$StatePath = Join-Path $ScriptDir 'dual_nic_state.json'

# ---------------------------------------------------------------- output

function Write-Head($text) {
    Write-Host ''
    Write-Host ('=' * 64) -ForegroundColor DarkCyan
    Write-Host "  $text" -ForegroundColor Cyan
    Write-Host ('=' * 64) -ForegroundColor DarkCyan
}
function Write-Ok($text)   { Write-Host "  [OK]    $text" -ForegroundColor Green }
function Write-Warn2($text){ Write-Host "  [WARN]  $text" -ForegroundColor Yellow }
function Write-Err2($text) { Write-Host "  [ERROR] $text" -ForegroundColor Red }
function Write-Info($text) { Write-Host "          $text" -ForegroundColor Gray }
function Write-Plan($text) { Write-Host "  [PLAN]  $text" -ForegroundColor Magenta }

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ---------------------------------------------------------------- helpers

function ConvertTo-NormalizedPrefix([string]$prefix) {
    # "203.0.113.53" -> "203.0.113.53/32"; validates IPv4 + prefix length and
    # normalizes to the network address so comparisons match Windows.
    $p = $prefix.Trim()
    if ($p -notmatch '/') { $p = "$p/32" }
    $parts = $p.Split('/')
    $ip = $null
    if ($parts.Count -ne 2 -or
        -not [System.Net.IPAddress]::TryParse($parts[0], [ref]$ip) -or
        $ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "Invalid IPv4 prefix: '$prefix'"
    }
    $len = 0
    if (-not [int]::TryParse($parts[1], [ref]$len) -or $len -lt 0 -or $len -gt 32) {
        throw "Invalid prefix length in '$prefix'"
    }
    $bytes = $ip.GetAddressBytes()
    [uint32]$val = ([uint32]$bytes[0] -shl 24) -bor ([uint32]$bytes[1] -shl 16) -bor ([uint32]$bytes[2] -shl 8) -bor [uint32]$bytes[3]
    [uint32]$mask = if ($len -eq 0) { 0 } else { [uint32]([uint32]::MaxValue -shl (32 - $len)) }
    [uint32]$net = $val -band $mask
    $norm = '{0}.{1}.{2}.{3}' -f (($net -shr 24) -band 255), (($net -shr 16) -band 255), (($net -shr 8) -band 255), ($net -band 255)
    return "$norm/$len"
}

function Read-Config {
    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        throw "Config file not found: $ConfigPath (copy dual_nic_config.example.json to dual_nic_config.json)"
    }
    $raw = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8
    $cfg = $raw | ConvertFrom-Json

    if (-not $cfg.primary_adapter)   { throw "Config: 'primary_adapter' is required" }
    if (-not $cfg.secondary_adapter) { throw "Config: 'secondary_adapter' is required" }
    if ($cfg.primary_adapter -eq $cfg.secondary_adapter) {
        throw "Config: primary_adapter and secondary_adapter must be different"
    }
    foreach ($k in @('primary_metric', 'secondary_metric', 'route_metric')) {
        $v = $cfg.$k
        if ($null -ne $v -and "$v" -ne '') {
            $n = 0
            if (-not [int]::TryParse("$v", [ref]$n) -or $n -lt 1 -or $n -gt 9999) {
                throw "Config: '$k' must be an integer between 1 and 9999"
            }
        }
    }
    if ($null -eq $cfg.secondary_metric -or "$cfg.secondary_metric" -eq '') {
        $cfg | Add-Member -NotePropertyName secondary_metric -NotePropertyValue 9000 -Force
    }
    if ($null -eq $cfg.route_metric -or "$cfg.route_metric" -eq '') {
        $cfg | Add-Member -NotePropertyName route_metric -NotePropertyValue 1 -Force
    }
    if ($cfg.secondary_gateway) {
        $gw = $null
        if (-not [System.Net.IPAddress]::TryParse("$($cfg.secondary_gateway)", [ref]$gw) -or
            $gw.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
            throw "Config: 'secondary_gateway' is not a valid IPv4 address"
        }
    }
    $pins = @()
    foreach ($p in @($cfg.pinned_prefixes)) {
        if ($p) { $pins += (ConvertTo-NormalizedPrefix "$p") }
    }
    $cfg | Add-Member -NotePropertyName pinned_prefixes -NotePropertyValue $pins -Force
    return $cfg
}

function Get-IPInterfaceSafe([string]$alias) {
    return Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Select-Object -First 1
}

function Get-DefaultGateway([string]$alias) {
    $r = Get-NetRoute -InterfaceAlias $alias -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Sort-Object RouteMetric | Select-Object -First 1
    if ($r) { return $r.NextHop }
    return $null
}

function Resolve-SecondaryGateway($cfg) {
    if ($cfg.secondary_gateway) { return "$($cfg.secondary_gateway)" }
    return Get-DefaultGateway $cfg.secondary_adapter
}

function Get-RoutesForPrefix([string]$prefix) {
    return @(Get-NetRoute -DestinationPrefix $prefix -AddressFamily IPv4 -ErrorAction SilentlyContinue)
}

function Write-JsonAtomic([string]$path, $obj) {
    $tmp = "$path.tmp"
    $json = $obj | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $path -Force
}

function Get-MetricSnapshot([string]$alias) {
    $i = Get-IPInterfaceSafe $alias
    if (-not $i) { return $null }
    return [ordered]@{
        alias            = $alias
        interface_metric = [int]$i.InterfaceMetric
        automatic_metric = "$($i.AutomaticMetric)"
    }
}

function Restore-Metric($snap) {
    if (-not $snap) { return }
    if ($snap.automatic_metric -eq 'Enabled') {
        Set-NetIPInterface -InterfaceAlias $snap.alias -AddressFamily IPv4 -AutomaticMetric Enabled -ErrorAction Stop
        Write-Ok "$($snap.alias): automatic metric restored"
    } else {
        Set-NetIPInterface -InterfaceAlias $snap.alias -AddressFamily IPv4 -InterfaceMetric ([int]$snap.interface_metric) -ErrorAction Stop
        Write-Ok "$($snap.alias): interface metric restored to $($snap.interface_metric)"
    }
}

# ---------------------------------------------------------------- status

function Show-Status($cfg) {
    Write-Head 'Dual-NIC routing status'

    Write-Host '  [Adapters / interface metric]' -ForegroundColor White
    foreach ($pair in @(@('primary', $cfg.primary_adapter), @('secondary', $cfg.secondary_adapter))) {
        $role = $pair[0]; $alias = $pair[1]
        $ad = Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue
        $ip = Get-IPInterfaceSafe $alias
        $status = if ($ad) { $ad.Status } else { 'not found' }
        $metric = if ($ip) { "$($ip.InterfaceMetric) (automatic: $($ip.AutomaticMetric))" } else { '-' }
        $gw = Get-DefaultGateway $alias
        Write-Host ("    {0,-10} {1,-16} {2,-14} metric {3,-28} gateway {4}" -f $role, $alias, $status, $metric, $(if ($gw) { $gw } else { '-' }))
    }

    Write-Host ''
    Write-Host '  [IPv4 default routes]  (lowest total metric wins)' -ForegroundColor White
    $defs = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    $rows = foreach ($r in $defs) {
        $m = (Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).InterfaceMetric
        [PSCustomObject]@{ Alias = $r.InterfaceAlias; NextHop = $r.NextHop; Total = [int]$r.RouteMetric + [int]$m }
    }
    $rows = @($rows | Sort-Object Total)
    $first = $true
    foreach ($r in $rows) {
        $mark = if ($first) { '  <- active' } else { '' }
        $first = $false
        Write-Host ("    {0,-16} gateway {1,-16} total metric {2}{3}" -f $r.Alias, $r.NextHop, $r.Total, $mark)
    }
    if ($rows.Count -gt 0 -and $rows[0].Alias -ne $cfg.primary_adapter) {
        Write-Warn2 "Active default route is not on primary adapter '$($cfg.primary_adapter)'"
    }

    Write-Host ''
    Write-Host '  [IPv6 default routes]' -ForegroundColor White
    $v6 = @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
    if ($v6.Count -eq 0) { Write-Info 'none' }
    foreach ($r in $v6) {
        Write-Host ("    {0,-16} gateway {1,-30} route metric {2}" -f $r.InterfaceAlias, $r.NextHop, $r.RouteMetric)
    }

    Write-Host ''
    Write-Host '  [Pinned routes]' -ForegroundColor White
    if (@($cfg.pinned_prefixes).Count -eq 0) { Write-Info 'no pinned_prefixes configured' }
    foreach ($p in @($cfg.pinned_prefixes)) {
        $rs = Get-RoutesForPrefix $p
        if ($rs.Count -eq 0) {
            Write-Host ("    {0,-20} (not present)" -f $p)
            continue
        }
        foreach ($r in $rs) {
            $mark = if ($r.InterfaceAlias -eq $cfg.secondary_adapter) { '  <- via secondary' } else { '' }
            Write-Host ("    {0,-20} -> {1,-16} gateway {2,-16} metric {3}{4}" -f $p, $r.InterfaceAlias, $r.NextHop, $r.RouteMetric, $mark)
        }
    }

    Write-Host ''
    if (Test-Path -LiteralPath $StatePath) {
        Write-Info "State snapshot present: $StatePath (rollback will restore it)"
    } else {
        Write-Info 'No state snapshot (split routing not applied by this script)'
    }
}

# ---------------------------------------------------------------- apply

function Invoke-Apply($cfg) {
    Write-Head $(if ($DryRun) { 'Apply dual-NIC split routing (DRY RUN)' } else { 'Apply dual-NIC split routing' })

    if ((Test-Path -LiteralPath $StatePath) -and -not $DryRun) {
        Write-Err2 "State snapshot already exists: $StatePath"
        Write-Info 'Run -Action rollback first, so the original settings are not overwritten by an already-applied state.'
        exit 1
    }
    foreach ($alias in @($cfg.primary_adapter, $cfg.secondary_adapter)) {
        if (-not (Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue)) {
            throw "Adapter '$alias' not found. Check primary_adapter / secondary_adapter (Get-NetAdapter lists names)."
        }
    }

    $pins = @($cfg.pinned_prefixes)
    $gw = Resolve-SecondaryGateway $cfg
    if ($pins.Count -gt 0 -and -not $gw) {
        throw "No gateway found on secondary adapter '$($cfg.secondary_adapter)'. Connect it first or set 'secondary_gateway' in the config."
    }

    # ---- snapshot (before any change) ----
    $ifaces = @()
    foreach ($alias in @($cfg.primary_adapter, $cfg.secondary_adapter)) {
        $s = Get-MetricSnapshot $alias
        if ($s) { $ifaces += $s }
    }
    $state = [ordered]@{
        version               = 1
        created_at            = (Get-Date).ToString('o')
        primary_adapter       = $cfg.primary_adapter
        secondary_adapter     = $cfg.secondary_adapter
        interfaces            = $ifaces
        pinned_routes         = @()
        replaced_routes       = @()
        removed_ipv6_defaults = @()
    }

    $desired = @()
    foreach ($p in $pins) {
        $existing = Get-RoutesForPrefix $p
        $already = $false
        foreach ($e in $existing) {
            if ($e.InterfaceAlias -eq $cfg.secondary_adapter -and $e.NextHop -eq $gw) {
                $already = $true
            } else {
                $state.replaced_routes += [ordered]@{
                    destination_prefix = $p
                    interface_alias    = $e.InterfaceAlias
                    interface_index    = [int]$e.InterfaceIndex
                    next_hop           = $e.NextHop
                    route_metric       = [int]$e.RouteMetric
                }
            }
        }
        if (-not $already) {
            $desired += [PSCustomObject]@{ Prefix = $p; Gateway = $gw }
            $state.pinned_routes += [ordered]@{
                destination_prefix = $p
                interface_alias    = $cfg.secondary_adapter
                next_hop           = $gw
                route_metric       = [int]$cfg.route_metric
            }
        }
    }

    $removeV6 = [bool]$cfg.remove_secondary_ipv6_default_route
    $v6 = @()
    if ($removeV6) {
        $v6 = @(Get-NetRoute -DestinationPrefix '::/0' -InterfaceAlias $cfg.secondary_adapter -ErrorAction SilentlyContinue)
        foreach ($r in $v6) {
            $state.removed_ipv6_defaults += [ordered]@{
                interface_alias = $r.InterfaceAlias
                interface_index = [int]$r.InterfaceIndex
                next_hop        = $r.NextHop
                route_metric    = [int]$r.RouteMetric
            }
        }
    }

    if ($DryRun) {
        Write-Plan "snapshot original metrics/routes -> $StatePath"
    } else {
        Write-JsonAtomic $StatePath $state
        Write-Ok "snapshot saved -> $StatePath"
    }

    # ---- 1. interface metrics ----
    Write-Host ''
    Write-Host '  [1/4] Interface metrics' -ForegroundColor White
    $metricPlan = @(
        @{ Alias = $cfg.secondary_adapter; Metric = $cfg.secondary_metric },
        @{ Alias = $cfg.primary_adapter;   Metric = $cfg.primary_metric }
    )
    foreach ($m in $metricPlan) {
        if ($null -eq $m.Metric -or "$($m.Metric)" -eq '') {
            Write-Info "$($m.Alias): metric left unchanged"
            continue
        }
        if ($DryRun) {
            Write-Plan "Set-NetIPInterface '$($m.Alias)' -InterfaceMetric $($m.Metric)"
        } else {
            Set-NetIPInterface -InterfaceAlias $m.Alias -AddressFamily IPv4 -InterfaceMetric ([int]$m.Metric) -ErrorAction Stop
            Write-Ok "$($m.Alias): interface metric -> $($m.Metric)"
        }
    }

    # ---- 2. pinned routes ----
    Write-Host ''
    Write-Host '  [2/4] Pinned routes via secondary gateway' -ForegroundColor White
    foreach ($rp in @($state.replaced_routes)) {
        if ($DryRun) {
            Write-Plan "remove existing $($rp.destination_prefix) via $($rp.interface_alias) (gateway $($rp.next_hop)); restored on rollback"
        } else {
            Remove-NetRoute -DestinationPrefix $rp.destination_prefix -InterfaceIndex $rp.interface_index `
                -NextHop $rp.next_hop -Confirm:$false -ErrorAction SilentlyContinue
            Write-Info "removed existing $($rp.destination_prefix) via $($rp.interface_alias) (saved for rollback)"
        }
    }
    foreach ($d in $desired) {
        if ($DryRun) {
            Write-Plan "New-NetRoute $($d.Prefix) -InterfaceAlias '$($cfg.secondary_adapter)' -NextHop $($d.Gateway) -RouteMetric $($cfg.route_metric)"
        } else {
            New-NetRoute -DestinationPrefix $d.Prefix -InterfaceAlias $cfg.secondary_adapter `
                -NextHop $d.Gateway -RouteMetric ([int]$cfg.route_metric) -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
            Write-Ok "$($d.Prefix) -> $($cfg.secondary_adapter) (gateway $($d.Gateway))"
        }
    }
    if ($pins.Count -eq 0) { Write-Info 'no pinned_prefixes configured' }
    elseif ($desired.Count -eq 0) { Write-Ok 'all pinned routes already point to the secondary gateway' }

    # ---- 3. IPv6 default route on secondary ----
    Write-Host ''
    Write-Host '  [3/4] IPv6 default route on secondary' -ForegroundColor White
    if (-not $removeV6) {
        Write-Info 'remove_secondary_ipv6_default_route is off, skipped'
    } elseif ($v6.Count -eq 0) {
        Write-Ok 'no IPv6 default route on secondary'
    } else {
        foreach ($r in $v6) {
            if ($DryRun) {
                Write-Plan "Remove-NetRoute ::/0 on '$($r.InterfaceAlias)' (gateway $($r.NextHop))"
            } else {
                Remove-NetRoute -DestinationPrefix '::/0' -InterfaceIndex $r.InterfaceIndex `
                    -NextHop $r.NextHop -Confirm:$false -ErrorAction SilentlyContinue
                Write-Ok "removed ::/0 on $($r.InterfaceAlias)"
            }
        }
        if (-not $DryRun) {
            Write-Info 'Note: the router may re-advertise ::/0 later (Router Advertisement).'
        }
    }

    # ---- 4. verify ----
    Write-Host ''
    Write-Host '  [4/4] Verify' -ForegroundColor White
    if ($DryRun) {
        Write-Info 'dry run: nothing was changed'
    } else {
        Show-Status $cfg
    }
}

# ---------------------------------------------------------------- rollback

function Invoke-Rollback {
    Write-Head $(if ($DryRun) { 'Rollback dual-NIC split routing (DRY RUN)' } else { 'Rollback dual-NIC split routing' })

    if (-not (Test-Path -LiteralPath $StatePath)) {
        Write-Warn2 "No state snapshot found: $StatePath"
        Write-Info 'Nothing to roll back.'
        return
    }
    $state = Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8 | ConvertFrom-Json

    # ---- 1. remove pinned routes added by apply ----
    Write-Host ''
    Write-Host '  [1/4] Remove pinned routes' -ForegroundColor White
    $pinned = @($state.pinned_routes | Where-Object { $_ })
    if ($pinned.Count -eq 0) { Write-Info 'none' }
    foreach ($p in $pinned) {
        $rs = @(Get-RoutesForPrefix $p.destination_prefix | Where-Object {
            $_.InterfaceAlias -eq $p.interface_alias -and $_.NextHop -eq $p.next_hop })
        if ($rs.Count -eq 0) {
            Write-Info "$($p.destination_prefix) already gone"
            continue
        }
        foreach ($r in $rs) {
            if ($DryRun) {
                Write-Plan "Remove-NetRoute $($p.destination_prefix) on '$($r.InterfaceAlias)' (gateway $($r.NextHop))"
            } else {
                Remove-NetRoute -DestinationPrefix $p.destination_prefix -InterfaceIndex $r.InterfaceIndex `
                    -NextHop $r.NextHop -Confirm:$false -ErrorAction SilentlyContinue
                Write-Ok "removed $($p.destination_prefix) on $($r.InterfaceAlias)"
            }
        }
    }

    # ---- 2. restore routes that apply replaced ----
    Write-Host ''
    Write-Host '  [2/4] Restore replaced routes' -ForegroundColor White
    $replaced = @($state.replaced_routes | Where-Object { $_ })
    if ($replaced.Count -eq 0) { Write-Info 'none' }
    foreach ($rp in $replaced) {
        $exists = @(Get-RoutesForPrefix $rp.destination_prefix | Where-Object {
            $_.InterfaceAlias -eq $rp.interface_alias -and $_.NextHop -eq $rp.next_hop })
        if ($exists.Count -gt 0) { Write-Info "$($rp.destination_prefix) via $($rp.interface_alias) already present"; continue }
        if ($DryRun) {
            Write-Plan "New-NetRoute $($rp.destination_prefix) -InterfaceAlias '$($rp.interface_alias)' -NextHop $($rp.next_hop) -RouteMetric $($rp.route_metric)"
        } else {
            try {
                New-NetRoute -DestinationPrefix $rp.destination_prefix -InterfaceAlias $rp.interface_alias `
                    -NextHop $rp.next_hop -RouteMetric ([int]$rp.route_metric) -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
                Write-Ok "restored $($rp.destination_prefix) via $($rp.interface_alias)"
            } catch {
                Write-Warn2 "could not restore $($rp.destination_prefix) via $($rp.interface_alias): $_"
            }
        }
    }

    # ---- 3. restore removed IPv6 default routes ----
    Write-Host ''
    Write-Host '  [3/4] Restore removed IPv6 default routes' -ForegroundColor White
    $v6 = @($state.removed_ipv6_defaults | Where-Object { $_ })
    if ($v6.Count -eq 0) { Write-Info 'none' }
    foreach ($r in $v6) {
        $exists = @(Get-NetRoute -DestinationPrefix '::/0' -InterfaceAlias $r.interface_alias -ErrorAction SilentlyContinue |
            Where-Object { $_.NextHop -eq $r.next_hop })
        if ($exists.Count -gt 0) { Write-Info "::/0 on $($r.interface_alias) already present"; continue }
        if ($DryRun) {
            Write-Plan "New-NetRoute ::/0 -InterfaceAlias '$($r.interface_alias)' -NextHop $($r.next_hop)"
        } else {
            try {
                New-NetRoute -DestinationPrefix '::/0' -InterfaceAlias $r.interface_alias `
                    -NextHop $r.next_hop -RouteMetric ([int]$r.route_metric) -ErrorAction Stop | Out-Null
                Write-Ok "restored ::/0 on $($r.interface_alias)"
            } catch {
                Write-Warn2 "could not restore ::/0 on $($r.interface_alias) (the router usually re-advertises it): $_"
            }
        }
    }

    # ---- 4. restore interface metrics, drop snapshot ----
    Write-Host ''
    Write-Host '  [4/4] Restore interface metrics' -ForegroundColor White
    foreach ($snap in @($state.interfaces | Where-Object { $_ })) {
        if ($DryRun) {
            if ($snap.automatic_metric -eq 'Enabled') {
                Write-Plan "Set-NetIPInterface '$($snap.alias)' -AutomaticMetric Enabled"
            } else {
                Write-Plan "Set-NetIPInterface '$($snap.alias)' -InterfaceMetric $($snap.interface_metric)"
            }
        } else {
            try { Restore-Metric $snap } catch { Write-Warn2 "could not restore metric on $($snap.alias): $_" }
        }
    }

    Write-Host ''
    if ($DryRun) {
        Write-Info "dry run: nothing was changed; snapshot $StatePath kept"
    } else {
        Remove-Item -LiteralPath $StatePath -Force
        Write-Ok "snapshot removed: $StatePath"
        Write-Ok 'rollback complete'
    }
}

# ---------------------------------------------------------------- main

try {
    if ($Action -in @('apply', 'rollback') -and -not $DryRun -and -not (Test-IsAdmin)) {
        Write-Err2 'Administrator rights are required for apply / rollback (use -DryRun to preview without them).'
        exit 1
    }

    switch ($Action) {
        'status'   { Show-Status (Read-Config) }
        'apply'    { Invoke-Apply (Read-Config) }
        'rollback' { Invoke-Rollback }
    }
} catch {
    Write-Err2 $_.Exception.Message
    exit 1
}
