#Requires -Version 5.1
<#
.SYNOPSIS
    Dual-NIC split routing for multi-homed Windows workstations (Experimental).

.DESCRIPTION
    Typical scenario: the workstation is connected to an internal LAN through a
    secondary adapter and to an external uplink through a primary adapter.

    This script:
      1. Gives the secondary adapter a high interface metric (and optionally the
         primary adapter a low one), so the default route stays on the primary.
      2. Pins selected IPv4 host routes (/32, e.g. specific DNS resolvers) or
         subnet routes (CIDR, e.g. internal LAN ranges) to the secondary
         adapter's gateway, refusing to silently overwrite pre-existing
         conflicting routes.
      3. Keeps dynamic IPv6 default route removal disabled in this experimental
         release until real Windows RA/DHCP restoration semantics are verified.

    Safety guarantees:
      - Acquires an OS-held exclusive file-handle lock (.dual_nic_router.lock,
        FileShare.None) for apply and rollback; the kernel releases the lock
        immediately if a process crashes, so leftover files never wedge recovery.
      - Before any change (and during -DryRun), "apply" snapshots both adapters'
        IPv4 settings and distinct InterfaceGuids to dual_nic_state.json (schema
        version 3 with pre-write applying transaction states), runs a full
        in-memory JSON round-trip Assert-ValidState check before touching the OS,
        and writes the initial snapshot using a non-overwriting atomic move.
      - "rollback" validates schema version 3 (refusing automatic rollback on
        legacy version 2 snapshots while preserving them for manual inspection),
        resolves adapters strictly by InterfaceGuid with zero alias fallback,
        never skips applying/unknown entries, refuses to blindly overwrite
        externally modified metrics (checking both AutomaticMetric and value),
        distinguishes ABSENT from UNKNOWN query failures, runs an independent
        post-rollback verification pass (Test-RestoredState), and deletes
        dual_nic_state.json ONLY when all steps succeed AND verification passes.

    Exit codes:
      0 - Completed cleanly (or nothing to roll back when no snapshot exists).
      1 - Config, environment, privilege, lock contention, schema, or runtime error.
      2 - Partial rollback failure, pending applying/unknown item, or post-rollback
          verification failure (snapshot PRESERVED; system may still be modified).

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
$LockPath  = Join-Path $ScriptDir '.dual_nic_router.lock'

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

function Assert-NetCmdletsAvailable {
    $required = @(
        'Get-NetAdapter',
        'Get-NetIPInterface',
        'Get-NetRoute',
        'New-NetRoute',
        'Remove-NetRoute',
        'Set-NetIPInterface'
    )
    $missing = @()
    foreach ($name in $required) {
        if (-not (Get-Command -Name $name -ErrorAction SilentlyContinue)) {
            $missing += $name
        }
    }
    if ($missing.Count -gt 0) {
        throw "Required Windows networking cmdlets are unavailable: $($missing -join ', ')"
    }
}

# ---------------------------------------------------------------- locking

function Enter-OperationLock {
    $fs = $null
    try {
        $fs = [System.IO.File]::Open(
            $LockPath,
            [System.IO.FileMode]::OpenOrCreate,
            [System.IO.FileAccess]::ReadWrite,
            [System.IO.FileShare]::None
        )
        $fs.SetLength(0)
        $bytes = [System.Text.Encoding]::UTF8.GetBytes("pid=$PID;action=$Action;at=$((Get-Date).ToString('o'))")
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush()
        return $fs
    } catch {
        if ($null -ne $fs) {
            try { $fs.Dispose() } catch { }
        }
        throw "Another dual_nic_router operation holds lock '$LockPath' (or lockfile cannot be opened): $($_.Exception.Message)"
    }
}

function Exit-OperationLock($handle) {
    if ($null -ne $handle) {
        try {
            $handle.Dispose()
        } catch {
            Write-Warn2 "Failed to release operation lock '$LockPath': $($_.Exception.Message)"
        }
    }
}

function Test-OperationLockHeld {
    if (-not (Test-Path -LiteralPath $LockPath)) {
        return $false
    }
    $probe = $null
    try {
        $probe = [System.IO.File]::Open(
            $LockPath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::ReadWrite,
            [System.IO.FileShare]::None
        )
        return $false
    } catch {
        return $true
    } finally {
        if ($null -ne $probe) {
            try { $probe.Dispose() } catch { }
        }
    }
}

# ---------------------------------------------------------------- validation helpers

function Test-StrictInt($val, [int]$min = 1, [int]$max = [int]::MaxValue) {
    if ($null -eq $val) { return $false }
    if ($val -is [bool]) { return $false }
    if (($val -is [byte]) -or ($val -is [sbyte]) -or ($val -is [int16]) -or ($val -is [uint16]) -or ($val -is [int]) -or ($val -is [uint32]) -or ($val -is [long])) {
        $n = [long]$val
        return ($n -ge $min -and $n -le $max)
    }
    if ($val -is [uint64]) {
        if ($max -lt 0) { return $false }
        $low = if ($min -gt 0) { [uint64]$min } else { [uint64]0 }
        return ($val -ge $low -and $val -le [uint64]$max)
    }
    return $false
}

function Test-ValidGuid($val) {
    if ($null -eq $val) { return $false }
    $s = "$val".Trim()
    if (-not $s) { return $false }
    $g = [Guid]::Empty
    if (-not [Guid]::TryParse($s, [ref]$g)) { return $false }
    return ($g -ne [Guid]::Empty)
}

function ConvertTo-NormalizedGuid($val) {
    $g = [Guid]::Empty
    if ($null -eq $val -or -not [Guid]::TryParse("$val".Trim(), [ref]$g) -or $g -eq [Guid]::Empty) {
        throw "Invalid GUID value: '$val'"
    }
    return $g.ToString('D').ToLowerInvariant()
}

function ConvertTo-NormalizedPrefix([string]$prefix) {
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
        throw 'Config: primary_adapter and secondary_adapter must be different'
    }
    foreach ($k in @('primary_metric', 'secondary_metric', 'route_metric')) {
        $v = $cfg.$k
        if ($null -ne $v -and "$v" -ne '') {
            if ($v -is [bool]) {
                throw "Config: '$k' must be an integer between 1 and 9999 (got boolean)"
            }
            $n = 0
            if (-not [int]::TryParse("$v", [ref]$n) -or $n -lt 1 -or $n -gt 9999) {
                throw "Config: '$k' must be an integer between 1 and 9999"
            }
        }
    }
    if ($null -eq $cfg.secondary_metric -or "$($cfg.secondary_metric)" -eq '') {
        $cfg | Add-Member -NotePropertyName secondary_metric -NotePropertyValue 9000 -Force
    }
    if ($null -eq $cfg.route_metric -or "$($cfg.route_metric)" -eq '') {
        $cfg | Add-Member -NotePropertyName route_metric -NotePropertyValue 1 -Force
    }

    $v6Val = $null
    if ($cfg.PSObject.Properties.Name -contains 'remove_secondary_ipv6_default_route') {
        $v6Val = $cfg.remove_secondary_ipv6_default_route
    }
    if ($null -eq $v6Val) {
        $cfg | Add-Member -NotePropertyName remove_secondary_ipv6_default_route -NotePropertyValue $false -Force
    } elseif (-not ($v6Val -is [bool])) {
        throw "Config: 'remove_secondary_ipv6_default_route' must be a JSON boolean (true/false), not '$v6Val'"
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

# ---------------------------------------------------------------- tri-state query helpers

function Test-IsNotFoundError($errRecord) {
    if ($null -eq $errRecord) { return $false }
    if ($errRecord.CategoryInfo -and $errRecord.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
        return $true
    }
    $msg = if ($errRecord.Exception) { $errRecord.Exception.Message } else { "$errRecord" }
    if ($msg -match 'No MSFT_Net(Route|IPInterface|Adapter) objects found|No matching MSFT_Net|ObjectNotFound') {
        return $true
    }
    return $false
}

function Get-RoutesForPrefixTriState([string]$prefix, [string]$policyStore = '') {
    try {
        if ($policyStore) {
            $res = @(Get-NetRoute -DestinationPrefix $prefix -AddressFamily IPv4 -PolicyStore $policyStore -ErrorAction Stop)
        } else {
            $res = @(Get-NetRoute -DestinationPrefix $prefix -AddressFamily IPv4 -ErrorAction Stop)
        }
        $items = @($res | Where-Object { $null -ne $_ })
        return [ordered]@{
            state = if ($items.Count -gt 0) { 'PRESENT' } else { 'ABSENT' }
            items = $items
            error = $null
        }
    } catch {
        if (Test-IsNotFoundError $_) {
            return [ordered]@{ state = 'ABSENT'; items = @(); error = $null }
        }
        return [ordered]@{ state = 'UNKNOWN'; items = @(); error = $_.Exception.Message }
    }
}

function Get-AdapterByNameTriState([string]$alias) {
    try {
        $res = @(Get-NetAdapter -Name $alias -ErrorAction Stop)
        $items = @($res | Where-Object { $null -ne $_ })
        return [ordered]@{
            state = if ($items.Count -gt 0) { 'PRESENT' } else { 'ABSENT' }
            items = $items
            error = $null
        }
    } catch {
        if (Test-IsNotFoundError $_) {
            return [ordered]@{ state = 'ABSENT'; items = @(); error = $null }
        }
        return [ordered]@{ state = 'UNKNOWN'; items = @(); error = $_.Exception.Message }
    }
}

function Get-AdapterByGuidTriState([string]$guid) {
    $norm = ConvertTo-NormalizedGuid $guid
    try {
        $all = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
        $items = @($all | Where-Object {
            if ($null -eq $_ -or -not ($_.PSObject.Properties.Name -contains 'InterfaceGuid')) { return $false }
            if (-not (Test-ValidGuid $_.InterfaceGuid)) { return $false }
            return ((ConvertTo-NormalizedGuid $_.InterfaceGuid) -eq $norm)
        })
        return [ordered]@{
            state = if ($items.Count -gt 0) { 'PRESENT' } else { 'ABSENT' }
            items = $items
            error = $null
        }
    } catch {
        if (Test-IsNotFoundError $_) {
            return [ordered]@{ state = 'ABSENT'; items = @(); error = $null }
        }
        return [ordered]@{ state = 'UNKNOWN'; items = @(); error = $_.Exception.Message }
    }
}

function Get-IPInterfaceByIndexTriState([int]$ifIndex) {
    try {
        $res = @(Get-NetIPInterface -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction Stop)
        $items = @($res | Where-Object { $null -ne $_ })
        return [ordered]@{
            state = if ($items.Count -gt 0) { 'PRESENT' } else { 'ABSENT' }
            items = $items
            error = $null
        }
    } catch {
        if (Test-IsNotFoundError $_) {
            return [ordered]@{ state = 'ABSENT'; items = @(); error = $null }
        }
        return [ordered]@{ state = 'UNKNOWN'; items = @(); error = $_.Exception.Message }
    }
}

function Get-IPInterfaceByAliasTriState([string]$alias) {
    try {
        $res = @(Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction Stop)
        $items = @($res | Where-Object { $null -ne $_ })
        return [ordered]@{
            state = if ($items.Count -gt 0) { 'PRESENT' } else { 'ABSENT' }
            items = $items
            error = $null
        }
    } catch {
        if (Test-IsNotFoundError $_) {
            return [ordered]@{ state = 'ABSENT'; items = @(); error = $null }
        }
        return [ordered]@{ state = 'UNKNOWN'; items = @(); error = $_.Exception.Message }
    }
}

function Get-DefaultGateway([string]$alias) {
    $q = Get-RoutesForPrefixTriState '0.0.0.0/0'
    if ($q.state -ne 'PRESENT') { return $null }
    $r = $q.items | Where-Object { $_.InterfaceAlias -eq $alias } | Sort-Object RouteMetric | Select-Object -First 1
    if ($r) { return $r.NextHop }
    return $null
}

function Resolve-SecondaryGateway($cfg) {
    if ($cfg.secondary_gateway) { return "$($cfg.secondary_gateway)" }
    return Get-DefaultGateway $cfg.secondary_adapter
}

# ---------------------------------------------------------------- snapshot I/O & schema v3

function Write-JsonAtomicCreate([string]$path, $obj) {
    $tmp = '{0}.{1}.tmp' -f $path, [Guid]::NewGuid().ToString('N')
    $json = $obj | ConvertTo-Json -Depth 8
    try {
        [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
        # Fails if destination already exists, preventing overwrite of an earlier snapshot.
        [System.IO.File]::Move($tmp, $path)
    } finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
}

function Write-JsonAtomicUpdate([string]$path, $obj) {
    $tmp = '{0}.{1}.tmp' -f $path, [Guid]::NewGuid().ToString('N')
    $json = $obj | ConvertTo-Json -Depth 8
    try {
        [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
        [System.IO.File]::Replace($tmp, $path, [NullString]::Value)
    } finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
}

function Assert-ValidState($state) {
    if ($null -eq $state -or -not ($state -is [PSCustomObject])) {
        throw "State snapshot is empty or invalid JSON object: $StatePath"
    }
    $props = @($state.PSObject.Properties.Name)
    if (-not ($props -contains 'version')) {
        throw "Missing snapshot version in $StatePath (expected integer version=3)"
    }
    if (Test-StrictInt $state.version 2 2) {
        throw "Legacy schema version=2 snapshot detected in $StatePath (created without pre-write applying transaction guarantees). Automatic rollback is refused; snapshot preserved for manual inspection."
    }
    if (-not (Test-StrictInt $state.version 3 3)) {
        throw "Unsupported snapshot version '$($state.version)' in $StatePath (expected integer version=3)"
    }
    $requiredProps = @('interfaces', 'pinned_routes', 'replaced_routes', 'removed_ipv6_defaults')
    foreach ($req in $requiredProps) {
        if (-not ($props -contains $req)) {
            throw "State snapshot $StatePath is missing required field '$req'"
        }
        if ($null -eq $state.$req -or -not ($state.$req -is [System.Array])) {
            throw "State snapshot $StatePath field '$req' must be a JSON array"
        }
    }
    if ($state.replaced_routes.Count -gt 0) {
        throw "State snapshot $StatePath contains unsupported 'replaced_routes' entries in this experimental release"
    }
    if ($state.removed_ipv6_defaults.Count -gt 0) {
        throw "State snapshot $StatePath contains unsupported 'removed_ipv6_defaults' entries in this experimental release"
    }

    if ($state.interfaces.Count -ne 2) {
        throw "State snapshot $StatePath must contain exactly 2 interface entries (got $($state.interfaces.Count))"
    }
    $validIfaceStatuses = @('unchanged', 'planned', 'applying', 'applied', 'unknown')
    $validRouteStatuses = @('planned', 'applying', 'applied', 'unknown')
    $seenGuids = @{}
    $roleCounts = @{ primary = 0; secondary = 0 }
    $secondaryGuidNorm = $null
    foreach ($iface in $state.interfaces) {
        if ($null -eq $iface -or -not ($iface -is [PSCustomObject])) {
            throw "State snapshot $StatePath contains a null or non-object interface entry"
        }
        $role = "$($iface.role)"
        if (-not $roleCounts.ContainsKey($role)) {
            throw "State snapshot $StatePath has invalid interface role '$role' for '$($iface.alias)'"
        }
        $roleCounts[$role] += 1

        $af = if ($iface.PSObject.Properties.Name -contains 'address_family') { "$($iface.address_family)" } else { '' }
        if ($af -ne 'IPv4') {
            throw "State snapshot $StatePath has unsupported address_family '$af' for interface '$($iface.alias)' (expected 'IPv4')"
        }
        if (-not (Test-ValidGuid $iface.interface_guid)) {
            throw "State snapshot $StatePath has missing or invalid interface_guid for '$($iface.alias)'"
        }
        $gKey = ConvertTo-NormalizedGuid $iface.interface_guid
        if ($seenGuids.ContainsKey($gKey)) {
            throw "State snapshot $StatePath has duplicate normalized interface_guid '$($iface.interface_guid)'"
        }
        $seenGuids[$gKey] = $true
        if ($role -eq 'secondary') {
            $secondaryGuidNorm = $gKey
        }

        if ($null -eq $iface.before -or -not ($iface.before -is [PSCustomObject])) {
            throw "State snapshot $StatePath is missing 'before' object for '$($iface.alias)'"
        }
        $am = "$($iface.before.automatic_metric)"
        if ($am -notin @('Enabled', 'Disabled')) {
            throw "State snapshot $StatePath has invalid before.automatic_metric '$am' for '$($iface.alias)'"
        }
        if (-not (Test-StrictInt $iface.before.interface_metric 1 99999)) {
            throw "State snapshot $StatePath has invalid before.interface_metric for '$($iface.alias)'"
        }
        if (-not ($iface.applied -is [bool])) {
            throw "State snapshot $StatePath has non-boolean 'applied' for '$($iface.alias)'"
        }
        $stVal = if ($iface.PSObject.Properties.Name -contains 'status') { "$($iface.status)" } else { '' }
        if ($stVal -notin $validIfaceStatuses) {
            throw "State snapshot $StatePath has invalid status '$stVal' for interface '$($iface.alias)'"
        }
        if (($iface.applied -eq $true -and $stVal -ne 'applied') -or ($stVal -eq 'applied' -and $iface.applied -ne $true)) {
            throw "State snapshot $StatePath has inconsistent applied=$($iface.applied) / status='$stVal' for interface '$($iface.alias)'"
        }
        if ($iface.applied -eq $true -and -not (Test-StrictInt $iface.applied_metric 1 9999)) {
            throw "State snapshot $StatePath has invalid applied_metric for modified interface '$($iface.alias)'"
        }
    }
    if ($roleCounts['primary'] -ne 1 -or $roleCounts['secondary'] -ne 1) {
        throw "State snapshot $StatePath must contain exactly 1 primary and 1 secondary interface entry (got primary=$($roleCounts['primary']), secondary=$($roleCounts['secondary']))"
    }

    $seenPrefixes = @{}
    foreach ($p in $state.pinned_routes) {
        if ($null -eq $p -or -not ($p -is [PSCustomObject])) {
            throw "State snapshot $StatePath contains a null or non-object pinned_routes entry"
        }
        $normPrefix = ConvertTo-NormalizedPrefix "$($p.destination_prefix)"
        if ($seenPrefixes.ContainsKey($normPrefix)) {
            throw "State snapshot $StatePath contains duplicate pinned_routes destination_prefix '$normPrefix'"
        }
        $seenPrefixes[$normPrefix] = $true

        $pAf = if ($p.PSObject.Properties.Name -contains 'address_family') { "$($p.address_family)" } else { '' }
        if ($pAf -ne 'IPv4') {
            throw "State snapshot $StatePath has unsupported address_family '$pAf' on pinned route '$($p.destination_prefix)'"
        }
        $pStore = if ($p.PSObject.Properties.Name -contains 'policy_store') { "$($p.policy_store)" } else { '' }
        if ($pStore -notin @('ActiveStore', 'PersistentStore')) {
            throw "State snapshot $StatePath has unsupported policy_store '$pStore' on pinned route '$($p.destination_prefix)'"
        }
        if (-not (Test-ValidGuid $p.interface_guid)) {
            throw "State snapshot $StatePath has invalid interface_guid on pinned route '$($p.destination_prefix)'"
        }
        if ((ConvertTo-NormalizedGuid $p.interface_guid) -ne $secondaryGuidNorm) {
            throw "State snapshot $StatePath pinned route '$($p.destination_prefix)' interface_guid does not match secondary adapter GUID"
        }
        $ip = $null
        if (-not [System.Net.IPAddress]::TryParse("$($p.next_hop)", [ref]$ip) -or
            $ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
            throw "State snapshot $StatePath has invalid next_hop '$($p.next_hop)' on pinned route '$($p.destination_prefix)'"
        }
        if (-not (Test-StrictInt $p.route_metric 1 9999)) {
            throw "State snapshot $StatePath has invalid route_metric on pinned route '$($p.destination_prefix)'"
        }
        if (-not ($p.applied -is [bool])) {
            throw "State snapshot $StatePath has non-boolean 'applied' on pinned route '$($p.destination_prefix)'"
        }
        $pSt = if ($p.PSObject.Properties.Name -contains 'status') { "$($p.status)" } else { '' }
        if ($pSt -notin $validRouteStatuses) {
            throw "State snapshot $StatePath has invalid status '$pSt' on pinned route '$($p.destination_prefix)'"
        }
        if (($p.applied -eq $true -and $pSt -ne 'applied') -or ($pSt -eq 'applied' -and $p.applied -ne $true)) {
            throw "State snapshot $StatePath has inconsistent applied=$($p.applied) / status='$pSt' on pinned route '$($p.destination_prefix)'"
        }
    }
}

function Get-MetricSnapshot([string]$role, [string]$alias, $plannedMetric) {
    $adQ = Get-AdapterByNameTriState $alias
    if ($adQ.state -eq 'UNKNOWN') {
        throw "Failed to query adapter '$alias': $($adQ.error)"
    }
    if ($adQ.state -ne 'PRESENT' -or $adQ.items.Count -ne 1) {
        throw "Adapter '$alias' not found or ambiguous (count=$($adQ.items.Count))."
    }
    $ad = $adQ.items[0]
    $guid = if ($ad.PSObject.Properties.Name -contains 'InterfaceGuid') { "$($ad.InterfaceGuid)".Trim() } else { '' }
    if (-not (Test-ValidGuid $guid)) {
        throw "Adapter '$alias' does not report a valid non-empty InterfaceGuid; refusing to snapshot."
    }

    $ipQ = Get-IPInterfaceByAliasTriState $alias
    if ($ipQ.state -eq 'UNKNOWN') {
        throw "Failed to query IPv4 interface for '$alias': $($ipQ.error)"
    }
    if ($ipQ.state -ne 'PRESENT' -or $ipQ.items.Count -ne 1) {
        throw "IPv4 interface settings for adapter '$alias' not found or ambiguous (count=$($ipQ.items.Count))."
    }
    $i = $ipQ.items[0]
    $am = "$($i.AutomaticMetric)"
    if ($am -notin @('Enabled', 'Disabled')) {
        throw "Adapter '$alias' reported unexpected AutomaticMetric value '$am'."
    }
    $rawMetric = if ($i.PSObject.Properties.Name -contains 'InterfaceMetric') { $i.InterfaceMetric } else { $null }
    if (-not (Test-StrictInt $rawMetric 1 99999)) {
        throw "Adapter '$alias' reported invalid or missing InterfaceMetric '$rawMetric' (expected integer 1..99999); refusing to snapshot."
    }
    $curMetric = [int]$rawMetric
    $planVal = if ($null -ne $plannedMetric -and "$plannedMetric" -ne '') { [int]$plannedMetric } else { $null }

    return [ordered]@{
        role           = $role
        alias          = $alias
        interface_guid = $guid
        address_family = 'IPv4'
        before         = [ordered]@{
            automatic_metric = $am
            interface_metric = $curMetric
        }
        planned        = [ordered]@{
            metric = $planVal
        }
        applied        = $false
        applied_metric = $null
        status         = if ($null -eq $planVal) { 'unchanged' } else { 'planned' }
    }
}

function Test-InterfaceMatchesBefore($ipObj, $before) {
    $curAuto = "$($ipObj.AutomaticMetric)"
    if ($before.automatic_metric -eq 'Enabled') {
        return ($curAuto -eq 'Enabled')
    }
    return ($curAuto -eq 'Disabled' -and ([int]$ipObj.InterfaceMetric -eq [int]$before.interface_metric))
}

function Test-RouteMatchesEntry($routeObj, [int]$ifIndex, [string]$nextHop, $routeMetric = $null, [string]$destPrefix = '') {
    if ($null -eq $routeObj) { return $false }
    if (-not ($routeObj.PSObject.Properties.Name -contains 'InterfaceIndex')) { return $false }
    if ([int]$routeObj.InterfaceIndex -ne $ifIndex) { return $false }
    if ($destPrefix -and ($routeObj.PSObject.Properties.Name -contains 'DestinationPrefix')) {
        if ("$($routeObj.DestinationPrefix)" -ne $destPrefix) { return $false }
    }
    if ("$($routeObj.NextHop)" -ne $nextHop) { return $false }
    if ($null -ne $routeMetric -and ($routeObj.PSObject.Properties.Name -contains 'RouteMetric')) {
        if ([int]$routeObj.RouteMetric -ne [int]$routeMetric) { return $false }
    }
    return $true
}

function Test-IsCleanlyUnapplied($item) {
    if ($null -eq $item) { return $true }
    $st = if ($item.PSObject.Properties.Name -contains 'status') { "$($item.status)" } else { '' }
    return ($item.applied -eq $false -and ($st -in @('planned', 'unchanged')))
}

function Resolve-UniqueAdapterByGuid([string]$guid, [string]$contextLabel) {
    $adQ = Get-AdapterByGuidTriState $guid
    if ($adQ.state -eq 'UNKNOWN') {
        throw "$($contextLabel): failed to query adapter by InterfaceGuid $($guid): $($adQ.error)"
    }
    if ($adQ.state -ne 'PRESENT' -or $adQ.items.Count -ne 1) {
        throw "$($contextLabel): adapter identity unavailable or ambiguous for InterfaceGuid $($guid) (state=$($adQ.state), count=$($adQ.items.Count))"
    }
    return $adQ.items[0]
}

function Restore-Metric($snap) {
    if (-not $snap) { return }
    if (Test-IsCleanlyUnapplied $snap) {
        Write-Info "$($snap.alias): not modified by apply (status=$($snap.status)); skipping restore"
        return
    }
    if ($snap.applied -ne $true -or "$($snap.status)" -ne 'applied') {
        $adQ = Get-AdapterByGuidTriState $snap.interface_guid
        $liveDesc = 'unavailable'
        if ($adQ.state -eq 'PRESENT' -and $adQ.items.Count -eq 1) {
            $ipChk = Get-IPInterfaceByIndexTriState ([int]$adQ.items[0].InterfaceIndex)
            if ($ipChk.state -eq 'PRESENT' -and $ipChk.items.Count -gt 0) {
                $liveDesc = "metric=$($ipChk.items[0].InterfaceMetric), auto=$($ipChk.items[0].AutomaticMetric)"
            }
        }
        throw "UNKNOWN/interrupted state on interface '$($snap.alias)' ($($snap.interface_guid)): status=$($snap.status), applied=$($snap.applied), live=($liveDesc); refusing to skip or auto-guess — manual verification required"
    }

    $resolvedAd = Resolve-UniqueAdapterByGuid $snap.interface_guid "restore metric for '$($snap.alias)'"
    $curAlias = $resolvedAd.Name
    $curIfIndex = [int]$resolvedAd.InterfaceIndex

    $ipQ = Get-IPInterfaceByIndexTriState $curIfIndex
    if ($ipQ.state -ne 'PRESENT' -or $ipQ.items.Count -lt 1) {
        throw "cannot read current IPv4 interface state for '$curAlias' (ifIndex=$curIfIndex, $($snap.interface_guid)): $($ipQ.error)"
    }
    $curIp = $ipQ.items[0]

    # Idempotency: if already restored to the original before state, do not re-apply unnecessarily.
    if (Test-InterfaceMatchesBefore $curIp $snap.before) {
        Write-Ok "$curAlias ($($snap.interface_guid)): already matches original metric state"
        return
    }

    # External modification guard: refuse to blindly overwrite if AutomaticMetric mode or value was changed outside this script.
    if ("$($curIp.AutomaticMetric)" -ne 'Disabled' -or [int]$curIp.InterfaceMetric -ne [int]$snap.applied_metric) {
        throw "adapter '$curAlias' ($($snap.interface_guid)) has current metric $($curIp.InterfaceMetric) (auto=$($curIp.AutomaticMetric)), which matches neither applied_metric ($($snap.applied_metric), auto=Disabled) nor original state; refusing to overwrite external change"
    }

    if ($snap.before.automatic_metric -eq 'Enabled') {
        Set-NetIPInterface -InterfaceIndex $curIfIndex -AddressFamily IPv4 -AutomaticMetric Enabled -ErrorAction Stop
        Write-Ok "$curAlias ($($snap.interface_guid)): automatic metric restored"
    } else {
        Set-NetIPInterface -InterfaceIndex $curIfIndex -AddressFamily IPv4 -InterfaceMetric ([int]$snap.before.interface_metric) -ErrorAction Stop
        Write-Ok "$curAlias ($($snap.interface_guid)): interface metric restored to $($snap.before.interface_metric)"
    }
}

function Test-RestoredState($state, $failures) {
    $verified = $true

    # 1. Verify all non-planned pinned routes (applied OR interrupted applying/unknown) are confirmed clean.
    foreach ($p in @($state.pinned_routes | Where-Object { $null -ne $_ -and -not (Test-IsCleanlyUnapplied $_) })) {
        if ($p.applied -ne $true -or "$($p.status)" -ne 'applied') {
            $failures.Add("verification failed: pinned route $($p.destination_prefix) has ambiguous/interrupted status='$($p.status)' (applied=$($p.applied)); manual inspection required")
            $verified = $false
            continue
        }
        $adQ = Get-AdapterByGuidTriState $p.interface_guid
        if ($adQ.state -ne 'PRESENT' -or $adQ.items.Count -ne 1) {
            $failures.Add("verification failed: adapter identity unavailable or ambiguous for GUID $($p.interface_guid) on route $($p.destination_prefix) (state=$($adQ.state), count=$($adQ.items.Count))")
            $verified = $false
            continue
        }
        $resolvedIfIndex = [int]$adQ.items[0].InterfaceIndex

        foreach ($store in @('PersistentStore', 'ActiveStore')) {
            $q = Get-RoutesForPrefixTriState $p.destination_prefix $store
            if ($q.state -eq 'UNKNOWN') {
                $failures.Add("verification failed: route query for $($p.destination_prefix) ($store) returned UNKNOWN: $($q.error)")
                $verified = $false
                continue
            }
            if ($q.state -eq 'PRESENT') {
                $still = @($q.items | Where-Object {
                    Test-RouteMatchesEntry $_ $resolvedIfIndex $p.next_hop $p.route_metric $p.destination_prefix
                })
                if ($still.Count -gt 0) {
                    $failures.Add("verification failed: pinned route $($p.destination_prefix) via $($p.next_hop) (ifIndex=$resolvedIfIndex) is still present in $store")
                    $verified = $false
                }
            }
        }
    }

    # 2. Verify all non-planned interface entries (applied OR interrupted applying/unknown).
    foreach ($snap in @($state.interfaces | Where-Object { $null -ne $_ -and -not (Test-IsCleanlyUnapplied $_) })) {
        if ($snap.applied -ne $true -or "$($snap.status)" -ne 'applied') {
            $failures.Add("verification failed: interface '$($snap.alias)' ($($snap.interface_guid)) has ambiguous/interrupted status='$($snap.status)' (applied=$($snap.applied)); manual inspection required")
            $verified = $false
            continue
        }
        $adQ = Get-AdapterByGuidTriState $snap.interface_guid
        if ($adQ.state -ne 'PRESENT' -or $adQ.items.Count -ne 1) {
            $failures.Add("verification failed: adapter GUID $($snap.interface_guid) not found after restore")
            $verified = $false
            continue
        }
        $curAlias = $adQ.items[0].Name
        $curIfIndex = [int]$adQ.items[0].InterfaceIndex
        $ipQ = Get-IPInterfaceByIndexTriState $curIfIndex
        if ($ipQ.state -ne 'PRESENT' -or $ipQ.items.Count -lt 1) {
            $failures.Add("verification failed: cannot read IPv4 interface '$curAlias' (ifIndex=$curIfIndex) after restore: $($ipQ.error)")
            $verified = $false
            continue
        }
        if (-not (Test-InterfaceMatchesBefore $ipQ.items[0] $snap.before)) {
            $failures.Add("verification failed: adapter '$curAlias' metric is $($ipQ.items[0].InterfaceMetric) (auto=$($ipQ.items[0].AutomaticMetric)), expected before state metric=$($snap.before.interface_metric) (auto=$($snap.before.automatic_metric))")
            $verified = $false
        }
    }

    return $verified
}

# ---------------------------------------------------------------- status

function Show-Status($cfg) {
    Write-Head 'Dual-NIC routing status (read-only diagnostics)'

    Write-Host '  [Adapters / interface metric]' -ForegroundColor White
    foreach ($pair in @(@('primary', $cfg.primary_adapter), @('secondary', $cfg.secondary_adapter))) {
        $role = $pair[0]; $alias = $pair[1]
        $adQ = Get-AdapterByNameTriState $alias
        $ipQ = Get-IPInterfaceByAliasTriState $alias
        $status = if ($adQ.state -eq 'PRESENT') { $adQ.items[0].Status } elseif ($adQ.state -eq 'UNKNOWN') { 'UNKNOWN' } else { 'not found' }
        $metric = if ($ipQ.state -eq 'PRESENT') {
            "$($ipQ.items[0].InterfaceMetric) (automatic: $($ipQ.items[0].AutomaticMetric))"
        } elseif ($ipQ.state -eq 'UNKNOWN') {
            'UNKNOWN'
        } else {
            '-'
        }
        $gw = Get-DefaultGateway $alias
        Write-Host ("    {0,-10} {1,-16} {2,-14} metric {3,-28} gateway {4}" -f $role, $alias, $status, $metric, $(if ($gw) { $gw } else { '-' }))
    }

    Write-Host ''
    Write-Host '  [IPv4 default routes]  (lowest total metric wins; diagnostic view only)' -ForegroundColor White
    $defQ = Get-RoutesForPrefixTriState '0.0.0.0/0'
    if ($defQ.state -eq 'UNKNOWN') {
        Write-Warn2 "Default route query returned UNKNOWN: $($defQ.error)"
    } else {
        $knownRows = @()
        $unknownRows = @()
        foreach ($r in $defQ.items) {
            $ipQ = Get-IPInterfaceByAliasTriState $r.InterfaceAlias
            $rawIm = if ($ipQ.state -eq 'PRESENT' -and $ipQ.items.Count -eq 1) { $ipQ.items[0].InterfaceMetric } else { $null }
            if (Test-StrictInt $rawIm 1 99999) {
                $knownRows += [PSCustomObject]@{ Alias = $r.InterfaceAlias; NextHop = $r.NextHop; Total = [int]$r.RouteMetric + [int]$rawIm }
            } else {
                $unknownRows += [PSCustomObject]@{ Alias = $r.InterfaceAlias; NextHop = $r.NextHop; Total = 'UNKNOWN' }
            }
        }
        $knownRows = @($knownRows | Sort-Object Total)
        $first = $true
        foreach ($r in $knownRows) {
            $mark = if ($first) { '  <- lowest metric' } else { '' }
            $first = $false
            Write-Host ("    {0,-16} gateway {1,-16} total metric {2}{3}" -f $r.Alias, $r.NextHop, $r.Total, $mark)
        }
        foreach ($r in $unknownRows) {
            Write-Host ("    {0,-16} gateway {1,-16} total metric UNKNOWN (excluded from min-metric comparison)" -f $r.Alias, $r.NextHop)
        }
        if ($knownRows.Count -gt 0 -and $knownRows[0].Alias -ne $cfg.primary_adapter) {
            Write-Warn2 "Lowest-metric IPv4 default route is not on primary adapter '$($cfg.primary_adapter)'"
        }
    }

    Write-Host ''
    Write-Host '  [Pinned routes]' -ForegroundColor White
    if (@($cfg.pinned_prefixes).Count -eq 0) { Write-Info 'no pinned_prefixes configured' }
    foreach ($p in @($cfg.pinned_prefixes)) {
        $rq = Get-RoutesForPrefixTriState $p
        if ($rq.state -eq 'UNKNOWN') {
            Write-Warn2 ("    {0,-20} (UNKNOWN: {1})" -f $p, $rq.error)
            continue
        }
        if ($rq.state -eq 'ABSENT') {
            Write-Host ("    {0,-20} (not present)" -f $p)
            continue
        }
        foreach ($r in $rq.items) {
            $mark = if ($r.InterfaceAlias -eq $cfg.secondary_adapter) { '  <- via secondary' } else { '' }
            Write-Host ("    {0,-20} -> {1,-16} gateway {2,-16} metric {3}{4}" -f $p, $r.InterfaceAlias, $r.NextHop, $r.RouteMetric, $mark)
        }
    }

    Write-Host ''
    if (Test-OperationLockHeld) {
        Write-Warn2 "Operation lockfile is actively held by another process: $LockPath"
    }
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

    if ($cfg.remove_secondary_ipv6_default_route -eq $true) {
        throw "Config: 'remove_secondary_ipv6_default_route' is disabled in this experimental release because dynamic IPv6 Router Advertisement (RA) route restoration semantics are not yet verified on real Windows hosts."
    }

    # ---- snapshot (must capture BOTH adapters with valid, distinct InterfaceGuids) ----
    $primarySnap   = Get-MetricSnapshot 'primary'   $cfg.primary_adapter   $cfg.primary_metric
    $secondarySnap = Get-MetricSnapshot 'secondary' $cfg.secondary_adapter $cfg.secondary_metric

    if ((ConvertTo-NormalizedGuid $primarySnap.interface_guid) -eq (ConvertTo-NormalizedGuid $secondarySnap.interface_guid)) {
        throw "Primary adapter '$($cfg.primary_adapter)' and secondary adapter '$($cfg.secondary_adapter)' share the same InterfaceGuid '$($primarySnap.interface_guid)'; refusing apply."
    }

    $pins = @($cfg.pinned_prefixes)
    $gw = Resolve-SecondaryGateway $cfg
    if ($pins.Count -gt 0 -and -not $gw) {
        throw "No gateway found on secondary adapter '$($cfg.secondary_adapter)'. Connect it first or set 'secondary_gateway' in the config."
    }

    $secondaryAd = Resolve-UniqueAdapterByGuid $secondarySnap.interface_guid "resolve secondary adapter '$($cfg.secondary_adapter)'"
    $secondaryIfIndex = [int]$secondaryAd.InterfaceIndex

    $state = [ordered]@{
        version               = 3
        created_at            = (Get-Date).ToString('o')
        primary_adapter       = $cfg.primary_adapter
        secondary_adapter     = $cfg.secondary_adapter
        interfaces            = @($primarySnap, $secondarySnap)
        pinned_routes         = @()
        replaced_routes       = @()
        removed_ipv6_defaults = @()
    }

    $desired = @()
    $conflicts = @()
    foreach ($p in $pins) {
        $rq = Get-RoutesForPrefixTriState $p
        if ($rq.state -eq 'UNKNOWN') {
            throw "Cannot inspect existing routes for '$p': $($rq.error); aborting apply."
        }
        $already = $false
        foreach ($e in $rq.items) {
            if (Test-RouteMatchesEntry $e $secondaryIfIndex $gw ([int]$cfg.route_metric) $p) {
                $already = $true
            } else {
                $conflicts += "$p (existing via '$($e.InterfaceAlias)' ifIndex=$($e.InterfaceIndex) next-hop $($e.NextHop))"
            }
        }
        if (-not $already) {
            $entry = [ordered]@{
                destination_prefix = $p
                interface_alias    = $cfg.secondary_adapter
                interface_guid     = $secondarySnap.interface_guid
                next_hop           = $gw
                route_metric       = [int]$cfg.route_metric
                policy_store       = 'PersistentStore'
                address_family     = 'IPv4'
                applied            = $false
                status             = 'planned'
            }
            $state.pinned_routes += $entry
            $desired += $entry
        }
    }

    if ($conflicts.Count -gt 0) {
        throw ("Refusing to overwrite pre-existing conflicting routes: {0}. Remove or adjust them manually before running apply." -f ($conflicts -join '; '))
    }

    # Pre-write JSON round-trip schema validation (runs for BOTH real apply and -DryRun before any OS mutation)
    $serialized = $state | ConvertTo-Json -Depth 8
    $validated = $serialized | ConvertFrom-Json
    Assert-ValidState $validated

    if ($DryRun) {
        Write-Plan "snapshot original metrics/routes (version=3, pre-validated) -> $StatePath"
    } else {
        Write-JsonAtomicCreate $StatePath $state
        Write-Ok "snapshot saved (version=3, pre-validated) -> $StatePath"
    }

    # ---- 1. interface metrics ----
    Write-Host ''
    Write-Host '  [1/3] Interface metrics' -ForegroundColor White
    # Apply secondary first, then primary (only when planned.metric is non-null).
    foreach ($snap in @($secondarySnap, $primarySnap)) {
        $targetMetric = $snap.planned.metric
        if ($null -eq $targetMetric) {
            Write-Info "$($snap.alias): metric left unchanged (status=unchanged)"
            continue
        }
        if ($DryRun) {
            Write-Plan "Set-NetIPInterface '$($snap.alias)' -InterfaceMetric $targetMetric"
        } else {
            try {
                $resolvedAd = Resolve-UniqueAdapterByGuid $snap.interface_guid "apply metric for '$($snap.alias)'"
                $curIfIndex = [int]$resolvedAd.InterfaceIndex
                $curAlias = $resolvedAd.Name
                $snap.status = 'applying'
                $snap.applied = $false
                Write-JsonAtomicUpdate $StatePath $state

                Set-NetIPInterface -InterfaceIndex $curIfIndex -AddressFamily IPv4 -InterfaceMetric ([int]$targetMetric) -ErrorAction Stop

                $rbIp = Get-IPInterfaceByIndexTriState $curIfIndex
                if ($rbIp.state -ne 'PRESENT' -or $rbIp.items.Count -lt 1 -or [int]$rbIp.items[0].InterfaceMetric -ne [int]$targetMetric) {
                    throw "post-apply readback mismatch on '$curAlias' ($($snap.interface_guid)): expected metric $targetMetric"
                }
                $snap.applied = $true
                $snap.applied_metric = [int]$targetMetric
                $snap.status = 'applied'
                Write-JsonAtomicUpdate $StatePath $state
                Write-Ok "$curAlias ($($snap.interface_guid)): interface metric -> $targetMetric (verified)"
            } catch {
                $snap.status = 'unknown'
                $snap.applied = $false
                try { Write-JsonAtomicUpdate $StatePath $state } catch { }
                throw
            }
        }
    }

    # ---- 2. pinned routes ----
    Write-Host ''
    Write-Host '  [2/3] Pinned routes via secondary gateway' -ForegroundColor White
    foreach ($d in $desired) {
        if ($DryRun) {
            Write-Plan "New-NetRoute $($d.destination_prefix) -InterfaceAlias '$($d.interface_alias)' -NextHop $($d.next_hop) -RouteMetric $($d.route_metric) -PolicyStore PersistentStore"
        } else {
            try {
                $resolvedAd = Resolve-UniqueAdapterByGuid $d.interface_guid "apply pinned route $($d.destination_prefix)"
                $curIfIndex = [int]$resolvedAd.InterfaceIndex
                $curAlias = $resolvedAd.Name
                $d.status = 'applying'
                $d.applied = $false
                Write-JsonAtomicUpdate $StatePath $state

                New-NetRoute -DestinationPrefix $d.destination_prefix -InterfaceIndex $curIfIndex -NextHop $d.next_hop -RouteMetric ([int]$d.route_metric) -PolicyStore PersistentStore -ErrorAction Stop | Out-Null

                $rbRoute = Get-RoutesForPrefixTriState $d.destination_prefix 'PersistentStore'
                $matched = @()
                if ($rbRoute.state -eq 'PRESENT') {
                    $matched = @($rbRoute.items | Where-Object {
                        Test-RouteMatchesEntry $_ $curIfIndex $d.next_hop $d.route_metric $d.destination_prefix
                    })
                }
                if ($matched.Count -lt 1) {
                    throw "post-apply readback failed: route $($d.destination_prefix) via $($d.next_hop) (ifIndex=$curIfIndex) not found in PersistentStore"
                }
                $d.applied = $true
                $d.status = 'applied'
                Write-JsonAtomicUpdate $StatePath $state
                Write-Ok "$($d.destination_prefix) -> $curAlias (ifIndex=$curIfIndex, gateway $($d.next_hop), verified)"
            } catch {
                $d.status = 'unknown'
                $d.applied = $false
                try { Write-JsonAtomicUpdate $StatePath $state } catch { }
                throw
            }
        }
    }
    if ($pins.Count -eq 0) { Write-Info 'no pinned_prefixes configured' }
    elseif ($desired.Count -eq 0) { Write-Ok 'all pinned routes already point to the secondary gateway' }

    # ---- 3. read-only post-operation diagnostics ----
    Write-Host ''
    Write-Host '  [3/3] Read-only post-operation diagnostics' -ForegroundColor White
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
    Assert-ValidState $state

    $failures = New-Object 'System.Collections.Generic.List[string]'

    # ---- 1. remove pinned routes added by apply ----
    Write-Host ''
    Write-Host '  [1/3] Remove pinned routes' -ForegroundColor White
    $pinned = @($state.pinned_routes | Where-Object { $null -ne $_ })
    if ($pinned.Count -eq 0) { Write-Info 'none' }
    foreach ($p in $pinned) {
        if (Test-IsCleanlyUnapplied $p) {
            Write-Info "$($p.destination_prefix): not applied (status=$($p.status)); skipping"
            continue
        }
        if ($p.applied -ne $true -or "$($p.status)" -ne 'applied') {
            $msg = "UNKNOWN/interrupted state on pinned route $($p.destination_prefix) (status=$($p.status), applied=$($p.applied)); refusing to skip or auto-guess — manual verification required"
            Write-Err2 $msg
            $failures.Add($msg)
            continue
        }

        $adQ = Get-AdapterByGuidTriState $p.interface_guid
        if ($adQ.state -ne 'PRESENT' -or $adQ.items.Count -ne 1) {
            $msg = "Adapter identity unavailable or ambiguous for GUID $($p.interface_guid) (state=$($adQ.state), count=$($adQ.items.Count)); route $($p.destination_prefix) left unchanged."
            Write-Err2 $msg
            $failures.Add($msg)
            continue
        }
        $resolvedIfIndex = [int]$adQ.items[0].InterfaceIndex
        $resolvedAlias = $adQ.items[0].Name

        foreach ($store in @('PersistentStore', 'ActiveStore')) {
            $rq = Get-RoutesForPrefixTriState $p.destination_prefix $store
            if ($rq.state -eq 'UNKNOWN') {
                $msg = "route query failed for $($p.destination_prefix) in $($store): $($rq.error)"
                Write-Err2 $msg
                $failures.Add($msg)
                continue
            }
            if ($rq.state -eq 'ABSENT') {
                continue
            }
            $rs = @($rq.items | Where-Object {
                Test-RouteMatchesEntry $_ $resolvedIfIndex $p.next_hop $p.route_metric $p.destination_prefix
            })
            foreach ($r in $rs) {
                if ($DryRun) {
                    Write-Plan "Remove-NetRoute $($p.destination_prefix) on '$resolvedAlias' (ifIndex=$resolvedIfIndex, gateway $($r.NextHop), store=$store)"
                } else {
                    try {
                        Remove-NetRoute -DestinationPrefix $p.destination_prefix -InterfaceIndex $resolvedIfIndex -NextHop $r.NextHop -PolicyStore $store -Confirm:$false -ErrorAction Stop
                        Write-Ok "removed $($p.destination_prefix) on $resolvedAlias (ifIndex=$resolvedIfIndex, $store)"
                    } catch {
                        $msg = "could not remove pinned route $($p.destination_prefix) on $resolvedAlias ($store): $($_.Exception.Message)"
                        Write-Err2 $msg
                        $failures.Add($msg)
                    }
                }
            }
        }
    }

    # ---- 2. restore interface metrics (GUID-resolved, applied-only, no blind overwrite) ----
    Write-Host ''
    Write-Host '  [2/3] Restore interface metrics' -ForegroundColor White
    foreach ($snap in @($state.interfaces | Where-Object { $null -ne $_ })) {
        if (Test-IsCleanlyUnapplied $snap) {
            Write-Info "$($snap.alias): unchanged by apply (status=$($snap.status)); skipping"
            continue
        }
        if ($DryRun) {
            if ($snap.before.automatic_metric -eq 'Enabled') {
                Write-Plan "Set-NetIPInterface (GUID=$($snap.interface_guid), alias='$($snap.alias)') -AutomaticMetric Enabled"
            } else {
                Write-Plan "Set-NetIPInterface (GUID=$($snap.interface_guid), alias='$($snap.alias)') -InterfaceMetric $($snap.before.interface_metric)"
            }
        } else {
            try {
                Restore-Metric $snap
            } catch {
                $msg = "could not restore metric on $($snap.alias) ($($snap.interface_guid)): $($_.Exception.Message)"
                Write-Err2 $msg
                $failures.Add($msg)
            }
        }
    }

    # ---- 3. independent post-rollback verification ----
    Write-Host ''
    Write-Host '  [3/3] Independent post-rollback verification' -ForegroundColor White
    if ($DryRun) {
        Write-Info "dry run: nothing was changed; snapshot $StatePath kept"
        return
    }

    $restoreVerified = Test-RestoredState $state $failures
    if ($failures.Count -gt 0 -or -not $restoreVerified) {
        Write-Err2 ("Rollback completed with {0} failure(s) (verified={1}); snapshot PRESERVED at: {2}" -f $failures.Count, $restoreVerified, $StatePath)
        foreach ($f in $failures) {
            Write-Err2 "  - $f"
        }
        exit 2
    }

    Remove-Item -LiteralPath $StatePath -Force -ErrorAction Stop
    Write-Ok "post-rollback verification passed; snapshot removed: $StatePath"
    Write-Ok 'rollback complete'
}

# ---------------------------------------------------------------- main

$lockHandle = $null
try {
    Assert-NetCmdletsAvailable
    if ($Action -in @('apply', 'rollback') -and -not $DryRun -and -not (Test-IsAdmin)) {
        Write-Err2 'Administrator rights are required for apply / rollback (use -DryRun to preview without them).'
        exit 1
    }

    if ($Action -in @('apply', 'rollback') -and -not $DryRun) {
        $lockHandle = Enter-OperationLock
    }

    switch ($Action) {
        'status'   { Show-Status (Read-Config) }
        'apply'    { Invoke-Apply (Read-Config) }
        'rollback' { Invoke-Rollback }
    }
} catch {
    Write-Err2 $_.Exception.Message
    exit 1
} finally {
    Exit-OperationLock $lockHandle
}
