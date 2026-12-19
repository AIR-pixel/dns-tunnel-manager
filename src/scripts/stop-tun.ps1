#Requires -Version 5.1
# stop-tun.ps1 -- Ownership-verified TUN process stop & read-only network diagnostics.
# Run from an elevated (Administrator) PowerShell.
#
# In this experimental release:
#   - ONLY stops the sing-box PID explicitly recorded in .tun_state.json (when still alive
#     and matching process name sing-box/sing_box).
#   - NEVER kills processes globally by image name or listening port.
#   - NEVER disables/removes network adapters, modifies routes, resets DNS to DHCP, or
#     alters WinINET/WinHTTP/environment proxy settings (all network checks are read-only).
#
# Exit codes:
#   0  - Completed cleanly (owned PID stopped or already exited; read-only diagnostics ok)
#   1  - Parameter or configuration error
#   2  - Partial failure (failed to stop owned PID or read-only diagnostic error)
#   3  - Ownership unverified (missing/invalid PID in state or PID reused by another process)
#   5  - Insufficient privileges (not running as Administrator)
#   10 - State file missing/corrupt/unsupported version, or required cmdlets unavailable

param(
    [string]$StatePath = '',
    [switch]$TunOnly,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = 'Stop'

# This script lives in src/scripts/; runtime files live in src/.
$scriptDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$logPath = Join-Path $scriptDir '.stop-tun.log'
if (-not $StatePath) {
    $StatePath = Join-Path (Join-Path $scriptDir '_logs') '.tun_state.json'
}
$tunOnlyEffective = [bool]$TunOnly -or ($ExtraArgs -contains '--tun-only')

function Write-Log {
    param([string]$Msg, [string]$Level = 'INFO')
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Msg
    Write-Host $line
    try {
        Add-Content -Path $logPath -Value $line -Encoding UTF8
    } catch {
        Write-Warning ("Failed to write log file {0}: {1}" -f $logPath, $_.Exception.Message)
    }
}

function Test-StrictPositiveInt {
    param($Value)
    if ($null -eq $Value) { return $false }
    if ($Value -is [bool]) { return $false }
    if (($Value -is [int]) -or ($Value -is [long])) {
        return ([long]$Value -gt 0 -and [long]$Value -le [int]::MaxValue)
    }
    return $false
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ---- admin guard ----
if (-not (Test-IsAdmin)) {
    $msg = @(
        'stop-tun.ps1 needs administrator rights.',
        '',
        'Without elevation it cannot:',
        '  - stop an elevated sing-box process owned by this manager',
        '  - inspect verified TUN state',
        '',
        'Run from an elevated PowerShell (Run as administrator).'
    ) -join [Environment]::NewLine
    Write-Host $msg -ForegroundColor Red
    Write-Log 'not elevated, aborting' 'ERROR'
    exit 5
}

# ---- command availability pre-check ----
$requiredCmds = @(
    'Get-NetAdapter',
    'Get-NetIPInterface',
    'Get-NetRoute',
    'Get-DnsClientServerAddress'
)
$missingCmds = @()
foreach ($cmdName in $requiredCmds) {
    if (-not (Get-Command -Name $cmdName -ErrorAction SilentlyContinue)) {
        $missingCmds += $cmdName
    }
}
if ($missingCmds.Count -gt 0) {
    Write-Log ("required Windows networking cmdlets unavailable: {0}" -f ($missingCmds -join ', ')) 'ERROR'
    exit 10
}

Write-Log ('==== stop-tun start (tunOnly={0}, statePath={1}) ====' -f $tunOnlyEffective, $StatePath)

$failures = New-Object 'System.Collections.Generic.List[string]'
$ownershipUnverified = $false

# ---- 1. Load & strictly validate ownership state (fail-closed) ----
if (-not (Test-Path -LiteralPath $StatePath)) {
    Write-Log ("state file not found at {0}; refusing destructive cleanup (fail-closed)" -f $StatePath) 'ERROR'
    exit 10
}

$state = $null
try {
    $rawState = Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8
    if (-not $rawState -or -not $rawState.Trim()) {
        throw 'state file is empty'
    }
    $state = $rawState | ConvertFrom-Json
} catch {
    Write-Log ("state file unreadable or corrupt ({0}): {1}" -f $StatePath, $_.Exception.Message) 'ERROR'
    exit 10
}

if ($null -eq $state -or -not ($state -is [PSCustomObject])) {
    Write-Log ("state file top-level JSON must be an object ({0})" -f $StatePath) 'ERROR'
    exit 10
}

$stateProps = @($state.PSObject.Properties.Name)
if (-not ($stateProps -contains 'version') -or -not (Test-StrictPositiveInt $state.version) -or ([int]$state.version -ne 1)) {
    Write-Log ("state file missing or unsupported version in {0} (expected integer 1)" -f $StatePath) 'ERROR'
    exit 10
}
if (-not ($stateProps -contains 'generation') -or -not (Test-StrictPositiveInt $state.generation)) {
    Write-Log ("state file has invalid generation in {0}" -f $StatePath) 'ERROR'
    exit 10
}

# ---- 2. Stop ONLY verified sing-box PID from state (never global kill by image/port) ----
if ($stateProps -contains 'pid' -and (Test-StrictPositiveInt $state.pid) -and ([int]$state.pid -ne $PID)) {
    $ownedPid = [int]$state.pid
    try {
        $proc = Get-Process -Id $ownedPid -ErrorAction SilentlyContinue
        if ($proc) {
            if ($proc.ProcessName -match '^(sing-box|sing_box)$') {
                Write-Log ("stopping owned sing-box process PID {0}" -f $ownedPid)
                Stop-Process -Id $ownedPid -Force -ErrorAction Stop
                Start-Sleep -Milliseconds 500
                $stillAlive = Get-Process -Id $ownedPid -ErrorAction SilentlyContinue
                if ($stillAlive) {
                    $msg = "owned sing-box PID {0} is still running after Stop-Process" -f $ownedPid
                    Write-Log $msg 'ERROR'
                    $failures.Add($msg)
                } else {
                    Write-Log ("owned sing-box PID {0} confirmed stopped" -f $ownedPid)
                }
            } else {
                Write-Log ("recorded PID {0} is now '{1}', not sing-box; skipping termination" -f $ownedPid, $proc.ProcessName) 'WARN'
                $ownershipUnverified = $true
            }
        } else {
            Write-Log ("owned sing-box PID {0} has already exited" -f $ownedPid)
        }
    } catch {
        $msg = "failed to stop owned sing-box PID {0}: {1}" -f $ownedPid, $_.Exception.Message
        Write-Log $msg 'ERROR'
        $failures.Add($msg)
    }
} else {
    Write-Warning 'Process ownership is not verified (missing or invalid pid in state); no processes were terminated.'
    Write-Log 'state file has no valid owned pid; refusing process termination' 'WARN'
    $ownershipUnverified = $true
}

# ---- 3. Read-only network diagnostics (adapters, routes, DNS, system proxy are NOT modified) ----
Write-Log 'adapters, routes, DNS, and system proxy (WinINET / WinHTTP / user env) are NOT modified by this experimental script (read-only diagnostics below)'

try {
    $tunDns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
        $_.ServerAddresses | Where-Object { $_ -match '^172\.19\.0\.' }
    })
    if ($tunDns.Count -gt 0) {
        $aliases = ($tunDns | ForEach-Object { $_.InterfaceAlias }) -join ', '
        Write-Warning ("Interfaces with 172.19.0.x DNS detected ({0}); DNS was NOT modified because no original DNS snapshot exists." -f $aliases)
        Write-Log ("DNS left unchanged (read-only); interfaces referencing 172.19.0.x: {0}" -f $aliases) 'WARN'
    } else {
        Write-Log 'DNS diagnostic: no IPv4 interface points at 172.19.0.x'
    }
} catch {
    $msg = "DNS inspection failed: {0}" -f $_.Exception.Message
    Write-Log $msg 'ERROR'
    $failures.Add($msg)
}

try {
    $leftSb = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(sing-box|sing_box)$' })
    if ($leftSb.Count -gt 0) {
        Write-Log ("observed sing-box processes (read-only): {0}" -f (($leftSb | ForEach-Object Id) -join ',')) 'WARN'
    } else {
        Write-Log 'observed sing-box processes: none'
    }
} catch {
    $failures.Add("process diagnostic failed: $($_.Exception.Message)")
}

try {
    $ifMetrics = @{}
    foreach ($iface in @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop)) {
        $ifMetrics[[int]$iface.InterfaceIndex] = [int]$iface.InterfaceMetric
    }
    $defCandidates = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object {
        $im = if ($ifMetrics.ContainsKey([int]$_.InterfaceIndex)) { $ifMetrics[[int]$_.InterfaceIndex] } else { 0 }
        [PSCustomObject]@{
            InterfaceAlias  = $_.InterfaceAlias
            InterfaceIndex  = [int]$_.InterfaceIndex
            NextHop         = $_.NextHop
            RouteMetric     = [int]$_.RouteMetric
            InterfaceMetric = $im
            TotalMetric     = [int]$_.RouteMetric + $im
        }
    } | Sort-Object TotalMetric)

    if ($defCandidates.Count -gt 0) {
        $def = $defCandidates[0]
        Write-Log ("lowest-total-metric IPv4 default route candidate (route inspection only, not end-to-end connectivity proof): {0} via {1} (ifIndex {2}, routeMetric {3} + ifMetric {4} = total {5})" -f $def.InterfaceAlias, $def.NextHop, $def.InterfaceIndex, $def.RouteMetric, $def.InterfaceMetric, $def.TotalMetric)
    } else {
        Write-Log 'no IPv4 default route candidate found' 'WARN'
    }
} catch {
    $msg = "default route diagnostic failed: {0}" -f $_.Exception.Message
    Write-Log $msg 'ERROR'
    $failures.Add($msg)
}

try {
    $observedTun = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {
        $_.Name -match 'sing-box|singbox|sing-tun|wintun' -or $_.InterfaceDescription -match 'sing-tun|Wintun|sing-box'
    })
    if ($observedTun.Count -gt 0) {
        Write-Log ("observed Wintun/sing-tun adapters (read-only, may belong to other software): {0}" -f (($observedTun | ForEach-Object Name) -join ',')) 'WARN'
    } else {
        Write-Log 'observed Wintun/sing-tun adapters: none'
    }
} catch {
    $msg = "adapter diagnostic failed: {0}" -f $_.Exception.Message
    Write-Log $msg 'ERROR'
    $failures.Add($msg)
}

Write-Log '==== stop-tun done ===='

if ($failures.Count -gt 0) {
    Write-Log ("completed with {0} failure(s)" -f $failures.Count) 'ERROR'
    exit 2
}
if ($ownershipUnverified) {
    exit 3
}
exit 0
