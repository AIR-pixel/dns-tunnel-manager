#Requires -Version 5.1
# stop-tun.ps1 -- Safe, ownership-verified TUN stop & read-only network diagnostics.
# Run from an elevated (Administrator) PowerShell.
#
# Exit codes:
#   0  - Completed without errors
#   1  - Parameter or configuration error
#   2  - Partial failure
#   3  - Ownership unverified (refused destructive modification)
#   5  - Insufficient privileges (not running as Administrator)
#   10 - State or required Windows networking cmdlets unavailable

$ErrorActionPreference = 'Stop'

# This script lives in src/scripts/; runtime files live in src/.
$scriptDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$logPath = Join-Path $scriptDir '.stop-tun.log'
$statePath = Join-Path (Join-Path $scriptDir '_logs') '.tun_state.json'
$tunOnly = $args -contains '--tun-only'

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

# ---- admin guard ----
$__isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $__isAdmin) {
    $msg = @(
        'stop-tun.ps1 needs administrator rights.',
        '',
        'Without elevation it cannot:',
        '  - stop an elevated sing-box process owned by this manager',
        '  - inspect or clean verified TUN state',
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

Write-Log ('==== stop-tun start (tunOnly={0}) ====' -f $tunOnly)

$failures = New-Object 'System.Collections.Generic.List[string]'
$ownershipUnverified = $false

# ---- 1. Load ownership state (fail-closed) ----
$state = $null
if (Test-Path -LiteralPath $statePath) {
    try {
        $rawState = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8
        $state = $rawState | ConvertFrom-Json
    } catch {
        Write-Log ("state file unreadable or corrupt ({0}): {1}" -f $statePath, $_.Exception.Message) 'ERROR'
        exit 10
    }
} else {
    Write-Log ("no state file found at {0}; refusing destructive global cleanup" -f $statePath) 'WARN'
    $ownershipUnverified = $true
}

# ---- 2. Stop only verified sing-box PID from state (never global kill by image/port) ----
if ($state -and $state.PSObject.Properties.Name -contains 'pid' -and $state.pid) {
    $ownedPid = 0
    if ([int]::TryParse("$($state.pid)", [ref]$ownedPid) -and $ownedPid -gt 0 -and $ownedPid -ne $PID) {
        try {
            $proc = Get-Process -Id $ownedPid -ErrorAction SilentlyContinue
            if ($proc) {
                if ($proc.ProcessName -match '^(sing-box|sing_box)$') {
                    Write-Log ("stopping owned sing-box process PID {0}" -f $ownedPid)
                    Stop-Process -Id $ownedPid -Force -ErrorAction Stop
                    Start-Sleep -Milliseconds 800
                } else {
                    Write-Log ("recorded PID {0} is now '{1}', not sing-box; skipping termination" -f $ownedPid, $proc.ProcessName) 'WARN'
                    $ownershipUnverified = $true
                }
            } else {
                Write-Log ("owned sing-box PID {0} is no longer running" -f $ownedPid)
            }
        } catch {
            $msg = "failed to stop owned sing-box PID {0}: {1}" -f $ownedPid, $_.Exception.Message
            Write-Log $msg 'ERROR'
            $failures.Add($msg)
        }
    } else {
        Write-Log ("invalid PID in state file; skipping process termination") 'WARN'
        $ownershipUnverified = $true
    }
} else {
    Write-Warning 'Process ownership is not verified; no processes were terminated by image name or port.'
    Write-Log 'no verified PID in state file; skipping global process/port termination' 'WARN'
    $ownershipUnverified = $true
}

# ---- 3. Adapter & route ownership check (never disable/remove unverified Wintun adapters) ----
if ($state -and $state.PSObject.Properties.Name -contains 'adapter_guid' -and $state.adapter_guid) {
    $targetGuid = [string]$state.adapter_guid
    try {
        $ownedAdapter = Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {
            $_.InterfaceGuid -eq $targetGuid
        }
        if ($ownedAdapter) {
            foreach ($a in $ownedAdapter) {
                Write-Log ("disabling verified owned adapter: {0} ({1})" -f $a.Name, $a.InterfaceGuid)
                Disable-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction Stop
            }
        } else {
            Write-Log ("verified owned adapter {0} is already absent" -f $targetGuid)
        }
    } catch {
        $msg = "failed to clean verified adapter {0}: {1}" -f $targetGuid, $_.Exception.Message
        Write-Log $msg 'ERROR'
        $failures.Add($msg)
    }
} else {
    Write-Warning 'Adapter ownership is not verified; no network adapters or routes were modified.'
    Write-Log 'adapter ownership is not verified; skipping adapter/route modification (read-only diagnostics below)' 'WARN'
    $ownershipUnverified = $true
}

# ---- 4. DNS check (read-only: never force DHCP without an original DNS snapshot) ----
try {
    $tunDns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
        $_.ServerAddresses | Where-Object { $_ -match '^172.19.0.' }
    })
    if ($tunDns.Count -gt 0) {
        $aliases = ($tunDns | ForEach-Object { $_.InterfaceAlias }) -join ', '
        Write-Warning ("Interfaces with 172.19.0.x DNS detected ({0}); DNS was NOT modified because no original DNS snapshot exists." -f $aliases)
        Write-Log ("DNS left unchanged (no original snapshot); interfaces referencing 172.19.0.x: {0}" -f $aliases) 'WARN'
    } else {
        Write-Log 'DNS diagnostic: no IPv4 interface points at 172.19.0.x'
    }
} catch {
    $msg = "DNS inspection failed: {0}" -f $_.Exception.Message
    Write-Log $msg 'ERROR'
    $failures.Add($msg)
}

# ---- 5. System proxy notice (never modify unmanaged WinINET/WinHTTP/env proxy) ----
Write-Log 'system proxy (WinINET / WinHTTP / user environment variables) is not owned by this script and was left unchanged'

# ---- 6. Read-only verification & diagnostics ----
Write-Log '---- read-only diagnostics ----'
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
