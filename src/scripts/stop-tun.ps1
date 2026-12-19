#Requires -Version 5.1
# stop-tun.ps1 -- Ownership-verified TUN process stop & read-only network diagnostics.
# Run from an elevated (Administrator) PowerShell.
#
# In this experimental release:
#   - Acquires the shared cross-process lockfile (<StatePath>.lock) before reading state.
#   - Requires explicit -ExpectedGeneration and -ExpectedInstanceId matching .tun_state.json (version=2).
#   - ONLY stops the sing-box PID explicitly recorded in .tun_state.json (when still alive,
#     matching process name sing-box/sing_box, AND matching process_start_time when recorded).
#   - Distinguishes process ABSENT (ObjectNotFound) from UNKNOWN query errors (never swallows
#     arbitrary Get-Process errors as "already exited").
#   - NEVER kills processes globally by image name or listening port.
#   - NEVER disables/removes network adapters, modifies routes, resets DNS to DHCP, or
#     alters WinINET/WinHTTP/environment proxy settings (all network checks are read-only).
#
# Exit codes:
#   0  - Completed cleanly (owned PID stopped or already exited; read-only diagnostics ok)
#   1  - Parameter or configuration error
#   2  - Partial failure (failed to stop owned PID, process query UNKNOWN, or diagnostic error)
#   3  - Ownership unverified (generation/instance_id mismatch, missing PID, or PID reused)
#   5  - Insufficient privileges (not running as Administrator)
#   10 - State file missing/corrupt/unsupported version, lock timeout, or cmdlets unavailable

[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$StatePath = '',
    [int]$ExpectedGeneration = 0,
    [string]$ExpectedInstanceId = '',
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
$lockPath = "$StatePath.lock"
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

function Enter-TunStateLock {
    param([string]$Path, [int]$TimeoutMs = 5000)
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ($true) {
        try {
            $fs = [System.IO.File]::Open(
                $Path,
                [System.IO.FileMode]::CreateNew,
                [System.IO.FileAccess]::ReadWrite,
                [System.IO.FileShare]::None
            )
            $bytes = [System.Text.Encoding]::UTF8.GetBytes("pid=$PID;script=stop-tun;at=$((Get-Date).ToString('o'))")
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush()
            return $fs
        } catch {
            if ((Get-Date) -ge $deadline) {
                throw "Timed out waiting for TUN state lock '$Path': $($_.Exception.Message)"
            }
            Start-Sleep -Milliseconds 50
        }
    }
}

function Exit-TunStateLock {
    param($Handle, [string]$Path)
    if ($null -ne $Handle) {
        try { $Handle.Dispose() } catch { }
        try {
            if (Test-Path -LiteralPath $Path) {
                Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
            }
        } catch { }
    }
}

function Get-ProcessByIdTriState {
    param([int]$Id)
    try {
        $p = Get-Process -Id $Id -ErrorAction Stop
        if ($null -eq $p) {
            return [ordered]@{ state = 'ABSENT'; proc = $null; error = $null }
        }
        return [ordered]@{ state = 'PRESENT'; proc = $p; error = $null }
    } catch {
        $isNotFound = $false
        if ($_.CategoryInfo -and $_.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
            $isNotFound = $true
        } elseif ($_.Exception -and $_.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.ProcessCommandException') {
            $isNotFound = $true
        } elseif ($_.Exception -and $_.Exception.Message -match 'Cannot find a process with the process identifier') {
            $isNotFound = $true
        }
        if ($isNotFound) {
            return [ordered]@{ state = 'ABSENT'; proc = $null; error = $null }
        }
        return [ordered]@{ state = 'UNKNOWN'; proc = $null; error = $_.Exception.Message }
    }
}

function ConvertTo-UtcDateTimeOffset {
    param($Raw)
    if ($null -eq $Raw) { return $null }
    if ($Raw -is [DateTimeOffset]) { return $Raw.ToUniversalTime() }
    if ($Raw -is [DateTime]) {
        $utcDt = if ($Raw.Kind -eq [DateTimeKind]::Unspecified) {
            [DateTime]::SpecifyKind($Raw, [DateTimeKind]::Utc)
        } else {
            $Raw.ToUniversalTime()
        }
        return (New-Object System.DateTimeOffset ($utcDt, [TimeSpan]::Zero))
    }
    $s = "$Raw".Trim()
    if (-not $s) { return $null }
    $dto = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($s, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) {
        return $dto.ToUniversalTime()
    }
    return $null
}

function Test-ProcessStartTimeMatches {
    param($Proc, $ExpectedRaw)
    if ($null -eq $ExpectedRaw -or ("$ExpectedRaw".Trim() -eq '')) {
        return [ordered]@{ ok = $true; reason = 'not_recorded'; unknown = $false }
    }
    $expDto = ConvertTo-UtcDateTimeOffset $ExpectedRaw
    if ($null -eq $expDto) {
        return [ordered]@{ ok = $false; reason = 'invalid_expected_start_time'; unknown = $true }
    }
    try {
        $actualRaw = $Proc.StartTime
        if ($null -eq $actualRaw) {
            return [ordered]@{ ok = $false; reason = 'missing_actual_start_time'; unknown = $true }
        }
        $actDto = ConvertTo-UtcDateTimeOffset $actualRaw
        if ($null -eq $actDto) {
            return [ordered]@{ ok = $false; reason = 'unparseable_actual_start_time'; unknown = $true }
        }
        $diffSec = [Math]::Abs(($actDto.ToUniversalTime() - $expDto.ToUniversalTime()).TotalSeconds)
        if ($diffSec -le 2.0) {
            return [ordered]@{ ok = $true; reason = 'matched'; unknown = $false }
        }
        return [ordered]@{ ok = $false; reason = ("start_time_mismatch (diff={0:F2}s)" -f $diffSec); unknown = $false }
    } catch {
        return [ordered]@{ ok = $false; reason = ("start_time_query_error: {0}" -f $_.Exception.Message); unknown = $true }
    }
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

# ---- caller ownership parameter pre-check ----
if ($ExpectedGeneration -le 0 -or -not $ExpectedInstanceId -or -not $ExpectedInstanceId.Trim()) {
    Write-Log 'missing or invalid -ExpectedGeneration / -ExpectedInstanceId; refusing destructive cleanup (fail-closed)' 'ERROR'
    exit 3
}
$ExpectedInstanceId = $ExpectedInstanceId.Trim()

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

Write-Log ('==== stop-tun start (tunOnly={0}, statePath={1}, expectedGen={2}, expectedInst={3}) ====' -f $tunOnlyEffective, $StatePath, $ExpectedGeneration, $ExpectedInstanceId)

$failures = New-Object 'System.Collections.Generic.List[string]'
$ownershipUnverified = $false
$lockHandle = $null
$exitCode = 0

try {
    try {
        $lockHandle = Enter-TunStateLock -Path $lockPath -TimeoutMs 5000
    } catch {
        Write-Log ("cannot acquire TUN state lock: {0}" -f $_.Exception.Message) 'ERROR'
        exit 10
    }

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
    if (-not ($stateProps -contains 'version') -or -not (Test-StrictPositiveInt $state.version) -or ([int]$state.version -ne 2)) {
        Write-Log ("state file missing or unsupported version in {0} (expected integer 2)" -f $StatePath) 'ERROR'
        exit 10
    }
    if (-not ($stateProps -contains 'generation') -or -not (Test-StrictPositiveInt $state.generation)) {
        Write-Log ("state file has invalid generation in {0}" -f $StatePath) 'ERROR'
        exit 10
    }
    if (-not ($stateProps -contains 'instance_id') -or -not ($state.instance_id -is [string]) -or -not $state.instance_id.Trim()) {
        Write-Log ("state file has missing or invalid instance_id in {0}" -f $StatePath) 'ERROR'
        exit 10
    }
    if (-not ($stateProps -contains 'status') -or ("$($state.status)" -notin @('starting', 'running'))) {
        Write-Log ("state file has missing or invalid status in {0}" -f $StatePath) 'ERROR'
        exit 10
    }

    # Verify caller's expected generation AND instance_id against state file
    if (([int]$state.generation -ne $ExpectedGeneration) -or ($state.instance_id.Trim() -ne $ExpectedInstanceId)) {
        Write-Log ("ownership mismatch: state(gen={0}, inst={1}) != expected(gen={2}, inst={3}); refusing termination" -f $state.generation, $state.instance_id, $ExpectedGeneration, $ExpectedInstanceId) 'WARN'
        exit 3
    }

    # ---- 2. Stop ONLY verified sing-box PID from state (never global kill by image/port) ----
    if ($stateProps -contains 'pid' -and (Test-StrictPositiveInt $state.pid) -and ([int]$state.pid -ne $PID)) {
        $ownedPid = [int]$state.pid
        $pq = Get-ProcessByIdTriState -Id $ownedPid
        if ($pq.state -eq 'UNKNOWN') {
            $msg = "cannot verify owned sing-box PID {0} (process query UNKNOWN): {1}" -f $ownedPid, $pq.error
            Write-Log $msg 'ERROR'
            $failures.Add($msg)
        } elseif ($pq.state -eq 'ABSENT') {
            Write-Log ("owned sing-box PID {0} has already exited" -f $ownedPid)
        } else {
            $proc = $pq.proc
            if ($proc.ProcessName -notmatch '^(sing-box|sing_box)$') {
                Write-Log ("recorded PID {0} is now '{1}', not sing-box; skipping termination" -f $ownedPid, $proc.ProcessName) 'WARN'
                $ownershipUnverified = $true
            } else {
                $recordedStart = if ($stateProps -contains 'process_start_time') { $state.process_start_time } else { $null }
                $stCheck = Test-ProcessStartTimeMatches -Proc $proc -ExpectedRaw $recordedStart
                if (-not $stCheck.ok) {
                    if ($stCheck.unknown) {
                        $msg = "cannot verify StartTime for PID {0}: {1}" -f $ownedPid, $stCheck.reason
                        Write-Log $msg 'ERROR'
                        $failures.Add($msg)
                    } else {
                        Write-Log ("recorded PID {0} appears reused by a different sing-box instance ({1}); skipping termination" -f $ownedPid, $stCheck.reason) 'WARN'
                        $ownershipUnverified = $true
                    }
                } else {
                    try {
                        Write-Log ("stopping owned sing-box process PID {0}" -f $ownedPid)
                        Stop-Process -Id $ownedPid -Force -ErrorAction Stop
                        Start-Sleep -Milliseconds 500
                        $afterQ = Get-ProcessByIdTriState -Id $ownedPid
                        if ($afterQ.state -eq 'ABSENT') {
                            Write-Log ("owned sing-box PID {0} confirmed stopped" -f $ownedPid)
                        } elseif ($afterQ.state -eq 'UNKNOWN') {
                            $msg = "post-stop verification for PID {0} returned UNKNOWN: {1}" -f $ownedPid, $afterQ.error
                            Write-Log $msg 'ERROR'
                            $failures.Add($msg)
                        } else {
                            $msg = "owned sing-box PID {0} is still running after Stop-Process" -f $ownedPid
                            Write-Log $msg 'ERROR'
                            $failures.Add($msg)
                        }
                    } catch {
                        $msg = "failed to stop owned sing-box PID {0}: {1}" -f $ownedPid, $_.Exception.Message
                        Write-Log $msg 'ERROR'
                        $failures.Add($msg)
                    }
                }
            }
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
        $leftSb = @(Get-Process -ErrorAction Stop | Where-Object { $_.ProcessName -match '^(sing-box|sing_box)$' })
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
        $exitCode = 2
    } elseif ($ownershipUnverified) {
        $exitCode = 3
    } else {
        $exitCode = 0
    }
} finally {
    Exit-TunStateLock -Handle $lockHandle -Path $lockPath
}
exit $exitCode
