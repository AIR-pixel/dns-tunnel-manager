#Requires -Version 5.1
# 【这个文件是干什么的】关闭本项目管理器登记过的那一个 sing-box 进程，然后只读检查当前网络状态。
# 通常由 GUI 或 tun_guard.py 自动调用。TUN 异常残留时，可以在管理员 PowerShell 里手动运行。
# 【手动运行前】先打开 src\_logs\.tun_state.json，读取 generation 和 instance_id，然后运行：
#     powershell -NoProfile -ExecutionPolicy Bypass -File src\scripts\stop-tun.ps1 -ExpectedGeneration <代际号> -ExpectedInstanceId <instance_id>
# 【为什么要核对这么多项】Windows 会重复使用 PID，你也可能同时开着自己的其他 sing-box 或 VPN。
# 只结束身份完全匹配的进程，可以避免误关别的软件。
# 【注意】本脚本成功后只结束进程并做诊断，不会删除状态文件；删除状态文件由调用它的 Python 代码负责。
# 保存本文件时必须保留 UTF-8 BOM：Windows PowerShell 5.1 没有 BOM 时会按系统默认编码读取，中文会乱码。
# stop-tun.ps1 -- Ownership-verified TUN process stop & read-only network diagnostics.
# Run from an elevated (Administrator) PowerShell.
#
# In this experimental release:
#   - Acquires the shared OS-held exclusive lock (<StatePath>.lock, FileShare.None) before reading state.
#   - Requires explicit -ExpectedGeneration (1..2147483647) and canonical UUID -ExpectedInstanceId matching .tun_state.json (version=2).
#   - ONLY stops the sing-box PID explicitly recorded in .tun_state.json when status='running',
#     PID is valid, process name matches sing-box/sing_box, AND recorded process_start_time matches live StartTime.
#   - If status='starting' or identity fields (pid / process_start_time) are incomplete, refuses Stop-Process and stays read-only (exit 3).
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
    # StatePath 留空时使用 src\_logs\.tun_state.json。下面的 ExpectedGeneration 和 ExpectedInstanceId 必须填写。
    [string]$StatePath = '',
    [int]$ExpectedGeneration = 0,
    [string]$ExpectedInstanceId = '',
    # TunOnly 和旧参数 --tun-only 只是兼容旧调用，无论加不加，脚本都只处理登记过的 TUN 实例。
    [switch]$TunOnly,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

# 让所有错误都变成可捕获的异常，避免出错后还继续往下执行。
$ErrorActionPreference = 'Stop'

# This script lives in src/scripts/; runtime files live in src/.
$scriptDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
# 从本脚本文件（src\scripts\stop-tun.ps1）向上找两层，得到 src\。运行日志写到 src\.stop-tun.log，排查时先看这个文件。
$logPath = Join-Path $scriptDir '.stop-tun.log'
if (-not $StatePath) {
    $StatePath = Join-Path (Join-Path $scriptDir '_logs') '.tun_state.json'
}
$lockPath = "$StatePath.lock"
$tunOnlyEffective = [bool]$TunOnly -or ($ExtraArgs -contains '--tun-only')

# 同时把信息显示在屏幕上并追加写入日志文件。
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

# 检查值是不是严格的正整数。拒绝布尔值和字符串，防止 PowerShell 自动类型转换让错误数据通过检查。
function Test-StrictPositiveInt {
    param($Value)
    if ($null -eq $Value) { return $false }
    if ($Value -is [bool]) { return $false }
    if (($Value -is [byte]) -or ($Value -is [sbyte]) -or ($Value -is [int16]) -or ($Value -is [uint16]) -or ($Value -is [int]) -or ($Value -is [uint32]) -or ($Value -is [long])) {
        return ([long]$Value -gt 0 -and [long]$Value -le [int]::MaxValue)
    }
    if ($Value -is [uint64]) {
        return ($Value -gt [uint64]0 -and $Value -le [uint64][int]::MaxValue)
    }
    return $false
}

# 检查 instance_id 是否为标准 UUID 格式，规则与 tun_guard.py 一致。
function Test-StrictUuid {
    param($Value)
    if ($null -eq $Value -or -not ($Value -is [string])) { return $false }
    $s = $Value.Trim()
    if ($s -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
        return $false
    }
    $g = [Guid]::Empty
    return [Guid]::TryParse($s, [ref]$g)
}

# 检查当前 PowerShell 是否以管理员身份运行。
function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# 获取与 Python 共用的跨进程锁，最多等 5 秒。FileShare.None 表示独占打开，其他进程同时打开会失败。
function Enter-TunStateLock {
    param([string]$Path, [int]$TimeoutMs = 5000)
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ($true) {
        $fs = $null
        try {
            $fs = [System.IO.File]::Open(
                $Path,
                [System.IO.FileMode]::OpenOrCreate,
                [System.IO.FileAccess]::ReadWrite,
                [System.IO.FileShare]::None
            )
            $fs.SetLength(0)
            $bytes = [System.Text.Encoding]::UTF8.GetBytes("pid=$PID;script=stop-tun;at=$((Get-Date).ToString('o'))")
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush()
            return $fs
        } catch {
            if ($null -ne $fs) {
                try { $fs.Dispose() } catch { }
            }
            if ((Get-Date) -ge $deadline) {
                throw "Timed out waiting for TUN state lock '$Path': $($_.Exception.Message)"
            }
            Start-Sleep -Milliseconds 50
        }
    }
}

# 关闭文件句柄即释放锁。
function Exit-TunStateLock {
    param($Handle, [string]$Path)
    if ($null -ne $Handle) {
        try {
            $Handle.Dispose()
        } catch {
            Write-Log ("failed to release TUN state lock '$Path': {0}" -f $_.Exception.Message) 'WARN'
        }
    }
}

# 查询进程，返回三种状态：PRESENT 存在、ABSENT 确定不存在、UNKNOWN 查询失败。
# 只有明确的“找不到进程”错误才算 ABSENT。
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
        $isObjNotFoundCat = ($_.CategoryInfo -and $_.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound)
        if ($_.Exception -and $_.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.ProcessCommandException' -and $isObjNotFoundCat) {
            $isNotFound = $true
        } elseif ($isObjNotFoundCat -and $_.FullyQualifiedErrorId -like 'NoProcessFoundForGivenId*') {
            $isNotFound = $true
        }
        if ($isNotFound) {
            return [ordered]@{ state = 'ABSENT'; proc = $null; error = $null }
        }
        return [ordered]@{ state = 'UNKNOWN'; proc = $null; error = $_.Exception.Message }
    }
}

# 把记录的启动时间统一转换成 UTC。不同版本的 PowerShell 解析 JSON 时，可能把时间字符串自动转成日期对象，所以几种类型都要处理。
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

# 比较记录的启动时间和当前进程的启动时间，允许 2 秒误差。不匹配说明这个 PID 已经被别的进程占用。
function Test-ProcessStartTimeMatches {
    param($Proc, $ExpectedRaw)
    if ($null -eq $ExpectedRaw -or ("$ExpectedRaw".Trim() -eq '')) {
        return [ordered]@{ ok = $false; reason = 'missing_expected_start_time'; unknown = $false }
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

# 结束管理员权限的 sing-box 需要同样的管理员权限，所以先检查，权限不足直接退出。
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

# 调用方必须说明要清理哪一次启动的 TUN，不能只凭状态文件就自动清理。
# ---- caller ownership parameter pre-check ----
if (-not (Test-StrictPositiveInt $ExpectedGeneration) -or -not (Test-StrictUuid $ExpectedInstanceId)) {
    Write-Log 'missing or invalid -ExpectedGeneration / -ExpectedInstanceId (canonical UUID required); refusing destructive cleanup (fail-closed)' 'ERROR'
    exit 3
}
$ExpectedInstanceId = $ExpectedInstanceId.Trim().ToLowerInvariant()

# 先确认后面要用的网络诊断命令都存在，缺少时在动任何进程之前退出。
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

    # 在锁内读取状态文件。文件缺失、损坏或版本不对时返回 10，不做清理。保留文件并查看日志。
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
    if (-not ($stateProps -contains 'instance_id') -or -not (Test-StrictUuid $state.instance_id)) {
        Write-Log ("state file has missing or invalid UUID instance_id in {0}" -f $StatePath) 'ERROR'
        exit 10
    }
    if (-not ($stateProps -contains 'status') -or ("$($state.status)" -notin @('starting', 'running'))) {
        Write-Log ("state file has missing or invalid status in {0}" -f $StatePath) 'ERROR'
        exit 10
    }

    # 两项都必须一致。每个 GUI 进程的代际号都从 1 开始，单靠代际号可能重复，所以还要比较随机生成的 instance_id。
    # Verify caller's expected generation AND instance_id against state file
    if (([int]$state.generation -ne $ExpectedGeneration) -or ($state.instance_id.Trim().ToLowerInvariant() -ne $ExpectedInstanceId)) {
        Write-Log ("ownership mismatch: state(gen={0}, inst={1}) != expected(gen={2}, inst={3}); refusing termination" -f $state.generation, $state.instance_id, $ExpectedGeneration, $ExpectedInstanceId) 'WARN'
        exit 3
    }

    # status 还是 starting，说明上次在 sing-box 启动过程中就中断了，当时没能记下完整身份，需要人工检查。
    # ---- 2. Stop ONLY verified sing-box PID from state (never global kill by image/port) ----
    $hasRecordedStart = ($stateProps -contains 'process_start_time' -and $null -ne $state.process_start_time -and ("$($state.process_start_time)".Trim() -ne ''))
    if ("$($state.status)" -ne 'running') {
        Write-Warning "TUN state status is '$($state.status)' (not 'running'); refusing destructive Stop-Process and preserving state for manual inspection."
        Write-Log ("state status is '{0}' (not 'running'); refusing destructive Stop-Process" -f $state.status) 'WARN'
        $ownershipUnverified = $true
    } elseif (-not $hasRecordedStart) {
        Write-Warning 'TUN state is missing process_start_time; refusing destructive Stop-Process to prevent PID-reuse mistakes.'
        Write-Log 'state file missing process_start_time; refusing destructive Stop-Process' 'WARN'
        $ownershipUnverified = $true
    } elseif ($stateProps -contains 'pid' -and (Test-StrictPositiveInt $state.pid) -and ([int]$state.pid -ne $PID)) {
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
                        # 这是本脚本唯一会结束进程的地方。结束后等 0.5 秒再查一次，确认进程确实退出。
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

    # 以下全部是只读诊断。如果关闭后仍然上不了网，请根据这里的日志手动检查网卡、路由、DNS 和代理设置。
    # ---- 3. Read-only network diagnostics (adapters, routes, DNS, system proxy are NOT modified) ----
    Write-Log 'adapters, routes, DNS, and system proxy (WinINET / WinHTTP / user env) are NOT modified by this experimental script (read-only diagnostics below)'

    try {
        # 这里查找的是 sing-box TUN 示例配置中 172.19.0.1/30 对应的网段。如果你改了 TUN 的 address，记得同步改这里的匹配条件。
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
            if ($null -ne $iface -and (Test-StrictPositiveInt $iface.InterfaceMetric)) {
                $ifMetrics[[int]$iface.InterfaceIndex] = [int]$iface.InterfaceMetric
            }
        }
        $knownCandidates = @()
        $unknownCandidates = @()
        # 默认路由的优先级看“路由跃点 + 接口跃点”，总数越小越优先。这里只是列出候选，不代表网络一定能通。
        foreach ($rt in @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction Stop)) {
            $idx = [int]$rt.InterfaceIndex
            if ($ifMetrics.ContainsKey($idx)) {
                $im = $ifMetrics[$idx]
                $knownCandidates += [PSCustomObject]@{
                    InterfaceAlias  = $rt.InterfaceAlias
                    InterfaceIndex  = $idx
                    NextHop         = $rt.NextHop
                    RouteMetric     = [int]$rt.RouteMetric
                    InterfaceMetric = $im
                    TotalMetric     = [int]$rt.RouteMetric + $im
                }
            } else {
                $unknownCandidates += $rt
            }
        }
        $knownCandidates = @($knownCandidates | Sort-Object TotalMetric)

        if ($knownCandidates.Count -gt 0) {
            $def = $knownCandidates[0]
            Write-Log ("lowest-total-metric IPv4 default route candidate (route inspection only, not end-to-end connectivity proof): {0} via {1} (ifIndex {2}, routeMetric {3} + ifMetric {4} = total {5})" -f $def.InterfaceAlias, $def.NextHop, $def.InterfaceIndex, $def.RouteMetric, $def.InterfaceMetric, $def.TotalMetric)
        } elseif ($unknownCandidates.Count -gt 0) {
            Write-Log ("IPv4 default route candidate(s) found with UNKNOWN interface metric (excluded from min-metric comparison): count={0}" -f $unknownCandidates.Count) 'WARN'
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

    # 有执行失败时返回 2；身份无法确认返回 3；全部正常返回 0。无论哪种情况，finally 都会释放锁。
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
