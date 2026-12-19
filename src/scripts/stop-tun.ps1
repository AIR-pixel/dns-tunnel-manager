# stop-tun.ps1 -- Stop sing-box TUN, clean routes/DNS/proxy, kill leftover tunnel listeners.
# Run from an elevated (Administrator) PowerShell.

$ErrorActionPreference = 'SilentlyContinue'
# This script lives in src/scripts/; runtime files live in src/.
$scriptDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$logPath = Join-Path $scriptDir '.stop-tun.log'
# --tun-only: only clean TUN routes/DNS/adapter; leave Slipstream tunnel alive
$tunOnly = $args -contains '--tun-only'

# ---- admin guard ----
# 删路由 / 改 DNS / 杀提权进程都需要管理员。
# 非管理员时静默失败最难排查，这里直接说清楚并退出。
$__isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $__isAdmin) {
    $msg = @(
        'stop-tun.ps1 needs administrator rights.',
        '',
        'Without elevation it cannot:',
        '  - delete TUN routes',
        '  - restore DNS settings',
        '  - terminate an elevated sing-box process',
        '',
        'Run one of these instead:',
        '  right-click > Run as administrator'
    ) -join [Environment]::NewLine
    Write-Host $msg -ForegroundColor Red
    Add-Content -Path $logPath -Encoding UTF8 -Value (
        '[{0}] [ERROR] not elevated, aborting' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    exit 5
}

function Write-Log {
    param([string]$Msg, [string]$Level = 'INFO')
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Msg
    Write-Host $line
    Add-Content -Path $logPath -Value $line -Encoding UTF8
}

function Stop-PidSafe {
    param([int]$ProcId, [string]$Why)
    if ($ProcId -le 0 -or $ProcId -eq $PID) { return }
    $p = Get-Process -Id $ProcId -ErrorAction SilentlyContinue
    if (-not $p) { return }
    Write-Log ("kill {0} (PID {1}) - {2}" -f $p.ProcessName, $ProcId, $Why)
    Stop-Process -Id $ProcId -Force -ErrorAction SilentlyContinue
}

Write-Log ('==== stop-tun start (tunOnly={0}) ====' -f $tunOnly)

# 1. sing-box (TUN owner)
$sb = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(sing-box|sing_box)$' }
if ($sb) {
    foreach ($p in $sb) { Stop-PidSafe -ProcId $p.Id -Why 'sing-box TUN' }
} else {
    Write-Log 'no sing-box process running'
}
Start-Sleep -Milliseconds 800

# 2. leftover workspace tunnel processes (aggregator / bridge / supervisor / guard / dnstt / slipstream)
$patterns = 'socks_aggregator\.py|http_bridge\.py|tunnel_supervisor\.py|slipstream_up\.py|dnstt-client|slipstream-client'
$procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -and
    $_.Name -match '^(python|pythonw|dnstt-client|slipstream-client).*' -and
    $_.CommandLine -match $patterns
}
if (-not $tunOnly) {
    foreach ($p in $procs) {
        Stop-PidSafe -ProcId ([int]$p.ProcessId) -Why 'leftover tunnel process'
    }
}

# 3. listeners on tunnel ports (7000-7100 aggregator/clients, 8080 bridge, 10809 sing-box mixed)
$ports = @(7000..7100) + @(8080, 10809)
if (-not $tunOnly) {
    $conns = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $ports -contains $_.LocalPort }
    foreach ($c in $conns) {
        $owner = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
        if ($owner -and $owner.ProcessName -match '^(python|pythonw|sing-box|sing_box|dnstt-client|slipstream-client)') {
            Stop-PidSafe -ProcId $owner.Id -Why ("listener on port {0}" -f $c.LocalPort)
        }
    }
}
Start-Sleep -Milliseconds 500

# 4. remove TUN adapter if it survived
$tunAdapters = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -match 'sing-box|singbox|sing-tun|wintun' -or $_.InterfaceDescription -match 'sing-tun|Wintun|sing-box'
}
foreach ($a in $tunAdapters) {
    Write-Log ("disable TUN adapter: {0} ({1})" -f $a.Name, $a.InterfaceDescription)
    Disable-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction SilentlyContinue
}

# 5. remove TUN routes (including stale 172.19.0.0/30 from singbox-tun.json)
$routes = Get-NetRoute -ErrorAction SilentlyContinue | Where-Object {
    $_.InterfaceAlias -match 'sing-box|singbox|wintun|^tun' -or
    $_.NextHop -eq '172.19.0.1' -or
    $_.DestinationPrefix -eq '172.19.0.0/30'
}
foreach ($r in $routes) {
    Write-Log ("remove route {0} via {1} ({2})" -f $r.DestinationPrefix, $r.NextHop, $r.InterfaceAlias)
    Remove-NetRoute -DestinationPrefix $r.DestinationPrefix -InterfaceIndex $r.InterfaceIndex -NextHop $r.NextHop -Confirm:$false -ErrorAction SilentlyContinue
}

# 6. reset DNS only where it points at the TUN subnet 172.19.0.x
$dnsIfaces = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
    $_.ServerAddresses | Where-Object { $_ -match '^172\.19\.0\.' }
}
foreach ($d in $dnsIfaces) {
    Write-Log ("reset DNS to DHCP on interface: {0}" -f $d.InterfaceAlias)
    & netsh interface ipv4 set dnsservers name="$($d.InterfaceAlias)" source=dhcp | Out-Null
}

# 7. WinINET / WinHTTP / env proxy cleanup (only if pointing at our local ports)
$regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$cur = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
$curServer = [string]$cur.ProxyServer
$curPac = [string]$cur.AutoConfigURL
$isOurs = ($curServer -match '127\.0\.0\.1:(7000|8080|10809)') -or ($curPac -match '127\.0\.0\.1')
if ($tunOnly) {
    Write-Log 'tun-only: keep system proxy (Slipstream tunnel still running)'
} elseif ($isOurs) {
    $backupFile = Join-Path $scriptDir '.proxy_all_backup.json'
    if (-not (Test-Path $backupFile)) {
        $backupFile = Join-Path $scriptDir '.proxy_backup.json'
    }
    $restored = $false
    if (Test-Path $backupFile) {
        try {
            $b = Get-Content -Path $backupFile -Raw -Encoding UTF8 | ConvertFrom-Json
            Set-ItemProperty -Path $regPath -Name 'ProxyEnable' -Value ([int]$b.ProxyEnable) -Type DWord
            if ($null -ne $b.ProxyServer) {
                Set-ItemProperty -Path $regPath -Name 'ProxyServer' -Value ([string]$b.ProxyServer) -Type String
            } else {
                Remove-ItemProperty -Path $regPath -Name 'ProxyServer' -ErrorAction SilentlyContinue
            }
            if ($null -ne $b.ProxyOverride) {
                Set-ItemProperty -Path $regPath -Name 'ProxyOverride' -Value ([string]$b.ProxyOverride) -Type String
            }
            if ($b.AutoConfigURL) {
                Set-ItemProperty -Path $regPath -Name 'AutoConfigURL' -Value ([string]$b.AutoConfigURL) -Type String
            } else {
                Remove-ItemProperty -Path $regPath -Name 'AutoConfigURL' -ErrorAction SilentlyContinue
            }
            $restored = $true
            Write-Log ("WinINET restored from {0}: ProxyEnable={1} ProxyServer={2}" -f (Split-Path -Leaf $backupFile), $b.ProxyEnable, $b.ProxyServer)
            Remove-Item -Path $backupFile -Force -ErrorAction SilentlyContinue
            Write-Log ("removed backup {0}" -f (Split-Path -Leaf $backupFile))
        } catch {
            Write-Log ("proxy backup parse failed: {0}" -f $_.Exception.Message) 'WARN'
        }
    }
    if (-not $restored) {
        Set-ItemProperty -Path $regPath -Name 'ProxyEnable' -Value 0 -Type DWord
        Remove-ItemProperty -Path $regPath -Name 'ProxyServer' -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $regPath -Name 'AutoConfigURL' -ErrorAction SilentlyContinue
        Write-Log 'WinINET proxy disabled and ProxyServer cleared'
    }
    Add-Type -Namespace WinInetNative -Name Api -MemberDefinition '[DllImport("wininet.dll")] public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);' -ErrorAction SilentlyContinue
    [WinInetNative.Api]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
    [WinInetNative.Api]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
} else {
    Write-Log ("WinINET proxy not ours, leave untouched (ProxyEnable={0} ProxyServer={1})" -f $cur.ProxyEnable, $curServer)
}

$winhttp = (& netsh winhttp show proxy 2>&1 | Out-String)
if (-not $tunOnly -and $winhttp -match '127\.0\.0\.1:(7000|8080|10809)') {
    & netsh winhttp reset proxy | Out-Null
    Write-Log 'WinHTTP proxy reset to direct'
}

# Write env vars straight to HKCU\Environment (no per-variable broadcast; the
# .NET SetEnvironmentVariable call broadcasts WM_SETTINGCHANGE synchronously and
# blocks ~4s per var, or forever if a top-level window is hung).
$envNames = @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy')
$clearedAny = $false
$envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
if ($tunOnly) {
    if ($envKey) { $envKey.Close() }
} elseif ($envKey) {
    foreach ($name in $envNames) {
        $val = $envKey.GetValue($name)
        if ($val -and ([string]$val) -match '127\.0\.0\.1:(7000|8080|10809)') {
            $envKey.DeleteValue($name, $false)
            $clearedAny = $true
            Remove-Item -Path ("Env:{0}" -f $name) -ErrorAction SilentlyContinue
            Write-Log ("cleared user env {0}" -f $name)
        }
    }
    $envKey.Close()
} else {
    Write-Log 'cannot open HKCU\Environment for write, skip env cleanup' 'WARN'
}
if ($clearedAny) {
    Add-Type -Namespace Win32Native -Name User32 -MemberDefinition '[DllImport("user32.dll")] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);' -ErrorAction SilentlyContinue
    $res = [UIntPtr]::Zero
    [Win32Native.User32]::SendMessageTimeout([IntPtr]0xFFFF, 0x001A, [UIntPtr]::Zero, 'Environment', 0x0002, 500, [ref]$res) | Out-Null
}

# 8. clear stale state files so guard/supervisor do not resurrect anything
$stateFiles = if ($tunOnly) { @() } else { @('.tunnel_state.json', '.tunnel_heartbeat', '.slipstream_state.json', '.slipstream_heartbeat') }
foreach ($f in $stateFiles) {
    $p = Join-Path $scriptDir $f
    if (Test-Path $p) {
        Remove-Item -Path $p -Force -ErrorAction SilentlyContinue
        Write-Log ("removed stale state file: {0}" -f $f)
    }
}

# 9. verify
Write-Log '---- verify ----'
$leftSb = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(sing-box|sing_box)$' }
if ($leftSb) { Write-Log ("sing-box still running: {0}" -f (($leftSb | ForEach-Object Id) -join ',')) 'WARN' } else { Write-Log 'sing-box: none' }
$leftPort = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $ports -contains $_.LocalPort }
if ($leftPort) { Write-Log ("listeners still on tunnel ports: {0}" -f (($leftPort | ForEach-Object { "{0}/{1}" -f $_.LocalPort, $_.OwningProcess }) -join ' ')) 'WARN' } else { Write-Log 'tunnel ports: none listening' }
$def = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
if ($def) {
    Write-Log ("default route: {0} via {1} (ifIndex {2}, metric {3})" -f $def.InterfaceAlias, $def.NextHop, $def.InterfaceIndex, $def.RouteMetric)
    if ($def.NextHop -eq '172.19.0.1' -or $def.InterfaceAlias -match 'sing-box|singbox|wintun') {
        Write-Log 'default route still points at TUN - reconnect Wi-Fi / DHCP renew may be needed' 'WARN'
    }
} else {
    Write-Log 'no default route found' 'WARN'
}
$leftTun = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'sing-box|singbox|sing-tun|wintun' -or $_.InterfaceDescription -match 'sing-tun|Wintun|sing-box' }
if ($leftTun) { Write-Log ("TUN adapter still present: {0}" -f (($leftTun | ForEach-Object Name) -join ',')) 'WARN' } else { Write-Log 'TUN adapter: none' }
$cur2 = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
Write-Log ("WinINET: ProxyEnable={0} ProxyServer={1}" -f $cur2.ProxyEnable, $cur2.ProxyServer)
Write-Log '==== stop-tun done ===='
exit 0
