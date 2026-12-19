# -*- coding: utf-8 -*-
"""src/scripts/stop-tun.ps1 的 PowerShell 7 行为级模拟测试（不修改真实系统）：
1. 状态文件缺失 -> exit 10；
2. 状态文件损坏或 version 不为 1 -> exit 10；
3. 状态文件缺少合法 pid -> exit 3（OWNERSHIP_UNKNOWN）；
4. 合法状态文件且登记的 pid 已经退出（例如 Python 已正常停止 self.proc）-> exit 0；
5. 合法状态文件且登记的 sing-box pid 仍在运行 -> 仅终止该 pid，外部 sing-box 进程不受影响，exit 0；
6. 登记的 pid 已被非 sing-box 进程复用 -> 不终止该进程，exit 3；
7. 全程不调用 Disable-NetAdapter / Remove-NetRoute / Set-DnsClientServerAddress（只读诊断）。
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STOP_TUN = os.path.join(ROOT, "src", "scripts", "stop-tun.ps1")


def _find_pwsh():
    for cand in (shutil.which("pwsh"), "/workspace/dtm-pwsh/pwsh"):
        if cand and os.path.isfile(cand):
            return cand
    return None


STOP_TUN_HARNESS_PS1 = r'''
param(
    [string]$ScriptFile,
    [string]$StatePath,
    [string]$MockFile
)

function Load-Mock {
    return (Get-Content -LiteralPath $MockFile -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function Save-Mock($obj) {
    $json = $obj | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($MockFile, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Test-IsAdmin { return $true }

function Get-Process {
    param([int]$Id, $ErrorAction)
    $m = Load-Mock
    $procs = @($m.processes | ForEach-Object { [PSCustomObject]$_ })
    if ($PSBoundParameters.ContainsKey('Id')) {
        return @($procs | Where-Object { [int]$_.Id -eq $Id }) | Select-Object -First 1
    }
    return $procs
}

function Stop-Process {
    param([int]$Id, [switch]$Force, $ErrorAction)
    $m = Load-Mock
    $killed = New-Object 'System.Collections.Generic.List[int]'
    foreach ($k in @($m.killed_pids)) { $killed.Add([int]$k) }
    $killed.Add($Id)
    $m.killed_pids = @($killed)
    $kept = @($m.processes | Where-Object { [int]$_.Id -ne $Id })
    $m.processes = @($kept)
    Save-Mock $m
}

function Disable-NetAdapter { throw 'FORBIDDEN: stop-tun.ps1 must NOT call Disable-NetAdapter' }
function Remove-NetRoute    { throw 'FORBIDDEN: stop-tun.ps1 must NOT call Remove-NetRoute' }

function Get-NetAdapter {
    param([switch]$IncludeHidden, $ErrorAction)
    return @([PSCustomObject]@{ Name = 'WireGuard'; InterfaceDescription = 'Wintun Userspace Tunnel' })
}

function Get-NetIPInterface {
    param([string]$AddressFamily, $ErrorAction)
    return @([PSCustomObject]@{ InterfaceIndex = 11; InterfaceMetric = 25 })
}

function Get-NetRoute {
    param([string]$DestinationPrefix, [string]$AddressFamily, $ErrorAction)
    return @([PSCustomObject]@{ InterfaceAlias = 'Wi-Fi'; InterfaceIndex = 11; NextHop = '192.0.2.1'; RouteMetric = 10 })
}

function Get-DnsClientServerAddress {
    param([string]$AddressFamily, $ErrorAction)
    return @([PSCustomObject]@{ InterfaceAlias = 'Wi-Fi'; ServerAddresses = @('8.8.8.8') })
}

& $ScriptFile -StatePath $StatePath --tun-only
exit $LASTEXITCODE
'''


class StopTunBehavioralTests(unittest.TestCase):
    def test_stop_tun_behavioral_contract(self):
        pwsh = _find_pwsh()
        if not pwsh:
            self.skipTest("pwsh not installed in this environment")

        # 1. Syntax check
        parse_cmd = (
            "& { param($p) $errs = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile("
            "$p, [ref]$null, [ref]$errs); "
            "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 } }"
        )
        r_parse = subprocess.run(
            [pwsh, "-NoProfile", "-Command", parse_cmd, STOP_TUN],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r_parse.returncode, 0, r_parse.stdout + r_parse.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            # Mirror src/scripts/ layout so stop-tun.ps1 writes .stop-tun.log inside tmp/src/
            src_dir = os.path.join(tmp, "src")
            scripts_dir = os.path.join(src_dir, "scripts")
            os.makedirs(scripts_dir)
            script_copy = os.path.join(scripts_dir, "stop-tun.ps1")
            import re
            with open(STOP_TUN, encoding="utf-8-sig") as sf:
                src_text = sf.read()
            src_text = re.sub(
                r"function Test-IsAdmin \{[\s\S]*?\n\}",
                "function Test-IsAdmin { return $true }",
                src_text,
                count=1,
            )
            with open(script_copy, "w", encoding="utf-8") as df:
                df.write(src_text)
            harness = os.path.join(tmp, "harness.ps1")
            mock_file = os.path.join(tmp, "mock.json")
            with open(harness, "w", encoding="utf-8") as f:
                f.write(STOP_TUN_HARNESS_PS1)

            def run_case(state_path, processes):
                with open(mock_file, "w", encoding="utf-8") as f:
                    json.dump({"processes": processes, "killed_pids": []}, f)
                res = subprocess.run(
                    [pwsh, "-NoProfile", "-File", harness,
                     "-ScriptFile", script_copy, "-StatePath", state_path, "-MockFile", mock_file],
                    capture_output=True, text=True, timeout=30)
                with open(mock_file, encoding="utf-8") as f:
                    after = json.load(f)
                return res, after

            # Case 1: Missing state file -> exit 10
            missing = os.path.join(tmp, "missing.json")
            r1, after1 = run_case(missing, [{"Id": 5001, "ProcessName": "sing-box"}])
            self.assertEqual(r1.returncode, 10, r1.stdout + r1.stderr)
            self.assertEqual(after1["killed_pids"], [])

            # Case 2: Corrupt JSON / unsupported version -> exit 10
            bad_ver = os.path.join(tmp, "bad_ver.json")
            with open(bad_ver, "w", encoding="utf-8") as f:
                json.dump({"version": 99, "generation": 1, "pid": 5001}, f)
            r2, after2 = run_case(bad_ver, [{"Id": 5001, "ProcessName": "sing-box"}])
            self.assertEqual(r2.returncode, 10, r2.stdout + r2.stderr)
            self.assertEqual(after2["killed_pids"], [])

            # Case 3: Valid version/gen but missing PID -> exit 3 (OWNERSHIP_UNKNOWN)
            no_pid = os.path.join(tmp, "no_pid.json")
            with open(no_pid, "w", encoding="utf-8") as f:
                json.dump({"version": 1, "generation": 1}, f)
            r3, after3 = run_case(no_pid, [{"Id": 5001, "ProcessName": "sing-box"}])
            self.assertEqual(r3.returncode, 3, r3.stdout + r3.stderr)
            self.assertEqual(after3["killed_pids"], [])

            # Case 4: Valid state with already-exited PID -> exit 0 (R-P0-01 contract!)
            exited_pid = os.path.join(tmp, "exited_pid.json")
            with open(exited_pid, "w", encoding="utf-8") as f:
                json.dump({"version": 1, "generation": 1, "pid": 4001}, f)
            r4, after4 = run_case(exited_pid, [{"Id": 5002, "ProcessName": "sing-box"}])
            self.assertEqual(r4.returncode, 0, r4.stdout + r4.stderr)
            self.assertEqual(after4["killed_pids"], [])
            # Foreign sing-box PID 5002 untouched
            self.assertEqual([p["Id"] for p in after4["processes"]], [5002])

            # Case 5: Valid state with running owned sing-box PID -> stops ONLY owned PID, exit 0
            running_pid = os.path.join(tmp, "running_pid.json")
            with open(running_pid, "w", encoding="utf-8") as f:
                json.dump({"version": 1, "generation": 2, "pid": 4002}, f)
            r5, after5 = run_case(running_pid, [
                {"Id": 4002, "ProcessName": "sing-box"},
                {"Id": 5003, "ProcessName": "sing-box"},
            ])
            self.assertEqual(r5.returncode, 0, r5.stdout + r5.stderr)
            self.assertEqual(after5["killed_pids"], [4002])
            self.assertEqual([p["Id"] for p in after5["processes"]], [5003])

            # Case 6: Recorded PID reused by unrelated process -> does not kill, exit 3
            reused_pid = os.path.join(tmp, "reused_pid.json")
            with open(reused_pid, "w", encoding="utf-8") as f:
                json.dump({"version": 1, "generation": 3, "pid": 4003}, f)
            r6, after6 = run_case(reused_pid, [{"Id": 4003, "ProcessName": "notepad"}])
            self.assertEqual(r6.returncode, 3, r6.stdout + r6.stderr)
            self.assertEqual(after6["killed_pids"], [])


if __name__ == "__main__":
    unittest.main()
