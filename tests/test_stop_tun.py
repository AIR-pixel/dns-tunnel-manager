# -*- coding: utf-8 -*-
"""src/scripts/stop-tun.ps1 的 PowerShell 7 行为级模拟测试（不修改真实系统）：
1. 状态文件缺失 -> exit 10；
2. 实际损坏 JSON（非法语法）与 version 不为 2 -> exit 10；
3. 状态文件缺少合法 pid -> exit 3（OWNERSHIP_UNKNOWN）；
4. 过期的 -ExpectedGeneration 或不匹配的 -ExpectedInstanceId -> 拒绝终止进程，exit 3；
5. 合法状态文件且登记的 pid 已经退出 -> exit 0；
6. 合法状态文件且登记的 sing-box pid 仍在运行 -> 仅终止该 pid，外部 sing-box 不受影响，exit 0；
7. 登记的 pid 已被非 sing-box 进程复用 -> 不终止该进程，exit 3；
8. 登记的 pid 被同名 sing-box 进程复用但 StartTime 不一致 -> 不终止该进程，exit 3；
9. Get-Process 抛出非 ObjectNotFound 的意外查询错误 -> 视为 UNKNOWN（非“已退出”），exit 2；
10. 全程不调用 Disable-NetAdapter / Remove-NetRoute / Set-DnsClientServerAddress（只读诊断）。
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STOP_TUN = os.path.join(ROOT, "src", "scripts", "stop-tun.ps1")


def _find_pwsh():
    for cand in (
        shutil.which("pwsh"),
        shutil.which("powershell"),
        "/workspace/dtm-pwsh/pwsh",
    ):
        if cand and os.path.isfile(cand):
            return cand
    return None


def _ps_base_args(exe):
    args = [exe, "-NoProfile"]
    if os.name == "nt":
        args.extend(["-ExecutionPolicy", "Bypass"])
    return args


STOP_TUN_HARNESS_PS1 = r'''
param(
    [string]$ScriptFile,
    [string]$StatePath,
    [string]$MockFile,
    [int]$ExpectedGeneration = 0,
    [string]$ExpectedInstanceId = '',
    [string]$FaultMode = 'none'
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
    if ($PSBoundParameters.ContainsKey('Id')) {
        if ($FaultMode -eq 'get_process_error') {
            throw (New-Object System.UnauthorizedAccessException 'Simulated WMI/OpenProcess access denied')
        }
        $m = Load-Mock
        $procs = @($m.processes | ForEach-Object { [PSCustomObject]$_ })
        $found = @($procs | Where-Object { [int]$_.Id -eq $Id }) | Select-Object -First 1
        if ($null -eq $found) {
            if ($ErrorAction -eq 'Stop') {
                $err = New-Object System.Management.Automation.ErrorRecord (
                    (New-Object System.Exception "Cannot find a process with the process identifier $Id."),
                    'NoProcessFoundForGivenId',
                    [System.Management.Automation.ErrorCategory]::ObjectNotFound,
                    $Id
                )
                $PSCmdlet.ThrowTerminatingError($err)
            }
            return $null
        }
        return $found
    }
    $m = Load-Mock
    return @($m.processes | ForEach-Object { [PSCustomObject]$_ })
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

function Disable-NetAdapter         { throw 'FORBIDDEN: stop-tun.ps1 must NOT call Disable-NetAdapter' }
function Remove-NetRoute            { throw 'FORBIDDEN: stop-tun.ps1 must NOT call Remove-NetRoute' }
function Set-DnsClientServerAddress { throw 'FORBIDDEN: stop-tun.ps1 must NOT call Set-DnsClientServerAddress' }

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

& $ScriptFile -StatePath $StatePath -ExpectedGeneration $ExpectedGeneration -ExpectedInstanceId $ExpectedInstanceId --tun-only
exit $LASTEXITCODE
'''


class StopTunBehavioralTests(unittest.TestCase):
    def test_stop_tun_behavioral_contract(self):
        pwsh = _find_pwsh()
        if not pwsh:
            self.skipTest("pwsh/powershell not installed in this environment")

        # 1. Syntax check
        parse_cmd = (
            "& { param($p) $errs = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile("
            "$p, [ref]$null, [ref]$errs); "
            "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 } }"
        )
        r_parse = subprocess.run(
            _ps_base_args(pwsh) + ["-Command", parse_cmd, STOP_TUN],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r_parse.returncode, 0, r_parse.stdout + r_parse.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            src_dir = os.path.join(tmp, "src")
            scripts_dir = os.path.join(src_dir, "scripts")
            os.makedirs(scripts_dir)
            script_copy = os.path.join(scripts_dir, "stop-tun.ps1")
            with open(STOP_TUN, encoding="utf-8-sig") as sf:
                src_text = sf.read()
            src_text = re.sub(
                r"function Test-IsAdmin {[\s\S]*?\n}",
                "function Test-IsAdmin { return $true }",
                src_text,
                count=1,
            )
            with open(script_copy, "w", encoding="utf-8-sig") as df:
                df.write(src_text)
            harness = os.path.join(tmp, "harness.ps1")
            mock_file = os.path.join(tmp, "mock.json")
            with open(harness, "w", encoding="utf-8-sig") as f:
                f.write(STOP_TUN_HARNESS_PS1)

            u1 = "11111111-1111-4111-8111-111111111111"
            u2 = "22222222-2222-4222-8222-222222222222"
            u3 = "33333333-3333-4333-8333-333333333333"
            u5 = "55555555-5555-4555-8555-555555555555"
            u6 = "66666666-6666-4666-8666-666666666666"
            u9 = "99999999-9999-4999-8999-999999999999"

            def run_case(state_path, processes, exp_gen=1, exp_inst=u1, fault_mode="none"):
                with open(mock_file, "w", encoding="utf-8") as f:
                    json.dump({"processes": processes, "killed_pids": []}, f)
                res = subprocess.run(
                    [pwsh, "-NoProfile", "-File", harness,
                     "-ScriptFile", script_copy,
                     "-StatePath", state_path,
                     "-MockFile", mock_file,
                     "-ExpectedGeneration", str(exp_gen),
                     "-ExpectedInstanceId", exp_inst,
                     "-FaultMode", fault_mode],
                    capture_output=True, text=True, timeout=30)
                with open(mock_file, encoding="utf-8") as f:
                    after = json.load(f)
                return res, after

            # Case 1: Missing state file -> exit 10
            missing = os.path.join(tmp, "missing.json")
            r1, after1 = run_case(missing, [{"Id": 5001, "ProcessName": "sing-box"}])
            self.assertEqual(r1.returncode, 10, r1.stdout + r1.stderr)
            self.assertEqual(after1["killed_pids"], [])

            # Case 2a: Actual corrupted JSON syntax -> exit 10
            corrupt = os.path.join(tmp, "corrupt.json")
            with open(corrupt, "w", encoding="utf-8") as f:
                f.write("{corrupt json not valid")
            r2a, after2a = run_case(corrupt, [{"Id": 5001, "ProcessName": "sing-box"}])
            self.assertEqual(r2a.returncode, 10, r2a.stdout + r2a.stderr)
            self.assertEqual(after2a["killed_pids"], [])

            # Case 2b: Unsupported version -> exit 10
            bad_ver = os.path.join(tmp, "bad_ver.json")
            with open(bad_ver, "w", encoding="utf-8") as f:
                json.dump({"version": 1, "generation": 1, "instance_id": u1, "status": "running", "pid": 5001}, f)
            r2b, after2b = run_case(bad_ver, [{"Id": 5001, "ProcessName": "sing-box"}])
            self.assertEqual(r2b.returncode, 10, r2b.stdout + r2b.stderr)
            self.assertEqual(after2b["killed_pids"], [])

            # Case 3: Valid version/gen/inst but missing PID (status=starting) -> exit 3
            no_pid = os.path.join(tmp, "no_pid.json")
            with open(no_pid, "w", encoding="utf-8") as f:
                json.dump({"version": 2, "generation": 1, "instance_id": u1, "status": "starting"}, f)
            r3, after3 = run_case(no_pid, [{"Id": 5001, "ProcessName": "sing-box"}])
            self.assertEqual(r3.returncode, 3, r3.stdout + r3.stderr)
            self.assertEqual(after3["killed_pids"], [])

            # Case 4a: Stale ExpectedGeneration -> process untouched, exit 3
            stale_gen = os.path.join(tmp, "stale_gen.json")
            with open(stale_gen, "w", encoding="utf-8") as f:
                json.dump({
                    "version": 2, "generation": 5, "instance_id": u5,
                    "status": "running", "pid": 4010,
                }, f)
            r4a, after4a = run_case(
                stale_gen, [{"Id": 4010, "ProcessName": "sing-box"}],
                exp_gen=4, exp_inst=u5,
            )
            self.assertEqual(r4a.returncode, 3, r4a.stdout + r4a.stderr)
            self.assertEqual(after4a["killed_pids"], [])

            # Case 4b: Mismatched ExpectedInstanceId -> process untouched, exit 3
            r4b, after4b = run_case(
                stale_gen, [{"Id": 4010, "ProcessName": "sing-box"}],
                exp_gen=5, exp_inst=u9,
            )
            self.assertEqual(r4b.returncode, 3, r4b.stdout + r4b.stderr)
            self.assertEqual(after4b["killed_pids"], [])

            # Case 5: Valid state with already-exited PID + StartTime -> exit 0
            exited_pid = os.path.join(tmp, "exited_pid.json")
            with open(exited_pid, "w", encoding="utf-8") as f:
                json.dump({
                    "version": 2, "generation": 1, "instance_id": u1,
                    "status": "running", "pid": 4001,
                    "process_start_time": "2026-12-19T10:00:00.0000000Z",
                }, f)
            r5, after5 = run_case(exited_pid, [{"Id": 5002, "ProcessName": "sing-box"}])
            self.assertEqual(r5.returncode, 0, r5.stdout + r5.stderr)
            self.assertEqual(after5["killed_pids"], [])
            self.assertEqual([p["Id"] for p in after5["processes"]], [5002])

            # Case 6: Valid state with running owned sing-box PID + matching StartTime -> stops ONLY owned PID, exit 0
            running_pid = os.path.join(tmp, "running_pid.json")
            t0 = "2026-12-19T10:00:00.0000000Z"
            with open(running_pid, "w", encoding="utf-8") as f:
                json.dump({
                    "version": 2, "generation": 2, "instance_id": u2,
                    "status": "running", "pid": 4002, "process_start_time": t0,
                }, f)
            r6, after6 = run_case(
                running_pid,
                [
                    {"Id": 4002, "ProcessName": "sing-box", "StartTime": t0},
                    {"Id": 5003, "ProcessName": "sing-box", "StartTime": t0},
                ],
                exp_gen=2, exp_inst=u2,
            )
            self.assertEqual(r6.returncode, 0, r6.stdout + r6.stderr)
            self.assertEqual(after6["killed_pids"], [4002])
            self.assertEqual([p["Id"] for p in after6["processes"]], [5003])

            # Case 7: Recorded PID reused by unrelated process -> does not kill, exit 3
            reused_pid = os.path.join(tmp, "reused_pid.json")
            with open(reused_pid, "w", encoding="utf-8") as f:
                json.dump({
                    "version": 2, "generation": 3, "instance_id": u3,
                    "status": "running", "pid": 4003,
                    "process_start_time": t0,
                }, f)
            r7, after7 = run_case(
                reused_pid, [{"Id": 4003, "ProcessName": "notepad"}],
                exp_gen=3, exp_inst=u3,
            )
            self.assertEqual(r7.returncode, 3, r7.stdout + r7.stderr)
            self.assertEqual(after7["killed_pids"], [])

            # Case 8: Same-name (sing-box) PID reuse rejected via StartTime mismatch -> exit 3
            same_name_reuse = os.path.join(tmp, "same_name_reuse.json")
            with open(same_name_reuse, "w", encoding="utf-8") as f:
                json.dump({
                    "version": 2, "generation": 6, "instance_id": u6,
                    "status": "running", "pid": 4006,
                    "process_start_time": "2026-12-19T10:00:00.0000000Z",
                }, f)
            r8, after8 = run_case(
                same_name_reuse,
                [{"Id": 4006, "ProcessName": "sing-box", "StartTime": "2026-12-19T11:30:00.0000000Z"}],
                exp_gen=6, exp_inst=u6,
            )
            self.assertEqual(r8.returncode, 3, r8.stdout + r8.stderr)
            self.assertEqual(after8["killed_pids"], [])

            # Case 9: Get-Process unexpected query failure -> UNKNOWN (not "already exited"), exit 2
            r9, after9 = run_case(
                running_pid,
                [{"Id": 4002, "ProcessName": "sing-box", "StartTime": t0}],
                exp_gen=2, exp_inst=u2,
                fault_mode="get_process_error",
            )
            self.assertEqual(r9.returncode, 2, r9.stdout + r9.stderr)
            self.assertEqual(after9["killed_pids"], [])

            # Case 10a: status='starting' even if pid & start_time present -> refuses Stop-Process, exit 3
            starting_with_pid = os.path.join(tmp, "starting_with_pid.json")
            with open(starting_with_pid, "w", encoding="utf-8") as f:
                json.dump({
                    "version": 2, "generation": 1, "instance_id": u1,
                    "status": "starting", "pid": 4007, "process_start_time": t0,
                }, f)
            r10a, after10a = run_case(
                starting_with_pid,
                [{"Id": 4007, "ProcessName": "sing-box", "StartTime": t0}],
                exp_gen=1, exp_inst=u1,
            )
            self.assertEqual(r10a.returncode, 3, r10a.stdout + r10a.stderr)
            self.assertEqual(after10a["killed_pids"], [])

            # Case 10b: status='running' but missing process_start_time -> refuses Stop-Process, exit 3
            no_start_time = os.path.join(tmp, "no_start_time.json")
            with open(no_start_time, "w", encoding="utf-8") as f:
                json.dump({
                    "version": 2, "generation": 2, "instance_id": u2,
                    "status": "running", "pid": 4008,
                }, f)
            r10b, after10b = run_case(
                no_start_time,
                [{"Id": 4008, "ProcessName": "sing-box", "StartTime": t0}],
                exp_gen=2, exp_inst=u2,
            )
            self.assertEqual(r10b.returncode, 3, r10b.stdout + r10b.stderr)
            self.assertEqual(after10b["killed_pids"], [])

