# -*- coding: utf-8 -*-
"""可选扩展 extras/dual-nic/ 的静态校验与跨进程持久化 PowerShell 故障注入测试：
1. 示例配置能正常解析，且只使用 RFC 5737 文档保留地址；
2. 仅扫描固定追踪文件，绝不误扫用户本地配置或快照；
3. PowerShell 脚本带 UTF-8 BOM，声明 status / apply / rollback / DryRun，不含个人字符串；
4. 若环境安装了 pwsh，使用落盘跨进程持久化的 mock_system_state.json 验证：
   - apply 真正修改副网卡跃点与持久路由，且未配置 primary_metric 时主网卡完全不变；
   - rollback 失败时保留快照并返回退出码 2；
   - 重试 rollback 后快照删除，且 mock_system_state.json 逐字段恢复至 apply 前完全一致的状态；
   - 缺失 GUID / 主副 GUID 相同 / 回滚前 GUID 消失 / 回滚前指标被外部修改 / 路由查询 UNKNOWN / 锁文件占用均拒绝或保快照。
"""
import copy
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DUAL = os.path.join(ROOT, "extras", "dual-nic")
CONFIG = os.path.join(DUAL, "dual_nic_config.example.json")
SCRIPT = os.path.join(DUAL, "dual_nic_router.ps1")
TRACKED_EXTRAS_FILES = (
    "README.md",
    "dual_nic_config.example.json",
    "dual_nic_router.ps1",
)

RFC5737 = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def _in_rfc5737(net):
    return any(net.version == d.version and net.subnet_of(d) for d in RFC5737)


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


def _initial_mock_system():
    return {
        "adapters": [
            {
                "Name": "Wi-Fi",
                "Status": "Up",
                "InterfaceIndex": 11,
                "InterfaceGuid": "{11111111-1111-1111-1111-111111111111}",
                "InterfaceMetric": 25,
                "AutomaticMetric": "Enabled",
            },
            {
                "Name": "Ethernet",
                "Status": "Up",
                "InterfaceIndex": 12,
                "InterfaceGuid": "{22222222-2222-2222-2222-222222222222}",
                "InterfaceMetric": 35,
                "AutomaticMetric": "Disabled",
            },
        ],
        "routes": [
            {
                "DestinationPrefix": "0.0.0.0/0",
                "InterfaceAlias": "Wi-Fi",
                "InterfaceIndex": 11,
                "NextHop": "192.0.2.1",
                "RouteMetric": 10,
                "PolicyStore": "ActiveStore",
                "AddressFamily": "IPv4",
            },
            {
                "DestinationPrefix": "0.0.0.0/0",
                "InterfaceAlias": "Ethernet",
                "InterfaceIndex": 12,
                "NextHop": "198.51.100.1",
                "RouteMetric": 10,
                "PolicyStore": "ActiveStore",
                "AddressFamily": "IPv4",
            },
        ],
    }


PERSISTENT_HARNESS_PS1 = r'''
param(
    [string]$ScriptFile,
    [string]$CfgFile,
    [string]$MockStateFile,
    [string]$Action,
    [string]$FaultMode = 'none',
    [switch]$DryRun
)

function Load-MockState {
    return (Get-Content -LiteralPath $MockStateFile -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function Save-MockState($obj) {
    $json = $obj | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($MockStateFile, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Test-IsAdmin { return $true }

function Get-NetAdapter {
    param([string]$Name, [switch]$IncludeHidden, $ErrorAction)
    $st = Load-MockState
    $all = @($st.adapters | ForEach-Object { [PSCustomObject]$_ })
    if ($Name) {
        $found = @($all | Where-Object { $_.Name -eq $Name })
        if ($found.Count -eq 0 -and $ErrorAction -eq 'Stop') {
            throw 'No MSFT_NetAdapter objects found'
        }
        return $found
    }
    return $all
}

function Get-NetIPInterface {
    param([string]$InterfaceAlias, [int]$InterfaceIndex, [string]$AddressFamily, $ErrorAction)
    $st = Load-MockState
    $all = @($st.adapters | ForEach-Object { [PSCustomObject]$_ })
    if ($InterfaceAlias) {
        $found = @($all | Where-Object { $_.Name -eq $InterfaceAlias })
        if ($found.Count -eq 0 -and $ErrorAction -eq 'Stop') {
            throw 'No MSFT_NetIPInterface objects found'
        }
        return $found
    }
    if ($InterfaceIndex) {
        return @($all | Where-Object { [int]$_.InterfaceIndex -eq $InterfaceIndex })
    }
    return $all
}

function Get-NetRoute {
    param([string]$DestinationPrefix, [string]$InterfaceAlias, [string]$AddressFamily, [string]$PolicyStore, $ErrorAction)
    if ($FaultMode -eq 'route_query_unknown' -and $DestinationPrefix -ne '0.0.0.0/0') {
        throw 'WMI transport error: CimSession disconnected'
    }
    $st = Load-MockState
    $items = @($st.routes | ForEach-Object { [PSCustomObject]$_ })
    if ($DestinationPrefix) {
        $items = @($items | Where-Object { $_.DestinationPrefix -eq $DestinationPrefix })
    }
    if ($InterfaceAlias) {
        $items = @($items | Where-Object { $_.InterfaceAlias -eq $InterfaceAlias })
    }
    if ($PolicyStore) {
        $items = @($items | Where-Object { $_.PolicyStore -eq $PolicyStore })
    }
    if ($items.Count -eq 0 -and $ErrorAction -eq 'Stop') {
        throw 'No MSFT_NetRoute objects found'
    }
    return $items
}

function Set-NetIPInterface {
    param([string]$InterfaceAlias, [int]$InterfaceIndex, [string]$AddressFamily, [int]$InterfaceMetric, [string]$AutomaticMetric, $ErrorAction)
    if ($FaultMode -eq 'fail_set_metric') {
        throw 'Simulated Set-NetIPInterface failure'
    }
    $st = Load-MockState
    $matched = $false
    foreach ($a in @($st.adapters)) {
        $hit = $false
        if ($PSBoundParameters.ContainsKey('InterfaceIndex') -and [int]$a.InterfaceIndex -eq $InterfaceIndex) { $hit = $true }
        elseif ($InterfaceAlias -and $a.Name -eq $InterfaceAlias) { $hit = $true }
        if ($hit) {
            $matched = $true
            if ($AutomaticMetric -eq 'Enabled') {
                $a.AutomaticMetric = 'Enabled'
            } elseif ($PSBoundParameters.ContainsKey('InterfaceMetric')) {
                $a.AutomaticMetric = 'Disabled'
                $a.InterfaceMetric = [int]$InterfaceMetric
            }
        }
    }
    if (-not $matched) {
        throw "Adapter (alias='$InterfaceAlias', ifIndex=$InterfaceIndex) not found"
    }
    Save-MockState $st
}

function New-NetRoute {
    param([string]$DestinationPrefix, [string]$InterfaceAlias, [int]$InterfaceIndex, [string]$NextHop, [int]$RouteMetric, [string]$PolicyStore = 'PersistentStore', $ErrorAction)
    $st = Load-MockState
    $ad = $null
    if ($PSBoundParameters.ContainsKey('InterfaceIndex')) {
        $ad = @($st.adapters | Where-Object { [int]$_.InterfaceIndex -eq $InterfaceIndex }) | Select-Object -First 1
    } elseif ($InterfaceAlias) {
        $ad = @($st.adapters | Where-Object { $_.Name -eq $InterfaceAlias }) | Select-Object -First 1
    }
    if (-not $ad) { throw "Adapter (alias='$InterfaceAlias', ifIndex=$InterfaceIndex) not found" }
    $routes = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in @($st.routes)) { $routes.Add($r) }
    $routes.Add([ordered]@{
        DestinationPrefix = $DestinationPrefix
        InterfaceAlias    = $ad.Name
        InterfaceIndex    = [int]$ad.InterfaceIndex
        NextHop           = $NextHop
        RouteMetric       = [int]$RouteMetric
        PolicyStore       = $PolicyStore
        AddressFamily     = 'IPv4'
    })
    $st.routes = $routes.ToArray()
    Save-MockState $st
}

function Remove-NetRoute {
    param([string]$DestinationPrefix, [int]$InterfaceIndex, [string]$NextHop, [string]$PolicyStore = '', [switch]$Confirm, $ErrorAction)
    $st = Load-MockState
    $kept = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in @($st.routes)) {
        $same = ($r.DestinationPrefix -eq $DestinationPrefix -and [int]$r.InterfaceIndex -eq $InterfaceIndex -and $r.NextHop -eq $NextHop)
        if ($PolicyStore) {
            $same = $same -and ($r.PolicyStore -eq $PolicyStore)
        }
        if (-not $same) { $kept.Add($r) }
    }
    $st.routes = $kept.ToArray()
    Save-MockState $st
}

& $ScriptFile -Action $Action -ConfigPath $CfgFile -DryRun:$DryRun
exit $LASTEXITCODE
'''


class DualNicConfigTests(unittest.TestCase):
    def setUp(self):
        with open(CONFIG, encoding="utf-8") as f:
            self.cfg = json.load(f)

    def test_example_config_parses_and_has_required_keys(self):
        for key in (
            "primary_adapter",
            "secondary_adapter",
            "secondary_metric",
            "pinned_prefixes",
        ):
            self.assertIn(key, self.cfg)
        self.assertNotEqual(self.cfg["primary_adapter"], self.cfg["secondary_adapter"])
        self.assertIn(self.cfg["primary_adapter"], ("Wi-Fi", "Ethernet"))
        self.assertIn(self.cfg["secondary_adapter"], ("Wi-Fi", "Ethernet"))
        self.assertIsInstance(self.cfg["pinned_prefixes"], list)
        self.assertTrue(self.cfg["pinned_prefixes"])
        self.assertIs(self.cfg.get("remove_secondary_ipv6_default_route"), False)

    def test_example_config_uses_only_rfc5737_addresses(self):
        nets = [ipaddress.ip_network(p if "/" in p else p + "/32", strict=False)
                for p in self.cfg["pinned_prefixes"]]
        if self.cfg.get("secondary_gateway"):
            nets.append(ipaddress.ip_network(self.cfg["secondary_gateway"]))
        for net in nets:
            self.assertTrue(_in_rfc5737(net), "%s is not an RFC 5737 documentation address" % net)

    def test_script_has_bom_and_actions_and_rollback_safety(self):
        with open(SCRIPT, "rb") as f:
            raw = f.read()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "dual_nic_router.ps1 must have UTF-8 BOM for PowerShell 5.1")
        text = raw.decode("utf-8-sig")
        for token in (
            "'status'", "'apply'", "'rollback'", "[switch]$DryRun",
            "dual_nic_state.json", "Write-JsonAtomicCreate", "Assert-ValidState",
            "Test-RestoredState", "Get-AdapterByGuidTriState", "Enter-OperationLock",
            "exit 2",
        ):
            self.assertIn(token, text)
        self.assertNotIn('"$cfg.secondary_metric"', text)

    def test_tracked_files_contain_no_private_identifiers(self):
        banned = [
            re.compile(r"\b10\.11\.\d+\.\d+\b"),
            re.compile(r"\b172\.20\.\d+\.\d+\b"),
            re.compile(r"\b172\.24\.\d+\.\d+\b"),
            re.compile(r"WLAN|以太网", re.IGNORECASE),
        ]
        for fname in TRACKED_EXTRAS_FILES:
            path = os.path.join(DUAL, fname)
            with open(path, encoding="utf-8-sig") as f:
                content = f.read()
            for pat in banned:
                self.assertIsNone(pat.search(content), "Sensitive pattern %s in %s" % (pat.pattern, fname))

    def test_powershell_syntax_and_persistent_state_fault_injection(self):
        pwsh = _find_pwsh()
        if not pwsh:
            self.skipTest("pwsh/powershell not installed in this environment")

        # 1. Pure syntax check via PowerShell Parser
        parse_cmd = (
            "& { param($p) $errs = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile("
            "$p, [ref]$null, [ref]$errs); "
            "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 } }"
        )
        r = subprocess.run(
            _ps_base_args(pwsh) + ["-Command", parse_cmd, SCRIPT],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, "PowerShell parse errors: " + r.stdout + r.stderr)

        def run_ps(harness, script_copy, cfg_path, mock_path, action, fault="none", dry_run=False):
            cmd = _ps_base_args(pwsh) + [
                "-File", harness,
                "-ScriptFile", script_copy, "-CfgFile", cfg_path,
                "-MockStateFile", mock_path, "-Action", action, "-FaultMode", fault,
            ]
            if dry_run:
                cmd.append("-DryRun")
            return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)

        with tempfile.TemporaryDirectory() as tmp:
            script_copy = os.path.join(tmp, "dual_nic_router.ps1")
            with open(SCRIPT, encoding="utf-8-sig") as sf:
                src_text = sf.read()
            # Linux pwsh has no WindowsPrincipal; override Test-IsAdmin only in temp copy
            src_text = re.sub(
                r"function Test-IsAdmin \{[\s\S]*?\n\}",
                "function Test-IsAdmin { return $true }",
                src_text,
                count=1,
            )
            with open(script_copy, "w", encoding="utf-8-sig") as df:
                df.write(src_text)
            state_path = os.path.join(tmp, "dual_nic_state.json")
            lock_path = os.path.join(tmp, ".dual_nic_router.lock")
            mock_path = os.path.join(tmp, "mock_system_state.json")
            cfg_path = os.path.join(tmp, "dual_nic_config.json")
            harness = os.path.join(tmp, "harness.ps1")

            with open(harness, "w", encoding="utf-8-sig") as f:
                f.write(PERSISTENT_HARNESS_PS1)

            base_cfg = {
                "primary_adapter": "Wi-Fi",
                "secondary_adapter": "Ethernet",
                "primary_metric": None,
                "secondary_metric": 9000,
                "secondary_gateway": "198.51.100.1",
                "route_metric": 1,
                "pinned_prefixes": ["203.0.113.53/32"],
                "remove_secondary_ipv6_default_route": False,
            }
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(base_cfg, f)

            initial_sys = _initial_mock_system()
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(initial_sys, f)

            # A. Apply persists real changes to mock_system_state.json and writes v2 snapshot
            r_apply = run_ps(harness, script_copy, cfg_path, mock_path, "apply")
            self.assertEqual(r_apply.returncode, 0, r_apply.stdout + r_apply.stderr)
            self.assertTrue(os.path.isfile(state_path))
            # OS-held lockfile may remain on disk unlocked; verify it is released (not locked)

            with open(state_path, encoding="utf-8") as f:
                snap = json.load(f)
            self.assertEqual(snap["version"], 3)
            by_role = {x["role"]: x for x in snap["interfaces"]}
            self.assertFalse(by_role["primary"]["applied"])
            self.assertTrue(by_role["secondary"]["applied"])
            self.assertEqual(by_role["secondary"]["applied_metric"], 9000)
            self.assertTrue(snap["pinned_routes"][0]["applied"])

            with open(mock_path, encoding="utf-8") as f:
                after_apply = json.load(f)
            ad_map = {a["Name"]: a for a in after_apply["adapters"]}
            # Primary adapter untouched!
            self.assertEqual(ad_map["Wi-Fi"]["InterfaceMetric"], 25)
            self.assertEqual(ad_map["Wi-Fi"]["AutomaticMetric"], "Enabled")
            # Secondary adapter updated!
            self.assertEqual(ad_map["Ethernet"]["InterfaceMetric"], 9000)
            self.assertEqual(ad_map["Ethernet"]["AutomaticMetric"], "Disabled")
            # Pinned route added in PersistentStore!
            self.assertTrue(any(
                rt["DestinationPrefix"] == "203.0.113.53/32" and rt["PolicyStore"] == "PersistentStore"
                for rt in after_apply["routes"]
            ))

            # B. Rollback with simulated Set-NetIPInterface failure exits 2 and preserves snapshot
            r_fail = run_ps(harness, script_copy, cfg_path, mock_path, "rollback", fault="fail_set_metric")
            self.assertEqual(r_fail.returncode, 2, r_fail.stdout + r_fail.stderr)
            self.assertTrue(os.path.isfile(state_path), "Snapshot MUST be preserved when rollback fails")

            # C. Rollback when route query returns UNKNOWN exits 2 and preserves snapshot
            r_unk = run_ps(harness, script_copy, cfg_path, mock_path, "rollback", fault="route_query_unknown")
            self.assertEqual(r_unk.returncode, 2, r_unk.stdout + r_unk.stderr)
            self.assertTrue(os.path.isfile(state_path), "Snapshot MUST be preserved on UNKNOWN route query")

            # D. Rollback when secondary metric was externally modified refuses blind overwrite (exit 2)
            with open(mock_path, encoding="utf-8") as f:
                tampered = json.load(f)
            for a in tampered["adapters"]:
                if a["Name"] == "Ethernet":
                    a["InterfaceMetric"] = 4444
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(tampered, f)
            r_ext = run_ps(harness, script_copy, cfg_path, mock_path, "rollback")
            self.assertEqual(r_ext.returncode, 2, r_ext.stdout + r_ext.stderr)
            self.assertTrue(os.path.isfile(state_path), "Snapshot MUST be preserved on external metric change")

            # Restore secondary metric back to applied value 9000, then test GUID disappearance
            for a in tampered["adapters"]:
                if a["Name"] == "Ethernet":
                    a["InterfaceMetric"] = 9000
                    a["InterfaceGuid"] = "{99999999-9999-9999-9999-999999999999}"
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(tampered, f)
            r_guid = run_ps(harness, script_copy, cfg_path, mock_path, "rollback")
            self.assertEqual(r_guid.returncode, 2, r_guid.stdout + r_guid.stderr)
            self.assertTrue(os.path.isfile(state_path), "Snapshot MUST be preserved when GUID no longer matches")

            # Restore original GUID, then retry rollback -> exits 0, removes snapshot, exact pre-apply state restored!
            for a in tampered["adapters"]:
                if a["Name"] == "Ethernet":
                    a["InterfaceGuid"] = "{22222222-2222-2222-2222-222222222222}"
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(tampered, f)
            r_ok = run_ps(harness, script_copy, cfg_path, mock_path, "rollback")
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertFalse(os.path.isfile(state_path), "Snapshot should be removed after verified rollback")

            with open(mock_path, encoding="utf-8") as f:
                after_rollback = json.load(f)
            self.assertEqual(after_rollback, initial_sys, "System state after rollback must exactly match pre-apply state")

            # E. Missing/empty GUID rejected before any modification
            bad_guid_sys = copy.deepcopy(initial_sys)
            bad_guid_sys["adapters"][1]["InterfaceGuid"] = ""
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(bad_guid_sys, f)
            r_empty_guid = run_ps(harness, script_copy, cfg_path, mock_path, "apply")
            self.assertNotEqual(r_empty_guid.returncode, 0)
            self.assertFalse(os.path.isfile(state_path))

            # F. Identical GUIDs on primary & secondary rejected before any modification
            dup_guid_sys = copy.deepcopy(initial_sys)
            dup_guid_sys["adapters"][1]["InterfaceGuid"] = dup_guid_sys["adapters"][0]["InterfaceGuid"]
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(dup_guid_sys, f)
            r_dup_guid = run_ps(harness, script_copy, cfg_path, mock_path, "apply")
            self.assertNotEqual(r_dup_guid.returncode, 0)
            self.assertFalse(os.path.isfile(state_path))

            # H. Crash/interrupt window: system mutated while snapshot stayed status='applying', applied=False
            #    Rollback MUST NOT skip it, MUST exit 2 (UNKNOWN), and MUST preserve dual_nic_state.json!
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(initial_sys, f)
            r_apply_h = run_ps(harness, script_copy, cfg_path, mock_path, "apply")
            self.assertEqual(r_apply_h.returncode, 0, r_apply_h.stdout + r_apply_h.stderr)
            with open(state_path, encoding="utf-8") as f:
                interrupted_snap = json.load(f)
            # Simulate crash right after Set-NetIPInterface & New-NetRoute mutated the OS, before status='applied' was persisted
            for iface in interrupted_snap["interfaces"]:
                if iface["role"] == "secondary":
                    iface["applied"] = False
                    iface["applied_metric"] = None
                    iface["status"] = "applying"
            interrupted_snap["pinned_routes"][0]["applied"] = False
            interrupted_snap["pinned_routes"][0]["status"] = "applying"
            with open(state_path, "w", encoding="utf-8") as f:
                json.dump(interrupted_snap, f)
            r_rb_h = run_ps(harness, script_copy, cfg_path, mock_path, "rollback")
            self.assertEqual(r_rb_h.returncode, 2, r_rb_h.stdout + r_rb_h.stderr)
            self.assertTrue(os.path.isfile(state_path), "Snapshot MUST be preserved for interrupted 'applying' items")
            os.remove(state_path)

            # I. GUID vanishes while pinned routes are STILL pending rollback (even though another adapter reuses old alias)
            #    Rollback MUST NOT delete any route, MUST exit 2, and MUST preserve snapshot!
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(initial_sys, f)
            r_apply_i = run_ps(harness, script_copy, cfg_path, mock_path, "apply")
            self.assertEqual(r_apply_i.returncode, 0, r_apply_i.stdout + r_apply_i.stderr)
            with open(mock_path, encoding="utf-8") as f:
                sys_i = json.load(f)
            # Confirm pinned route IS currently present before GUID disappears
            routes_before_i = copy.deepcopy(sys_i["routes"])
            self.assertTrue(any(rt["DestinationPrefix"] == "203.0.113.53/32" for rt in routes_before_i))
            # Replace secondary adapter's GUID while keeping the same alias 'Ethernet'
            for a in sys_i["adapters"]:
                if a["Name"] == "Ethernet":
                    a["InterfaceGuid"] = "{88888888-8888-8888-8888-888888888888}"
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(sys_i, f)
            r_rb_i = run_ps(harness, script_copy, cfg_path, mock_path, "rollback")
            self.assertEqual(r_rb_i.returncode, 2, r_rb_i.stdout + r_rb_i.stderr)
            self.assertTrue(os.path.isfile(state_path), "Snapshot MUST be preserved when GUID vanishes with pending routes")
            with open(mock_path, encoding="utf-8") as f:
                sys_i_after = json.load(f)
            self.assertEqual(
                sys_i_after["routes"], routes_before_i,
                "NO route may be deleted via alias fallback when adapter GUID is absent/changed",
            )
            os.remove(state_path)

            # G1. Leftover unlocked lockfile on disk (simulating post-crash remnant) MUST NOT block apply/rollback
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(initial_sys, f)
            with open(lock_path, "w", encoding="utf-8") as f:
                f.write("stale-after-crash")
            r_stale_apply = run_ps(harness, script_copy, cfg_path, mock_path, "apply")
            self.assertEqual(r_stale_apply.returncode, 0, r_stale_apply.stdout + r_stale_apply.stderr)
            r_stale_rb = run_ps(harness, script_copy, cfg_path, mock_path, "rollback")
            self.assertEqual(r_stale_rb.returncode, 0, r_stale_rb.stdout + r_stale_rb.stderr)
            self.assertFalse(os.path.isfile(state_path))

            # G2. Genuinely OS-held lockfile (FileShare.None in live child process) MUST block concurrent apply
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(initial_sys, f)
            holder = subprocess.Popen(
                _ps_base_args(pwsh) + ["-Command",
                 "$fs = [System.IO.File]::Open('%s', [System.IO.FileMode]::OpenOrCreate, "
                 "[System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None); "
                 "Write-Output 'LOCKED'; [Console]::Out.Flush(); Start-Sleep -Seconds 15; $fs.Dispose()"
                 % lock_path.replace("'", "''")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
            )
            try:
                ready = holder.stdout.readline().strip()
                self.assertEqual(ready, "LOCKED")
                r_lock = run_ps(harness, script_copy, cfg_path, mock_path, "apply")
                self.assertNotEqual(r_lock.returncode, 0)
                self.assertFalse(os.path.isfile(state_path))
                with open(mock_path, encoding="utf-8") as f:
                    self.assertEqual(json.load(f), initial_sys)
            finally:
                holder.terminate()
                try:
                    holder.wait(timeout=5)
                except Exception:
                    holder.kill()
                for stream in (holder.stdout, holder.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            pass

            # J. Legacy schema version=2 snapshot MUST be rejected for auto-rollback and preserved untouched
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(initial_sys, f)
            legacy_v2 = {
                "version": 2,
                "created_at": "2026-12-19T00:00:00Z",
                "primary_adapter": "Wi-Fi",
                "secondary_adapter": "Ethernet",
                "interfaces": [],
                "pinned_routes": [],
                "replaced_routes": [],
                "removed_ipv6_defaults": [],
            }
            legacy_raw = json.dumps(legacy_v2)
            with open(state_path, "w", encoding="utf-8") as f:
                f.write(legacy_raw)
            r_v2 = run_ps(harness, script_copy, cfg_path, mock_path, "rollback")
            self.assertNotEqual(r_v2.returncode, 0)
            self.assertIn("version=2", r_v2.stdout + r_v2.stderr)
            self.assertTrue(os.path.isfile(state_path), "Legacy v2 snapshot MUST be preserved untouched")
            with open(state_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), legacy_raw)
            os.remove(state_path)

            # K. Pre-write validation rejects invalid raw adapter metric (0 / null) BEFORE any OS mutation (apply & DryRun)
            for bad_metric in (0, None):
                bad_sys = copy.deepcopy(initial_sys)
                bad_sys["adapters"][1]["InterfaceMetric"] = bad_metric
                with open(mock_path, "w", encoding="utf-8") as f:
                    json.dump(bad_sys, f)
                for is_dry in (True, False):
                    r_bad = run_ps(harness, script_copy, cfg_path, mock_path, "apply", dry_run=is_dry)
                    self.assertNotEqual(r_bad.returncode, 0, "bad metric %r dry=%s should fail" % (bad_metric, is_dry))
                    self.assertFalse(os.path.isfile(state_path))
                    with open(mock_path, encoding="utf-8") as f:
                        self.assertEqual(json.load(f), bad_sys)

            # H. Conflicting pre-existing route aborts apply without writing snapshot
            conf_sys = copy.deepcopy(initial_sys)
            conf_sys["routes"].append({
                "DestinationPrefix": "203.0.113.53/32",
                "InterfaceAlias": "Wi-Fi",
                "InterfaceIndex": 11,
                "NextHop": "192.0.2.1",
                "RouteMetric": 5,
                "PolicyStore": "ActiveStore",
                "AddressFamily": "IPv4",
            })
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(conf_sys, f)
            r_conf = run_ps(harness, script_copy, cfg_path, mock_path, "apply")
            self.assertNotEqual(r_conf.returncode, 0)
            self.assertFalse(os.path.isfile(state_path))

            # I. String "false" for boolean config key is rejected
            with open(mock_path, "w", encoding="utf-8") as f:
                json.dump(initial_sys, f)
            bad_bool_cfg = os.path.join(tmp, "bad_bool.json")
            with open(bad_bool_cfg, "w", encoding="utf-8") as f:
                json.dump({
                    "primary_adapter": "Wi-Fi",
                    "secondary_adapter": "Ethernet",
                    "secondary_gateway": "198.51.100.1",
                    "pinned_prefixes": ["203.0.113.53/32"],
                    "remove_secondary_ipv6_default_route": "false",
                }, f)
            r_bool = run_ps(harness, script_copy, bad_bool_cfg, mock_path, "apply")
            self.assertNotEqual(r_bool.returncode, 0)


if __name__ == "__main__":
    unittest.main()
