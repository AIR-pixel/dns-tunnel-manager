# -*- coding: utf-8 -*-
"""可选扩展 extras/dual-nic/ 的静态校验与 PowerShell 故障注入测试：
1. 示例配置能正常解析，且只使用 RFC 5737 文档保留地址；
2. 仅扫描固定追踪文件，绝不误扫用户本地配置或快照；
3. PowerShell 脚本带 UTF-8 BOM，声明 status / apply / rollback / DryRun，不含个人字符串；
4. 若环境安装了 pwsh，则验证语法解析、回滚失败保留快照并退出 2、非法 bool/冲突路由/IPv6 开关拒绝。
"""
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
    for cand in (shutil.which("pwsh"), "/workspace/dtm-pwsh/pwsh"):
        if cand and os.path.isfile(cand):
            return cand
    return None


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

    def test_no_non_documentation_ipv4_in_tracked_extras_files(self):
        pat = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
        for name in TRACKED_EXTRAS_FILES:
            path = os.path.join(DUAL, name)
            self.assertTrue(os.path.isfile(path), "missing tracked file %s" % name)
            with open(path, encoding="utf-8-sig") as f:
                text = f.read()
            for m in pat.findall(text):
                net = ipaddress.ip_network(m if "/" in m else m + "/32", strict=False)
                if str(net.network_address) in ("0.0.0.0",):
                    continue
                self.assertTrue(_in_rfc5737(net), "%s in %s is not RFC 5737" % (m, name))


class DualNicScriptTests(unittest.TestCase):
    def setUp(self):
        with open(SCRIPT, "rb") as fb:
            self.raw = fb.read()
        self.src = self.raw.decode("utf-8-sig")

    def test_script_has_utf8_bom_for_powershell_51(self):
        self.assertTrue(self.raw.startswith(b"\xef\xbb\xbf"))

    def test_script_declares_actions_and_dry_run(self):
        self.assertTrue(os.path.isfile(SCRIPT))
        self.assertRegex(self.src, r"ValidateSet\(\s*'status'\s*,\s*'apply'\s*,\s*'rollback'\s*\)")
        self.assertIn("$ConfigPath", self.src)
        self.assertRegex(self.src, r"\[switch\]\$DryRun")
        self.assertIn("dual_nic_config.json", self.src)
        self.assertIn("dual_nic_state.json", self.src)

    def test_script_snapshots_before_changes_and_preserves_on_rollback_failure(self):
        apply_body = self.src[self.src.index("function Invoke-Apply"):self.src.index("function Invoke-Rollback")]
        self.assertLess(apply_body.index("Write-JsonAtomic $StatePath"),
                        apply_body.index("Set-NetIPInterface"))
        self.assertIn("Cannot snapshot IPv4 settings", apply_body)
        self.assertIn("Refusing to overwrite pre-existing conflicting routes", apply_body)
        self.assertIn("System.IO.File]::Move", self.src)
        self.assertIn("Assert-ValidState", self.src)

        rollback_body = self.src[self.src.index("function Invoke-Rollback"):]
        self.assertIn("Restore-Metric", rollback_body)
        self.assertIn("Remove-NetRoute", rollback_body)
        self.assertIn("if ($failures.Count -gt 0)", rollback_body)
        self.assertIn("exit 2", rollback_body)
        self.assertLess(rollback_body.index("if ($failures.Count -gt 0)"),
                        rollback_body.index("Remove-Item -LiteralPath $StatePath"))

    def test_script_has_no_hardcoded_personal_or_environment_strings(self):
        forbidden = [
            "Users" + chr(92),
            "cam" + "pus",
            "rust" + "desk",
            "dp" + "dns",
            "az" + "ure",
        ]
        low = self.src.lower()
        for word in forbidden:
            self.assertNotIn(word.lower(), low)
        self.assertNotRegex(self.src, r"\$\w*(ETH|WIFI)_NAME\s*=")

    def test_pwsh_syntax_and_fault_injection_rollback_preserves_snapshot(self):
        pwsh = _find_pwsh()
        if not pwsh:
            self.skipTest("pwsh not installed in this environment")

        with tempfile.TemporaryDirectory() as tmp:
            # Copy script into temp dir so dual_nic_state.json is isolated
            script_copy = os.path.join(tmp, "dual_nic_router.ps1")
            shutil.copy2(SCRIPT, script_copy)
            cfg_path = os.path.join(tmp, "dual_nic_config.json")
            state_path = os.path.join(tmp, "dual_nic_state.json")
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump({
                    "primary_adapter": "Wi-Fi",
                    "secondary_adapter": "Ethernet",
                    "primary_metric": 10,
                    "secondary_metric": 9000,
                    "secondary_gateway": "198.51.100.1",
                    "route_metric": 1,
                    "pinned_prefixes": ["203.0.113.53/32"],
                    "remove_secondary_ipv6_default_route": False,
                }, f)

            harness = os.path.join(tmp, "run_mock.ps1")
            with open(harness, "w", encoding="utf-8") as f:
                f.write(r"""
param([string]$ScriptFile, [string]$CfgFile, [string]$Mode)
$global:MockMode = $Mode
$ErrorActionPreference = 'Stop'

# Mock Windows Net* cmdlets and Test-IsAdmin inside child scope
$global:MockAdapters = @{
    'Wi-Fi'    = [PSCustomObject]@{ Name='Wi-Fi'; Status='Up'; InterfaceGuid='{11111111-1111-1111-1111-111111111111}'; ifIndex=11 }
    'Ethernet' = [PSCustomObject]@{ Name='Ethernet'; Status='Up'; InterfaceGuid='{22222222-2222-2222-2222-222222222222}'; ifIndex=12 }
}
$global:MockIfaces = @{
    'Wi-Fi'    = [PSCustomObject]@{ InterfaceAlias='Wi-Fi'; InterfaceIndex=11; InterfaceMetric=25; AutomaticMetric='Enabled' }
    'Ethernet' = [PSCustomObject]@{ InterfaceAlias='Ethernet'; InterfaceIndex=12; InterfaceMetric=15; AutomaticMetric='Enabled' }
}
$global:MockRoutes = [System.Collections.ArrayList]@()
[void]$global:MockRoutes.Add([PSCustomObject]@{ DestinationPrefix='0.0.0.0/0'; InterfaceAlias='Wi-Fi'; InterfaceIndex=11; NextHop='192.0.2.1'; RouteMetric=0 })
[void]$global:MockRoutes.Add([PSCustomObject]@{ DestinationPrefix='0.0.0.0/0'; InterfaceAlias='Ethernet'; InterfaceIndex=12; NextHop='198.51.100.1'; RouteMetric=0 })

if ($global:MockMode -eq 'conflict') {
    [void]$global:MockRoutes.Add([PSCustomObject]@{ DestinationPrefix='203.0.113.53/32'; InterfaceAlias='Wi-Fi'; InterfaceIndex=11; NextHop='192.0.2.1'; RouteMetric=5 })
}

function Get-NetAdapter { param([string]$Name) if ($Name) { return $global:MockAdapters[$Name] }; return $global:MockAdapters.Values }
function Get-NetIPInterface {
    param([string]$InterfaceAlias, [int]$InterfaceIndex, [string]$AddressFamily)
    if ($InterfaceAlias) { return $global:MockIfaces[$InterfaceAlias] }
    if ($InterfaceIndex) { return $global:MockIfaces.Values | Where-Object { $_.InterfaceIndex -eq $InterfaceIndex } }
    return $global:MockIfaces.Values
}
function Set-NetIPInterface {
    param([string]$InterfaceAlias, [string]$AddressFamily, [int]$InterfaceMetric, [string]$AutomaticMetric)
    if ($global:MockMode -eq 'fail_rollback' -and $InterfaceAlias -eq 'Ethernet') {
        throw 'Simulated Set-NetIPInterface failure'
    }
    $i = $global:MockIfaces[$InterfaceAlias]
    if ($AutomaticMetric) { $i.AutomaticMetric = $AutomaticMetric }
    if ($InterfaceMetric) { $i.InterfaceMetric = $InterfaceMetric; $i.AutomaticMetric = 'Disabled' }
}
function Get-NetRoute {
    param([string]$DestinationPrefix, [string]$InterfaceAlias, [string]$AddressFamily)
    $res = @($global:MockRoutes)
    if ($DestinationPrefix) { $res = @($res | Where-Object { $_.DestinationPrefix -eq $DestinationPrefix }) }
    if ($InterfaceAlias) { $res = @($res | Where-Object { $_.InterfaceAlias -eq $InterfaceAlias }) }
    return $res
}
function New-NetRoute {
    param([string]$DestinationPrefix, [string]$InterfaceAlias, [string]$NextHop, [int]$RouteMetric, [string]$PolicyStore)
    $idx = $global:MockIfaces[$InterfaceAlias].InterfaceIndex
    [void]$global:MockRoutes.Add([PSCustomObject]@{ DestinationPrefix=$DestinationPrefix; InterfaceAlias=$InterfaceAlias; InterfaceIndex=$idx; NextHop=$NextHop; RouteMetric=$RouteMetric })
}
function Remove-NetRoute {
    param([string]$DestinationPrefix, [int]$InterfaceIndex, [string]$NextHop, [switch]$Confirm)
    $keep = [System.Collections.ArrayList]@()
    foreach ($r in $global:MockRoutes) {
        if ($r.DestinationPrefix -eq $DestinationPrefix -and $r.InterfaceIndex -eq $InterfaceIndex -and $r.NextHop -eq $NextHop) { continue }
        [void]$keep.Add($r)
    }
    $global:MockRoutes = $keep
}

# Patch Test-IsAdmin in temp script copy for Linux mock execution
$raw = Get-Content -LiteralPath $ScriptFile -Raw -Encoding UTF8
$patched = $raw -replace '(?s)function Test-IsAdmin \{.*?\}', 'function Test-IsAdmin { return $true }'
$mockScript = Join-Path (Split-Path -Parent $ScriptFile) 'dual_nic_router_mock.ps1'
[System.IO.File]::WriteAllText($mockScript, $patched, (New-Object System.Text.UTF8Encoding($true)))

if ($global:MockMode -eq 'apply' -or $global:MockMode -eq 'conflict') {
    & $mockScript -Action apply -ConfigPath $CfgFile
    exit $LASTEXITCODE
} elseif ($global:MockMode -eq 'fail_rollback' -or $global:MockMode -eq 'ok_rollback') {
    & $mockScript -Action rollback -ConfigPath $CfgFile
    exit $LASTEXITCODE
}
""")

            # 1. Apply succeeds and creates snapshot
            r_apply = subprocess.run(
                [pwsh, "-NoProfile", "-File", harness, "-ScriptFile", script_copy, "-CfgFile", cfg_path, "-Mode", "apply"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r_apply.returncode, 0, r_apply.stdout + r_apply.stderr)
            self.assertTrue(os.path.isfile(state_path))

            # 2. Rollback with injected failure exits 2 AND preserves snapshot
            r_fail = subprocess.run(
                [pwsh, "-NoProfile", "-File", harness, "-ScriptFile", script_copy, "-CfgFile", cfg_path, "-Mode", "fail_rollback"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r_fail.returncode, 2, r_fail.stdout + r_fail.stderr)
            self.assertTrue(os.path.isfile(state_path), "Snapshot MUST be preserved when rollback fails!")

            # 3. Rollback retry without failure exits 0 and removes snapshot
            r_ok = subprocess.run(
                [pwsh, "-NoProfile", "-File", harness, "-ScriptFile", script_copy, "-CfgFile", cfg_path, "-Mode", "ok_rollback"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertFalse(os.path.isfile(state_path), "Snapshot should be removed after clean rollback")

            # 4. Conflicting pre-existing route aborts apply without writing snapshot
            r_conf = subprocess.run(
                [pwsh, "-NoProfile", "-File", harness, "-ScriptFile", script_copy, "-CfgFile", cfg_path, "-Mode", "conflict"],
                capture_output=True, text=True, timeout=30)
            self.assertNotEqual(r_conf.returncode, 0)
            self.assertFalse(os.path.isfile(state_path))

            # 5. String "false" for boolean config key is rejected
            bad_bool_cfg = os.path.join(tmp, "bad_bool.json")
            with open(bad_bool_cfg, "w", encoding="utf-8") as f:
                json.dump({
                    "primary_adapter": "Wi-Fi",
                    "secondary_adapter": "Ethernet",
                    "secondary_gateway": "198.51.100.1",
                    "pinned_prefixes": ["203.0.113.53/32"],
                    "remove_secondary_ipv6_default_route": "false",
                }, f)
            r_bool = subprocess.run(
                [pwsh, "-NoProfile", "-File", harness, "-ScriptFile", script_copy, "-CfgFile", bad_bool_cfg, "-Mode", "apply"],
                capture_output=True, text=True, timeout=30)
            self.assertNotEqual(r_bool.returncode, 0)


if __name__ == "__main__":
    unittest.main()
