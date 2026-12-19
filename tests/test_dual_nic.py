# -*- coding: utf-8 -*-
"""可选扩展 extras/dual-nic/ 的静态校验：
1. 示例配置能正常解析，且只使用 RFC 5737 文档保留地址；
2. PowerShell 脚本存在，声明 status / apply / rollback / DryRun，且不含个人或环境相关字符串。
"""
import ipaddress
import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DUAL = os.path.join(ROOT, "extras", "dual-nic")
CONFIG = os.path.join(DUAL, "dual_nic_config.example.json")
SCRIPT = os.path.join(DUAL, "dual_nic_router.ps1")

RFC5737 = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def _in_rfc5737(net):
    return any(net.version == d.version and net.subnet_of(d) for d in RFC5737)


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

    def test_example_config_uses_only_rfc5737_addresses(self):
        nets = [ipaddress.ip_network(p if "/" in p else p + "/32", strict=False)
                for p in self.cfg["pinned_prefixes"]]
        if self.cfg.get("secondary_gateway"):
            nets.append(ipaddress.ip_network(self.cfg["secondary_gateway"]))
        for net in nets:
            self.assertTrue(_in_rfc5737(net), "%s is not an RFC 5737 documentation address" % net)

    def test_no_non_documentation_ipv4_anywhere_in_extras(self):
        pat = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
        for name in os.listdir(DUAL):
            path = os.path.join(DUAL, name)
            if not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8") as f:
                text = f.read()
            for m in pat.findall(text):
                net = ipaddress.ip_network(m if "/" in m else m + "/32", strict=False)
                if str(net.network_address) in ("0.0.0.0",):
                    continue
                self.assertTrue(_in_rfc5737(net), "%s in %s is not RFC 5737" % (m, name))


class DualNicScriptTests(unittest.TestCase):
    def setUp(self):
        with open(SCRIPT, encoding="utf-8") as f:
            self.src = f.read()

    def test_script_declares_actions_and_dry_run(self):
        self.assertTrue(os.path.isfile(SCRIPT))
        self.assertRegex(self.src, r"ValidateSet\(\s*'status'\s*,\s*'apply'\s*,\s*'rollback'\s*\)")
        self.assertIn("$ConfigPath", self.src)
        self.assertRegex(self.src, r"\[switch\]\$DryRun")
        self.assertIn("dual_nic_config.json", self.src)
        self.assertIn("dual_nic_state.json", self.src)

    def test_script_snapshots_before_changes_and_restores(self):
        apply_body = self.src[self.src.index("function Invoke-Apply"):self.src.index("function Invoke-Rollback")]
        self.assertLess(apply_body.index("Write-JsonAtomic $StatePath"),
                        apply_body.index("Set-NetIPInterface"))
        rollback_body = self.src[self.src.index("function Invoke-Rollback"):]
        self.assertIn("Restore-Metric", rollback_body)
        self.assertIn("Remove-NetRoute", rollback_body)

    def test_script_has_no_hardcoded_personal_or_environment_strings(self):
        # Built from pieces so this test file itself stays free of the scanned words.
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
        # Adapter names must come from the config, never be hardcoded.
        self.assertNotRegex(self.src, r"\$\w*(ETH|WIFI)_NAME\s*=")


if __name__ == "__main__":
    unittest.main()
