#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""单元测试：配置加载、健康探针、残留清扫、聚合器、HTTP 桥、TUN 清理脚本。

不创建 Tk 窗口，不启动真实隧道，不访问外网。
运行：python -m pytest   或   python -m unittest discover -s tests
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import atexit as _atexit
import shutil as _shutil

_ORIG_CFG_ENV = os.environ.get("DNS_TUNNEL_MANAGER_CONFIG")
_TEST_CFG_DIR = tempfile.mkdtemp(prefix="dtm_test_mgr_cfg_")
os.environ["DNS_TUNNEL_MANAGER_CONFIG"] = os.path.join(_TEST_CFG_DIR, "nonexistent_config.json")


def _restore_mgr_cfg_env():
    if _ORIG_CFG_ENV is None:
        os.environ.pop("DNS_TUNNEL_MANAGER_CONFIG", None)
    else:
        os.environ["DNS_TUNNEL_MANAGER_CONFIG"] = _ORIG_CFG_ENV
    _shutil.rmtree(_TEST_CFG_DIR, ignore_errors=True)


_atexit.register(_restore_mgr_cfg_env)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

try:
    import tkinter  # noqa: F401
except ImportError:  # 与 conftest.py 相同的占位，保证 unittest 直接运行也可用
    import types
    tk = types.ModuleType("tkinter")
    tk.ttk = types.ModuleType("tkinter.ttk")
    tk.messagebox = types.ModuleType("tkinter.messagebox")
    sys.modules.setdefault("tkinter", tk)
    sys.modules.setdefault("tkinter.ttk", tk.ttk)
    sys.modules.setdefault("tkinter.messagebox", tk.messagebox)

import gui_core.config as cfg
import gui_core.probes as probes
import gui_core.proc as proc
import gui_core.tunnel as tunnelmod
import http_bridge
import socks_aggregator
import tun_guard


def child_env():
    """子进程环境：没有 tkinter 时把 tests/_tkstub 加进 PYTHONPATH。"""
    env = dict(os.environ)
    try:
        import tkinter
        real = hasattr(tkinter, "Tk")
    except ImportError:
        real = False
    if not real:
        stub = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_tkstub")
        env["PYTHONPATH"] = stub + os.pathsep + env.get("PYTHONPATH", "")
    return env


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ConfigDefaultsTests(unittest.TestCase):
    def test_placeholder_defaults(self):
        merged = cfg.merge_config({})
        self.assertEqual(merged["domain"], "t.example.com")
        self.assertEqual(merged["resolver"], "8.8.8.8:53")
        self.assertEqual(cfg.ROUTE_PORTS[:1], (cfg.CLIENT_BASE,))
        self.assertEqual(len(cfg.ROUTE_PORTS), cfg.DEFAULT_ROUTES)
        self.assertEqual(cfg.HEALTH_FAILS_BEFORE_REBUILD, 3)
        self.assertLess(cfg.HEALTH_SLOW_MS, cfg.THR_MAX_FIRST_BYTE_MS)

    def test_example_config_matches_defaults(self):
        with open(os.path.join(ROOT, "config.example.json"), encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["domain"], "t.example.com")
        merged = cfg.merge_config(data)
        for k in cfg.DEFAULTS:
            self.assertEqual(merged[k], cfg.DEFAULTS[k], k)

    def test_example_contains_only_supported_keys(self):
        with open(os.path.join(ROOT, "config.example.json"), encoding="utf-8") as f:
            data = json.load(f)
        non_comment = {k for k in data if not k.startswith("_")}
        self.assertEqual(non_comment, set(cfg.DEFAULTS.keys()))

    def test_checked_int_and_merge_reject_bool_and_out_of_range(self):
        with self.assertRaises(ValueError):
            cfg.checked_int(True, "agg_port", 1, 65535)
        with self.assertRaises(ValueError):
            cfg.checked_int(0, "agg_port", 1, 65535)
        with self.assertRaises(ValueError):
            cfg.checked_int(70000, "agg_port", 1, 65535)
        merged, warnings = cfg.merge_config_with_warnings({
            "agg_port": True,
            "http_port": 70000,
            "default_routes": 99,
            "client_base": 60000,
        })
        self.assertEqual(merged["agg_port"], cfg.DEFAULTS["agg_port"])
        self.assertEqual(merged["http_port"], cfg.DEFAULTS["http_port"])
        self.assertEqual(merged["default_routes"], cfg.DEFAULTS["default_routes"])
        self.assertEqual(merged["client_base"], 60000)
        self.assertGreaterEqual(len(warnings), 3)

        merged2, warnings2 = cfg.merge_config_with_warnings({
            "client_base": 65534,
            "default_routes": 4,
        })
        self.assertEqual(merged2["client_base"], cfg.DEFAULTS["client_base"])
        self.assertEqual(merged2["default_routes"], cfg.DEFAULTS["default_routes"])
        self.assertTrue(any("65535" in w for w in warnings2))

    def test_merge_overrides_and_ignores_bad_values(self):
        merged = cfg.merge_config({
            "_comment": "ignored",
            "domain": "t.example.net",
            "agg_port": "7100",
            "http_port": "not-a-number",
            "resolver": "",
            "unknown_key": 1,
        })
        self.assertEqual(merged["domain"], "t.example.net")
        self.assertEqual(merged["agg_port"], 7100)
        self.assertEqual(merged["http_port"], cfg.DEFAULTS["http_port"])
        self.assertEqual(merged["resolver"], cfg.DEFAULTS["resolver"])
        self.assertNotIn("unknown_key", merged)
        self.assertNotIn("_comment", merged)

    def test_load_user_config_missing_bad_and_good(self):
        with tempfile.TemporaryDirectory() as d:
            missing = os.path.join(d, "nope.json")
            self.assertEqual(cfg.load_user_config([missing]), ({}, None, None))

            bad = os.path.join(d, "bad.json")
            with open(bad, "w", encoding="utf-8") as f:
                f.write("{not json")
            data, path, err = cfg.load_user_config([bad])
            self.assertEqual(data, {})
            self.assertEqual(path, bad)
            self.assertIsNotNone(err)

            lst = os.path.join(d, "list.json")
            with open(lst, "w", encoding="utf-8") as f:
                f.write("[1, 2]")
            self.assertIsNotNone(cfg.load_user_config([lst])[2])

            good = os.path.join(d, "config.json")
            with open(good, "w", encoding="utf-8-sig") as f:
                json.dump({"domain": "t.example.org"}, f)
            data, path, err = cfg.load_user_config([missing, good])
            self.assertEqual(data, {"domain": "t.example.org"})
            self.assertEqual(path, good)
            self.assertIsNone(err)

    def test_paths_are_relative_to_package(self):
        self.assertEqual(os.path.basename(cfg.CLIENT_DIR), "src")
        self.assertEqual(cfg.REPO_ROOT, ROOT)
        self.assertTrue(cfg.STOP_TUN.endswith(os.path.join("scripts", "stop-tun.ps1")))
        self.assertTrue(os.path.isfile(cfg.STOP_TUN))
        self.assertTrue(os.path.isfile(cfg.AGG_SCRIPT))
        self.assertTrue(os.path.isfile(cfg.BRIDGE_SCRIPT))
        self.assertTrue(os.path.isfile(cfg.TUN_GUARD_SCRIPT))
        self.assertTrue(cfg.TUN_CONF.endswith("singbox-tun-global.json"))
        self.assertFalse(cfg.TUN_CONF.endswith(".example.json"))


class ProbePrimitiveTests(unittest.TestCase):
    def test_port_listening(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            self.assertTrue(probes.port_listening(port))
        finally:
            srv.close()
        self.assertFalse(probes.port_listening(port))

    def _socks_server(self, reply):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            try:
                c, _ = srv.accept()
                c.recv(3)
                c.sendall(reply)
                c.close()
            except Exception:
                pass

        threading.Thread(target=serve, daemon=True).start()
        return srv, port

    def test_socks_ok_handshake(self):
        srv, port = self._socks_server(b"\x05\x00")
        try:
            self.assertTrue(probes.socks_ok(port))
        finally:
            srv.close()
        srv, port = self._socks_server(b"\x05\xff")
        try:
            self.assertFalse(probes.socks_ok(port))
        finally:
            srv.close()

    def test_unlistening_route_is_dead(self):
        port = free_port()
        dead, stats = probes.probe_all_routes(port, 1)
        self.assertEqual(dead, [port])
        self.assertEqual(stats[port][0], "未监听")

    def test_zero_routes(self):
        self.assertEqual(probes.probe_all_routes(7001, 0), ([], {}))


class FakeSocksUpstream:
    """最小 SOCKS5 假上游：完成握手后按 mode 返回 HTTP 响应或沉默。"""

    def __init__(self, mode="ok"):
        self.mode = mode
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        self.requests = []
        self._stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            c.recv(3)
            c.sendall(b"\x05\x00")
            head = c.recv(4)
            ln = c.recv(1)[0]
            host = c.recv(ln)
            c.recv(2)
            c.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
            req = b""
            while b"\r\n\r\n" not in req:
                d = c.recv(1024)
                if not d:
                    break
                req += d
            self.requests.append((host.decode(), req.decode(errors="replace")))
            if self.mode == "stall":
                time.sleep(2.0)
            else:
                c.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            time.sleep(0.05)
        except Exception:
            pass
        finally:
            try:
                c.close()
            except Exception:
                pass

    def close(self):
        self._stop = True
        self.srv.close()


class RouteThroughputTests(unittest.TestCase):
    def test_first_byte_arrives(self):
        up = FakeSocksUpstream("ok")
        try:
            ok, _kbps, ms = probes.route_throughput(
                up.port, timeout=3.0, host="www.example.com", path="/")
        finally:
            up.close()
        self.assertTrue(ok)
        self.assertLess(ms, cfg.THR_MAX_FIRST_BYTE_MS)
        self.assertEqual(up.requests[0][0], "www.example.com")

    def test_stalled_route_detected(self):
        up = FakeSocksUpstream("stall")
        try:
            ok, kbps, _ms = probes.route_throughput(
                up.port, timeout=0.8, host="www.example.com", path="/")
        finally:
            up.close()
        self.assertFalse(ok)
        self.assertEqual(kbps, 0.0)

    def test_http_via_socks_uses_configured_probe(self):
        up = FakeSocksUpstream("ok")
        try:
            ok, ms = probes.http_via_socks(up.port, timeout=3.0)
        finally:
            up.close()
        self.assertTrue(ok)
        self.assertGreaterEqual(ms, 0)
        host, req = up.requests[0]
        self.assertEqual(host, cfg.PROBE_HOST)
        self.assertIn("GET %s " % cfg.PROBE_PATH, req)


class ParallelProbeTests(unittest.TestCase):
    def test_four_slow_routes_overlap(self):
        sleep_s = 0.35
        starts, ends = [], []
        lock = threading.Lock()
        orig_pl = probes.port_listening
        orig_rt = probes.route_throughput

        def listening(port, timeout=0.3):
            return True

        def slow(port, timeout=8.0, host=None, path=None):
            with lock:
                starts.append(time.perf_counter())
            time.sleep(sleep_s)
            with lock:
                ends.append(time.perf_counter())
            return ((port % 2 == 0), 12.4, 80)

        probes.port_listening = listening
        probes.route_throughput = slow
        try:
            wall0 = time.perf_counter()
            dead, stats = probes.probe_all_routes(7001, 4, timeout=sleep_s)
            elapsed = time.perf_counter() - wall0
        finally:
            probes.port_listening = orig_pl
            probes.route_throughput = orig_rt

        self.assertLess(elapsed, sleep_s * 4 * 0.7)
        self.assertLess(max(starts), min(ends))
        self.assertEqual(dead, [7001, 7003])
        self.assertEqual(stats[7001][0], "卡死")
        self.assertTrue(stats[7002][0].endswith("KB/s"))
        self.assertEqual(list(stats), [7001, 7002, 7003, 7004])


class SweepTests(unittest.TestCase):
    def test_sweep_never_terminates_unrelated_or_unowned_processes(self):
        me = 4242
        procs = [
            (100, "python.exe", r"C:\Py\python.exe C:\app\src\socks_aggregator.py --listen 7000"),
            (101, "pythonw.exe", r"C:\Py\pythonw.exe C:\app\src\http_bridge.py --listen 8080"),
            (me, "python.exe", r"C:\Py\python.exe C:\app\src\socks_aggregator.py --listen 7000"),
            (102, "pythonw.exe", r"C:\Py\pythonw.exe C:\app\src\tunnel_gui.py"),
            (103, "slipstream-client.exe", ""),
            (104, "python.exe", r"C:\Py\python.exe unrelated.py"),
            (105, "chrome.exe", r"socks_aggregator.py"),
            (106, "notepad.exe", ""),
            (108, "Python.EXE", r"D:\app\src\SOCKS_AGGREGATOR.PY"),
        ]
        killed = []
        logs = []

        def kill(pid):
            self.assertNotEqual(int(pid), me)
            killed.append(int(pid))
            return True

        got = proc.sweep_leftovers(
            processes=procs, current_pid=me, kill_fn=kill, log=logs.append)
        self.assertEqual(killed, [])
        self.assertEqual(got, [])
        self.assertNotIn(108, killed)
        self.assertNotIn(103, killed)
        self.assertTrue(any("不自动终止" in m for m in logs))

        got2 = proc.sweep_leftovers(
            processes=procs, current_pid=me, kill_fn=kill,
            log=lambda m: None, owned_pids={100, me, 102})
        self.assertEqual(got2, [100])
        self.assertEqual(killed, [100])
        self.assertNotIn(108, killed)
        self.assertFalse(proc.is_leftover_process(
            me, "python.exe", r"python.exe socks_aggregator.py", me, owned_pids={me}))
        self.assertFalse(proc.is_leftover_process(0, "slipstream-client.exe", "", me, owned_pids={0}))
        self.assertFalse(proc.is_leftover_process("x", "slipstream-client.exe", "", me, owned_pids={1}))
        self.assertFalse(proc.kill_image("slipstream-client.exe"))

    def test_kill_pid_rejects_self_and_invalid(self):
        self.assertFalse(proc.kill_pid(os.getpid()))
        self.assertFalse(proc.kill_pid(-1))
        self.assertFalse(proc.kill_pid("abc"))

    def test_parse_tasklist_csv(self):
        text = (
            '"slipstream-client.exe","1234","Console","1","12,000 K"\r\n'
            '"other.exe","99","Console","1","1,000 K"\r\n'
            "INFO: No tasks are running which match the specified criteria.\r\n"
        )
        self.assertEqual(proc.parse_tasklist_csv(text, "slipstream-client.exe"), [1234])
        self.assertEqual(proc.parse_tasklist_csv(text), [1234, 99])
        self.assertEqual(proc.parse_tasklist_csv(""), [])


class CliDefaultTests(unittest.TestCase):
    def test_parser_defaults_and_overrides(self):
        socks = socks_aggregator.build_arg_parser().parse_args([])
        self.assertEqual(socks.listen, cfg.AGG_PORT)
        self.assertEqual(socks.upstreams, cfg.ROUTE_UPSTREAM_SPEC)
        over = socks_aggregator.build_arg_parser().parse_args(
            ["--listen", "7010", "--upstreams", "7008,7009"])
        self.assertEqual(over.listen, 7010)
        self.assertEqual(over.upstreams, "7008,7009")

        http = http_bridge.build_arg_parser().parse_args([])
        self.assertEqual(http.listen, cfg.HTTP_PORT)
        self.assertEqual(http.socks, cfg.AGG_PORT)

        self.assertTrue(tun_guard.STOP_PS1.endswith("stop-tun.ps1"))
        self.assertEqual(os.path.basename(tun_guard.HERE), "src")

    def test_parse_ports(self):
        self.assertEqual(socks_aggregator.parse_ports("7001-7004"), [7001, 7002, 7003, 7004])
        self.assertEqual(socks_aggregator.parse_ports("7001, 7003,7005-7006"),
                         [7001, 7003, 7005, 7006])
        self.assertEqual(socks_aggregator.parse_ports(""), [])

    def test_help_from_src_and_repo_root(self):
        for cwd, script in (
            (SRC, "socks_aggregator.py"),
            (SRC, "http_bridge.py"),
            (ROOT, os.path.join("src", "socks_aggregator.py")),
            (ROOT, os.path.join("src", "http_bridge.py")),
        ):
            r = subprocess.run(
                [sys.executable, script, "--help"],
                cwd=cwd, capture_output=True, text=True,
                encoding="utf-8", errors="replace")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(str(cfg.AGG_PORT), r.stdout)


class AggregatorTests(unittest.TestCase):
    def _ups(self, ports):
        return [socks_aggregator.Upstream(p) for p in ports]

    def test_least_connections_pick(self):
        agg = socks_aggregator.Aggregator([7001, 7002, 7003], 0)
        agg.ups[0].active = 3
        agg.ups[1].active = 1
        agg.ups[2].active = 2
        self.assertEqual(agg.pick().port, 7002)
        self.assertEqual([u.port for u in agg.pick_order()], [7002, 7003, 7001])

    def test_round_robin_pick(self):
        agg = socks_aggregator.Aggregator([7001, 7002], 0, strategy="round")
        self.assertEqual([agg.pick().port for _ in range(5)],
                         [7001, 7002, 7001, 7002, 7001])

    def _echo_server(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)

        def loop():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return

                def echo(c=c):
                    try:
                        while True:
                            d = c.recv(65536)
                            if not d:
                                break
                            c.sendall(d)
                    except Exception:
                        pass
                    finally:
                        c.close()
                threading.Thread(target=echo, daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
        return srv

    def test_forwards_and_fails_over_dead_upstream(self):
        echo = self._echo_server()
        live = echo.getsockname()[1]
        dead = free_port()
        listen = free_port()
        agg = socks_aggregator.Aggregator([dead, live], listen, quiet=True)
        # 确保死上游初始评分更低，不受随机端口号大小影响，稳定验证故障切换
        agg.ups[0].ewma_latency_ms = 10.0
        agg.ups[1].ewma_latency_ms = 100.0
        threading.Thread(target=agg.run, daemon=True).start()
        deadline = time.time() + 5
        while time.time() < deadline and not probes.port_listening(listen):
            time.sleep(0.05)
        try:
            c = socket.create_connection(("127.0.0.1", listen), timeout=5)
            payload = b"hello tunnel" * 100
            c.sendall(payload)
            c.shutdown(socket.SHUT_WR)
            got = b""
            c.settimeout(5)
            while True:
                d = c.recv(65536)
                if not d:
                    break
                got += d
            c.close()
        finally:
            agg.stop.set()
            echo.close()
        self.assertEqual(got, payload)
        by_port = {u.port: u.snapshot() for u in agg.ups}
        self.assertGreaterEqual(by_port[live]["total"], 1)
        self.assertEqual(by_port[live]["fails"], 0)  # 成功后失败计数清零
        self.assertGreaterEqual(by_port[dead]["fails"], 1)
        for _ in range(40):  # 连接关闭后计数在处理线程的 finally 里递减
            by_port = {u.port: u.snapshot() for u in agg.ups}
            if by_port[live]["active"] == 0:
                break
            time.sleep(0.05)
        self.assertEqual(by_port[live]["active"], 0)


class HttpBridgeTests(unittest.TestCase):
    def test_parse_target_connect_and_absolute_uri(self):
        self.assertEqual(
            http_bridge.parse_target("CONNECT", "example.com:443", {})[:2],
            ("example.com", 443))
        host, port = http_bridge.parse_target(
            "GET", "http://example.com/index.html", {"host": "example.com"})[:2]
        self.assertEqual((host, port), ("example.com", 80))


class ImportPathTests(unittest.TestCase):
    def test_import_from_src_repo_and_unrelated_cwd(self):
        code = (
            "import tunnel_gui, gui_core.config, gui_core.proc, gui_core.probes, "
            "gui_core.tunnel, gui_core.tun; "
            "assert tunnel_gui.AGG_PORT == gui_core.config.AGG_PORT; "
            "assert not hasattr(tunnel_gui, 'RemoteDesk'); "
            "print('import-ok')"
        )
        r = subprocess.run([sys.executable, "-c", code], cwd=SRC, env=child_env(),
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("import-ok", r.stdout)

        r = subprocess.run(
            [sys.executable, "-c", "import sys; sys.path.insert(0, 'src'); " + code],
            cwd=ROOT, env=child_env(), capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertEqual(r.returncode, 0, r.stderr)

        entry = os.path.join(SRC, "tunnel_gui.py")
        loader = r"""
import importlib.util, os, sys
p = sys.argv[1]
spec = importlib.util.spec_from_file_location("tunnel_gui_from_anywhere", p)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
assert os.path.dirname(os.path.abspath(p)) in sys.path
assert mod.CLIENT_EXE.endswith("slipstream-client.exe")
import gui_core.config as c
assert os.path.basename(c.CLIENT_DIR) == "src"
assert c.DOMAIN.endswith("example.com") or c.CONFIG_PATH
print("entry-ok")
"""
        r = subprocess.run([sys.executable, "-c", loader, entry], cwd=tempfile.gettempdir(), env=child_env(),
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("entry-ok", r.stdout)


class TunnelArgvTests(unittest.TestCase):
    def test_start_client_keeps_bbr_and_resolver(self):
        captured = {}

        def fake(cmd, log=None, **kw):
            captured["cmd"] = list(cmd)
            captured["log"] = log
            captured["env"] = kw.get("env")
            return object()

        orig = tunnelmod.popen
        tunnelmod.popen = fake
        try:
            tun = tunnelmod.Tunnel(lambda m: None)
            # RLock：start() 内部会调用 _stop_locked()，普通 Lock 会自死锁
            self.assertTrue(tun._lock.acquire(False))
            self.assertTrue(tun._lock.acquire(False))
            tun._lock.release()
            tun._lock.release()
            tun._start_client(cfg.CLIENT_BASE + 2)
        finally:
            tunnelmod.popen = orig
        port = cfg.CLIENT_BASE + 2
        self.assertEqual(captured["cmd"], [
            cfg.CLIENT_EXE,
            "--tcp-listen-host", "127.0.0.1",
            "--tcp-listen-port", str(port),
            "--resolver", cfg.RESOLVER,
            "--domain", cfg.DOMAIN,
            "--cert", cfg.CERT_FILE,
            "--congestion-control", cfg.CONGESTION,
        ])
        self.assertEqual(captured["log"], "client-%d.log" % port)
        self.assertEqual(captured["env"]["RUST_LOG"], "info")

    def test_start_without_client_binary_fails_cleanly(self):
        if os.path.exists(cfg.CLIENT_EXE):
            self.skipTest("client binary present")
        ok, msg = tunnelmod.Tunnel(lambda m: None).start(2)
        self.assertFalse(ok)
        self.assertIn("slipstream-client.exe", msg)


class AdapterScriptTests(unittest.TestCase):
    def test_shared_cleanup_script_refuses_unverified_adapter_deletion(self):
        plain = proc.tun_adapter_cleanup_ps(None)
        self.assertIn("Adapter ownership is not verified", plain)
        self.assertNotIn("Remove-NetAdapter", plain)
        self.assertNotIn("Disable-NetAdapter", plain)
        self.assertNotIn("Stop-Process", plain)
        with_tun = proc.tun_adapter_cleanup_ps(r"C:\app\src\scripts\stop-tun.ps1")
        self.assertIn("& 'C:\\app\\src\\scripts\\stop-tun.ps1' --tun-only", with_tun)
        self.assertIn("exit $LASTEXITCODE", with_tun)

    def test_stop_tun_script_hardening_and_bom(self):
        with open(cfg.STOP_TUN, "rb") as fb:
            raw = fb.read()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "stop-tun.ps1 must have UTF-8 BOM for PowerShell 5.1")
        text = raw.decode("utf-8-sig")
        self.assertIn("--tun-only", text)
        self.assertIn("Split-Path -Parent (Split-Path -Parent", text)
        self.assertIn("$ErrorActionPreference = 'Stop'", text)
        self.assertNotIn("Remove-NetAdapter", text)
        self.assertNotIn("source=dhcp", text)
        self.assertNotIn("Set-ItemProperty", text)
        self.assertNotIn("InternetSetOption", text)
        self.assertIn("TotalMetric", text)

    def test_launch_vbs_direct_non_elevated_no_temp_ps1(self):
        with open(os.path.join(ROOT, "launch_gui.vbs"), encoding="utf-8") as f:
            vbs = f.read()
        self.assertNotIn("CreateTextFile", vbs)
        self.assertNotIn("RunAs", vbs)
        self.assertIn("sh.Run", vbs)


class PortValidationAndDocsParityTests(unittest.TestCase):
    def test_validate_local_ports_rejects_overlap_and_overflow(self):
        self.assertEqual(cfg.validate_local_ports(7001, 4, 7000, 8080), (7001, 7004))
        with self.assertRaises(ValueError):
            cfg.validate_local_ports(65535, 2, 7000, 8080)
        with self.assertRaises(ValueError):
            cfg.validate_local_ports(7001, 4, 8080, 8080)
        with self.assertRaises(ValueError):
            cfg.validate_local_ports(7001, 4, 7002, 8080)
        with self.assertRaises(ValueError):
            cfg.validate_local_ports(7001, 4, 7000, 7004)

    def test_merge_config_rejects_overlapping_ports(self):
        merged, warnings = cfg.merge_config_with_warnings({
            "client_base": 7000,
            "default_routes": 4,
            "agg_port": 7002,
            "http_port": 8080,
        })
        self.assertTrue(warnings)
        self.assertEqual(merged["agg_port"], cfg.DEFAULTS["agg_port"])
        self.assertEqual(merged["client_base"], cfg.DEFAULTS["client_base"])

    def test_readme_json_snippet_keys_match_defaults(self):
        import re
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            text = f.read()
        blocks = re.findall(r"```json\s*(\{[\s\S]*?\})\s*```", text)
        self.assertTrue(blocks, "README.md should contain a JSON config snippet")
        sample = json.loads(blocks[0])
        self.assertEqual(set(sample.keys()), set(cfg.DEFAULTS.keys()))


if __name__ == "__main__":
    unittest.main()
