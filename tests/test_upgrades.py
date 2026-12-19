# -*- coding: utf-8 -*-
"""针对三项核心升级的单元测试：
1. 并发 DNS Resolver 测速与自动优选（真实本地回环 Mock UDP DNS 服务器）
2. 代际防误杀（GenerationGuard + Tunnel + tun_guard 跨进程状态校验）
3. SOCKS5 聚合器 EWMA 延迟感知选路与自动熔断隔离/半开恢复（真实本地回环 TCP 服务器）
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
_TEST_CFG_DIR = tempfile.mkdtemp(prefix="dtm_test_upg_cfg_")
os.environ["DNS_TUNNEL_MANAGER_CONFIG"] = os.path.join(_TEST_CFG_DIR, "nonexistent_config.json")


def _restore_upg_cfg_env():
    if _ORIG_CFG_ENV is None:
        os.environ.pop("DNS_TUNNEL_MANAGER_CONFIG", None)
    else:
        os.environ["DNS_TUNNEL_MANAGER_CONFIG"] = _ORIG_CFG_ENV
    _shutil.rmtree(_TEST_CFG_DIR, ignore_errors=True)


_atexit.register(_restore_upg_cfg_env)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

import socks_aggregator
import tun_guard
from gui_core import resolver_bench
from gui_core import tunnel as tunnelmod


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class MockUDPServer:
    """本地回环 RFC 1035 UDP DNS 模拟服务端，支持配置延迟、RCODE、丢包和 EDNS0 OPT。"""

    def __init__(self, delay_sec=0.0, rcode=0, drop=False, with_edns0=True, edns0_size=1232):
        self.delay_sec = delay_sec
        self.rcode = rcode
        self.drop = drop
        self.with_edns0 = with_edns0
        self.edns0_size = edns0_size
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        self.received = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @property
    def spec(self):
        return "127.0.0.1:%d" % self.port

    def _build_reply(self, query):
        tx_id = struct.unpack("!H", query[:2])[0]
        # 提取原始 Question 段（从字节 12 到 QNAME 结束 + 4 字节 QTYPE/QCLASS）
        pos = 12
        while pos < len(query) and query[pos] != 0:
            pos += 1 + query[pos]
        q_end = min(len(query), pos + 5)
        question = query[12:q_end]

        flags = 0x8180 | (self.rcode & 0x0F)  # QR=1, RD=1, RA=1, RCODE
        arcount = 1 if self.with_edns0 else 0
        header = struct.pack("!HHHHHH", tx_id, flags, 1, 0, 0, arcount)
        opt = (b"\x00" + struct.pack("!HHIH", 41, self.edns0_size, 0, 0)) if self.with_edns0 else b""
        return header + question + opt

    def _serve(self):
        while not self.stop_ev.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self.received += 1
            if self.drop:
                continue
            if self.delay_sec > 0:
                time.sleep(self.delay_sec)
            try:
                self.sock.sendto(self._build_reply(data), addr)
            except OSError:
                break

    def close(self):
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=1)


class ResolverBenchTests(unittest.TestCase):
    def test_default_resolvers_are_public_only(self):
        expected = {
            "8.8.8.8:53",
            "1.1.1.1:53",
            "9.9.9.9:53",
            "208.67.222.222:53",
            "4.2.2.1:53",
            "4.2.2.2:53",
        }
        self.assertEqual(set(resolver_bench.DEFAULT_RESOLVERS), expected)

    def test_parse_resolver_variants(self):
        self.assertEqual(resolver_bench.parse_resolver("8.8.8.8"), ("8.8.8.8", 53, "8.8.8.8:53"))
        self.assertEqual(resolver_bench.parse_resolver("1.1.1.1:5353"), ("1.1.1.1", 5353, "1.1.1.1:5353"))
        self.assertEqual(resolver_bench.parse_resolver("[::1]:5300"), ("::1", 5300, "[::1]:5300"))
        with self.assertRaises(ValueError):
            resolver_bench.parse_resolver("")
        with self.assertRaises(ValueError):
            resolver_bench.parse_resolver("8.8.8.8:99999")

    def test_build_query_supports_a_ns_txt_and_edns0(self):
        for qt, code in (("A", 1), ("NS", 2), ("TXT", 16)):
            tx_id, pkt = resolver_bench.build_dns_query(
                "t.example.com", qtype=qt, tx_id=0x1234, edns0=True, edns0_payload=1232)
            self.assertEqual(tx_id, 0x1234)
            hdr = struct.unpack("!HHHHHH", pkt[:12])
            self.assertEqual(hdr[0], 0x1234)
            self.assertEqual(hdr[2], 1)  # QDCOUNT
            self.assertEqual(hdr[5], 1)  # ARCOUNT (OPT)
            self.assertIn(b"\x01t\x07example\x03com\x00" + struct.pack("!HH", code, 1), pkt)
            # OPT pseudo-record tail: root(0x00) + TYPE=41 + CLASS=1232 + TTL=0 + RDLEN=0
            self.assertTrue(pkt.endswith(b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)))

        _, pkt_no_edns = resolver_bench.build_dns_query("example.com", qtype="A", edns0=False)
        hdr = struct.unpack("!HHHHHH", pkt_no_edns[:12])
        self.assertEqual(hdr[5], 0)

    def test_concurrent_benchmark_ranks_fast_slow_noedns_servfail_timeout(self):
        fast = MockUDPServer(delay_sec=0.0, rcode=0, with_edns0=True, edns0_size=1400)
        slow = MockUDPServer(delay_sec=0.07, rcode=0, with_edns0=True, edns0_size=1232)
        no_edns = MockUDPServer(delay_sec=0.0, rcode=0, with_edns0=False)
        servfail = MockUDPServer(delay_sec=0.0, rcode=2, with_edns0=True)
        timeout_srv = MockUDPServer(drop=True)
        try:
            results = resolver_bench.benchmark_resolvers(
                resolvers=[timeout_srv.spec, servfail.spec, no_edns.spec, slow.spec, fast.spec],
                domain="t.example.com",
                qtype="TXT",
                attempts=2,
                timeout=0.18,
                edns0=True,
            )
        finally:
            for srv in (fast, slow, no_edns, servfail, timeout_srv):
                srv.close()

        self.assertEqual(len(results), 5)
        by_spec = {r.resolver: r for r in results}

        self.assertTrue(by_spec[fast.spec].ok)
        self.assertTrue(by_spec[fast.spec].edns0_ok)
        self.assertEqual(by_spec[fast.spec].edns0_udp_size, 1400)

        self.assertTrue(by_spec[slow.spec].ok)
        self.assertGreater(by_spec[slow.spec].median_ms, by_spec[fast.spec].median_ms)

        self.assertTrue(by_spec[no_edns.spec].ok)
        self.assertFalse(by_spec[no_edns.spec].edns0_ok)

        self.assertFalse(by_spec[servfail.spec].ok)
        self.assertEqual(by_spec[servfail.spec].rcode_name, "SERVFAIL")

        self.assertFalse(by_spec[timeout_srv.spec].ok)
        self.assertEqual(by_spec[timeout_srv.spec].error, "timeout")

        # 排序：fast(+EDNS0) < slow(+EDNS0) < no_edns < failures
        self.assertEqual(results[0].resolver, fast.spec)
        self.assertEqual(results[1].resolver, slow.spec)
        self.assertEqual(results[2].resolver, no_edns.spec)
        self.assertEqual(resolver_bench.select_best_resolver(results).resolver, fast.spec)

    def test_cli_entry_module_and_script(self):
        srv = MockUDPServer(delay_sec=0.0, rcode=0, with_edns0=True, edns0_size=1232)
        try:
            r1 = subprocess.run(
                [sys.executable, "-m", "src.gui_core.resolver_bench",
                 "--resolvers", srv.spec, "--attempts", "1", "--timeout", "0.5", "--json"],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(r1.returncode, 0, r1.stderr)
            data1 = json.loads(r1.stdout)
            self.assertEqual(data1["best"]["resolver"], srv.spec)
            self.assertTrue(data1["best"]["edns0_ok"])

            r2 = subprocess.run(
                [sys.executable, os.path.join(SRC, "gui_core", "resolver_bench.py"),
                 "--resolvers", srv.spec, "--attempts", "1", "--timeout", "0.5", "--json"],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(r2.returncode, 0, r2.stderr)
            data2 = json.loads(r2.stdout)
            self.assertEqual(data2["best"]["resolver"], srv.spec)
        finally:
            srv.close()


class GenerationGuardTests(unittest.TestCase):
    def test_thread_safe_monotonic_generations(self):
        guard = tunnelmod.GenerationGuard()
        collected = []
        lock = threading.Lock()

        def worker():
            local = [guard.next_generation() for _ in range(50)]
            with lock:
                collected.extend(local)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(collected), 400)
        self.assertEqual(len(set(collected)), 400)
        self.assertEqual(guard.current, 400)
        self.assertTrue(guard.is_current(400))
        self.assertFalse(guard.is_current(399))

    def test_tunnel_stale_generation_cannot_stop_or_restart_newer_generation(self):
        tun = tunnelmod.Tunnel(lambda m: None)
        g1 = tun.guard.next_generation()
        stopped = []

        class FakeProc:
            def __init__(self):
                self._exited = False
            def terminate(self):
                stopped.append("term")
                self._exited = True
            def wait(self, timeout=2):
                pass
            def kill(self):
                stopped.append("kill")
                self._exited = True
            def poll(self):
                return 0 if self._exited else None

        tun.clients = [(7001, FakeProc())]
        g2 = tun.guard.next_generation()

        # 旧代际 g1 的停止请求必须被拒绝，不能误杀 g2 的进程
        self.assertFalse(tun.stop_if_current(g1, quiet=True))
        self.assertEqual(stopped, [])
        self.assertEqual(len(tun.clients), 1)

        # 旧代际 g1 的自动重建请求必须被拒绝
        ok, msg = tun.start(2, expected_gen=g1)
        self.assertFalse(ok)
        self.assertIn("代际", msg)
        self.assertEqual(tun.generation, g2)

        # 当前代际 g2 可以正常停止并推进代际
        self.assertTrue(tun.stop_if_current(g2, quiet=True))
        self.assertEqual(stopped, ["term"])
        self.assertEqual(tun.clients, [])
        self.assertEqual(tun.generation, g2 + 1)

    def test_tunnel_set_resolver_overrides_client_argv(self):
        captured = {}

        def fake(cmd, log=None, **kw):
            captured["cmd"] = list(cmd)
            return object()

        orig = tunnelmod.popen
        tunnelmod.popen = fake
        try:
            tun = tunnelmod.Tunnel(lambda m: None)
            tun.set_resolver("1.1.1.1:53")
            tun._start_client(7001)
        finally:
            tunnelmod.popen = orig

        idx = captured["cmd"].index("--resolver")
        self.assertEqual(captured["cmd"][idx + 1], "1.1.1.1:53")

    def test_tun_guard_skips_cleanup_for_stale_generation(self):
        with tempfile.TemporaryDirectory() as d:
            state_path = os.path.join(d, ".tun_state.json")
            tun_guard.write_tun_generation(1, state_path=state_path)
            self.assertEqual(tun_guard.read_tun_generation(state_path), 1)

            # 模拟快速重启 TUN：代际推进到 2
            tun_guard.write_tun_generation(2, state_path=state_path)
            cleaned = []

            # 代际 1 的旧看门狗不得清理代际 2 的 TUN
            ran = tun_guard.guarded_cleanup(1, state_path=state_path,
                                            cleanup_fn=lambda: cleaned.append(1) or True)
            self.assertFalse(ran)
            self.assertEqual(cleaned, [])
            self.assertEqual(tun_guard.read_tun_generation(state_path), 2)

            # 代际 2 的当前看门狗正常清理（显式返回 True）
            ran2 = tun_guard.guarded_cleanup(2, state_path=state_path,
                                             cleanup_fn=lambda: cleaned.append(2) or True)
            self.assertTrue(ran2)
            self.assertEqual(cleaned, [2])
            self.assertFalse(os.path.exists(state_path))


class AggregatorUpgradeTests(unittest.TestCase):
    def _echo_server(self, delay_sec=0.0):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(32)

        def loop():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return

                def echo(c=c):
                    try:
                        first = True
                        while True:
                            d = c.recv(65536)
                            if not d:
                                break
                            if first and delay_sec > 0:
                                time.sleep(delay_sec)
                            first = False
                            c.sendall(d)
                    except Exception:
                        pass
                    finally:
                        c.close()

                threading.Thread(target=echo, daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        return srv

    def _roundtrip(self, port, payload=b"ping"):
        c = socket.create_connection(("127.0.0.1", port), timeout=5)
        c.sendall(payload)
        c.shutdown(socket.SHUT_WR)
        got = b""
        c.settimeout(5)
        while True:
            d = c.recv(4096)
            if not d:
                break
            got += d
        c.close()
        return got

    def test_ewma_score_prefers_faster_route(self):
        agg = socks_aggregator.Aggregator([7001, 7002], 0)
        agg.ups[0].record_latency(120.0)  # slow
        agg.ups[1].record_latency(15.0)   # fast

        # 即使 fast 已有 3 条活跃连接 (4 * 15 = 60)，仍优于空闲但慢的 slow (1 * 120 = 120)
        agg.ups[1].active = 3
        self.assertEqual(agg.pick().port, 7002)

        # 当 fast 活跃连接增至 8 条 (9 * 15 = 135 > 120)，开始向 slow 分流
        agg.ups[1].active = 8
        self.assertEqual(agg.pick().port, 7001)

    def test_live_tcp_ewma_latency_preference(self):
        fast = self._echo_server(delay_sec=0.0)
        slow = self._echo_server(delay_sec=0.06)
        fast_port = fast.getsockname()[1]
        slow_port = slow.getsockname()[1]
        listen = free_port()

        agg = socks_aggregator.Aggregator([slow_port, fast_port], listen, quiet=True)
        # 预设一次初始延迟以加速区分，再通过真实流量验证持续偏好 fast
        agg.ups[0].record_latency(60.0)
        agg.ups[1].record_latency(2.0)

        threading.Thread(target=agg.run, daemon=True).start()
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                s = socket.create_connection(("127.0.0.1", listen), timeout=0.2)
                s.close()
                break
            except OSError:
                time.sleep(0.05)

        try:
            for _ in range(6):
                self.assertEqual(self._roundtrip(listen, b"hello"), b"hello")
        finally:
            agg.stop.set()
            fast.close()
            slow.close()

        by_port = {u.port: u.snapshot() for u in agg.ups}
        self.assertGreater(by_port[fast_port]["total"], by_port[slow_port]["total"])
        self.assertLess(by_port[fast_port]["ewma_ms"], by_port[slow_port]["ewma_ms"])

    def test_circuit_breaker_quarantine_and_half_open_recovery(self):
        now = [100.0]
        agg = socks_aggregator.Aggregator(
            [7001, 7002], 0,
            failure_threshold=2, cooldown_sec=10.0,
            clock=lambda: now[0],
        )
        u_bad, u_good = agg.ups[0], agg.ups[1]

        # 失败 1 次未达阈值，仍为 closed
        u_bad.record_failure(now=now[0])
        self.assertEqual(u_bad.circuit_state(now=now[0]), "closed")
        self.assertIn(u_bad, agg.pick_order(now=now[0]))

        # 连续失败 2 次 -> 熔断隔离（open），pick_order 立即跳过
        u_bad.record_failure(now=now[0])
        self.assertEqual(u_bad.circuit_state(now=now[0]), "open")
        self.assertEqual([u.port for u in agg.pick_order(now=now[0])], [7002])

        # 冷却期内依然跳过
        now[0] = 109.9
        self.assertEqual([u.port for u in agg.pick_order(now=now[0])], [7002])

        # 冷却期满 -> half_open，放行单次探测且置于队首，避免被并发请求同时冲击
        now[0] = 110.0
        self.assertEqual(u_bad.circuit_state(now=now[0]), "half_open")
        self.assertEqual([u.port for u in agg.pick_order(now=now[0])], [7001, 7002])

        # 单次占坑后，并发请求只走健康上游
        self.assertTrue(u_bad.try_claim_half_open(now=now[0]))
        self.assertFalse(u_bad.try_claim_half_open(now=now[0]))
        self.assertEqual([u.port for u in agg.pick_order(now=now[0])], [7002])

        # 若半开探测再次失败，立即重新隔离 cooldown_sec
        u_bad.record_failure(now=now[0])
        self.assertEqual(u_bad.circuit_state(now=now[0]), "open")
        self.assertEqual([u.port for u in agg.pick_order(now=now[0])], [7002])

        # 再次冷却期满并探测成功 -> 恢复为 closed，清零 fails
        now[0] = 120.5
        self.assertEqual(u_bad.circuit_state(now=now[0]), "half_open")
        u_bad.record_success()
        self.assertEqual(u_bad.circuit_state(now=now[0]), "closed")
        self.assertEqual(u_bad.fails, 0)
        self.assertIn(u_bad, agg.pick_order(now=now[0]))


    def test_live_tcp_circuit_breaker_quarantine_and_recovery(self):
        # 1) 初始一个可用上游 + 一个暂未监听的端口
        live = self._echo_server(delay_sec=0.0)
        live_port = live.getsockname()[1]
        flaky_port = free_port()
        listen = free_port()

        agg = socks_aggregator.Aggregator(
            [flaky_port, live_port], listen, quiet=True,
            failure_threshold=2, cooldown_sec=0.25,
        )
        # 模拟 flaky_port 原本延迟更低、承担主流量，随后突然宕机
        agg.ups[0].record_latency(1.0)
        agg.ups[1].record_latency(50.0)
        threading.Thread(target=agg.run, daemon=True).start()
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                s = socket.create_connection(("127.0.0.1", listen), timeout=0.2)
                s.close()
                break
            except OSError:
                time.sleep(0.05)

        recovered_srv = None
        try:
            # 触发 2 次连不上 flaky_port -> 自动故障转移到 live_port，同时 flaky_port 熔断隔离
            for _ in range(2):
                self.assertEqual(self._roundtrip(listen, b"ok"), b"ok")
            self.assertEqual(agg.ups[0].circuit_state(), "open")
            fails_when_open = agg.ups[0].fails

            # 隔离期内再发请求，flaky_port 被直接跳过，fails 不再增加
            self.assertEqual(self._roundtrip(listen, b"skip"), b"skip")
            self.assertEqual(agg.ups[0].fails, fails_when_open)

            # 在 flaky_port 拉起真实回显服务，等待冷却期满
            recovered_srv = socket.socket()
            recovered_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            recovered_srv.bind(("127.0.0.1", flaky_port))
            recovered_srv.listen(8)

            def serve_recovered():
                while True:
                    try:
                        c, _ = recovered_srv.accept()
                    except OSError:
                        return
                    try:
                        d = c.recv(4096)
                        if d:
                            c.sendall(d)
                    finally:
                        c.close()

            threading.Thread(target=serve_recovered, daemon=True).start()
            time.sleep(0.3)

            # 冷却期满后的连接自动触发半开探测并成功归队
            self.assertEqual(self._roundtrip(listen, b"back"), b"back")
            self.assertEqual(agg.ups[0].circuit_state(), "closed")
            self.assertEqual(agg.ups[0].fails, 0)
            self.assertGreaterEqual(agg.ups[0].snapshot()["total"], 1)
        finally:
            agg.stop.set()
            live.close()
            if recovered_srv:
                recovered_srv.close()



class FailClosedAndLifecycleTests(unittest.TestCase):
    def test_tun_guard_fails_closed_on_missing_corrupt_or_invalid_state(self):
        with tempfile.TemporaryDirectory() as d:
            missing = os.path.join(d, "missing.json")
            self.assertFalse(tun_guard.should_cleanup_for_generation(1, state_path=missing))
            self.assertFalse(tun_guard.should_cleanup_for_generation(0, state_path=missing))
            self.assertFalse(tun_guard.should_cleanup_for_generation(-1, state_path=missing))
            self.assertFalse(tun_guard.should_cleanup_for_generation(True, state_path=missing))

            corrupt = os.path.join(d, "corrupt.json")
            with open(corrupt, "w", encoding="utf-8") as f:
                f.write("{broken json")
            self.assertFalse(tun_guard.should_cleanup_for_generation(1, state_path=corrupt))

            called = []
            self.assertFalse(tun_guard.guarded_cleanup(
                1, state_path=corrupt, cleanup_fn=lambda: called.append(1) or True))
            self.assertEqual(called, [])

    def test_tun_guard_preserves_state_when_cleanup_fails(self):
        with tempfile.TemporaryDirectory() as d:
            state_path = os.path.join(d, ".tun_state.json")
            tun_guard.write_tun_generation(3, state_path=state_path, pid=9999)
            self.assertEqual(tun_guard.read_tun_generation(state_path), 3)
            ok = tun_guard.guarded_cleanup(3, state_path=state_path, cleanup_fn=lambda: False)
            self.assertFalse(ok)
            self.assertTrue(os.path.isfile(state_path))

    def test_resolver_bench_json_outputs_strict_json_on_timeout(self):
        # Bind a UDP socket that never replies so probe times out (min_ms/median_ms = inf internally)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        try:
            r = subprocess.run(
                [sys.executable, os.path.join(SRC, "gui_core", "resolver_bench.py"),
                 "--resolvers", "127.0.0.1:%d" % port,
                 "--attempts", "1", "--timeout", "0.15", "--json"],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
        finally:
            sock.close()
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Infinity", r.stdout)
        self.assertNotIn("NaN", r.stdout)
        data = json.loads(r.stdout)
        self.assertIsNone(data["best"])
        self.assertEqual(len(data["results"]), 1)
        self.assertIsNone(data["results"][0]["min_ms"])
        self.assertIsNone(data["results"][0]["median_ms"])

    def test_tunnel_running_checks_live_child_processes(self):
        class DummyProc:
            def __init__(self, rc=None):
                self.rc = rc
            def poll(self):
                return self.rc

        t = tunnelmod.Tunnel(lambda m: None)
        self.assertFalse(t.running())
        self.assertFalse(t.has_live_children())

        p = DummyProc(None)
        t.clients = [(7001, p)]
        self.assertTrue(t.running())
        self.assertTrue(t.has_live_children())

        p.rc = 0
        self.assertFalse(t.running())
        self.assertFalse(t.has_live_children())


    def test_tun_guard_rejects_none_cleanup_return_and_bad_schema(self):
        with tempfile.TemporaryDirectory() as d:
            state_path = os.path.join(d, ".tun_state.json")
            tun_guard.write_tun_generation(4, state_path=state_path, pid=4321)
            # cleanup_fn 返回 None 不得当作成功，状态文件必须保留
            self.assertFalse(tun_guard.guarded_cleanup(4, state_path=state_path, cleanup_fn=lambda: None))
            self.assertTrue(os.path.isfile(state_path))

            # 严格 schema 校验（TEST-02）：基于合法 version=2 基线逐字段单点变异，避免被 version 提前掩盖
            valid_base = {
                "version": 2,
                "generation": 1,
                "instance_id": "11111111-1111-4111-8111-111111111111",
                "status": "running",
                "pid": 1234,
                "process_start_time": "2026-12-19T10:00:00Z",
            }
            base_path = os.path.join(d, "valid_base.json")
            with open(base_path, "w", encoding="utf-8") as f:
                json.dump(valid_base, f)
            self.assertIsNotNone(tun_guard.read_tun_state(base_path))

            bad_payloads = [
                '[]',
                json.dumps({k: v for k, v in valid_base.items() if k != "version"}),
                json.dumps({**valid_base, "version": 99}),
                json.dumps({**valid_base, "version": True}),
                json.dumps({**valid_base, "generation": True}),
                json.dumps({**valid_base, "generation": 1.9}),
                json.dumps({**valid_base, "generation": 0}),
                json.dumps({**valid_base, "generation": -2}),
                json.dumps({**valid_base, "generation": 2147483648}),
                json.dumps({**valid_base, "pid": False}),
                json.dumps({**valid_base, "pid": 1.5}),
                json.dumps({**valid_base, "pid": 2147483648}),
                json.dumps({**valid_base, "instance_id": "not-a-uuid"}),
                json.dumps({**valid_base, "status": "stopped"}),
            ]
            for idx, payload in enumerate(bad_payloads):
                p = os.path.join(d, "bad_%d.json" % idx)
                with open(p, "w", encoding="utf-8") as f:
                    f.write(payload)
                self.assertIsNone(tun_guard.read_tun_state(p), "should reject: %s" % payload)
                self.assertFalse(tun_guard.should_cleanup_for_generation(1, state_path=p))

    def test_tun_guard_propagates_state_remove_failure(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            state_path = os.path.join(d, ".tun_state.json")
            tun_guard.write_tun_generation(5, state_path=state_path, pid=5555)
            real_remove = os.remove
            target_abs = os.path.abspath(state_path)
            attempts = []

            def selective_remove(path, *a, **kw):
                if os.path.abspath(path) == target_abs:
                    attempts.append(path)
                    raise OSError("locked")
                return real_remove(path, *a, **kw)

            with mock.patch("tun_guard.os.remove", side_effect=selective_remove):
                self.assertFalse(tun_guard.guarded_cleanup(
                    5, state_path=state_path, cleanup_fn=lambda: True))
            self.assertEqual(len(attempts), 1, "must hit exact state_path deletion branch once")
            self.assertTrue(os.path.isfile(state_path))

    def test_tunnel_stop_retains_unconfirmed_children(self):
        class StubbornProc:
            def __init__(self, exit_on_kill=False):
                self.rc = None
                self.exit_on_kill = exit_on_kill
            def terminate(self):
                pass
            def kill(self):
                if self.exit_on_kill:
                    self.rc = -9
            def wait(self, timeout=None):
                return self.rc
            def poll(self):
                return self.rc

        t = tunnelmod.Tunnel(lambda m: None)
        stubborn = StubbornProc(exit_on_kill=False)
        normal = StubbornProc(exit_on_kill=True)
        t.clients = [(7001, stubborn), (7002, normal)]
        t.agg = normal
        ok, _msg = t.stop(quiet=True)
        self.assertFalse(ok)
        self.assertEqual(len(t.clients), 1)
        self.assertIs(t.clients[0][1], stubborn)
        self.assertIsNone(t.agg)

        # 一旦进程确认退出，再次 stop 才会清空句柄并返回 True
        stubborn.rc = 0
        ok2, _msg2 = t.stop(quiet=True)
        self.assertTrue(ok2)
        self.assertEqual(t.clients, [])

    def test_tun_refuses_non_admin_and_preserves_pid_state_on_stop(self):
        from unittest import mock
        from gui_core import tun as tunmod
        from gui_core.proc import ResourceState

        with tempfile.TemporaryDirectory() as d:
            state_path = os.path.join(d, ".tun_state.json")
            t = tunmod.Tun(lambda m: None, state_path=state_path)

            # 1. 非管理员启动直接拒绝且不写状态文件
            with mock.patch.object(tunmod, "is_admin", return_value=False):
                ok, msg = t.on()
                self.assertFalse(ok)
                self.assertIn("普通权限", msg)
                self.assertFalse(os.path.exists(state_path))

            # 2. 管理员关闭：不得在调用 stop-tun.ps1 前覆盖抹掉 pid
            class FakeProc:
                def __init__(self, pid):
                    self.pid = pid
                    self.rc = None
                def terminate(self):
                    self.rc = 0
                def wait(self, timeout=None):
                    return self.rc
                def kill(self):
                    self.rc = -9
                def poll(self):
                    return self.rc

            inst_id = tun_guard.write_tun_generation(1, state_path=state_path, pid=8888)
            t.gen_guard.next_generation()
            t.instance_id = inst_id
            t.proc = FakeProc(8888)
            seen_calls = []

            def fake_run_stop_tun(**kw):
                st = tun_guard.read_tun_state(kw.get("state_path"))
                seen_calls.append((st, kw.get("expected_gen"), kw.get("expected_instance_id")))
                return True

            # 2a. 若后置 self.state() 返回 UNKNOWN，绝不能提前删除状态文件
            with mock.patch.object(tunmod, "is_admin", return_value=True),                  mock.patch.object(tunmod, "run_stop_tun", side_effect=fake_run_stop_tun),                  mock.patch.object(tunmod, "pids_by_images_state", return_value=(ResourceState.UNKNOWN, [])):
                ok_unk, msg_unk = t.off_elevated()
                self.assertFalse(ok_unk)
                self.assertIn("保留状态文件", msg_unk)
                self.assertTrue(os.path.exists(state_path))

            # 2b. 正常关闭：传入 expected_gen 与 expected_instance_id，且后置 ABSENT 后才删状态文件
            seen_calls.clear()
            with mock.patch.object(tunmod, "is_admin", return_value=True),                  mock.patch.object(tunmod, "run_stop_tun", side_effect=fake_run_stop_tun),                  mock.patch.object(tunmod, "pids_by_images_state", return_value=(ResourceState.ABSENT, [])):
                ok, _msg = t.off_elevated()
                self.assertTrue(ok)
                self.assertEqual(len(seen_calls), 1)
                st_seen, exp_g, exp_i = seen_calls[0]
                self.assertEqual(st_seen["pid"], 8888)
                self.assertEqual(exp_g, 1)
                self.assertEqual(exp_i, inst_id)
                self.assertFalse(os.path.exists(state_path))

    def test_tunnel_start_aborts_when_stop_locked_fails(self):
        from unittest import mock

        class StubbornProc:
            def __init__(self):
                self.pid = 7777
            def terminate(self):
                pass
            def kill(self):
                pass
            def wait(self, timeout=None):
                pass
            def poll(self):
                return None

        t = tunnelmod.Tunnel(log=lambda _m: None)
        stubborn = StubbornProc()
        t.clients = [(10801, stubborn)]
        t.threads = 1

        with mock.patch.object(tunnelmod.os.path, "exists", return_value=True),              mock.patch.object(tunnelmod, "popen") as m_popen:
            ok, msg = t.start(2)
            self.assertFalse(ok)
            self.assertIn("未确认退出", msg)
            m_popen.assert_not_called()
            # Live handle MUST be retained
            self.assertEqual(len(t.clients), 1)
            self.assertIs(t.clients[0][1], stubborn)

        # Missing binary MUST abort BEFORE _stop_locked() so running tunnel is not torn down (R4-P1-09)
        with mock.patch.object(tunnelmod.os.path, "exists", return_value=False),              mock.patch.object(t, "_stop_locked") as m_stop:
            ok_miss, _ = t.start(2)
            self.assertFalse(ok_miss)
            m_stop.assert_not_called()
            self.assertEqual(len(t.clients), 1)

        # Also validate invalid public start() arguments (reject bool, float, non-positive)
        t2 = tunnelmod.Tunnel(log=lambda _m: None)
        ok_bool, _ = t2.start(True)
        self.assertFalse(ok_bool)
        ok_float, _ = t2.start(1.9)
        self.assertFalse(ok_float)
        ok_zero, _ = t2.start(0)
        self.assertFalse(ok_zero)

    def test_two_tun_instances_cannot_clobber_active_state(self):
        from unittest import mock
        from gui_core import tun as tunmod

        class LiveProc:
            def __init__(self, pid):
                self.pid = pid
            def poll(self):
                return None
            def terminate(self):
                pass
            def wait(self, timeout=None):
                pass

        with tempfile.TemporaryDirectory() as tmp:
            state_path = os.path.join(tmp, ".tun_state.json")
            t1 = tunmod.Tun(log=lambda _m: None, state_path=state_path)
            t2 = tunmod.Tun(log=lambda _m: None, state_path=state_path)

            popen_calls = []

            def fake_popen(cmd, **_kw):
                popen_calls.append(cmd)
                return LiveProc(9000 + len(popen_calls))

            with mock.patch.object(tunmod, "is_admin", return_value=True),                  mock.patch.object(t1, "ready_files", return_value=[]),                  mock.patch.object(t2, "ready_files", return_value=[]),                  mock.patch.object(tunmod, "socks_ok", return_value=True),                  mock.patch.object(tunmod, "popen", side_effect=fake_popen),                  mock.patch.object(tunmod, "get_process_start_time_iso", return_value="2026-12-19T10:00:00Z"),                  mock.patch.object(tunmod.time, "sleep", return_value=None):
                ok1, _msg1 = t1.on()
                self.assertTrue(ok1)
                self.assertIsNotNone(t1.instance_id)
                st1 = tun_guard.read_tun_state(state_path)
                self.assertEqual(st1["instance_id"], t1.instance_id)
                self.assertEqual(st1["status"], "running")

                # Second Tun instance MUST refuse to overwrite existing active state
                ok2, msg2 = t2.on()
                self.assertFalse(ok2)
                self.assertIn("拒绝覆盖", msg2)
                st_after = tun_guard.read_tun_state(state_path)
                self.assertEqual(st_after["instance_id"], t1.instance_id)

    def test_pid_alive_unknown_does_not_trigger_watchdog_cleanup(self):
        # On non-Windows (and Windows ACCESS_DENIED), pid_alive returns None (UNKNOWN)
        outcome = tun_guard.watch_parent_until_exit(
            parent_pid=12345,
            poll_interval=0.01,
            pid_alive_fn=lambda _p: None,
        )
        self.assertIsNone(outcome)

        # Also verify guarded_cleanup rejects plain string "success" (must be bool True or CleanupResult)
        with tempfile.TemporaryDirectory() as tmp:
            state_path = os.path.join(tmp, ".tun_state.json")
            inst = tun_guard.write_tun_generation(7, state_path=state_path, pid=7007)
            self.assertFalse(tun_guard.guarded_cleanup(
                7, state_path=state_path, expected_instance_id=inst,
                cleanup_fn=lambda: "success",
            ))
            self.assertTrue(os.path.isfile(state_path))


    def test_parse_tasklist_csv_strict_returns_unknown_on_malformed_output(self):
        from gui_core import proc as procmod
        ok_empty, pids_empty = procmod.parse_tasklist_csv_strict("")
        self.assertTrue(ok_empty)
        self.assertEqual(pids_empty, [])

        ok_info, pids_info = procmod.parse_tasklist_csv_strict(
            "INFO: No tasks are running which match the specified criteria.\n",
            "sing-box.exe",
        )
        self.assertTrue(ok_info)
        self.assertEqual(pids_info, [])

        ok_bad, pids_bad = procmod.parse_tasklist_csv_strict("ERROR: Access is denied.\n", "sing-box.exe")
        self.assertFalse(ok_bad)
        self.assertEqual(pids_bad, [])


if __name__ == "__main__":
    unittest.main()
