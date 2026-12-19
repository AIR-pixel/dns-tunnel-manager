# -*- coding: utf-8 -*-
"""多路 Slipstream 隧道生命周期管理，内置代际防误杀（GenerationGuard）与动态 Resolver。"""
import os
import sys
import threading
import time

from gui_core.config import (
    AGG_LISTEN_WAIT, AGG_PORT, AGG_SCRIPT, BRIDGE_SCRIPT, CERT_FILE,
    CLIENT_BASE, CLIENT_EXE, CLIENT_LISTEN_WAIT, CONGESTION, DOMAIN,
    HTTP_PORT, MAX_THREADS, RESOLVER, validate_local_ports,
)
from gui_core.probes import port_listening
from gui_core.proc import confirmed_exited, popen


class GenerationGuard:
    """线程安全的单调递增代际计数器。

    每次启停或重建都会推进代际号；后台探针、自动重建回调或看门狗在执行破坏性操作前
    核对 is_current(gen)，防止旧代际 N 的延迟回调误杀或覆盖新代际 N+1。
    """

    def __init__(self, initial=0):
        self._lock = threading.Lock()
        self._gen = int(initial)

    @property
    def current(self):
        with self._lock:
            return self._gen

    def next_generation(self):
        with self._lock:
            self._gen += 1
            return self._gen

    def is_current(self, gen):
        with self._lock:
            return int(gen) == self._gen


class Tunnel:
    def __init__(self, log, resolver=None):
        self.log = log
        self.clients = []
        self.agg = None
        self.bridge = None
        self.threads = 0
        self._resolver = resolver
        self.guard = GenerationGuard()
        # 必须是 RLock：start() 会调用 _stop_locked()，
        # 普通 Lock 会自死锁。
        self._lock = threading.RLock()

    @property
    def generation(self):
        return self.guard.current

    def is_current_generation(self, gen):
        return self.guard.is_current(gen)

    @property
    def resolver(self):
        return self._resolver if self._resolver else RESOLVER

    def set_resolver(self, resolver):
        val = str(resolver).strip()
        if not val:
            raise ValueError("resolver cannot be empty")
        with self._lock:
            self._resolver = val
        return val

    def _start_client(self, port):
        env = dict(os.environ)
        # info 才能看到握手、路径刷新、拥塞窗口。
        env["RUST_LOG"] = "info"
        env["NO_COLOR"] = "1"
        return popen([CLIENT_EXE,
                       "--tcp-listen-host", "127.0.0.1",
                       "--tcp-listen-port", str(port),
                       "--resolver", self.resolver,
                       "--domain", DOMAIN,
                       "--cert", CERT_FILE,
                       "--congestion-control", CONGESTION], env=env,
                      log="client-%d.log" % port)

    def start(self, n, on_progress=None, expected_gen=None):
        """
        启动。on_progress(stage, msg) 用于实时汇报，不阻塞调用方。
        若传入 expected_gen 且代际已变化，直接放弃启动并返回 (False, ...)。
        返回 (ok, msg)。
        """
        def prog(stage, msg):
            if on_progress:
                on_progress(stage, msg)

        if isinstance(n, bool) or not isinstance(n, int):
            try:
                if isinstance(n, bool):
                    raise ValueError("隧道数不能为布尔值")
                n = int(n)
            except (TypeError, ValueError):
                return False, "隧道数参数无效"
        if n < 1 or n > MAX_THREADS:
            return False, "隧道数 %d 超出允许范围 (1..%d)" % (n, MAX_THREADS)
        try:
            validate_local_ports(CLIENT_BASE, n, AGG_PORT, HTTP_PORT)
        except ValueError as e:
            return False, "端口配置校验失败: %s" % e

        with self._lock:
            if expected_gen is not None and not self.guard.is_current(expected_gen):
                return False, "操作已跳过（代际已更新）"

            self.guard.next_generation()
            if not self._stop_locked():
                return False, "旧子进程未确认退出；已保留句柄记录，拒绝启动新实例"

            if not os.path.exists(CLIENT_EXE):
                return False, "找不到 slipstream-client.exe"
            if not os.path.exists(CERT_FILE):
                return False, "找不到 slipstream-cert.pem"

            prog("start", "启动 %d 条隧道 (%s)" % (n, self.resolver))

            for i in range(n):
                port = CLIENT_BASE + i
                try:
                    p = self._start_client(port)
                    self.clients.append((port, p))
                except Exception as e:
                    prog("start", "端口 %d 失败: %s" % (port, e))

            if not self.clients:
                return False, "所有客户端启动失败"

            deadline = time.time() + CLIENT_LISTEN_WAIT
            while time.time() < deadline:
                if all(port_listening(p) for p, _ in self.clients):
                    break
                time.sleep(0.2)
            prog("start", "%d 个端口已监听" % len(self.clients))

            ports = ",".join(str(p) for p, _ in self.clients)
            try:
                self.agg = popen([sys.executable, AGG_SCRIPT, "--upstreams", ports,
                                  "--listen", str(AGG_PORT), "--quiet"])
            except Exception as e:
                all_stopped = self._stop_locked()
                suffix = "" if all_stopped else "（部分客户端未确认退出，已保留句柄）"
                return False, "聚合器启动失败: %s%s" % (e, suffix)
            if not self._wait(AGG_PORT, AGG_LISTEN_WAIT):
                all_stopped = self._stop_locked()
                suffix = "" if all_stopped else "（部分子进程未确认退出，已保留句柄）"
                return False, "聚合器端口 %d 没打开%s" % (AGG_PORT, suffix)
            prog("start", "聚合器 127.0.0.1:%d" % AGG_PORT)

            self.threads = len(self.clients)

            if os.path.exists(BRIDGE_SCRIPT):
                try:
                    self.bridge = popen([sys.executable, BRIDGE_SCRIPT,
                                         "--listen", str(HTTP_PORT),
                                         "--socks", str(AGG_PORT), "--no-stats"])
                except Exception as e:
                    self.log("[WARN] HTTP 桥启动失败: %s" % e)

            return True, "已启动 %d 条隧道" % self.threads

    def _wait(self, port, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if port_listening(port):
                return True
            time.sleep(0.2)
        return False

    def _terminate_proc(self, p):
        """尽力终止单个本实例子进程，返回 confirmed_exited(p)。"""
        if confirmed_exited(p):
            return True
        try:
            p.terminate()
        except Exception:
            pass
        try:
            p.wait(timeout=2)
        except Exception:
            pass
        if confirmed_exited(p):
            return True
        try:
            p.kill()
        except Exception:
            pass
        try:
            p.wait(timeout=1)
        except Exception:
            pass
        return confirmed_exited(p)

    def _stop_locked(self):
        """内部停止，调用方必须已持有 _lock。

        仅移除已确认退出（poll() is not None）的句柄；未确认退出的进程句柄予以保留，
        绝不清空记录后假报停止成功。
        """
        for _, p in self.clients:
            if not confirmed_exited(p):
                try:
                    p.terminate()
                except Exception:
                    pass

        remaining_clients = []
        for port, p in self.clients:
            if not self._terminate_proc(p):
                remaining_clients.append((port, p))
        self.clients = remaining_clients

        if self.agg is not None and self._terminate_proc(self.agg):
            self.agg = None
        if self.bridge is not None and self._terminate_proc(self.bridge):
            self.bridge = None

        self.threads = len(self.clients)
        return not self.clients and self.agg is None and self.bridge is None

    def stop(self, quiet=False):
        with self._lock:
            self.guard.next_generation()
            all_exited = self._stop_locked()
        if not all_exited:
            msg = "部分本实例子进程未确认退出，已保留管理记录"
            if not quiet:
                self.log("[X] " + msg)
            return False, msg
        if not quiet:
            self.log("已停止")
        return True, "已停止"

    def stop_if_current(self, gen, quiet=False):
        """仅当当前代际仍为 gen 时执行停止，防止旧代际看门狗/探针误杀新隧道。"""
        with self._lock:
            if not self.guard.is_current(gen):
                return False
            self.guard.next_generation()
            all_exited = self._stop_locked()
        if not all_exited:
            if not quiet:
                self.log("[X] 部分本实例子进程未确认退出，已保留管理记录")
            return False
        if not quiet:
            self.log("已停止")
        return True

    def has_live_children(self):
        """检查当前实例是否仍有存活的子进程（客户端、聚合器或 HTTP 桥）。"""
        with self._lock:
            procs = [p for _, p in self.clients]
            if self.agg is not None:
                procs.append(self.agg)
            if self.bridge is not None:
                procs.append(self.bridge)
            return any(p is not None and hasattr(p, "poll") and p.poll() is None for p in procs)

    def running(self):
        """检查当前实例是否仍有存活的隧道客户端子进程。"""
        with self._lock:
            return any(p is not None and hasattr(p, "poll") and p.poll() is None for _, p in self.clients)
