# -*- coding: utf-8 -*-
"""多路 Slipstream 隧道生命周期管理，内置代际防误杀（GenerationGuard）与动态 Resolver。"""
# 【这个文件是干什么的】
#     Tunnel 类负责“启动 / 停止 / 重建”一整套隧道：
#       1. 启动 N 个 slipstream-client.exe，分别监听 127.0.0.1:7001、7002 …（每条一个 SOCKS5 口）；
#       2. 启动 socks_aggregator.py，在 7000 汇总这些口；
#       3. 启动 http_bridge.py，在 8080 提供 HTTP 代理。
#     停止时依次结束本实例启动的隧道客户端、聚合器和 HTTP 桥。
#
# 【为什么要开多条】
#     单条 DNS 隧道带宽小、抖动大。多开几条并行，再由聚合器把连接分摊到各条上，
#     总吞吐能叠加，某一条出问题时其他条还能继续工作。
#
# 【什么是“代际”】
#     每次启动、停止、重建都让代际号 +1。后台监控发现异常后安排的“自动重建”，
#     执行前会检查代际号是否还是当初那个；如果你在这期间手动点了停止或重建，
#     代际号已经变了，旧的自动重建就会被放弃，不会把你刚停掉的隧道又拉起来。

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
    # log 是 GUI 传进来的日志函数；resolver 为空时使用 config.json 里的 resolver。
    # clients 保存 [(端口, 子进程对象), ...]，停止时只处理这里登记的进程。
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

    # GUI「优选 Resolver」测速后调用这里。只改内存里的值，不会写回 config.json；
    # 已经在运行的客户端不会切换，需要点「重建」才会用新的 Resolver 重新启动。
    def set_resolver(self, resolver):
        val = str(resolver).strip()
        if not val:
            raise ValueError("resolver cannot be empty")
        with self._lock:
            self._resolver = val
        return val

    # 启动一条 slipstream-client。命令行参数含义：
    #   --tcp-listen-host/--tcp-listen-port  在本机哪个地址端口提供 SOCKS5 入口
    #   --resolver                           DNS 查询发给哪个解析器（config.json 的 resolver）
    #   --domain                             隧道域名（config.json 的 domain）
    #   --cert                               服务端证书 slipstream-cert.pem
    #   --congestion-control                 拥塞控制算法（config.json 的 congestion）
    # 日志写到 src/_logs/client-<端口>.log，连不上时先看对应端口的日志。
    def _start_client(self, port):
        env = dict(os.environ)
        # info 才能看到握手、路径刷新、拥塞窗口。
        # slipstream 是 Rust 写的，RUST_LOG=info 让它输出握手、路径刷新等日志；NO_COLOR 去掉颜色字符，日志文件更易读。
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
            return False, "隧道数参数必须为严格整数（拒绝布尔值/浮点数/字符串）"
        if n < 1 or n > MAX_THREADS:
            return False, "隧道数 %d 超出允许范围 (1..%d)" % (n, MAX_THREADS)
        try:
            validate_local_ports(CLIENT_BASE, n, AGG_PORT, HTTP_PORT)
        except ValueError as e:
            return False, "端口配置校验失败: %s" % e

        with self._lock:
            if expected_gen is not None and not self.guard.is_current(expected_gen):
                return False, "操作已跳过（代际已更新）"

            # 如果你忘了放 slipstream-client.exe 或证书，这里会直接报错，不会先把正在跑的隧道停掉。
            # 无副作用的前置条件校验放在 _stop_locked() 之前，避免非法启动请求误停正在运行的隧道
            if not os.path.exists(CLIENT_EXE):
                return False, "找不到 slipstream-client.exe"
            if not os.path.exists(CERT_FILE):
                return False, "找不到 slipstream-cert.pem"

            # 推进代际号：从这一刻起，之前安排的旧自动重建/旧探针结果都算过期。
            self.guard.next_generation()
            if not self._stop_locked():
                return False, "旧子进程未确认退出；已保留句柄记录，拒绝启动新实例"

            prog("start", "启动 %d 条隧道 (%s)" % (n, self.resolver))

            # 逐个启动 n 条客户端，端口依次为 client_base、client_base+1 …
            for i in range(n):
                port = CLIENT_BASE + i
                try:
                    p = self._start_client(port)
                    self.clients.append((port, p))
                except Exception as e:
                    prog("start", "端口 %d 失败: %s" % (port, e))

            if not self.clients:
                return False, "所有客户端启动失败"

            # 等待各客户端端口开始监听（最多 CLIENT_LISTEN_WAIT 秒）。注意：端口监听只代表进程起来了，
            # 不代表隧道已经连通；是否真的能出网由监控线程的真出网探测判断。
            deadline = time.time() + CLIENT_LISTEN_WAIT
            while time.time() < deadline:
                if all(port_listening(p) for p, _ in self.clients):
                    break
                time.sleep(0.2)
            prog("start", "%d 个端口已监听" % len(self.clients))

            ports = ",".join(str(p) for p, _ in self.clients)
            try:
                # 用当前 Python 解释器（sys.executable）启动聚合器，把实际启动成功的客户端端口作为上游。
                # --quiet 减少输出。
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

            # HTTP 桥是可选的：启动失败只记警告，不影响 SOCKS5 7000 的使用。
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

    # 先温和地 terminate，等 2 秒；还没退出再强制 kill，等 1 秒；最后确认是否真的退出了。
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

    # 手动停止。返回 (是否全部确认退出, 说明文字)。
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
