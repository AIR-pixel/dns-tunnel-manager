#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DNS 隧道客户端管理器（Windows，实验版）。pythonw 启动，隧道与 TUN 两个开关独立，不开机自启。

逻辑在 gui_core/。"""
import os
import queue
import sys
import threading
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE in sys.path:
    sys.path.remove(HERE)
sys.path.insert(0, HERE)

import tkinter as tk
from tkinter import ttk, messagebox

from gui_core.config import (
    AGG_PORT, CLIENT_BASE, CLIENT_EXE, HEALTH_FAILS_BEFORE_REBUILD,
    HEALTH_SLOW_MS, HTTP_PORT, MAX_THREADS, MONITOR_ACTIVE_SEC,
    MONITOR_IDLE_SEC, MONITOR_STOPPED_SEC, validate_local_ports)
from gui_core import config as app_config
from gui_core.probes import count_conns, http_via_socks, probe_all_routes
from gui_core.proc import Ownership, ResourceState, diagnose_leftovers
from gui_core.resolver_bench import (
    DEFAULT_RESOLVERS, benchmark_resolvers, select_best_resolver)
from gui_core.tun import Tun
from gui_core.tunnel import Tunnel


class LifecycleState:
    """GUI 显式生命周期状态机。"""

    IDLE = "IDLE"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    CLOSING = "CLOSING"
    CLOSED = "CLOSED"
    ERROR = "ERROR"


class App:
    def __init__(self, root):
        self.root = root
        root.title("DNS Tunnel Manager (Experimental)")
        root.geometry("700x600")
        root.minsize(620, 520)

        self.tunnel = Tunnel(self.log)
        self.tun = Tun(self.log)
        self.q = queue.Queue()
        self._ui_q = queue.Queue()
        self._wake_mon = threading.Event()
        self._mon_thread = None
        self._mon_stop = None
        self._mon_lock = threading.Lock()
        self._want_monitor = False
        self._op_lock = threading.Lock()
        self._workers = set()
        self._op_workers = set()
        self._workers_lock = threading.Lock()

        self.auto_heal = tk.BooleanVar(value=True)
        self.auto_heal_enabled = threading.Event()
        self.auto_heal_enabled.set()

        self._lifecycle = LifecycleState.IDLE
        self.busy = False
        self._bench_busy = False
        self._tun_busy = False
        self._closing = False
        self._closing_ev = threading.Event()
        self._destroyed = False
        self._drain_timeout = 15.0
        self._confirm_timeout = 300.0
        # 保存 (ResourceState, Ownership)，不把 UNKNOWN 折叠为 False。
        self._tun_state = (ResourceState.UNKNOWN, Ownership.UNKNOWN)

        self._build_ui()
        self._pump()
        self._start_monitor()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        if app_config.CONFIG_PATH:
            self.log("配置: %s" % app_config.CONFIG_PATH)
        else:
            self.log("未找到 config.json，使用占位默认值（域名 %s）" % app_config.DOMAIN)
        if app_config.CONFIG_ERROR:
            self.log("[X] " + app_config.CONFIG_ERROR)
        for w in getattr(app_config, "CONFIG_WARNINGS", ()):
            self.log("[WARN] " + w)
        root.after(400, self._check_leftovers)

    def _spawn_worker(self, target, daemon=True, track_for_shutdown=False):
        def wrapped():
            me = threading.current_thread()
            try:
                target()
            finally:
                with self._workers_lock:
                    self._workers.discard(me)
                    self._op_workers.discard(me)
        t = threading.Thread(target=wrapped, daemon=daemon)
        with self._workers_lock:
            self._workers.add(t)
            if track_for_shutdown:
                self._op_workers.add(t)
        try:
            t.start()
        except Exception:
            with self._workers_lock:
                self._workers.discard(t)
                self._op_workers.discard(t)
            raise
        return t

    def _post_ui(self, fn):
        """线程安全地投递 UI 回调到主线程队列，由 _pump 统一消费。"""
        if not self._destroyed:
            self._ui_q.put(fn)

    def _wake(self):
        self._wake_mon.set()

    def _wait_mon(self, seconds, stop_ev):
        end = time.time() + seconds
        while not stop_ev.is_set():
            left = end - time.time()
            if left <= 0:
                return False
            if self._wake_mon.wait(min(left, 0.25)):
                self._wake_mon.clear()
                return stop_ev.is_set()
        return True

    def _on_auto_heal_toggle(self):
        if self.auto_heal.get():
            self.auto_heal_enabled.set()
        else:
            self.auto_heal_enabled.clear()

    def _get_route_count(self):
        try:
            val = int(self.n_var.get())
        except (tk.TclError, ValueError, TypeError):
            val = app_config.DEFAULT_ROUTES
            self.n_var.set(val)
        return max(1, min(val, MAX_THREADS))

    def _check_leftovers(self):
        """启动时只读诊断，不自动修改任何未确认归属的进程或网卡。"""
        def work():
            tun_st = self.tun.state()
            proc_state, pids = self.tun.singbox_pids_state()
            adapter_state = self.tun.tun_adapter_state()
            self._post_ui(lambda: self._report_leftovers(tun_st, proc_state, pids, adapter_state))
        self._spawn_worker(work, daemon=True)

    def _report_leftovers(self, tun_st, proc_state, pids, adapter_state):
        if self._closing or self._destroyed:
            return
        detail = []
        if proc_state == ResourceState.PRESENT and pids:
            detail.append("%d 个 sing-box 进程 (PID: %s)" % (
                len(pids), ", ".join(str(p) for p in pids)))
        if adapter_state == ResourceState.PRESENT:
            detail.append("名称/描述含 sing-tun 或 wintun 的虚拟网卡（可能属于 WireGuard 或其他 VPN）")
        if detail:
            self.log("[诊断] 启动检查发现已有系统资源（未确认归属，已保持原状，不自动清理）: " + "；".join(detail))
        self._tun_state = tun_st
        self._refresh_tun_btn(tun_st)

    def _pack_row(self, parent, title):
        box = ttk.LabelFrame(parent, text=title)
        box.pack(fill="x", padx=8, pady=4)
        row = ttk.Frame(box)
        row.pack(fill="x", padx=8, pady=6)
        return row

    def _build_ui(self):
        r1 = self._pack_row(self.root, "隧道")
        ttk.Label(r1, text="线程数:").pack(side="left")
        self.n_var = tk.IntVar(value=app_config.DEFAULT_ROUTES)
        ttk.Spinbox(r1, from_=1, to=MAX_THREADS, textvariable=self.n_var, width=5).pack(
            side="left", padx=(4, 12))
        self.btn_start = ttk.Button(r1, text="启动", width=8, command=self.on_start)
        self.btn_stop = ttk.Button(r1, text="停止", width=8, command=self.on_stop)
        self.btn_rebuild = ttk.Button(r1, text="重建", width=8, command=self.on_rebuild)
        for b in (self.btn_start, self.btn_stop, self.btn_rebuild):
            b.pack(side="left", padx=2)
        ttk.Checkbutton(
            r1, text="自动重连", variable=self.auto_heal,
            command=self._on_auto_heal_toggle,
        ).pack(side="left", padx=(10, 0))

        r_res = self._pack_row(self.root, "DNS Resolver 并发优选")
        self.btn_bench = ttk.Button(r_res, text="优选 Resolver", width=14,
                                    command=self.on_bench_resolvers)
        self.btn_bench.pack(side="left")
        self.lbl_resolver = ttk.Label(
            r_res, text="当前: %s" % self.tunnel.resolver, font=("Consolas", 9))
        self.lbl_resolver.pack(side="left", padx=12)
        ttk.Label(r_res, text="并发测速 + EDNS0 检测", foreground="#888").pack(side="right")

        r2 = self._pack_row(self.root, "TUN 全局模式（独立开关 / 实验性）")
        self.btn_tun = ttk.Button(r2, text="开启 TUN", width=12, command=self.on_tun_toggle)
        self.btn_tun.pack(side="left")
        self.lbl_tun = ttk.Label(r2, text="状态未知", foreground="#888")
        self.lbl_tun.pack(side="left", padx=12)
        ttk.Label(r2, text="需以管理员身份启动本窗口", foreground="#999").pack(side="right")

        g = self._pack_row(self.root, "状态")
        mono = ("Consolas", 10)
        self.lbl_state = ttk.Label(g, text="未启动", font=("Consolas", 11, "bold"))
        self.lbl_lat = ttk.Label(g, text="延迟: -", font=mono)
        self.lbl_conn = ttk.Label(g, text="连接: -", font=mono)
        self.lbl_thr = ttk.Label(g, text="隧道: -", font=mono)
        self.lbl_stage = ttk.Label(g, text="", font=mono, foreground="#0a7")
        self.lbl_state.grid(row=0, column=0, columnspan=2, sticky="w")
        self.lbl_lat.grid(row=1, column=0, sticky="w", pady=2)
        self.lbl_conn.grid(row=1, column=1, sticky="w", padx=24)
        self.lbl_thr.grid(row=2, column=0, sticky="w")
        self.lbl_stage.grid(row=2, column=1, sticky="w", padx=24)

        lg = ttk.LabelFrame(self.root, text="日志")
        lg.pack(fill="both", expand=True, padx=8, pady=4)
        self.txt = tk.Text(lg, height=12, wrap="none", font=("Consolas", 9),
                           bg="#1e1e1e", fg="#d4d4d4", insertbackground="#d4d4d4")
        sb = ttk.Scrollbar(lg, orient="vertical", command=self.txt.yview)
        self.txt.configure(yscrollcommand=sb.set)
        self.txt.pack(side="left", fill="both", expand=True, padx=(6, 0), pady=6)
        sb.pack(side="right", fill="y", padx=(0, 6), pady=6)
        bot = ttk.Frame(self.root)
        bot.pack(fill="x", padx=8, pady=(0, 8))
        ttk.Button(bot, text="清空", command=lambda: self.txt.delete("1.0", "end")).pack(side="left")
        ttk.Label(bot, foreground="#666",
                  text="SOCKS5 127.0.0.1:%d   HTTP 127.0.0.1:%d" % (AGG_PORT, HTTP_PORT)
                  ).pack(side="right")

    def log(self, msg):
        self.q.put(msg)

    def _pump(self):
        if self._destroyed:
            return
        try:
            while not self._destroyed:
                m = self.q.get_nowait()
                try:
                    self.txt.insert("end", "[%s] %s\n" % (time.strftime("%H:%M:%S"), m))
                    self.txt.see("end")
                    if int(self.txt.index("end-1c").split(".")[0]) > 1500:
                        self.txt.delete("1.0", "500.0")
                except tk.TclError:
                    # 单个文本控件失效不直接中止主线程 _ui_q 消费与调度，仅在窗口已销毁时退出
                    if self._destroyed:
                        return
                    break
        except queue.Empty:
            pass

        try:
            while not self._destroyed:
                fn = self._ui_q.get_nowait()
                try:
                    fn()
                except Exception:
                    tb = traceback.format_exc(limit=5).strip()
                    self.log("[UI ERROR] " + tb)
        except queue.Empty:
            pass

        if not self._destroyed:
            try:
                self.root.after(120, self._pump)
            except tk.TclError:
                self._destroyed = True

    def _set_busy(self, busy):
        self.busy = busy
        state = "disabled" if (busy or self._closing) else "normal"
        for b in (self.btn_start, self.btn_stop, self.btn_rebuild):
            b.configure(state=state)

    def on_bench_resolvers(self):
        if self._bench_busy or self._closing:
            return
        self._bench_busy = True
        self.btn_bench.configure(state="disabled")
        self.log("开始并发测速 %d 个候选 Resolver ..." % len(DEFAULT_RESOLVERS))

        def work():
            try:
                candidates = list(DEFAULT_RESOLVERS)
                if self.tunnel.resolver not in candidates:
                    candidates.insert(0, self.tunnel.resolver)
                results = benchmark_resolvers(
                    resolvers=candidates,
                    domain="example.com",
                    qtype="TXT",
                    attempts=3,
                    timeout=2.0,
                    edns0=True,
                )
                for r in results[:5]:
                    if r.ok:
                        self.log("  %-18s %.1fms  成功率 %d%%  EDNS0=%s" % (
                            r.resolver, r.median_ms,
                            int(round(r.success_rate * 100)),
                            "YES(%d)" % r.edns0_udp_size if r.edns0_ok else "NO"))
                    else:
                        self.log("  %-18s FAIL (%s)" % (r.resolver, r.error))
                best = select_best_resolver(results)
                if best:
                    self.tunnel.set_resolver(best.resolver)
                    self.log("[OK] 已应用最优 Resolver: %s (%.1fms)" % (
                        best.resolver, best.median_ms))
                    if self.tunnel.running():
                        self.log("提示：点击「重建」使新 Resolver 立即生效")
                    self._post_ui(lambda v=best.resolver: self.lbl_resolver.configure(
                        text="当前: %s" % v))
                else:
                    self.log("[X] 未找到可用 Resolver，保留当前配置: %s" % self.tunnel.resolver)
            except Exception as e:
                self.log("[X] Resolver 测速异常: %s" % e)
            finally:
                def done():
                    self._bench_busy = False
                    if not self._closing:
                        self.btn_bench.configure(state="normal")
                self._post_ui(done)

        try:
            self._spawn_worker(work, daemon=True)
        except Exception as e:
            self._bench_busy = False
            if not self._closing:
                self.btn_bench.configure(state="normal")
            self.log("[X] 启动 Resolver 测速线程失败: %s" % e)

    def _launch(self, n, banner, expected_gen=None):
        if self.busy or self._closing:
            return
        if expected_gen is not None and not self.tunnel.is_current_generation(expected_gen):
            return
        try:
            validate_local_ports(CLIENT_BASE, n, AGG_PORT, HTTP_PORT)
        except ValueError as e:
            self.log("[X] 端口配置校验失败，已中止启动: %s" % e)
            messagebox.showerror("端口配置无效", str(e))
            return

        self._lifecycle = LifecycleState.STARTING
        self._set_busy(True)
        if banner:
            self.log(banner)

        def work():
            ok = False
            try:
                with self._op_lock:
                    if self._closing_ev.is_set() or self._closing:
                        self.log("窗口正在关闭，已取消隧道启动")
                        return
                    def prog(stage, msg, _m=None):
                        self._post_ui(lambda m=msg: self.lbl_stage.configure(text=m))
                    ok, text = self.tunnel.start(n, on_progress=prog, expected_gen=expected_gen)
                    self.log(("[OK] " if ok else "[X] ") + text)
            except Exception as e:
                self.log("[X] 隧道启动异常: %s" % e)
            finally:
                def finish():
                    if not self._closing:
                        self._lifecycle = LifecycleState.RUNNING if ok else LifecycleState.IDLE
                    self._set_busy(False)
                    if ok:
                        self.lbl_stage.configure(text="")
                self._post_ui(finish)
                self._wake()

        try:
            self._spawn_worker(work, daemon=False, track_for_shutdown=True)
        except Exception as e:
            self._lifecycle = LifecycleState.RUNNING if self.tunnel.running() else LifecycleState.IDLE
            self._set_busy(False)
            self.log("[X] 启动隧道工作线程失败: %s" % e)

    def on_start(self):
        self._launch(self._get_route_count(), "=" * 46)

    def on_stop(self):
        if self.busy or self._closing:
            return
        self._lifecycle = LifecycleState.STOPPING
        self._set_busy(True)

        def work():
            ok = False
            try:
                with self._op_lock:
                    ok, _msg = self.tunnel.stop()
            except Exception as e:
                self.log("[X] 停止隧道异常: %s" % e)
            finally:
                def finish():
                    if not self._closing:
                        self._lifecycle = LifecycleState.IDLE if ok else LifecycleState.RUNNING
                    self._set_busy(False)
                self._post_ui(finish)
                self._wake()

        try:
            self._spawn_worker(work, daemon=False, track_for_shutdown=True)
        except Exception as e:
            self._lifecycle = LifecycleState.RUNNING if self.tunnel.running() else LifecycleState.IDLE
            self._set_busy(False)
            self.log("[X] 停止隧道工作线程失败: %s" % e)

    def on_rebuild(self):
        self._launch(self._get_route_count(), "重建 ...")

    def _auto_rebuild_for_gen(self, gen):
        """仅当当前隧道代际仍为 gen 时执行自动重建，防止旧探针回调误杀新代际。"""
        if self._closing or not self.tunnel.is_current_generation(gen):
            return
        self._launch(self._get_route_count(), "自动重建 (gen=%d) ..." % gen, expected_gen=gen)

    def on_tun_toggle(self):
        if self._tun_busy or self._closing:
            return
        self._tun_busy = True
        self.btn_tun.configure(state="disabled")
        self.lbl_tun.configure(text="处理中...", foreground="#c80")

        def work():
            now_st = self._tun_state
            try:
                with self._op_lock:
                    if self._closing_ev.is_set() or self._closing:
                        self.log("窗口正在关闭，已取消 TUN 操作")
                        now_st = self.tun.state()
                        return
                    st_before = self.tun.state()
                    presence_before, ownership_before = st_before
                    now_st = st_before
                    if ownership_before == Ownership.OWNED:
                        ok, msg = self.tun.off_elevated()
                    elif presence_before == ResourceState.PRESENT and ownership_before == Ownership.FOREIGN:
                        ok, msg = False, "检测到外部 sing-box 实例，未持有归属记录，拒绝操作"
                    elif presence_before == ResourceState.UNKNOWN:
                        ok, msg = False, "无法确认系统 TUN 状态，已中止操作，请手动检查"
                    else:
                        if self._closing_ev.is_set() or self._closing:
                            self.log("窗口正在关闭，已取消 TUN 启动")
                            return
                        ok, msg = self.tun.on()
                    self.log(("[OK] " if ok else "[X] ") + msg)
                    now_st = self.tun.state()
            except Exception as e:
                self.log("[X] TUN 操作异常: %s" % e)
                now_st = (ResourceState.UNKNOWN, Ownership.UNKNOWN)
            finally:
                self._tun_state = now_st
                self._wake()
                self._post_ui(lambda s=now_st: self._tun_done(s))

        try:
            self._spawn_worker(work, daemon=False, track_for_shutdown=True)
        except Exception as e:
            self.log("[X] 启动 TUN 工作线程失败: %s" % e)
            self._tun_done((ResourceState.UNKNOWN, Ownership.UNKNOWN))

    def _tun_done(self, tun_st):
        self._tun_busy = False
        self._refresh_tun_btn(tun_st)

    def _refresh_tun_btn(self, tun_st=None):
        if tun_st is None:
            tun_st = self._tun_state
        else:
            self._tun_state = tun_st
        if self._tun_busy or self._closing or self._destroyed:
            return
        presence, ownership = tun_st
        self.btn_tun.configure(state="normal")
        if presence == ResourceState.PRESENT and ownership == Ownership.OWNED:
            self.btn_tun.configure(text="关闭 TUN")
            self.lbl_tun.configure(text="运行中", foreground="#0a7")
        elif presence == ResourceState.PRESENT and ownership == Ownership.FOREIGN:
            self.btn_tun.configure(text="开启 TUN", state="disabled")
            self.lbl_tun.configure(text="检测到外部实例", foreground="#c80")
        elif presence == ResourceState.UNKNOWN:
            self.btn_tun.configure(text="开启 TUN")
            self.lbl_tun.configure(text="状态未知", foreground="#c80")
        else:
            self.btn_tun.configure(text="开启 TUN")
            self.lbl_tun.configure(text="未开启", foreground="#888")

    def _stop_monitor(self):
        with self._mon_lock:
            self._want_monitor = False
            stop_ev = self._mon_stop
        if stop_ev is not None:
            stop_ev.set()
        self._wake()

    def _start_monitor(self):
        with self._mon_lock:
            if self._closing or self._closing_ev.is_set() or self._destroyed:
                self._want_monitor = False
                return
            self._want_monitor = True
            if self._mon_thread is not None and self._mon_thread.is_alive():
                return
            stop_ev = threading.Event()
            self._mon_stop = stop_ev

        def loop():
            fail = 0
            last_gen = -1
            try:
                while not stop_ev.is_set():
                    tunnel_on = self.tunnel.running()
                    presence, _ownership = self._tun_state
                    if not tunnel_on and presence == ResourceState.ABSENT:
                        if self._wait_mon(MONITOR_IDLE_SEC, stop_ev):
                            return
                    self._sync_side_buttons()
                    if not self.tunnel.running():
                        fail = 0
                        self._ui(state="未启动", lat="-", conn="-", thr="-")
                        if self._wait_mon(MONITOR_STOPPED_SEC, stop_ev):
                            return
                        continue

                    gen = self.tunnel.generation
                    if gen != last_gen:
                        fail = 0
                        last_gen = gen

                    nconn = count_conns(AGG_PORT)
                    ok, ms = http_via_socks(AGG_PORT, timeout=5.0)
                    n_thr = self.tunnel.threads
                    dead, _stats = probe_all_routes(CLIENT_BASE, n_thr)

                    if not self.tunnel.is_current_generation(gen):
                        fail = 0
                        continue

                    healthy = ok and ms < HEALTH_SLOW_MS and not dead
                    if healthy:
                        fail = 0
                        state, lat = "已连接", "%dms" % ms
                    else:
                        fail += 1
                        if not ok:
                            state, lat = "异常 (%d/3)" % fail, "超时"
                        elif ms >= HEALTH_SLOW_MS:
                            state, lat = "慢 (%dms, %d/3)" % (ms, fail), "%dms" % ms
                        else:
                            state, lat = "卡死%d路 (%d/3)" % (len(dead), fail), "%dms" % ms
                    if dead and ok:
                        state += " [%s]" % ",".join(str(x) for x in dead)
                    self._ui(state=state, lat=lat, conn=str(nconn), thr=str(n_thr))
                    if (self.auto_heal_enabled.is_set()
                            and fail >= HEALTH_FAILS_BEFORE_REBUILD
                            and self.tunnel.running() and not self.busy
                            and self.tunnel.is_current_generation(gen)):
                        self.log("[!] 连续 %d 次异常（含慢速/卡死），自动重建 (gen=%d)" % (fail, gen))
                        if dead:
                            self.log("    卡死路: " + ",".join(str(x) for x in dead))
                        fail = 0
                        self._post_ui(lambda g=gen: self._auto_rebuild_for_gen(g))
                    if self._wait_mon(MONITOR_ACTIVE_SEC, stop_ev):
                        return

            finally:
                with self._mon_lock:
                    if self._mon_thread is threading.current_thread():
                        self._mon_thread = None
                    need_restart = self._want_monitor and not self._closing and not self._closing_ev.is_set() and not self._destroyed
                if need_restart:
                    self._post_ui(self._start_monitor)
        with self._mon_lock:
            try:
                self._mon_thread = self._spawn_worker(loop, daemon=True)
            except Exception as e:
                self._mon_thread = None
                self.log("[X] 启动状态监控线程失败: %s" % e)

    def _sync_side_buttons(self):
        if self._tun_busy or self._closing:
            return
        tun_now = self.tun.state()
        if tun_now != self._tun_state:
            self._tun_state = tun_now
            self._post_ui(lambda s=tun_now: self._refresh_tun_btn(s))

    def _ui(self, **kw):
        def apply():
            if self._destroyed:
                return
            if "state" in kw:
                self.lbl_state.configure(text="状态: " + kw["state"])
            if "lat" in kw:
                self.lbl_lat.configure(text="延迟: " + kw["lat"])
            if "conn" in kw:
                self.lbl_conn.configure(text="连接: " + kw["conn"])
            if "thr" in kw:
                self.lbl_thr.configure(text="隧道: " + kw["thr"])
        self._post_ui(apply)

    def _destroy_root(self):
        self._destroyed = True
        self._lifecycle = LifecycleState.CLOSED
        try:
            self.root.destroy()
        except tk.TclError:
            pass

    def _restore_after_close_abort(self, tun_st, lifecycle_state, error_msg=None):
        """统一恢复退出取消或退出失败后的主线程状态，保证 _closing 与 _closing_ev 同步清除。"""
        if self._destroyed:
            return
        self._closing_ev.clear()
        self._closing = False
        self._lifecycle = lifecycle_state
        if error_msg is not None:
            self.lbl_tun.configure(text="清理失败", foreground="#c00")
            messagebox.showerror(
                "无法确认退出安全",
                "%s\n\n请先检查系统进程与网络状态，本次退出已取消。" % error_msg)
        self._set_busy(False)
        self.btn_bench.configure(state="disabled" if self._bench_busy else "normal")
        self._refresh_tun_btn(tun_st)
        self._start_monitor()

    def on_close(self):
        """完全非阻塞退出：Tk 主线程不执行外部查询，由非 daemon 工作线程完成检查与清理。"""
        if self._closing or self._destroyed:
            return
        self._closing = True
        self._closing_ev.set()
        self._lifecycle = LifecycleState.CLOSING
        self._set_busy(True)
        self.btn_tun.configure(state="disabled")
        self.btn_bench.configure(state="disabled")
        self.lbl_state.configure(text="状态: 正在等待在途操作并检查退出状态...")
        self._stop_monitor()

        def shutdown_worker():
            failed_msg = None
            post_tun_st = (ResourceState.UNKNOWN, Ownership.UNKNOWN)
            tunnel_still_on = False
            try:
                # 先等待所有在途的资源变更工作线程排空，避免关闭期间并发启动 TUN/隧道
                me = threading.current_thread()
                drain_deadline = time.monotonic() + float(self._drain_timeout)
                while True:
                    with self._workers_lock:
                        pending = [t for t in self._op_workers if t is not me and t.is_alive()]
                    if not pending:
                        break
                    left = drain_deadline - time.monotonic()
                    if left <= 0:
                        failed_msg = "仍有在途的隧道/TUN 操作未在超时内结束，无法确认退出安全"
                        break
                    pending[0].join(timeout=min(0.25, left))

                if failed_msg is None:
                    tun_owned = self.tun.has_owned_process()
                    tun_st = self.tun.state()
                    tunnel_on = self.tunnel.has_live_children()

                    if tunnel_on or tun_owned:
                        parts = []
                        if tunnel_on:
                            parts.append("隧道（%d 条）" % self.tunnel.threads)
                        if tun_owned:
                            parts.append("本实例 TUN 全局代理")
                        msg = "以下本实例服务正在运行：\n\n  " + "\n  ".join(parts)
                        msg += "\n\n退出会关闭本实例启动的服务。"

                        confirmed = [False]
                        answered = threading.Event()

                        def ask_user():
                            if self._destroyed:
                                answered.set()
                                return
                            try:
                                confirmed[0] = bool(messagebox.askokcancel("退出", msg))
                            finally:
                                answered.set()

                        self._post_ui(ask_user)
                        confirm_deadline = time.monotonic() + float(self._confirm_timeout)
                        while not answered.is_set():
                            if self._destroyed:
                                return
                            left = confirm_deadline - time.monotonic()
                            if left <= 0:
                                self.log("[WARN] 等待退出确认超时，已默认取消退出")
                                break
                            answered.wait(timeout=min(0.1, left))

                        if self._destroyed:
                            return

                        if not confirmed[0]:
                            target_state = LifecycleState.RUNNING if tunnel_on else LifecycleState.IDLE
                            self._post_ui(
                                lambda s=tun_st, lc=target_state: self._restore_after_close_abort(s, lc)
                            )
                            return

                    with self._op_lock:
                        if tun_owned or self.tun.has_owned_process():
                            self._post_ui(lambda: self.lbl_tun.configure(text="正在关闭...", foreground="#c80"))
                            ok, msg = self.tun.off_elevated()
                            self.log(("[OK] " if ok else "[X] ") + msg)
                            if not ok:
                                failed_msg = "TUN 未能确认关闭：%s" % msg

                        if failed_msg is None and self.tunnel.has_live_children():
                            ok, msg = self.tunnel.stop(quiet=True)
                            if not ok:
                                failed_msg = "隧道子进程未能确认退出：%s" % msg

                    if failed_msg is None:
                        self._sweep_leftovers()
                    try:
                        post_tun_st = self.tun.state()
                    except Exception as e:
                        post_tun_st = (ResourceState.UNKNOWN, Ownership.UNKNOWN)
                        if failed_msg is None:
                            failed_msg = "关闭后查询 TUN 状态异常: %s" % e
                    if failed_msg is None and post_tun_st[0] == ResourceState.UNKNOWN:
                        failed_msg = "无法确认系统 TUN 最终状态，已保留窗口以便手动检查"
            except Exception as e:
                failed_msg = "退出清理异常: %s" % e
            finally:
                try:
                    tunnel_still_on = bool(self.tunnel.has_live_children())
                except Exception:
                    tunnel_still_on = False

            def finish_close():
                if self._destroyed:
                    return
                if failed_msg is not None:
                    actual_state = LifecycleState.RUNNING if tunnel_still_on else LifecycleState.ERROR
                    self._restore_after_close_abort(post_tun_st, actual_state, error_msg=failed_msg)
                    return
                self._destroy_root()

            self._post_ui(finish_close)

        # 使用非 daemon 线程，防止主线程退出时清理逻辑被强行截断
        try:
            self._spawn_worker(shutdown_worker, daemon=False)
        except Exception as e:
            self.log("[X] 启动退出工作线程失败: %s" % e)
            actual_state = LifecycleState.RUNNING if self.tunnel.has_live_children() else LifecycleState.ERROR
            self._restore_after_close_abort(self._tun_state, actual_state, error_msg="无法启动退出线程: %s" % e)

    def _sweep_leftovers(self):
        """退出时不再按全局进程名强杀未知进程，仅做只读提示。"""
        candidates = diagnose_leftovers(current_pid=os.getpid())
        if candidates:
            summary = ", ".join("%s(%d)" % (n, p) for p, n, _ in candidates)
            self.log("未确认归属的进程仅报告，不自动终止: " + summary)


def main():
    if not os.path.exists(CLIENT_EXE):
        r = tk.Tk()
        r.withdraw()
        messagebox.showerror("错误", "找不到 slipstream-client.exe\n\n应位于:\n%s" % CLIENT_EXE)
        return 1
    root = tk.Tk()
    try:
        root.call("tk", "scaling", 1.2)
    except Exception:
        pass
    App(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
