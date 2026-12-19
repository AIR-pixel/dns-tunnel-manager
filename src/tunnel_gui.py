#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DNS 隧道客户端管理器（Windows）。pythonw 启动，隧道与 TUN 两个开关独立，不开机自启。

逻辑在 gui_core/。"""
import os
import queue
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE in sys.path:
    sys.path.remove(HERE)
sys.path.insert(0, HERE)

import tkinter as tk
from tkinter import ttk, messagebox

from gui_core.config import (
    AGG_PORT, CLIENT_BASE, CLIENT_EXE, HEALTH_FAILS_BEFORE_REBUILD,
    HEALTH_SLOW_MS, HTTP_PORT, MAX_THREADS, MONITOR_ACTIVE_SEC,
    MONITOR_IDLE_SEC, MONITOR_STOPPED_SEC)
from gui_core import config as app_config
from gui_core.probes import count_conns, http_via_socks, probe_all_routes
from gui_core.proc import sweep_leftovers
from gui_core.resolver_bench import (
    DEFAULT_RESOLVERS, benchmark_resolvers, select_best_resolver)
from gui_core.tun import Tun
from gui_core.tunnel import Tunnel


class App:
    def __init__(self, root):
        self.root = root
        root.title("DNS Tunnel Manager")
        root.geometry("700x600")
        root.minsize(620, 520)

        self.tunnel = Tunnel(self.log)
        self.tun = Tun(self.log)
        self.q = queue.Queue()
        self.mon_stop = threading.Event()
        self._wake_mon = threading.Event()
        self.auto_heal = tk.BooleanVar(value=True)
        self.busy = False
        self._bench_busy = False
        self._tun_busy = False
        # None = 还没查过。False 且隧道也停着时，监控不再每 2 秒 tasklist。
        self._tun_on = None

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
        root.after(400, self._check_leftovers)

    def _wake(self):
        self._wake_mon.set()

    def _wait_mon(self, seconds):
        end = time.time() + seconds
        while not self.mon_stop.is_set():
            left = end - time.time()
            if left <= 0:
                return False
            if self._wake_mon.wait(min(left, 0.25)):
                self._wake_mon.clear()
                return self.mon_stop.is_set()
        return True

    def _check_leftovers(self):
        def work():
            pids = self.tun.singbox_pids()
            adapter = self.tun.tun_adapter_left()
            self.root.after(0, lambda: self._prompt_leftovers(pids, adapter))
        threading.Thread(target=work, daemon=True).start()

    def _prompt_leftovers(self, pids, adapter):
        if not pids and not adapter:
            return
        detail = []
        if pids:
            detail.append("%d 个 sing-box 进程" % len(pids))
        if adapter:
            detail.append("sing-tun 网卡")
        msg = ("检测到上次残留的 TUN：\n\n  " + "\n  ".join(detail)
               + "\n\n这会占用全局路由，可能导致其他软件无法上网。\n\n立即清理？")
        if messagebox.askyesno("发现残留", msg):
            self.log("清理残留 TUN ...")
            ok, m = self.tun.off_elevated()
            self.log(("[OK] " if ok else "[X] ") + m)
            if not ok:
                messagebox.showwarning(
                    "清理未完成",
                    "残留没有完全清掉。\n\n请以管理员身份运行 src\\scripts\\stop-tun.ps1，或重启电脑。")
        self._tun_on = self.tun.running()
        self._refresh_tun_btn(self._tun_on)

    def _pack_row(self, parent, title):
        box = ttk.LabelFrame(parent, text=title)
        box.pack(fill="x", padx=8, pady=4)
        row = ttk.Frame(box)
        row.pack(fill="x", padx=8, pady=6)
        return row

    def _build_ui(self):
        r1 = self._pack_row(self.root, "隧道")
        ttk.Label(r1, text="线程数:").pack(side="left")
        self.n_var = tk.IntVar(value=4)
        ttk.Spinbox(r1, from_=1, to=MAX_THREADS, textvariable=self.n_var, width=5).pack(
            side="left", padx=(4, 12))
        self.btn_start = ttk.Button(r1, text="启动", width=8, command=self.on_start)
        self.btn_stop = ttk.Button(r1, text="停止", width=8, command=self.on_stop)
        self.btn_rebuild = ttk.Button(r1, text="重建", width=8, command=self.on_rebuild)
        for b in (self.btn_start, self.btn_stop, self.btn_rebuild):
            b.pack(side="left", padx=2)
        ttk.Checkbutton(r1, text="自动重连", variable=self.auto_heal).pack(side="left", padx=(10, 0))

        r_res = self._pack_row(self.root, "DNS Resolver 并发优选")
        self.btn_bench = ttk.Button(r_res, text="优选 Resolver", width=14,
                                    command=self.on_bench_resolvers)
        self.btn_bench.pack(side="left")
        self.lbl_resolver = ttk.Label(
            r_res, text="当前: %s" % self.tunnel.resolver, font=("Consolas", 9))
        self.lbl_resolver.pack(side="left", padx=12)
        ttk.Label(r_res, text="并发测速 + EDNS0 检测", foreground="#888").pack(side="right")

        r2 = self._pack_row(self.root, "TUN 全局模式（独立开关）")
        self.btn_tun = ttk.Button(r2, text="开启 TUN", width=12, command=self.on_tun_toggle)
        self.btn_tun.pack(side="left")
        self.lbl_tun = ttk.Label(r2, text="未开启", foreground="#888")
        self.lbl_tun.pack(side="left", padx=12)
        ttk.Label(r2, text="需要管理员权限，会弹 UAC", foreground="#999").pack(side="right")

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
        try:
            while True:
                m = self.q.get_nowait()
                self.txt.insert("end", "[%s] %s\n" % (time.strftime("%H:%M:%S"), m))
                self.txt.see("end")
                if int(self.txt.index("end-1c").split(".")[0]) > 1500:
                    self.txt.delete("1.0", "500.0")
        except queue.Empty:
            pass
        self.root.after(120, self._pump)

    def _set_busy(self, busy):
        self.busy = busy
        state = "disabled" if busy else "normal"
        for b in (self.btn_start, self.btn_stop, self.btn_rebuild):
            b.configure(state=state)

    def on_bench_resolvers(self):
        if self._bench_busy:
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
                    self.root.after(0, lambda v=best.resolver: self.lbl_resolver.configure(
                        text="当前: %s" % v))
                else:
                    self.log("[X] 未找到可用 Resolver，保留当前配置: %s" % self.tunnel.resolver)
            finally:
                def done():
                    self._bench_busy = False
                    self.btn_bench.configure(state="normal")
                self.root.after(0, done)

        threading.Thread(target=work, daemon=True).start()

    def _launch(self, n, banner, expected_gen=None):
        if self.busy:
            return
        if expected_gen is not None and not self.tunnel.is_current_generation(expected_gen):
            return
        self._set_busy(True)
        if banner:
            self.log(banner)

        def work():
            def prog(stage, msg, _m=None):
                self.root.after(0, lambda m=msg: self.lbl_stage.configure(text=m))
            ok, text = self.tunnel.start(n, on_progress=prog, expected_gen=expected_gen)
            self.log(("[OK] " if ok else "[X] ") + text)
            self.root.after(0, lambda: self._set_busy(False))
            if ok:
                self.root.after(0, lambda: self.lbl_stage.configure(text=""))
            self._wake()

        threading.Thread(target=work, daemon=True).start()

    def on_start(self):
        self._launch(self.n_var.get(), "=" * 46)

    def on_stop(self):
        if self.busy:
            return
        self._set_busy(True)

        def work():
            self.tunnel.stop()
            self.root.after(0, lambda: self._set_busy(False))
            self._wake()

        threading.Thread(target=work, daemon=True).start()

    def on_rebuild(self):
        self._launch(self.n_var.get(), "重建 ...")

    def _auto_rebuild_for_gen(self, gen):
        """仅当当前隧道代际仍为 gen 时执行自动重建，防止旧探针回调误杀新代际。"""
        if not self.tunnel.is_current_generation(gen):
            return
        self._launch(self.n_var.get(), "自动重建 (gen=%d) ..." % gen, expected_gen=gen)

    def on_tun_toggle(self):
        if self._tun_busy:
            return
        self._tun_busy = True
        self.btn_tun.configure(state="disabled")
        self.lbl_tun.configure(text="处理中...", foreground="#c80")

        def work():
            running = self.tun.running()
            now = running
            try:
                if running:
                    ok, msg = self.tun.off_elevated()
                else:
                    ok, msg = self.tun.on()
                self.log(("[OK] " if ok else "[X] ") + msg)
                if ok:
                    for _ in range(10):
                        time.sleep(0.6)
                        now = self.tun.running()
                        if now != running:
                            break
                else:
                    now = self.tun.running()
            finally:
                self._tun_on = now
                self._wake()
                self.root.after(0, lambda v=now: self._tun_done(v))

        threading.Thread(target=work, daemon=True).start()

    def _tun_done(self, running):
        self._tun_busy = False
        self._refresh_tun_btn(running)

    def _refresh_tun_btn(self, running=None):
        if running is None:
            running = bool(self._tun_on)
        else:
            self._tun_on = running
        if self._tun_busy:
            return
        self.btn_tun.configure(state="normal")
        if running:
            self.btn_tun.configure(text="关闭 TUN")
            self.lbl_tun.configure(text="运行中", foreground="#0a7")
        else:
            self.btn_tun.configure(text="开启 TUN")
            self.lbl_tun.configure(text="未开启", foreground="#888")

    def _start_monitor(self):
        def loop():
            fail = 0
            last_gen = -1
            while not self.mon_stop.is_set():
                tunnel_on = self.tunnel.running()
                # 隧道和 TUN 都停着：不要每轮 tasklist / netstat。隔一阵再确认一次。
                if not tunnel_on and self._tun_on is False:
                    if self._wait_mon(MONITOR_IDLE_SEC):
                        return
                self._sync_side_buttons()
                if not self.tunnel.running():
                    fail = 0
                    self._ui(state="未启动", lat="-", conn="-", thr="-")
                    if self._wait_mon(MONITOR_STOPPED_SEC):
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

                # 代际核对：探测耗时期间若用户已手动停止/重启，直接丢弃旧代际探测结果。
                if not self.tunnel.is_current_generation(gen):
                    fail = 0
                    continue

                # 健康 = 快且没有卡死路。ok 时不许先把 fail 清零，dead 必须计入，否则卡在 1/3。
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
                if (self.auto_heal.get() and fail >= HEALTH_FAILS_BEFORE_REBUILD
                        and self.tunnel.running() and not self.busy
                        and self.tunnel.is_current_generation(gen)):
                    self.log("[!] 连续 %d 次异常（含慢速/卡死），自动重建 (gen=%d)" % (fail, gen))
                    if dead:
                        self.log("    卡死路: " + ",".join(str(x) for x in dead))
                    fail = 0
                    self.root.after(0, lambda g=gen: self._auto_rebuild_for_gen(g))
                if self._wait_mon(MONITOR_ACTIVE_SEC):
                    return

        threading.Thread(target=loop, daemon=True).start()

    def _sync_side_buttons(self):
        tun_now = self.tun.running()
        if tun_now != self._tun_on:
            self._tun_on = tun_now
            self.root.after(0, lambda v=tun_now: self._refresh_tun_btn(v))

    def _ui(self, **kw):
        def apply():
            if "state" in kw:
                self.lbl_state.configure(text="状态: " + kw["state"])
            if "lat" in kw:
                self.lbl_lat.configure(text="延迟: " + kw["lat"])
            if "conn" in kw:
                self.lbl_conn.configure(text="连接: " + kw["conn"])
            if "thr" in kw:
                self.lbl_thr.configure(text="隧道: " + kw["thr"])
        self.root.after(0, apply)

    def on_close(self):
        tun_on = self.tun.running()
        if self.tunnel.running() or tun_on:
            parts = []
            if self.tunnel.running():
                parts.append("隧道（%d 条）" % self.tunnel.threads)
            if tun_on:
                parts.append("TUN 全局代理")
            msg = "以下服务正在运行：\n\n  " + "\n  ".join(parts)
            msg += "\n\n退出会全部关闭。"
            if not messagebox.askokcancel("退出", msg):
                return

        self.mon_stop.set()
        self._wake()

        if tun_on:
            self.lbl_tun.configure(text="正在关闭...", foreground="#c80")
            self.root.update_idletasks()
            ok, msg = self.tun.off_elevated()
            self.log(("[OK] " if ok else "[X] ") + msg)
            for _attempt in range(3):
                time.sleep(0.8)
                if not self.tun.running() and not self.tun.tun_adapter_left():
                    break
            else:
                self.lbl_tun.configure(text="清理失败", foreground="#c00")
                messagebox.showerror(
                    "无法退出",
                    "TUN 没有清理干净，退出会导致全机断网。\n\n"
                    "请按顺序尝试：\n"
                    "  1. 再次点击「关闭 TUN」\n"
                    "  2. 以管理员身份运行 src\\scripts\\stop-tun.ps1\n"
                    "  3. 重启电脑\n\n本次退出已取消。")
                self.mon_stop.clear()
                self._start_monitor()
                self._tun_on = self.tun.running()
                self._refresh_tun_btn(self._tun_on)
                return

        if self.tunnel.running():
            self.lbl_state.configure(text="状态: 正在关闭...")
            self.root.update_idletasks()
            self.tunnel.stop(quiet=True)

        self._sweep_leftovers()
        if self.tun.tun_adapter_left():
            self.tun.cleanup_adapter()
        self.root.destroy()

    def _sweep_leftovers(self):
        sweep_leftovers(log=self.log, current_pid=os.getpid())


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
