# -*- coding: utf-8 -*-
"""TUN 全局模式。提权、看门狗、退出时必须清掉网卡，否则全机断网。"""
import os
import sys
import threading
import time

from gui_core.config import (
    AGG_PORT, SINGBOX_EXE, STOP_TUN, TUN_CONF, TUN_GUARD_SCRIPT,
)
from gui_core.probes import socks_ok
from gui_core.proc import (
    cleanup_tun_adapter, is_admin, pids_by_image, popen, run_stop_tun, runas,
    tun_adapter_cleanup_ps, tun_adapter_left,
)
from gui_core.tunnel import GenerationGuard

try:
    from tun_guard import write_tun_generation
except ImportError:
    def write_tun_generation(_gen):
        return None


class Tun:
    """
    TUN 全局模式。独立于隧道启停，用户可随时点。

    提权方式：sing-box 需要管理员改路由/DNS。
    未提权时点「开」，会走 runas 重新拉起一个提权实例。
    """

    def __init__(self, log):
        self.log = log
        self.proc = None
        self.guard = None
        self.gen_guard = GenerationGuard()
        self._lock = threading.RLock()

    @property
    def generation(self):
        return self.gen_guard.current

    def ready_files(self):
        miss = []
        for name, p in (("sing-box", SINGBOX_EXE), ("配置", TUN_CONF),
                        ("tun_guard", TUN_GUARD_SCRIPT)):
            if not os.path.exists(p):
                miss.append(name)
        return miss

    def on(self, socks_port=AGG_PORT):
        with self._lock:
            if self.proc and self.proc.poll() is None:
                return False, "TUN 已在运行"

            miss = self.ready_files()
            if miss:
                return False, "缺少: " + ", ".join(miss)

            # 隧道必须先通（SOCKS 握手，不只是端口开着）
            if not socks_ok(socks_port, timeout=2.0):
                return False, "隧道未就绪，请先启动隧道"

            gen = self.gen_guard.next_generation()
            try:
                write_tun_generation(gen)
            except Exception:
                pass

            if not is_admin():
                ok = runas([SINGBOX_EXE, "run", "-c", TUN_CONF])
                if ok:
                    self.log("已请求管理员权限，TUN 由提权实例运行")
                    self.log("（提权实例独立于本窗口，停止请点「关闭 TUN」或运行 scripts\\stop-tun.ps1）")
                    return True, "已提权启动 TUN"
                return False, "提权被取消"

            self.log("启动 TUN (gen=%d) ..." % gen)
            try:
                self.proc = popen([SINGBOX_EXE, "run", "-c", TUN_CONF])
            except Exception as e:
                return False, "sing-box 启动失败: %s" % e

            time.sleep(1.5)
            if self.proc.poll() is not None:
                return False, "sing-box 立即退出（配置或权限问题）"

            try:
                self.guard = popen([sys.executable, TUN_GUARD_SCRIPT,
                                    "--watch-name", "sing-box",
                                    "--generation", str(gen)])
            except Exception:
                pass

            self.log("TUN 已启动")
            return True, "TUN 已启动"

    def singbox_pids(self):
        """找出所有 sing-box.exe 的 PID（包括提权实例）。"""
        return pids_by_image("sing-box.exe", timeout=5)

    def running(self):
        """真实状态：有没有 sing-box 进程在跑（含提权实例）。"""
        return len(self.singbox_pids()) > 0

    def tun_adapter_left(self):
        """检查是否还有 sing-tun 网卡残留。"""
        return tun_adapter_left()

    def cleanup_adapter(self):
        """删除 sing-tun 网卡并重置 DNS。需要管理员。"""
        return cleanup_tun_adapter(stop_tun=None, timeout=25)

    def off_elevated(self):
        """
        关闭 TUN。

        GUI 以管理员身份运行时，这里直接杀进程 + 清网卡，无 UAC。
        不是管理员时，把同一段清理和 stop-tun.ps1 --tun-only 合成一条提权命令。
        """
        # 推进代际，避免旧看门狗与显式关闭/后续重启产生竞争
        gen = self.gen_guard.next_generation()
        try:
            write_tun_generation(gen)
        except Exception:
            pass

        pids = self.singbox_pids()
        has_adapter = self.tun_adapter_left()

        if not pids and not has_adapter:
            return True, "TUN 未在运行"

        if is_admin():
            self.log("清理 TUN（%d 个进程%s）..." % (
                len(pids), "，网卡残留" if has_adapter else ""))
            if self.proc and self.proc.poll() is None:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=4)
                except Exception:
                    try:
                        self.proc.kill()
                    except Exception:
                        pass
            self.proc = None
            self.cleanup_adapter()
            self._cleanup_routes(elevated=False)
            time.sleep(0.5)
            if self.running() or self.tun_adapter_left():
                return False, "清理后仍有残留"
            return True, "TUN 已关闭"

        self.log("非管理员模式，请求提权关闭 TUN ...")
        ps = tun_adapter_cleanup_ps(STOP_TUN)
        ok = runas(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-Command", ps])
        if not ok:
            return False, "提权被取消，TUN 仍在运行"
        for _ in range(15):
            time.sleep(1)
            if not self.running() and not self.tun_adapter_left():
                return True, "TUN 已关闭"
        return False, "提权已发起但清理未完成"

    def _cleanup_routes(self, elevated=False):
        run_stop_tun(elevated_runas=runas if elevated else None, timeout=20)
