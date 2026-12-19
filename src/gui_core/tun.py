# -*- coding: utf-8 -*-
"""TUN 全局模式（实验性）。

安全原则：
- 仅当正式配置文件 src/singbox-tun-global.json 存在时才允许启动，绝不回退到示例配置；
- 启动前必须成功写入 .tun_state.json，状态不可写时拒绝启动；
- 关闭时仅终止本实例持有的 sing-box 进程，并调用受控的 stop-tun.ps1 --tun-only；
- 不按 Wintun / sing-tun 名称盲删第三方虚拟网卡，查询失败时返回 UNKNOWN。
"""
import os
import sys
import threading
import time

from gui_core.config import (
    AGG_PORT, SINGBOX_EXE, STOP_TUN, TUN_CONF, TUN_GUARD_SCRIPT,
)
from gui_core.probes import socks_ok
from gui_core.proc import (
    ResourceState, cleanup_tun_adapter, is_admin, pids_by_image_state, popen,
    run_stop_tun, runas, tun_adapter_cleanup_ps, tun_adapter_state,
)
from gui_core.tunnel import GenerationGuard

try:
    from tun_guard import write_tun_generation
except ImportError:
    def write_tun_generation(_gen, **_kw):
        raise RuntimeError("tun_guard module is unavailable")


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
        for name, p in (("sing-box", SINGBOX_EXE), ("正式 TUN 配置", TUN_CONF),
                        ("tun_guard", TUN_GUARD_SCRIPT)):
            if not os.path.isfile(p):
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
            except Exception as e:
                return False, "无法写入 TUN 状态文件，已中止启动: %s" % e

            if not is_admin():
                ok = runas([SINGBOX_EXE, "run", "-c", TUN_CONF])
                if ok:
                    self.log("已请求管理员权限，TUN 由提权实例运行")
                    self.log("（提权实例独立于本窗口，停止请点「关闭 TUN」或以管理员运行 src\\scripts\\stop-tun.ps1）")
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
                write_tun_generation(gen, pid=self.proc.pid)
            except Exception as e:
                self.log("[WARN] 写入 TUN PID 状态失败: %s" % e)

            try:
                self.guard = popen([sys.executable, TUN_GUARD_SCRIPT,
                                    "--parent", str(self.proc.pid),
                                    "--generation", str(gen)])
            except Exception as e:
                self.log("[WARN] 看门狗启动失败: %s" % e)

            self.log("TUN 已启动 (PID %d)" % self.proc.pid)
            return True, "TUN 已启动"

    def singbox_pids_state(self):
        """查询 sing-box.exe 状态，返回 (ResourceState, pids)。"""
        if self.proc and self.proc.poll() is None:
            return ResourceState.PRESENT, [self.proc.pid]
        return pids_by_image_state("sing-box.exe", timeout=5)

    def singbox_pids(self):
        """只读返回检测到的 sing-box.exe PID 列表（查询失败返回空列表）。"""
        state, pids = self.singbox_pids_state()
        return pids if state == ResourceState.PRESENT else []

    def running(self):
        """当前实例持有的 sing-box 进程是否在跑，或只读检测到 sing-box 进程。"""
        if self.proc and self.proc.poll() is None:
            return True
        state, _ = pids_by_image_state("sing-box.exe", timeout=5)
        return state == ResourceState.PRESENT

    def tun_adapter_state(self):
        """只读检查 Wintun / sing-tun 适配器状态（PRESENT/ABSENT/UNKNOWN）。"""
        return tun_adapter_state()

    def tun_adapter_left(self):
        """兼容接口：仅明确检测到存在时返回 True。"""
        return self.tun_adapter_state() == ResourceState.PRESENT

    def cleanup_adapter(self):
        """通过 stop-tun.ps1 --tun-only 执行受控清理，不再盲删未知网卡。"""
        return cleanup_tun_adapter(stop_tun=STOP_TUN, timeout=25)

    def off_elevated(self):
        """关闭本实例持有的 TUN，并运行受控的 stop-tun.ps1 --tun-only 校验。"""
        # 推进代际，避免旧看门狗与显式关闭/后续重启产生竞争
        gen = self.gen_guard.next_generation()
        try:
            write_tun_generation(gen)
        except Exception as e:
            self.log("[WARN] 更新 TUN 代际状态失败: %s" % e)

        owned_alive = bool(self.proc and self.proc.poll() is None)
        proc_state, pids = self.singbox_pids_state()
        adapter_state = self.tun_adapter_state()

        if (not owned_alive and proc_state == ResourceState.ABSENT
                and adapter_state == ResourceState.ABSENT):
            return True, "TUN 未在运行"

        if is_admin():
            self.log("关闭 TUN（本实例进程=%s，检测到 sing-box=%d，适配器状态=%s）..." % (
                "运行中" if owned_alive else "无", len(pids), adapter_state))
            if owned_alive:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=4)
                except Exception:
                    try:
                        self.proc.kill()
                        self.proc.wait(timeout=2)
                    except Exception:
                        pass
            self.proc = None

            script_ok = self._cleanup_routes(elevated=False)
            time.sleep(0.5)
            post_proc_state, _ = self.singbox_pids_state()
            post_adapter_state = self.tun_adapter_state()

            if not script_ok:
                return False, "stop-tun.ps1 未成功完成，请查看 src\\.stop-tun.log"
            if post_proc_state == ResourceState.UNKNOWN or post_adapter_state == ResourceState.UNKNOWN:
                return False, "无法确认系统 TUN 状态，请手动检查网络适配器与进程"
            if post_proc_state == ResourceState.PRESENT or post_adapter_state == ResourceState.PRESENT:
                return False, "关闭后仍检测到未确认归属的 sing-box 或虚拟网卡，请手动检查"
            return True, "TUN 已关闭"

        self.log("非管理员模式，请求提权运行 stop-tun.ps1 --tun-only ...")
        ps = tun_adapter_cleanup_ps(STOP_TUN)
        ok = runas(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-Command", ps])
        if not ok:
            return False, "提权被取消，TUN 可能仍在运行"
        for _ in range(15):
            time.sleep(1)
            st_p, _ = self.singbox_pids_state()
            st_a = self.tun_adapter_state()
            if st_p == ResourceState.ABSENT and st_a == ResourceState.ABSENT:
                return True, "TUN 已关闭"
        return False, "提权已发起但未能确认清理完成，请检查 src\\.stop-tun.log"

    def _cleanup_routes(self, elevated=False):
        return run_stop_tun(elevated_runas=runas if elevated else None, timeout=20)
