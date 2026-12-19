# -*- coding: utf-8 -*-
"""TUN 全局模式（实验性）。

安全原则：
- 仅在已提权（管理员）进程内管理单一受控生命周期，拒绝从普通权限窗口拉起无法接管的独立提权实例；
- 仅当正式配置文件 src/singbox-tun-global.json 存在时才允许启动，绝不回退到示例配置；
- 仅在 sing-box 进程确认存活后写入含 pid 的 .tun_state.json；写状态失败时立即回滚终止进程；
- 关闭时先终止本实例持有的进程并确认 poll() is not None，关闭完成前不覆盖状态文件中的 pid；
- 仅当本实例进程确认退出且 stop-tun.ps1 --tun-only 返回 0 后才移除状态文件；
- 不按 Wintun / sing-tun 名称盲删第三方虚拟网卡，查询失败时返回 (UNKNOWN, UNKNOWN)。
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
    Ownership, ResourceState, cleanup_tun_adapter, confirmed_exited, is_admin,
    pids_by_image_state, popen, run_stop_tun, tun_adapter_state,
)
from gui_core.tunnel import GenerationGuard

try:
    from tun_guard import STATE as DEFAULT_STATE_PATH
    from tun_guard import write_tun_generation
except ImportError:
    DEFAULT_STATE_PATH = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "_logs", ".tun_state.json",
    )

    def write_tun_generation(_gen, **_kw):
        raise RuntimeError("tun_guard module is unavailable")


class Tun:
    """TUN 全局模式（单一受控管理员生命周期）。"""

    def __init__(self, log, state_path=None):
        self.log = log
        self.proc = None
        self.guard = None
        self.state_path = state_path or DEFAULT_STATE_PATH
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
            if not is_admin():
                return (
                    False,
                    "当前实验版本不支持从普通权限窗口管理独立的提权 TUN 实例。"
                    "本次未启动 TUN，也未修改系统网络。",
                )

            if self.proc is not None and not confirmed_exited(self.proc):
                return False, "TUN 已在运行"

            miss = self.ready_files()
            if miss:
                return False, "缺少: " + ", ".join(miss)

            # 隧道必须先通（SOCKS 握手，不只是端口开着）
            if not socks_ok(socks_port, timeout=2.0):
                return False, "隧道未就绪，请先启动隧道"

            self.log("启动 TUN ...")
            try:
                proc = popen([SINGBOX_EXE, "run", "-c", TUN_CONF])
            except Exception as e:
                return False, "sing-box 启动失败: %s" % e

            time.sleep(1.5)
            if confirmed_exited(proc):
                return False, "sing-box 立即退出（配置或权限问题）"

            gen = self.gen_guard.next_generation()
            try:
                write_tun_generation(gen, state_path=self.state_path, pid=proc.pid)
            except Exception as e:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=1)
                    except Exception:
                        pass
                if not confirmed_exited(proc):
                    self.proc = proc
                    return False, "无法写入 TUN 状态文件且未能确认终止 sing-box，已保留进程句柄: %s" % e
                return False, "无法写入 TUN 状态文件，已中止启动并终止 sing-box: %s" % e

            self.proc = proc
            try:
                self.guard = popen([
                    sys.executable, TUN_GUARD_SCRIPT,
                    "--parent", str(self.proc.pid),
                    "--generation", str(gen),
                    "--state-file", self.state_path,
                ])
            except Exception as e:
                self.log("[WARN] 看门狗启动失败: %s" % e)

            self.log("TUN 已启动 (PID %d, gen=%d)" % (self.proc.pid, gen))
            return True, "TUN 已启动"

    def state(self):
        """返回 (ResourceState, Ownership)，严格区分本实例、外部实例与查询未知。"""
        with self._lock:
            if self.proc is not None and not confirmed_exited(self.proc):
                return ResourceState.PRESENT, Ownership.OWNED
        proc_state, _ = pids_by_image_state("sing-box.exe", timeout=5)
        if proc_state == ResourceState.PRESENT:
            return ResourceState.PRESENT, Ownership.FOREIGN
        if proc_state == ResourceState.ABSENT:
            return ResourceState.ABSENT, Ownership.ABSENT
        return ResourceState.UNKNOWN, Ownership.UNKNOWN

    def singbox_pids_state(self):
        """查询 sing-box.exe 状态，返回 (ResourceState, pids)。"""
        with self._lock:
            if self.proc is not None and not confirmed_exited(self.proc):
                return ResourceState.PRESENT, [self.proc.pid]
        return pids_by_image_state("sing-box.exe", timeout=5)

    def singbox_pids(self):
        """只读返回检测到的 sing-box.exe PID 列表（查询失败返回空列表）。"""
        st, pids = self.singbox_pids_state()
        return pids if st == ResourceState.PRESENT else []

    def running(self):
        """兼容接口：明确检测到本实例或外部 sing-box 在跑时返回 True。"""
        presence, _ownership = self.state()
        return presence == ResourceState.PRESENT

    def has_owned_process(self):
        """当前实例是否持有尚未确认退出的 sing-box 句柄。"""
        with self._lock:
            return self.proc is not None and not confirmed_exited(self.proc)

    def tun_adapter_state(self):
        """只读检查 Wintun / sing-tun 适配器状态（PRESENT/ABSENT/UNKNOWN）。"""
        return tun_adapter_state()

    def tun_adapter_left(self):
        """兼容接口：仅明确检测到存在时返回 True。"""
        return self.tun_adapter_state() == ResourceState.PRESENT

    def cleanup_adapter(self):
        """通过 stop-tun.ps1 --tun-only 执行受控清理，不再盲删未知网卡。"""
        return cleanup_tun_adapter(stop_tun=STOP_TUN, timeout=25, state_path=self.state_path)

    def off_elevated(self):
        """关闭本实例持有的 TUN，并运行受控的 stop-tun.ps1 --tun-only 校验。

        契约：
        - 绝不在清理完成前用无 pid 的状态覆盖 .tun_state.json；
        - 仅当 self.proc 确认退出（poll() is not None）后才清空 self.proc；
        - 仅当 stop-tun.ps1 返回 0 且状态文件成功移除后才返回 True。
        """
        with self._lock:
            if not is_admin():
                return (
                    False,
                    "当前实验版本不支持从普通权限窗口验证或停止提权 TUN 实例，"
                    "请以管理员身份运行或手动检查 src\\scripts\\stop-tun.ps1",
                )

            had_owned = self.proc is not None and not confirmed_exited(self.proc)
            state_exists = bool(self.state_path and os.path.isfile(self.state_path))

            if not had_owned and not state_exists:
                presence, ownership = self.state()
                if presence == ResourceState.ABSENT:
                    return True, "TUN 未在运行"
                if presence == ResourceState.PRESENT and ownership == Ownership.FOREIGN:
                    return False, "检测到非本实例启动的 sing-box 进程，未持有归属记录，已保持原状"
                return False, "无法确认系统 TUN 状态，请手动检查网络适配器与进程"

            if had_owned:
                self.log("关闭本实例 TUN 进程 (PID %d) ..." % self.proc.pid)
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=4)
                except Exception:
                    try:
                        self.proc.kill()
                        self.proc.wait(timeout=2)
                    except Exception:
                        pass
                if not confirmed_exited(self.proc):
                    return False, "本实例 sing-box 进程未确认退出，已保留进程句柄与状态文件"
                self.proc = None

            if state_exists:
                script_ok = self._cleanup_routes(elevated=False)
                if not script_ok:
                    return (
                        False,
                        "stop-tun.ps1 未成功完成，已保留状态文件，请查看 src\\.stop-tun.log",
                    )
                try:
                    if os.path.isfile(self.state_path):
                        os.remove(self.state_path)
                except OSError as e:
                    return False, "TUN 已停止但删除状态文件失败: %s" % e

            # 仅在确认关闭并清理状态后推进内存代际
            self.gen_guard.next_generation()

            presence, ownership = self.state()
            if presence == ResourceState.UNKNOWN:
                return False, "关闭后无法确认系统 TUN 状态，请手动检查网络适配器与进程"
            if presence == ResourceState.PRESENT and ownership == Ownership.FOREIGN:
                return True, "本实例 TUN 已关闭（注意：检测到其他未登记的 sing-box 进程，已保持原状）"
            return True, "TUN 已关闭"

    def off(self):
        return self.off_elevated()

    def _cleanup_routes(self, elevated=False):
        return run_stop_tun(
            elevated_runas=None,
            timeout=20,
            state_path=self.state_path,
        )
