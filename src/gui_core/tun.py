# -*- coding: utf-8 -*-
"""TUN 全局模式（实验性）。

【这个文件是干什么的】
    管理可选的“TUN 全局模式”：启动 sing-box 创建一个虚拟网卡，把系统里大部分程序的流量
    都接管过来，再转给本机 7000 端口的 SOCKS5 聚合器，从而进入 DNS 隧道。

【TUN 和普通代理模式的区别】
    - 普通模式：只有你手动设置了代理（浏览器、系统代理）的程序才走隧道。
    - TUN 模式：在系统网络层接管流量，不读代理设置的程序（游戏、命令行工具等）也会走隧道。
    代价是要改系统路由，必须用管理员权限运行，出问题时影响面也更大，所以标记为实验性。

【为什么要状态文件和看门狗】
    TUN 改了系统网络。如果 GUI 被强制结束或崩溃，sing-box 可能残留，系统网络就会一直被接管。
    所以启动时把 sing-box 的 PID、代际号、instance_id 写进 src/_logs/.tun_state.json，
    并启动 tun_guard.py 盯着 GUI 进程；GUI 异常退出时由看门狗按状态文件核对身份后再清理。

安全原则：
- 仅在已提权（管理员）进程内管理单一受控生命周期，拒绝从普通权限窗口拉起无法接管的独立提权实例；
- 仅当正式配置文件 src/singbox-tun-global.json 存在时才允许启动，绝不回退到示例配置；
- 使用跨进程互斥锁（<state_path>.lock）与唯一 UUID instance_id 保护 .tun_state.json，
  拒绝静默覆盖其他活动实例的状态文件；
- 启动前先持久化 status="starting"，拉起 sing-box 并确认存活后写入 pid / process_start_time / status="running"；
  若看门狗拉起失败，显式报告降级告警而非普通完全成功；
- 关闭时先终止本实例持有的进程并确认 poll() is not None，调用 stop-tun.ps1 传入预期代际与 instance_id，
  并在后置 self.state() 确认非 UNKNOWN 且非 OWNED 后才在锁内删除状态文件；
- 统一按 sing-box.exe 与 sing_box.exe 查询，不按 Wintun / sing-tun 名称盲删第三方虚拟网卡。
"""
from __future__ import annotations

import os
import sys
import threading
import time
import uuid

from gui_core.config import (
    AGG_PORT, SINGBOX_EXE, STOP_TUN, TUN_CONF, TUN_GUARD_SCRIPT,
)
from gui_core.probes import socks_ok
from gui_core.proc import (
    Ownership, ResourceState, SINGBOX_IMAGES, cleanup_tun_adapter,
    confirmed_exited, get_process_start_time_iso, is_admin,
    pids_by_images_state, popen, run_stop_tun, tun_adapter_state,
)
from gui_core.tunnel import GenerationGuard

try:
    # 状态文件的读写函数来自 src/tun_guard.py。导入失败时提供一组“拒绝操作”的替代函数，
    # 保证不会在缺少校验逻辑的情况下继续启动 TUN。
    from tun_guard import STATE as DEFAULT_STATE_PATH
    from tun_guard import (
        read_tun_state, should_cleanup_for_generation, tun_state_lock,
        write_tun_generation,
    )
except ImportError:
    DEFAULT_STATE_PATH = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "_logs", ".tun_state.json",
    )

    def read_tun_state(_state_path=DEFAULT_STATE_PATH):
        return None

    def should_cleanup_for_generation(_gen, **_kw):
        return False

    def tun_state_lock(_state_path=DEFAULT_STATE_PATH, **_kw):
        raise RuntimeError("tun_guard module is unavailable")

    def write_tun_generation(_gen, **_kw):
        raise RuntimeError("tun_guard module is unavailable")


class Tun:
    """TUN 全局模式（单一受控管理员生命周期，跨进程互斥锁 + instance_id 保护）。"""

    def __init__(self, log, state_path=None):
        self.log = log
        self.proc = None
        self.guard = None
        self.instance_id = None
        self.state_path = state_path or DEFAULT_STATE_PATH
        self.gen_guard = GenerationGuard()
        self._lock = threading.RLock()

    @property
    def generation(self):
        return self.gen_guard.current

    # 检查 TUN 需要的三个文件是否齐全，返回缺少的名字列表。
    # 提示缺少“正式 TUN 配置”时：把 src/singbox-tun-global.example.json 复制为
    # src/singbox-tun-global.json，并把里面的 203.0.113.10 换成你的真实地址。
    def ready_files(self):
        miss = []
        for name, p in (("sing-box", SINGBOX_EXE), ("正式 TUN 配置", TUN_CONF),
                        ("tun_guard", TUN_GUARD_SCRIPT)):
            if not os.path.isfile(p):
                miss.append(name)
        return miss

    def _remove_state_if_matching(self, gen, inst_id):
        """调用方已持有 tun_state_lock；仅当状态仍属于 (gen, inst_id) 时删除，失败时显式记录并返回错误。"""
        if should_cleanup_for_generation(gen, state_path=self.state_path, expected_instance_id=inst_id):
            try:
                if os.path.isfile(self.state_path):
                    os.remove(self.state_path)
            except OSError as e:
                self.log("[WARN] 删除 TUN 状态文件失败 (%s): %s" % (self.state_path, e))
                return False, str(e)
        return True, ""

    # 开启 TUN。返回 (是否成功, 说明文字)。下面每一步失败都会尽量把已写入的状态清理干净。
    def on(self, socks_port=AGG_PORT):
        with self._lock:
            # 普通权限直接拒绝，并明确告诉你没有改动系统网络。要用 TUN：关闭 GUI，
            # 以管理员身份打开终端，运行 pythonw.exe src\tunnel_gui.py。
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

            # TUN 会把系统流量都导向 7000。如果隧道本身没通就开 TUN，会导致整台电脑上不了网，
            # 所以先确认 7000 能完成 SOCKS5 握手。正确顺序：先「启动」隧道，再「开启 TUN」。
            # 隧道必须先通（SOCKS 握手，不只是端口开着）
            if not socks_ok(socks_port, timeout=2.0):
                return False, "隧道未就绪，请先启动隧道"

            try:
                lock_ctx = tun_state_lock(self.state_path, timeout=5.0)
            except Exception as e:
                return False, "无法初始化 TUN 跨进程锁: %s" % e

            try:
                with lock_ctx:
                    # 状态文件已存在，说明上一次 TUN 可能没清理干净，或者另一个实例正在运行。
                    # 这时拒绝覆盖，避免丢失上一次的记录。处理方法见 docs/CODE_WALKTHROUGH.md 的排查部分。
                    if os.path.exists(self.state_path):
                        existing = read_tun_state(self.state_path)
                        if existing is not None:
                            return (
                                False,
                                "检测到已有活动或未清理的 TUN 状态文件 (instance_id=%s, gen=%s, status=%s)，"
                                "拒绝覆盖；请先关闭现有实例或手动核查清理。" % (
                                    existing.get("instance_id"),
                                    existing.get("generation"),
                                    existing.get("status"),
                                ),
                            )
                        return (
                            False,
                            "检测到损坏或无法识别的 TUN 状态文件 (%s)，拒绝覆盖；请先手动核查清理。" % self.state_path,
                        )

                    gen = self.gen_guard.next_generation()
                    inst_id = str(uuid.uuid4())
                    try:
                        write_tun_generation(
                            gen,
                            state_path=self.state_path,
                            instance_id=inst_id,
                            # 先写 status=starting（此时还没有 PID）。万一在 sing-box 刚启动时程序崩溃，
                            # 也能从状态文件看出“启动到一半”，清理脚本遇到 starting 状态不会盲目结束进程。
                            status="starting",
                            exe_path=SINGBOX_EXE,
                        )
                    except Exception as e:
                        return False, "无法写入 TUN 初始状态文件，已中止启动: %s" % e

                    self.log("启动 TUN ...")
                    try:
                        # 启动 sing-box，使用正式配置 src/singbox-tun-global.json。
                        proc = popen([SINGBOX_EXE, "run", "-c", TUN_CONF])
                    except Exception as e:
                        rm_ok, rm_err = self._remove_state_if_matching(gen, inst_id)
                        extra = "" if rm_ok else "（清理状态文件失败: %s）" % rm_err
                        return False, "sing-box 启动失败: %s%s" % (e, extra)

                    # 等 1.5 秒看 sing-box 是否立刻退出；配置写错或权限不足时它通常会马上退出。
                    time.sleep(1.5)
                    if confirmed_exited(proc):
                        rm_ok, rm_err = self._remove_state_if_matching(gen, inst_id)
                        extra = "" if rm_ok else "（清理状态文件失败: %s）" % rm_err
                        return False, "sing-box 立即退出（配置或权限问题）%s" % extra

                    # 记录启动时间，用于以后识别 PID 是否被别的进程重复使用。
                    start_iso = get_process_start_time_iso(proc.pid)
                    try:
                        write_tun_generation(
                            gen,
                            state_path=self.state_path,
                            pid=proc.pid,
                            instance_id=inst_id,
                            status="running",
                            process_start_time=start_iso,
                            exe_path=SINGBOX_EXE,
                        )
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
                            self.instance_id = inst_id
                            return False, "无法更新 TUN 运行状态文件且未能确认终止 sing-box，已保留进程句柄: %s" % e
                        rm_ok, rm_err = self._remove_state_if_matching(gen, inst_id)
                        extra = "" if rm_ok else "（清理状态文件失败: %s）" % rm_err
                        return False, "无法更新 TUN 运行状态文件，已中止启动并终止 sing-box: %s%s" % (e, extra)

                    self.proc = proc
                    self.instance_id = inst_id
            except TimeoutError as e:
                return False, "等待 TUN 跨进程锁超时，已中止启动: %s" % e

            # 看门狗参数：--parent 是 GUI 自己的 PID；--generation 和 --instance-id 标明这次启动的身份。
            # 释放跨进程锁后再启动看门狗，避免子进程竞争同一把锁
            guard_ok = True
            # 守护进程监听当前 GUI 进程 PID（仅当 GUI 异常崩溃退出时由看门狗接管最终状态提交，
            # 正常关闭时由 GUI Tun.off() 作为唯一最终状态提交者，彻底避免跨进程竞争）。
            try:
                self.guard = popen([
                    sys.executable, TUN_GUARD_SCRIPT,
                    "--parent", str(os.getpid()),
                    "--generation", str(gen),
                    "--instance-id", inst_id,
                    "--state-file", self.state_path,
                ])
            except Exception as e:
                guard_ok = False
                self.log("[WARN] 看门狗启动失败: %s" % e)

            if not guard_ok:
                msg = "TUN 已启动（警告：看门狗启动失败，退出时请手动确认清理）"
                self.log("[WARN] %s (PID %d, gen=%d, inst=%s)" % (msg, self.proc.pid, gen, inst_id))
                return True, msg

            self.log("TUN 已启动 (PID %d, gen=%d, inst=%s)" % (self.proc.pid, gen, inst_id))
            return True, "TUN 已启动"

    # 返回 (是否存在, 归属)。本实例持有的 sing-box 还活着 -> OWNED；
    # 否则查系统里有没有 sing-box：有 -> FOREIGN（别人的，不动），没有 -> ABSENT，查不到 -> UNKNOWN。
    def state(self):
        """返回 (ResourceState, Ownership)，严格区分本实例、外部实例与查询未知。"""
        with self._lock:
            if self.proc is not None and not confirmed_exited(self.proc):
                return ResourceState.PRESENT, Ownership.OWNED
        proc_state, _ = pids_by_images_state(SINGBOX_IMAGES, timeout=5)
        if proc_state == ResourceState.PRESENT:
            return ResourceState.PRESENT, Ownership.FOREIGN
        if proc_state == ResourceState.ABSENT:
            return ResourceState.ABSENT, Ownership.ABSENT
        return ResourceState.UNKNOWN, Ownership.UNKNOWN

    def singbox_pids_state(self):
        """查询 sing-box.exe / sing_box.exe 状态，返回 (ResourceState, pids)。"""
        with self._lock:
            if self.proc is not None and not confirmed_exited(self.proc):
                return ResourceState.PRESENT, [self.proc.pid]
        return pids_by_images_state(SINGBOX_IMAGES, timeout=5)

    def singbox_pids(self):
        """只读返回检测到的 sing-box PID 列表（查询失败返回空列表）。"""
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
        """通过 stop-tun.ps1 --tun-only 执行受控清理，传入预期代际与 instance_id。"""
        return cleanup_tun_adapter(
            stop_tun=STOP_TUN,
            timeout=25,
            state_path=self.state_path,
            expected_gen=self.generation if self.generation > 0 else None,
            expected_instance_id=self.instance_id,
        )

    # 关闭 TUN 的实际实现。顺序：核对状态文件归属 -> 结束本实例 sing-box -> 调 stop-tun.ps1 校验
    # -> 再确认系统状态 -> 最后才删除状态文件。任何一步不确定都保留状态文件，方便事后人工检查。
    def off_elevated(self):
        """关闭本实例持有的 TUN，并运行受控的 stop-tun.ps1 --tun-only 校验。

        契约：
        - 绝不在清理完成前用无 pid 的状态覆盖 .tun_state.json；
        - 仅当 self.proc 确认退出（poll() is not None）后才清空 self.proc；
        - 传入 -ExpectedGeneration 与 -ExpectedInstanceId 给 stop-tun.ps1；
        - 仅当 stop-tun.ps1 返回 0 且后置 self.state() 确认非 UNKNOWN / OWNED 后，
          才重新加锁核验匹配并删除状态文件。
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

            exp_gen = self.generation if self.generation > 0 else None
            exp_inst = self.instance_id
            if state_exists:
                try:
                    with tun_state_lock(self.state_path, timeout=5.0):
                        st_disk = read_tun_state(self.state_path)
                        if st_disk is None:
                            return False, "TUN 状态文件损坏或格式不受支持，已保留状态文件并拒绝自动清理"
                        if exp_gen is None or exp_inst is None:
                            # GUI 重启后内存里没有上次的代际号和 instance_id，这时以磁盘上状态文件记录的为准。
                            # 允许重启后的管理员会话显式接管并校验磁盘有效状态
                            exp_gen = st_disk["generation"]
                            exp_inst = st_disk["instance_id"]
                        elif st_disk["generation"] != exp_gen or st_disk["instance_id"] != exp_inst:
                            return (
                                False,
                                "TUN 状态文件归属已变更（磁盘 gen=%s/inst=%s，本实例 gen=%s/inst=%s），"
                                "拒绝跨实例清理" % (
                                    st_disk["generation"], st_disk["instance_id"], exp_gen, exp_inst
                                ),
                            )
                except TimeoutError as e:
                    return False, "等待 TUN 跨进程锁超时，已保留状态文件: %s" % e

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
                script_ok = self._cleanup_routes(
                    elevated=False,
                    expected_gen=exp_gen,
                    expected_instance_id=exp_inst,
                )
                if not script_ok:
                    return (
                        False,
                        "stop-tun.ps1 未成功完成，已保留状态文件，请查看 src\\.stop-tun.log",
                    )

            # 关键：后置状态确认必须在删除 .tun_state.json 之前完成！
            presence, ownership = self.state()
            if presence == ResourceState.UNKNOWN:
                return False, "关闭后无法确认系统 TUN 状态，已保留状态文件，请手动检查网络适配器与进程"
            if presence == ResourceState.PRESENT and ownership == Ownership.OWNED:
                return False, "关闭后本实例 TUN 进程仍在运行，已保留状态文件"

            if state_exists:
                try:
                    with tun_state_lock(self.state_path, timeout=5.0):
                        if not should_cleanup_for_generation(
                            exp_gen, state_path=self.state_path, expected_instance_id=exp_inst
                        ):
                            return False, "关闭期间 TUN 状态文件发生并发变更，未删除状态文件"
                        try:
                            if os.path.isfile(self.state_path):
                                os.remove(self.state_path)
                        except OSError as e:
                            return False, "TUN 已停止但删除状态文件失败: %s" % e
                except TimeoutError as e:
                    return False, "删除 TUN 状态文件时等待跨进程锁超时: %s" % e

            # 仅在确认关闭、后置状态验证通过并清理状态后推进内存代际
            self.instance_id = None
            self.gen_guard.next_generation()

            if presence == ResourceState.PRESENT and ownership == Ownership.FOREIGN:
                return True, "本实例 TUN 已关闭（注意：检测到其他未登记的 sing-box 进程，已保持原状）"
            return True, "TUN 已关闭"

    def off(self):
        return self.off_elevated()

    def _cleanup_routes(self, elevated=False, expected_gen=None, expected_instance_id=None):
        return run_stop_tun(
            elevated_runas=None,
            timeout=20,
            state_path=self.state_path,
            expected_gen=expected_gen,
            expected_instance_id=expected_instance_id,
        )
