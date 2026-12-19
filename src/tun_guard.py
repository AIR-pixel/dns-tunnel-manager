#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tun_guard.py -- TUN 全局模式的看门狗与清理（含代际防误杀）

问题：
  1. sing-box TUN 以管理员权限运行，用户直接关窗口 / 任务管理器强杀后，
     Wintun 网卡、路由、DNS 可能残留，机器断网。
  2. 用户快速重启 TUN 时，旧代际 N 的看门狗可能在新代际 N+1 刚启动后才感知到
     旧 sing-box 退出，若盲目执行清理会误伤新拉起的 TUN。

做法：
  独立看门狗（管理员）监控 sing-box 进程是否存在，并绑定启动代际号（--generation）；
  sing-box 退出/被杀后，先核对状态文件中的当前代际号：
  - 若代际号已更新（current > my_generation），说明已有新代际接管，直接跳过清理退出；
  - 若仍为当前代际，才调用 stop-tun.ps1 --tun-only 清理 TUN 路由/DNS/适配器。

用法：
    python tun_guard.py --watch-name sing-box --generation 1
    python tun_guard.py --parent 1234
"""

import argparse
import ctypes
import json
import os
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
try:
    from gui_core.config import CLIENT_DIR as HERE
    from gui_core.config import CREATE_NO_WINDOW, STOP_TUN as STOP_PS1
except ImportError:
    HERE = _HERE
    STOP_PS1 = os.path.join(HERE, "scripts", "stop-tun.ps1")
    CREATE_NO_WINDOW = 0x08000000

try:
    from gui_core.tunnel import GenerationGuard
except ImportError:
    import threading

    class GenerationGuard:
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


STATE = os.path.join(HERE, "_logs", ".tun_state.json")
LOG = os.path.join(HERE, "_logs", "tun_guard.log")
IS_WIN = os.name == "nt"

if IS_WIN:
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD


def log(msg):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write("[{}] {}\n".format(time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


def write_tun_generation(gen, state_path=STATE):
    """原子写入当前 TUN 代际号，供跨进程看门狗核对。"""
    parent = os.path.dirname(os.path.abspath(state_path))
    os.makedirs(parent, exist_ok=True)
    payload = json.dumps({
        "generation": int(gen),
        "updated_at": time.time(),
    }, ensure_ascii=False)
    fd, tmp_path = tempfile.mkstemp(prefix=".tun_state_", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
        os.replace(tmp_path, state_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def read_tun_generation(state_path=STATE):
    """读取当前 TUN 代际号；状态文件缺失或损坏时返回 None。"""
    if not state_path or not os.path.isfile(state_path):
        return None
    try:
        with open(state_path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and "generation" in data:
            return int(data["generation"])
    except Exception:
        return None
    return None


def should_cleanup_for_generation(expected_gen, state_path=STATE):
    """判断代际 expected_gen 的看门狗是否仍有权执行清理。

    - expected_gen <= 0：兼容未传代际号的旧用法，允许清理。
    - 状态文件不存在：允许清理（可能已被提前删除或异常退出）。
    - 状态文件记录的代际号 != expected_gen：说明已有新代际启动/停止，禁止旧看门狗误伤。
    """
    expected = int(expected_gen)
    if expected <= 0:
        return True
    current = read_tun_generation(state_path)
    if current is None:
        return True
    return current == expected


def pid_alive(pid):
    if not pid:
        return False
    try:
        h = _k32.OpenProcess(0x1000 | 0x00100000, False, int(pid))
        if not h:
            return False
        try:
            return _k32.WaitForSingleObject(h, 0) != 0
        finally:
            _k32.CloseHandle(h)
    except Exception:
        return False


def find_singbox_pids():
    """Return PIDs of sing-box / sing_box processes."""
    if not IS_WIN:
        return []
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-Process -Name 'sing-box','sing_box' -ErrorAction SilentlyContinue | "
             "ForEach-Object { $_.Id }"],
            capture_output=True, text=True, errors="replace",
            creationflags=CREATE_NO_WINDOW, timeout=20)
        return [int(x) for x in r.stdout.split() if x.strip().isdigit()]
    except Exception:
        return []


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def cleanup():
    """调用 stop-tun.ps1 --tun-only 清理 TUN 路由/DNS/适配器"""
    if not os.path.exists(STOP_PS1):
        log("stop-tun.ps1 not found")
        return
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-File", STOP_PS1, "--tun-only"],
            capture_output=True, text=True, errors="replace",
            creationflags=CREATE_NO_WINDOW, timeout=180)
        log("stop-tun --tun-only rc={}".format(r.returncode))
    except Exception as e:
        log("cleanup failed: {}".format(e))


def guarded_cleanup(expected_gen, state_path=STATE, cleanup_fn=None):
    """带代际校验的清理入口：仅当代际未过期时执行 cleanup_fn 并移除状态文件。"""
    if not should_cleanup_for_generation(expected_gen, state_path=state_path):
        log("stale generation {} != current {}, skip cleanup".format(
            expected_gen, read_tun_generation(state_path)))
        return False
    (cleanup_fn or cleanup)()
    if should_cleanup_for_generation(expected_gen, state_path=state_path):
        try:
            os.remove(state_path)
        except Exception:
            pass
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--parent", type=int, default=0)
    ap.add_argument("--watch-name", default="",
                    help="watch process by name (e.g. sing-box); exits when it disappears")
    ap.add_argument("--wait-start", type=int, default=60,
                    help="seconds to wait for watched process to appear")
    ap.add_argument("--generation", type=int, default=0,
                    help="launch generation token; stale watchdogs skip cleanup")
    ap.add_argument("--state-file", default=STATE,
                    help="path to generation state file")
    args = ap.parse_args()

    log("guard start parent={} watch={} gen={} admin={}".format(
        args.parent, args.watch_name, args.generation, is_admin()))

    if args.parent:
        while pid_alive(args.parent):
            time.sleep(2)
        log("parent {} gone".format(args.parent))
    elif args.watch_name:
        deadline = time.time() + args.wait_start
        pids = []
        while time.time() < deadline:
            pids = find_singbox_pids()
            if pids:
                break
            time.sleep(1)
        if not pids:
            log("watched process never appeared")
            return 0
        log("watching sing-box pids {}".format(pids))
        # wait until none of the watched pids remain
        while True:
            time.sleep(2)
            if not any(pid_alive(p) for p in pids):
                break
        log("sing-box exited")
    else:
        log("no --parent or --watch-name given")
        return 1

    guarded_cleanup(args.generation, state_path=args.state_file)
    log("guard exit")
    return 0


if __name__ == "__main__":
    sys.exit(main())
