#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tun_guard.py -- TUN 全局模式的看门狗与清理（含代际防误杀，fail-closed）

安全原则：
  1. 状态文件缺失、损坏、格式无效、version 不匹配或代际号非法时，默认拒绝执行清理（fail-closed）。
  2. 仅当 --generation 为严格正整数且与状态文件中记录的代际号一致时，
     才允许调用 stop-tun.ps1 --tun-only（并显式传入相同的 -StatePath）。
  3. 清理回调必须显式返回 True（None/0/False 均视为失败）；仅当清理成功且状态文件成功删除时返回 True。

用法：
    python tun_guard.py --parent 1234 --generation 1
    python tun_guard.py --watch-name sing-box --generation 1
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
from enum import Enum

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


class CleanupResult(str, Enum):
    """TUN 清理结果的显式枚举，避免静默把未知或部分失败折叠为成功。"""
    SUCCESS = "success"
    NOTHING_OWNED = "nothing_owned"
    OWNERSHIP_UNKNOWN = "ownership_unknown"
    PARTIAL_FAILURE = "partial_failure"
    STATE_UNAVAILABLE = "state_unavailable"


STATE = os.path.join(HERE, "_logs", ".tun_state.json")
LOG = os.path.join(HERE, "_logs", "tun_guard.log")
IS_WIN = os.name == "nt"
STATE_VERSION = 1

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


def _parse_positive_int(val):
    """严格正整数检查：拒绝 bool、float、str 与 <= 0。"""
    if type(val) is int and val > 0:
        return val
    return None


def write_tun_generation(gen, state_path=STATE, pid=None):
    """原子写入当前 TUN 状态与代际号，供跨进程看门狗与清理脚本核对。

    写入失败或参数非法时向上抛出 OSError/ValueError，绝不静默吞错。
    """
    gen_int = _parse_positive_int(gen)
    if gen_int is None:
        raise ValueError("generation must be a positive integer")
    body = {
        "version": STATE_VERSION,
        "generation": gen_int,
        "updated_at": time.time(),
    }
    if pid is not None:
        pid_int = _parse_positive_int(pid)
        if pid_int is None:
            raise ValueError("pid must be a positive integer")
        body["pid"] = pid_int

    parent = os.path.dirname(os.path.abspath(state_path))
    os.makedirs(parent, exist_ok=True)
    payload = json.dumps(body, ensure_ascii=False)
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


def read_tun_state(state_path=STATE):
    """读取并严格校验完整 TUN 状态字典；缺失、损坏、version 不匹配或字段非法时返回 None。"""
    if not state_path or not os.path.isfile(state_path):
        return None
    try:
        with open(state_path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return None
    if type(data) is not dict:
        return None
    version = data.get("version")
    if type(version) is not int or version != STATE_VERSION:
        return None
    gen = _parse_positive_int(data.get("generation"))
    if gen is None:
        return None
    if "pid" in data and data["pid"] is not None:
        if _parse_positive_int(data["pid"]) is None:
            return None
    return data


def read_tun_generation(state_path=STATE):
    """读取当前 TUN 代际号；状态文件缺失、损坏或非法时返回 None。"""
    data = read_tun_state(state_path)
    if not data:
        return None
    return data["generation"]


def should_cleanup_for_generation(expected_gen, state_path=STATE):
    """判断代际 expected_gen 的看门狗是否有权执行清理（严格 fail-closed）。

    - expected_gen 非法（非严格正整数）：拒绝清理（返回 False）。
    - 状态文件不存在、损坏、version 不匹配或不可读：拒绝清理（返回 False）。
    - 状态文件记录的代际号 != expected_gen：说明已有新代际接管，拒绝清理。
    """
    expected = _parse_positive_int(expected_gen)
    if expected is None:
        return False
    current = read_tun_generation(state_path)
    if current is None:
        return False
    return current == expected


def pid_alive(pid):
    if not pid or not IS_WIN:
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
    """Return PIDs of sing-box / sing_box processes, or None on query error."""
    if not IS_WIN:
        return None
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "$ErrorActionPreference = 'Stop'; "
             "@(Get-Process -Name 'sing-box','sing_box' -ErrorAction SilentlyContinue) | "
             "ForEach-Object { $_.Id }"],
            capture_output=True, text=True, errors="replace",
            creationflags=CREATE_NO_WINDOW, timeout=20)
        if r.returncode != 0:
            return None
        return [int(x) for x in r.stdout.split() if x.strip().isdigit()]
    except Exception:
        return None


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def cleanup_with_result(state_path=STATE):
    """调用 stop-tun.ps1 --tun-only 执行受控清理，返回 CleanupResult。"""
    if not os.path.exists(STOP_PS1):
        log("stop-tun.ps1 not found")
        return CleanupResult.STATE_UNAVAILABLE
    cmd = [
        "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
        "-File", STOP_PS1, "-StatePath", os.path.abspath(state_path), "--tun-only",
    ]
    try:
        r = subprocess.run(
            cmd,
            capture_output=True, text=True, errors="replace",
            creationflags=CREATE_NO_WINDOW, timeout=180)
        log("stop-tun --tun-only rc={}".format(r.returncode))
        if r.returncode != 0 and r.stderr:
            log("stop-tun stderr: {}".format(r.stderr.strip()[:300]))
        if r.returncode == 0:
            return CleanupResult.SUCCESS
        if r.returncode == 3:
            return CleanupResult.OWNERSHIP_UNKNOWN
        if r.returncode == 10:
            return CleanupResult.STATE_UNAVAILABLE
        return CleanupResult.PARTIAL_FAILURE
    except Exception as e:
        log("cleanup failed: {}".format(e))
        return CleanupResult.PARTIAL_FAILURE


def cleanup(state_path=STATE):
    """调用 stop-tun.ps1 --tun-only 执行受控清理，仅退出码为 0 时返回 True。"""
    return cleanup_with_result(state_path=state_path) == CleanupResult.SUCCESS


def guarded_cleanup(expected_gen, state_path=STATE, cleanup_fn=None):
    """带代际校验的清理入口（fail-closed）：
    仅当代际严格匹配时执行 cleanup_fn；
    仅当 cleanup_fn 显式返回 True（或 CleanupResult.SUCCESS / NOTHING_OWNED）
    且状态文件删除成功时返回 True。
    """
    if not should_cleanup_for_generation(expected_gen, state_path=state_path):
        log("skip cleanup (fail-closed): expected={} current={}".format(
            expected_gen, read_tun_generation(state_path)))
        return False
    fn = cleanup_fn if cleanup_fn is not None else (lambda: cleanup(state_path=state_path))
    res = fn()
    succeeded = (res is True) or (res in (CleanupResult.SUCCESS, CleanupResult.NOTHING_OWNED))
    if not succeeded:
        log("cleanup did not confirm success (res={!r}); preserving state file {}".format(res, state_path))
        return False
    if should_cleanup_for_generation(expected_gen, state_path=state_path):
        try:
            os.remove(state_path)
        except OSError as e:
            log("failed to remove state file {}: {}".format(state_path, e))
            return False
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--parent", type=int, default=0)
    ap.add_argument("--watch-name", default="",
                    help="watch process by name (e.g. sing-box); exits when it disappears")
    ap.add_argument("--wait-start", type=int, default=60,
                    help="seconds to wait for watched process to appear")
    ap.add_argument("--generation", type=int, default=0,
                    help="launch generation token (must be > 0); stale/missing state skips cleanup")
    ap.add_argument("--state-file", default=STATE,
                    help="path to generation state file")
    args = ap.parse_args()

    log("guard start parent={} watch={} gen={} admin={}".format(
        args.parent, args.watch_name, args.generation, is_admin()))

    if _parse_positive_int(args.generation) is None:
        log("invalid or missing --generation; refusing to arm watchdog")
        return 1

    if args.parent:
        while pid_alive(args.parent):
            time.sleep(2)
        log("parent {} gone".format(args.parent))
    elif args.watch_name:
        deadline = time.time() + args.wait_start
        pids = []
        while time.time() < deadline:
            found = find_singbox_pids()
            if found:
                pids = found
                break
            time.sleep(1)
        if not pids:
            log("watched process never appeared")
            return 0
        log("watching sing-box pids {}".format(pids))
        while True:
            time.sleep(2)
            if not any(pid_alive(p) for p in pids):
                break
        log("sing-box exited")
    else:
        log("no --parent or --watch-name given")
        return 1

    ok = guarded_cleanup(args.generation, state_path=args.state_file)
    log("guard exit ok={}".format(ok))
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
