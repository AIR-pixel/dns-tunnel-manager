#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tun_guard.py -- TUN 全局模式的看门狗与清理（跨进程锁 + 代际 + instance_id 校验，fail-closed）

安全原则：
  1. 跨进程共享 <state_path>.lock 互斥锁，所有状态读写、删除与 stop-tun.ps1 均受锁保护。
  2. 状态文件缺失、损坏、格式无效、version 不匹配、缺少合法 instance_id 或代际号非法时，
     默认拒绝执行清理（fail-closed）。
  3. 仅当 --generation 为严格正整数、--instance-id 非空且两者均与状态文件一致时，
     才允许调用 stop-tun.ps1 -StatePath ... -ExpectedGeneration ... -ExpectedInstanceId ... --tun-only。
  4. pid_alive() 返回三态（True / False / None=UNKNOWN）；查询未知时绝不触发破坏性清理。
  5. 清理回调必须显式返回 bool True 或 CleanupResult.SUCCESS / NOTHING_OWNED
     （绝不接受普通字符串、None、0、False）；仅当清理成功且在锁内再次核验匹配并成功删除状态文件时返回 True。

用法：
    python tun_guard.py --parent 1234 --generation 1 --instance-id <uuid>
【这个文件是干什么的】
    TUN 全局模式的看门狗。GUI 开启 TUN 后会自动启动本脚本，它每 2 秒检查一次 GUI 进程是否还活着。
    如果 GUI 崩溃或被强制结束，它会调用 src/scripts/stop-tun.ps1，只关闭属于这一次启动的 sing-box，
    避免虚拟网卡一直接管系统流量。正常关闭 GUI 时由 GUI 自己先清理并删除状态文件，看门狗不会重复清理。
    本文件还提供状态文件 src/_logs/.tun_state.json 的读写和跨进程锁，供 gui_core/tun.py 共用。

【操作提示】
    不要手动运行。TUN 出问题时先看 src/_logs/tun_guard.log 和 src/.stop-tun.log。
    不要为了重新开始而直接删除 src/_logs/.tun_state.json，里面记录着需要关闭的进程身份。

"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid
from ctypes import wintypes
from enum import Enum
from typing import Any, Callable, Dict, Iterator, List, Optional, Union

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

    # 找不到 gui_core.tunnel 时使用的后备实现，功能和 gui_core/tunnel.py 里的同名类相同。
    class GenerationGuard:
        def __init__(self, initial: int = 0) -> None:
            self._lock = threading.Lock()
            self._gen = int(initial)

        @property
        def current(self) -> int:
            with self._lock:
                return self._gen

        def next_generation(self) -> int:
            with self._lock:
                self._gen += 1
                return self._gen

        def is_current(self, gen: int) -> bool:
            with self._lock:
                return int(gen) == self._gen


class CleanupResult(str, Enum):
    """TUN 清理结果的显式枚举，避免静默把未知或部分失败折叠为成功。"""
    SUCCESS = "success"
    NOTHING_OWNED = "nothing_owned"
    OWNERSHIP_UNKNOWN = "ownership_unknown"
    PARTIAL_FAILURE = "partial_failure"
    STATE_UNAVAILABLE = "state_unavailable"


# STATE 记录当前 TUN 实例的身份，LOG 是看门狗日志。
# 如果修改状态文件格式或 STATE_VERSION，必须同步修改 src/scripts/stop-tun.ps1 的校验逻辑。
STATE = os.path.join(HERE, "_logs", ".tun_state.json")
LOG = os.path.join(HERE, "_logs", "tun_guard.log")
IS_WIN = os.name == "nt"
STATE_VERSION = 2
VALID_STATE_STATUSES = ("starting", "running")

if IS_WIN:
    # Windows 上直接用 ctypes 调用 kernel32 查询进程，不必每次启动一个 PowerShell。
    # 先声明参数和返回类型，避免 64 位系统上句柄被截断。
    import msvcrt
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD
else:
    import fcntl


# 追加写日志。写日志失败不应导致看门狗退出，所以忽略写入错误。
def log(msg: str) -> None:
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write("[{}] {}\n".format(time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


MAX_INT32 = 2147483647
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _parse_positive_int(val: Any) -> Optional[int]:
    """严格 32 位正整数检查（1..2147483647），与 PowerShell [int] 契约对齐。"""
    if type(val) is int and 1 <= val <= MAX_INT32:
        return val
    return None


# 只接受非空字符串，返回去掉首尾空白后的内容；其他情况返回 None。
def _parse_nonempty_str(val: Any) -> Optional[str]:
    if type(val) is str:
        s = val.strip()
        if s:
            return s
    return None


def _parse_uuid(val: Any) -> Optional[str]:
    """严格校验标准 UUID 字符串格式（与 stop-tun.ps1 对齐）。"""
    s = _parse_nonempty_str(val)
    if s is None or not _UUID_RE.match(s):
        return None
    return s.lower()


# 锁文件 = 状态文件路径 + ".lock"，GUI、看门狗和 stop-tun.ps1 共用。
# 磁盘上留着 .lock 文件是正常的，锁由操作系统管理，进程退出会自动释放。
# 不要在程序运行时删除锁文件，否则两个进程可能锁住不同的文件，失去互斥作用。
def state_lock_path(state_path: str = STATE) -> str:
    return os.path.abspath(state_path) + ".lock"


@contextmanager
def tun_state_lock(state_path: str = STATE, timeout: float = 10.0) -> Iterator[str]:
    """操作系统内核托管的跨进程文件句柄锁（Windows msvcrt.locking / POSIX fcntl.flock）。

    与 stop-tun.ps1 的 FileMode.OpenOrCreate + FileShare.None 共用 <state_path>.lock：
    进程异常崩溃时内核自动释放文件锁，磁盘残留文件绝不会卡死后续恢复。
    """
    lock_path = state_lock_path(state_path)
    parent = os.path.dirname(lock_path)
    os.makedirs(parent, exist_ok=True)
    deadline = time.monotonic() + max(0.05, float(timeout))
    fd: Optional[int] = None
    locked = False
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR)
        while True:
            try:
                if IS_WIN:
                    os.lseek(fd, 0, os.SEEK_SET)
                    # 非阻塞尝试加锁，失败后每 0.05 秒重试，直到超时。
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        "Unable to acquire TUN state lock within %.1fs: %s" % (timeout, lock_path)
                    )
                time.sleep(0.05)

        try:
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            # 写入的 PID 和时间只供排查，不参与加锁判断。
            payload = ("pid=%d;at=%.3f\n" % (os.getpid(), time.time())).encode("utf-8")
            os.write(fd, payload)
        except OSError as e:
            log("warning: failed to write lock metadata to {}: {}".format(lock_path, e))

        yield lock_path
    finally:
        if fd is not None:
            if locked:
                try:
                    if IS_WIN:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError as e:
                    log("warning: failed to unlock {}: {}".format(lock_path, e))
            try:
                os.close(fd)
            except OSError as e:
                log("warning: failed to close lock fd for {}: {}".format(lock_path, e))


def write_tun_generation(
    gen: int,
    state_path: str = STATE,
    pid: Optional[int] = None,
    instance_id: Optional[str] = None,
    status: Optional[str] = None,
    process_start_time: Optional[str] = None,
    exe_path: Optional[str] = None,
) -> str:
    """原子写入当前 TUN 状态、代际号与 instance_id，供跨进程看门狗与清理脚本核对。

    写入失败或参数非法时向上抛出 OSError/ValueError，绝不静默吞错。
    返回写入的 instance_id。
    """
    gen_int = _parse_positive_int(gen)
    if gen_int is None:
        raise ValueError("generation must be a positive integer")

    if instance_id is None:
        inst = str(uuid.uuid4())
    else:
        inst = _parse_uuid(instance_id)
        if inst is None:
            raise ValueError("instance_id must be a valid UUID string")

    if status is None:
        st = "running" if pid is not None else "starting"
    else:
        if status not in VALID_STATE_STATUSES:
            raise ValueError("status must be one of %r" % (VALID_STATE_STATUSES,))
        st = status

    body: Dict[str, Any] = {
        "version": STATE_VERSION,
        "generation": gen_int,
        "instance_id": inst,
        "status": st,
        "updated_at": time.time(),
    }
    if pid is not None:
        pid_int = _parse_positive_int(pid)
        if pid_int is None:
            raise ValueError("pid must be a positive integer")
        body["pid"] = pid_int
    elif st == "running":
        raise ValueError("pid is required when status is 'running'")

    if process_start_time is not None:
        pst = _parse_nonempty_str(process_start_time)
        if pst is None:
            raise ValueError("process_start_time must be a non-empty string")
        body["process_start_time"] = pst
    if exe_path is not None:
        ep = _parse_nonempty_str(exe_path)
        if ep is None:
            raise ValueError("exe_path must be a non-empty string")
        body["exe_path"] = os.path.normpath(ep)

    parent = os.path.dirname(os.path.abspath(state_path))
    os.makedirs(parent, exist_ok=True)
    payload = json.dumps(body, ensure_ascii=False, allow_nan=False)
    # 先在同一目录写临时文件，再用 os.replace 整体替换，其他进程不会读到写了一半的 JSON。
    # 调用方需要自己先持有 tun_state_lock。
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
    return inst


def read_tun_state(state_path: str = STATE) -> Optional[Dict[str, Any]]:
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
    if _parse_uuid(data.get("instance_id")) is None:
        return None
    st = data.get("status")
    if st not in VALID_STATE_STATUSES:
        return None
    if "pid" in data and data["pid"] is not None:
        if _parse_positive_int(data["pid"]) is None:
            return None
    elif st == "running":
        return None
    if "process_start_time" in data and data["process_start_time"] is not None:
        if _parse_nonempty_str(data["process_start_time"]) is None:
            return None
    if "exe_path" in data and data["exe_path"] is not None:
        if _parse_nonempty_str(data["exe_path"]) is None:
            return None
    return data


def read_tun_generation(state_path: str = STATE) -> Optional[int]:
    """读取当前 TUN 代际号；状态文件缺失、损坏或非法时返回 None。"""
    data = read_tun_state(state_path)
    if not data:
        return None
    return data["generation"]


def should_cleanup_for_generation(
    expected_gen: int,
    state_path: str = STATE,
    expected_instance_id: Optional[str] = None,
) -> bool:
    """判断代际 expected_gen（及可选 expected_instance_id）是否有权执行清理（严格 fail-closed）。

    - expected_gen 非法（非严格正整数）：拒绝清理（返回 False）。
    - 状态文件不存在、损坏、version 不匹配或不可读：拒绝清理（返回 False）。
    - 状态文件记录的代际号 != expected_gen：说明已有新代际接管，拒绝清理。
    - 若传入 expected_instance_id，则必须严格等于状态文件记录的 instance_id。
    """
    expected = _parse_positive_int(expected_gen)
    if expected is None:
        return False
    data = read_tun_state(state_path)
    if not data:
        return False
    if data["generation"] != expected:
        return False
    if expected_instance_id is not None:
        want_inst = _parse_uuid(expected_instance_id)
        if want_inst is None or data["instance_id"].lower() != want_inst:
            return False
    return True


def pid_alive(pid: int) -> Optional[bool]:
    """三态 PID 存活查询：
    - True:  明确存活；
    - False: 明确不存在或已退出；
    - None:  UNKNOWN（非 Windows、权限不足 ERROR_ACCESS_DENIED 或系统调用异常）。
             调用方收到 None 时绝不可触发破坏性清理！
    """
    if _parse_positive_int(pid) is None:
        return False
    if not IS_WIN:
        return None
    try:
        ctypes.set_last_error(0)
        # 0x1000 = 查询有限进程信息，0x00100000 = 等待进程结束，只申请需要的最小权限。
        # Windows 上不能用 os.kill(pid, 0) 检查存活，因为 Windows 版 Python 的 os.kill 会直接结束进程。
        h = _k32.OpenProcess(0x1000 | 0x00100000, False, int(pid))
        if not h:
            err = ctypes.get_last_error()
            # ERROR_INVALID_PARAMETER (87) 表示目标 PID 不存在；
            # ERROR_ACCESS_DENIED (5) 或其他错误均返回 None (UNKNOWN)。
            if err == 87:
                return False
            return None
        try:
            rc = _k32.WaitForSingleObject(h, 0)
            if rc == 0:          # WAIT_OBJECT_0 -> exited
                return False
            if rc == 0x00000102:  # WAIT_TIMEOUT -> still alive
                return True
            return None
        finally:
            _k32.CloseHandle(h)
    except Exception:
        return None


# 中文说明：列出所有 sing-box 进程的 PID，查询失败返回 None。只有下面保留的 --watch-name 模式会用到。
def find_singbox_pids() -> Optional[List[int]]:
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


# 检查当前进程是否有管理员权限，这里只用于写日志。
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def cleanup_with_result(
    state_path: str = STATE,
    expected_gen: Optional[int] = None,
    expected_instance_id: Optional[str] = None,
) -> CleanupResult:
    """调用 stop-tun.ps1 --tun-only 执行受控清理，传入预期代际与 instance_id，返回 CleanupResult。"""
    if not os.path.exists(STOP_PS1):
        log("stop-tun.ps1 not found")
        return CleanupResult.STATE_UNAVAILABLE
    gen_int = _parse_positive_int(expected_gen)
    inst_str = _parse_uuid(expected_instance_id)
    if gen_int is None or inst_str is None:
        log("cleanup_with_result requires valid expected_gen and expected_instance_id")
        return CleanupResult.OWNERSHIP_UNKNOWN

    cmd = [
        "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
        "-File", STOP_PS1,
        "-StatePath", os.path.abspath(state_path),
        "-ExpectedGeneration", str(gen_int),
        "-ExpectedInstanceId", inst_str,
        "--tun-only",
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


def cleanup(
    state_path: str = STATE,
    expected_gen: Optional[int] = None,
    expected_instance_id: Optional[str] = None,
) -> bool:
    """调用 stop-tun.ps1 --tun-only 执行受控清理，仅退出码为 0 时返回 True。"""
    return cleanup_with_result(
        state_path=state_path,
        expected_gen=expected_gen,
        expected_instance_id=expected_instance_id,
    ) is CleanupResult.SUCCESS


def _is_confirmed_cleanup_success(res: Any) -> bool:
    """严格判定清理结果：仅接受 bool True 或 CleanupResult.SUCCESS / NOTHING_OWNED。

    显式排除普通字符串（如 "success"）、整数 1、None、False。
    """
    if type(res) is bool:
        return res is True
    if isinstance(res, CleanupResult):
        return res in (CleanupResult.SUCCESS, CleanupResult.NOTHING_OWNED)
    return False


def guarded_cleanup(
    expected_gen: int,
    state_path: str = STATE,
    cleanup_fn: Optional[Callable[[], Union[bool, CleanupResult, Any]]] = None,
    expected_instance_id: Optional[str] = None,
    lock_timeout: float = 10.0,
) -> bool:
    """带跨进程锁 + 代际 + instance_id 校验的清理入口（fail-closed）：
    1. 在跨进程锁内读取并校验状态文件（generation 与 instance_id）。
    2. 释放锁后调用 cleanup_fn（避免与 stop-tun.ps1 子进程持同一把锁死锁）。
    3. 仅当 cleanup_fn 显式返回 True 或 CleanupResult.SUCCESS / NOTHING_OWNED 时继续。
    4. 重新获取跨进程锁，二次核验状态文件仍匹配同一 generation 与 instance_id；
       若状态已变更（被新实例接管或已消失）则返回 False，绝不静默返回 True；
       仅当成功删除状态文件后返回 True。
    """
    try:
        with tun_state_lock(state_path, timeout=lock_timeout):
            if not should_cleanup_for_generation(
                expected_gen, state_path=state_path, expected_instance_id=expected_instance_id
            ):
                log("skip cleanup (fail-closed): expected_gen={} expected_inst={} current={}".format(
                    expected_gen, expected_instance_id, read_tun_state(state_path)))
                return False
            snap = read_tun_state(state_path)
            assert snap is not None
            matched_instance_id = snap["instance_id"]
    except TimeoutError as e:
        log("lock timeout before cleanup: {}".format(e))
        return False

    if cleanup_fn is not None:
        res = cleanup_fn()
    else:
        res = cleanup_with_result(
            state_path=state_path,
            expected_gen=expected_gen,
            expected_instance_id=expected_instance_id if expected_instance_id is not None else matched_instance_id,
        )

    if not _is_confirmed_cleanup_success(res):
        log("cleanup did not confirm success (res={!r}); preserving state file {}".format(res, state_path))
        return False

    try:
        with tun_state_lock(state_path, timeout=lock_timeout):
            if not should_cleanup_for_generation(
                expected_gen, state_path=state_path, expected_instance_id=matched_instance_id
            ):
                log("state changed concurrently during cleanup; refusing to delete and returning False")
                return False
            try:
                os.remove(state_path)
            except OSError as e:
                log("failed to remove state file {}: {}".format(state_path, e))
                return False
            return True
    except TimeoutError as e:
        log("lock timeout after cleanup while removing state: {}".format(e))
        return False


def watch_parent_until_exit(
    parent_pid: int,
    poll_interval: float = 2.0,
    pid_alive_fn: Optional[Callable[[int], Optional[bool]]] = None,
) -> Optional[bool]:
    """轮询父进程存活状态，返回：
    - False: 明确确认已退出，允许进入 guarded_cleanup；
    - None:  查询返回 UNKNOWN，严禁触发破坏性清理。
    """
    checker = pid_alive_fn or pid_alive
    while True:
        alive = checker(parent_pid)
        if alive is True:
            time.sleep(poll_interval)
            continue
        if alive is False:
            return False
        # 查不到 GUI 的状态（例如权限不足）时，不能假设 GUI 已经退出，看门狗直接退出并保留 TUN 状态。
        # UNKNOWN (None) -> abort without cleanup
        return None


# 看门狗入口。GUI 使用 --parent 模式，监视 GUI 的 PID。
# --watch-name 是保留的另一种模式：等待 sing-box 出现，再等它消失。
# 退出码：0 = 清理成功或无需继续；1 = 参数不对；2 = 清理未完成或无需清理；3 = 无法确认进程状态。
# 正常关闭 GUI 后，看门狗发现状态文件已被删除，会以 2 退出，这是预期现象。
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--parent", type=int, default=0)
    ap.add_argument("--watch-name", default="",
                    help="watch process by name (e.g. sing-box); exits when it disappears")
    ap.add_argument("--wait-start", type=int, default=60,
                    help="seconds to wait for watched process to appear")
    ap.add_argument("--generation", type=int, default=0,
                    help="launch generation token (must be > 0); stale/missing state skips cleanup")
    ap.add_argument("--instance-id", default="",
                    help="unique instance UUID recorded in .tun_state.json")
    ap.add_argument("--state-file", default=STATE,
                    help="path to generation state file")
    args = ap.parse_args()

    log("guard start parent={} watch={} gen={} inst={} admin={}".format(
        args.parent, args.watch_name, args.generation, args.instance_id, is_admin()))

    if _parse_positive_int(args.generation) is None:
        log("invalid or missing --generation; refusing to arm watchdog")
        return 1
    inst_id = _parse_uuid(args.instance_id)
    if inst_id is None:
        log("invalid or missing --instance-id; refusing to arm watchdog")
        return 1

    if args.parent:
        outcome = watch_parent_until_exit(args.parent, poll_interval=2.0)
        if outcome is None:
            log("parent {} status UNKNOWN; aborting watchdog without destructive cleanup".format(args.parent))
            return 3
        log("parent {} confirmed exited".format(args.parent))
    elif args.watch_name:
        deadline = time.time() + args.wait_start
        pids: List[int] = []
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
            statuses = [pid_alive(p) for p in pids]
            if any(s is None for s in statuses):
                log("watched pid status UNKNOWN; aborting watchdog without destructive cleanup")
                return 3
            if not any(s is True for s in statuses):
                break
        log("sing-box exited")
    else:
        log("no --parent or --watch-name given")
        return 1

    ok = guarded_cleanup(
        args.generation,
        state_path=args.state_file,
        expected_instance_id=inst_id,
    )
    log("guard exit ok={}".format(ok))
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
