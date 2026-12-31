# -*- coding: utf-8 -*-
"""进程启动、状态查询与只读诊断。

【这个文件是干什么的】
    所有“和操作系统进程打交道”的公共函数都放在这里：
    - popen / run_hidden：启动子进程，并在 Windows 上隐藏黑色控制台窗口；
    - 查询进程：用 tasklist / PowerShell 查某个程序是否在运行，结果分三态；
    - 残留诊断：找出看起来像隧道组件的进程，但只报告、不自动结束；
    - TUN 清理：调用 src/scripts/stop-tun.ps1，并检查是否管理员权限。

【为什么这么保守】
    以前的版本会按进程名（例如 slipstream-client.exe）全局结束进程，
    但这可能误杀你同时开着的另一份实例或别的软件。现在只结束“本实例自己启动并记录下来的”
    进程；来源不明的进程只在日志里提示，由你自己决定要不要在任务管理器里结束。

资源所有权原则：
- 仅终止当前实例明确持有或登记的 PID；
- 不按全局映像名、命令行子串或端口自动清扫未确认归属的进程；
- 不按 Wintun / sing-tun 名称或描述自动禁用/删除网卡；
- 外部命令查询失败时返回 ResourceState.UNKNOWN，绝不伪装成 ABSENT 或成功。
"""
import json
import os
import subprocess
import tempfile

from gui_core.config import (
    CLIENT_DIR, CREATE_NO_WINDOW, IS_WIN, STARTUPINFO, STOP_TUN,
)

# 仅用于只读诊断提示的候选特征，绝不用于自动强杀。
IMAGE_LEFTOVERS = (
    "slipstream-client.exe",
)
CMDLINE_NEEDLES = (
    "socks_aggregator.py",
    "http_bridge.py",
)
PYTHON_NAMES = ("python.exe", "pythonw.exe", "python", "pythonw")


# 三态的意义：查询命令本身失败（超时、权限不足）时，不能当成“不存在”，
# 否则可能在状态不明的情况下做清理。UNKNOWN 一律按“不确定”处理，不做破坏性操作。
class ResourceState:
    """外部系统资源查询三态结果，避免把查询失败误判为资源不存在。"""

    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"


# 归属：OWNED = 本 GUI 实例启动的；FOREIGN = 存在但不是本实例启动的（不去动它）。
class Ownership:
    """资源归属语义，与存在性（ResourceState）严格分离。"""

    OWNED = "owned"
    FOREIGN = "foreign"
    ABSENT = "absent"
    UNKNOWN = "unknown"


def confirmed_exited(proc):
    """仅当进程对象为 None 或 poll() 明确返回非 None 退出码时返回 True。"""
    if proc is None:
        return True
    try:
        return proc.poll() is not None
    except OSError:
        return False


# Windows 下给子进程加上“不创建窗口”的参数；其他系统不需要。
def _hidden_kwargs():
    if not IS_WIN:
        return {}
    return {"creationflags": CREATE_NO_WINDOW, "startupinfo": STARTUPINFO}


# 子进程日志写到 src/_logs/（例如 client-7001.log）。隧道连不上时先看这里的日志。
# src/_logs/ 已被 .gitignore 忽略，不会被提交。
def _log_dir():
    """日志目录：优先 src/_logs/，失败则退回临时目录。"""
    for base in (CLIENT_DIR, tempfile.gettempdir()):
        d = os.path.join(base, "_logs")
        try:
            os.makedirs(d, exist_ok=True)
            return d
        except Exception:
            continue
    return None


_LOGDIR = _log_dir()


def _log_file(name):
    """打开一个追加写日志文件，失败返回 None。"""
    if not _LOGDIR:
        return None
    try:
        return open(os.path.join(_LOGDIR, name), "ab", buffering=0)
    except Exception:
        return None


def popen(cmd, log=None, **kw):
    """统一的隐藏窗口 Popen。

    log="xxx.log" 时把 stdout/stderr 落盘。句柄在 Popen 返回后立刻关闭：
    子进程已经复制了句柄，父进程这份不关的话，每次重启多挂一个，
    GUI 开着时也删不掉日志文件。
    """
    fh = None
    if log:
        fh = _log_file(log)
        if fh is not None:
            kw["stdout"] = fh
            kw["stderr"] = fh
    kw.setdefault("stdout", subprocess.DEVNULL)
    kw.setdefault("stderr", subprocess.DEVNULL)
    kw.setdefault("stdin", subprocess.DEVNULL)
    if IS_WIN:
        kw.setdefault("startupinfo", STARTUPINFO)
        kw.setdefault("creationflags", CREATE_NO_WINDOW)
    try:
        return subprocess.Popen(cmd, **kw)
    finally:
        if fh is not None:
            try:
                fh.close()
            except Exception:
                pass


# 运行一个短命令并等待结束、拿到输出（如 tasklist、netstat、powershell），同样隐藏窗口。
def run_hidden(cmd, timeout, text=False):
    kw = {"capture_output": True, "timeout": timeout}
    if text:
        kw["text"] = True
    kw.update(_hidden_kwargs())
    return subprocess.run(cmd, **kw)


def pids_by_image_state(image_name, timeout=6):
    """按映像名查询 PID，返回 (ResourceState, pids)。

    非 Windows 或 tasklist 执行失败时返回 (ResourceState.UNKNOWN, [])。
    """
    if not IS_WIN:
        return ResourceState.UNKNOWN, []
    try:
        res = run_hidden(
            ["tasklist", "/NH", "/FO", "CSV", "/FI",
             "IMAGENAME eq " + image_name],
            timeout=timeout, text=True)
    except Exception:
        return ResourceState.UNKNOWN, []
    if res.returncode != 0:
        return ResourceState.UNKNOWN, []
    parsed_ok, pids = parse_tasklist_csv_strict(res.stdout, image_name)
    if not parsed_ok:
        return ResourceState.UNKNOWN, []
    state = ResourceState.PRESENT if pids else ResourceState.ABSENT
    return state, pids


SINGBOX_IMAGES = ("sing-box.exe", "sing_box.exe")


def pids_by_images_state(image_names, timeout=6):
    """按多个映像名查询 PID（三态）：任一查询返回 UNKNOWN 时整体返回 UNKNOWN。"""
    if not IS_WIN:
        return ResourceState.UNKNOWN, []
    found = []
    seen = set()
    for name in image_names:
        st, pids = pids_by_image_state(name, timeout=timeout)
        if st == ResourceState.UNKNOWN:
            return ResourceState.UNKNOWN, []
        for p in pids:
            if p not in seen:
                seen.add(p)
                found.append(p)
    return (ResourceState.PRESENT, found) if found else (ResourceState.ABSENT, [])


# 为什么记录启动时间：Windows 会重复使用 PID。旧的 sing-box 退出后，同一个 PID 可能被
# 别的进程占用。PID + 启动时间一起比对，才能确认“现在这个进程就是当时启动的那个”。
def get_process_start_time_iso(pid, timeout=5):
    """在 Windows 上查询指定 PID 的进程启动时间（UTC ISO-8601）；失败或非 Windows 返回 None。"""
    if not IS_WIN or isinstance(pid, bool):
        return None
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return None
    if pid_int <= 0:
        return None
    ps = (
        "$ErrorActionPreference = 'Stop'; "
        "(Get-Process -Id %d).StartTime.ToUniversalTime().ToString('o')" % pid_int
    )
    try:
        res = run_hidden(
            ["powershell", "-NoProfile", "-Command", ps],
            timeout=timeout, text=True)
        if res.returncode != 0:
            return None
        out = (res.stdout or "").strip()
        return out if out else None
    except Exception:
        return None


def pids_by_image(image_name, timeout=6):
    """按映像名找 PID。非 Windows 或 tasklist 失败时返回空列表。"""
    state, pids = pids_by_image_state(image_name, timeout=timeout)
    if state != ResourceState.PRESENT:
        return []
    return pids


def parse_tasklist_csv_strict(text, image_name=None):
    """严格解析 tasklist /NH /FO CSV，返回 (parsed_ok, pids)。

    空输出或已知的“无匹配任务”提示视为合法空结果 (True, [])；
    出现无法解析的异常行或非法 PID 字段时返回 (False, [])，绝不折叠为 ABSENT。
    """
    want = image_name.lower() if image_name else None
    pids = []
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        if (low.startswith("info:") and "no tasks" in low) or (
            # 兼容中文 Windows：tasklist 没有匹配进程时输出“信息: 没有运行的任务匹配指定标准。”
            line.startswith("信息:") and "没有运行" in line
        ):
            continue
        if not (line.startswith('"') and line.endswith('"') and '","' in line):
            return False, []
        parts = [x.strip('"') for x in line.split('","')]
        if len(parts) < 2:
            return False, []
        name = parts[0].strip().lower()
        if not name:
            return False, []
        try:
            pid = int(parts[1])
        except ValueError:
            return False, []
        if pid <= 0:
            return False, []
        if want and name != want:
            continue
        pids.append(pid)
    return True, pids


def parse_tasklist_csv(text, image_name=None):
    """解析 tasklist /FO CSV。image_name 给定时只收同名行。"""
    want = image_name.lower() if image_name else None
    pids = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = [x.strip('"') for x in line.split('","')]
        if len(parts) < 2:
            continue
        name = parts[0].strip().lower()
        if want and name != want:
            continue
        try:
            pids.append(int(parts[1]))
        except ValueError:
            pass
    return pids


# 保留函数名以兼容旧调用，但永远返回 False，不做任何事。
def kill_image(image_name, timeout=8):
    """已停用按全局映像名强杀，防止误伤同机其他实例或软件。"""
    return False


# Windows 用 taskkill /F /PID 强制结束；Linux/macOS 发 SIGTERM（主要用于跑测试）。
def kill_pid(pid, timeout=5):
    """按明确归属的 PID 终止进程。当前进程和非法 PID 直接拒绝。"""
    if isinstance(pid, bool):
        return False
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0 or pid == os.getpid():
        return False
    if not IS_WIN:
        try:
            os.kill(pid, 15)
            return True
        except Exception:
            return False
    try:
        res = run_hidden(["taskkill", "/F", "/PID", str(pid)], timeout=timeout)
        return res.returncode == 0
    except Exception:
        return False


def is_leftover_process(pid, name, cmdline, current_pid=None, owned_pids=None):
    """判断一个进程是否属于当前实例明确登记的可清理进程。

    为了防止误杀同机其他目录、其他软件或其他用户会话中的进程：
    - 绝不匹配 current_pid 或非法 PID；
    - GUI 自身命令行（tunnel_gui.py）永不匹配；
    - 仅当 owned_pids 明确包含该 PID 时返回 True；未提供 owned_pids 时
      一律返回 False（不按全局映像名或命令行子串猜测归属）。
    """
    if current_pid is None:
        current_pid = os.getpid()
    if isinstance(pid, bool) or isinstance(current_pid, bool):
        return False
    try:
        pid = int(pid)
        current_pid = int(current_pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0 or pid == current_pid:
        return False
    cmd_l = (cmdline or "").lower()
    if "tunnel_gui.py" in cmd_l:
        return False
    if not owned_pids:
        return False
    return pid in {int(x) for x in owned_pids if not isinstance(x, bool)}


def is_leftover_candidate(pid, name, cmdline, current_pid=None):
    """只读诊断用：识别具有隧道特征的候选进程，绝不直接用于强杀。"""
    if current_pid is None:
        current_pid = os.getpid()
    if isinstance(pid, bool) or isinstance(current_pid, bool):
        return False
    try:
        pid = int(pid)
        current_pid = int(current_pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0 or pid == current_pid:
        return False
    name_l = (name or "").strip().lower()
    cmd_l = (cmdline or "").lower()
    if "tunnel_gui.py" in cmd_l:
        return False
    for image in IMAGE_LEFTOVERS:
        if name_l == image.lower():
            return True
    if name_l in PYTHON_NAMES:
        for needle in CMDLINE_NEEDLES:
            if needle.lower() in cmd_l:
                return True
    return False


# 通过 PowerShell 的 Get-CimInstance 拿到每个进程的 PID、名称和完整命令行，
# 这样才能区分“python 在跑聚合器”和“python 在跑别的东西”。
def _cim_processes():
    """Win32_Process -> [(pid, name, cmdline), ...]。失败返回 None。"""
    if not IS_WIN:
        return None
    ps = (
        "$ErrorActionPreference = 'Stop'; "
        "@(Get-CimInstance Win32_Process | "
        "Select-Object ProcessId, Name, CommandLine) | "
        "ConvertTo-Json -Compress"
    )
    try:
        res = run_hidden(
            ["powershell", "-NoProfile", "-Command", ps],
            timeout=20, text=True)
    except Exception:
        return None
    if res.returncode != 0:
        return None
    raw = (res.stdout or "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except Exception:
        return None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return None
    rows = []
    for item in data:
        if not isinstance(item, dict):
            continue
        pid = item.get("ProcessId")
        if isinstance(pid, bool):
            continue
        try:
            pid_int = int(pid)
        except (TypeError, ValueError):
            continue
        rows.append((
            pid_int,
            str(item.get("Name") or "").strip(),
            str(item.get("CommandLine") or ""),
        ))
    return rows


def list_processes():
    """列出进程信息（仅用于只读诊断）。查询失败返回 []。"""
    rows = _cim_processes()
    if rows is not None:
        return rows
    found = []
    for image in IMAGE_LEFTOVERS:
        state, pids = pids_by_image_state(image, timeout=5)
        if state == ResourceState.PRESENT:
            for pid in pids:
                found.append((pid, image, ""))
    return found


def diagnose_leftovers(processes=None, current_pid=None):
    """只读诊断：返回未确认归属但具有隧道特征的候选进程列表。"""
    if current_pid is None:
        current_pid = os.getpid()
    if processes is None:
        processes = list_processes()
    found = []
    for pid, name, cmd in processes:
        if is_leftover_candidate(pid, name, cmd, current_pid=current_pid):
            found.append((int(pid), name, cmd))
    return found


def sweep_leftovers(log=None, processes=None, current_pid=None, kill_fn=None,
                    owned_pids=None):
    """仅清理当前实例明确登记的 owned_pids；未确认归属的进程只报告不终止。

    processes / kill_fn 供测试注入，避免真的 taskkill。
    返回被终止的已登记 PID 列表。current_pid 永远不会出现在里面。
    """
    if current_pid is None:
        current_pid = os.getpid()
    if processes is None:
        processes = list_processes()
    killer = kill_fn or kill_pid
    killed = []
    unverified = []
    for pid, name, cmd in processes:
        if is_leftover_process(pid, name, cmd, current_pid=current_pid,
                               owned_pids=owned_pids):
            try:
                if killer(pid):
                    killed.append(int(pid))
                    if log:
                        log("已终止本实例登记进程 PID %d" % int(pid))
            except Exception:
                pass
        elif is_leftover_candidate(pid, name, cmd, current_pid=current_pid):
            unverified.append((int(pid), name))
    if unverified and log:
        summary = ", ".join("%s(%d)" % (n, p) for p, n in unverified)
        log("检测到未确认归属的候选进程（仅报告，不自动终止）: " + summary)
    return killed


# 单引号要写成两个单引号（''），这是 PowerShell 字符串里的转义写法，防止路径里有引号导致命令出错。
def tun_adapter_cleanup_ps(stop_tun=None, state_path=None, expected_gen=None, expected_instance_id=None):
    """生成 TUN 清理/诊断的 PowerShell 命令片段。

    安全约束：
    - 绝不按全局进程名强杀未知 sing-box；
    - 绝不按 sing-tun / wintun 名称或描述自动禁用或删除网卡；
    - 绝不调用非标准 cmdlet Remove-NetAdapter；
    - 提供 stop_tun 路径时委托给 stop-tun.ps1 --tun-only（传入预期代际与 instance_id）。
    """
    if stop_tun:
        quoted = stop_tun.replace("'", "''")
        parts = ["& '%s'" % quoted]
        if state_path:
            qstate = os.path.abspath(state_path).replace("'", "''")
            parts.append("-StatePath '%s'" % qstate)
        if expected_gen is not None and type(expected_gen) is int and expected_gen > 0:
            parts.append("-ExpectedGeneration %d" % expected_gen)
        if expected_instance_id:
            qinst = str(expected_instance_id).replace("'", "''")
            parts.append("-ExpectedInstanceId '%s'" % qinst)
        parts.append("--tun-only; exit $LASTEXITCODE")
        return " ".join(parts)
    return (
        "Write-Warning 'Adapter ownership is not verified; "
        "no network adapters were modified.'; exit 3"
    )


def cleanup_tun_adapter(stop_tun=None, timeout=25, state_path=None, expected_gen=None, expected_instance_id=None):
    """执行受控的 TUN 清理脚本。仅当退出码为 0 时返回 True。"""
    ps = tun_adapter_cleanup_ps(
        stop_tun,
        state_path=state_path,
        expected_gen=expected_gen,
        expected_instance_id=expected_instance_id,
    )
    try:
        res = run_hidden(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-Command", ps],
            timeout=timeout)
        return res.returncode == 0
    except Exception:
        return False


def run_stop_tun(elevated_runas=None, timeout=20, state_path=None, expected_gen=None, expected_instance_id=None):
    """调用 stop-tun.ps1 --tun-only。仅在返回码为 0 时返回 True。"""
    if not os.path.exists(STOP_TUN):
        return False
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
           "-File", STOP_TUN]
    if state_path:
        cmd.extend(["-StatePath", os.path.abspath(state_path)])
    if expected_gen is not None and type(expected_gen) is int and expected_gen > 0:
        cmd.extend(["-ExpectedGeneration", str(expected_gen)])
    if expected_instance_id:
        cmd.extend(["-ExpectedInstanceId", str(expected_instance_id)])
    cmd.append("--tun-only")
    try:
        if elevated_runas:
            return bool(elevated_runas(cmd))
        res = run_hidden(cmd, timeout=timeout)
        return res.returncode == 0
    except Exception:
        return False


# TUN 模式需要创建虚拟网卡、改路由，所以必须管理员权限。普通权限启动时这里返回 False。
def is_admin():
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


# 通过 ShellExecuteW 的 runas 动词触发 UAC 提权。当前版本的 TUN 流程不再用它拉起独立实例。
def runas(cmd_args):
    """以管理员启动（触发 UAC）。返回 True 表示已发起（不代表命令已成功结束）。"""
    try:
        import ctypes
        exe = cmd_args[0]
        params = subprocess.list2cmdline(cmd_args[1:])
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, params, CLIENT_DIR, 0)
        return rc > 32
    except Exception:
        return False


def tun_adapter_state():
    """只读检查是否存在名称/描述含 sing-tun 或 wintun 的适配器。

    返回 ResourceState.PRESENT / ABSENT / UNKNOWN。
    注意：Wintun 并非本项目独占，结果仅用于诊断提示，不可直接作为删除依据。
    """
    if not IS_WIN:
        return ResourceState.UNKNOWN
    ps = (
        "$ErrorActionPreference = 'Stop'; "
        "@(Get-NetAdapter -IncludeHidden | "
        "Where-Object { $_.InterfaceDescription -match 'sing-tun|wintun' }).Count"
    )
    try:
        res = run_hidden(
            ["powershell", "-NoProfile", "-Command", ps],
            timeout=8, text=True)
    except Exception:
        return ResourceState.UNKNOWN
    if res.returncode != 0:
        return ResourceState.UNKNOWN
    out = (res.stdout or "").strip()
    if not out.isdigit():
        return ResourceState.UNKNOWN
    return ResourceState.PRESENT if int(out) > 0 else ResourceState.ABSENT


def tun_adapter_left():
    """兼容旧接口：仅当明确查询到存在时返回 True，查询失败返回 False。"""
    return tun_adapter_state() == ResourceState.PRESENT
