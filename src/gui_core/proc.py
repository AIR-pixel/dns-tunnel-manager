# -*- coding: utf-8 -*-
"""进程启动、按名列举、按命令行清扫、TUN 网卡清理。"""
import os
import subprocess
import tempfile

from gui_core.config import (
    CLIENT_DIR, CREATE_NO_WINDOW, IS_WIN, STARTUPINFO, STOP_TUN,
)

# 退出清扫：这些映像名能在 tasklist 里直接看到。
IMAGE_LEFTOVERS = (
    "slipstream-client.exe",
)
# python.exe / pythonw.exe 的映像名是 python，脚本名只在命令行里。
CMDLINE_NEEDLES = (
    "socks_aggregator.py",
    "http_bridge.py",
)
PYTHON_NAMES = ("python.exe", "pythonw.exe", "python", "pythonw")


def _hidden_kwargs():
    if not IS_WIN:
        return {}
    return {"creationflags": CREATE_NO_WINDOW, "startupinfo": STARTUPINFO}


def _log_dir():
    """日志目录：优先 client/_logs/，失败则退回临时目录。"""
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


def run_hidden(cmd, timeout, text=False):
    kw = {"capture_output": True, "timeout": timeout}
    if text:
        kw["text"] = True
    kw.update(_hidden_kwargs())
    return subprocess.run(cmd, **kw)


def pids_by_image(image_name, timeout=6):
    """按映像名找 PID。非 Windows 或 tasklist 失败时返回空列表。"""
    if not IS_WIN:
        return []
    try:
        out = run_hidden(
            ["tasklist", "/NH", "/FO", "CSV", "/FI",
             "IMAGENAME eq " + image_name],
            timeout=timeout, text=True).stdout
    except Exception:
        return []
    return parse_tasklist_csv(out, image_name)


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


def kill_image(image_name, timeout=8):
    """taskkill /F /IM。失败吞掉。"""
    if not IS_WIN:
        return False
    try:
        run_hidden(["taskkill", "/F", "/IM", image_name], timeout=timeout)
        return True
    except Exception:
        return False


def kill_pid(pid, timeout=5):
    """按 PID 强杀。当前进程和非法 PID 直接跳过。"""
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
        run_hidden(["taskkill", "/F", "/PID", str(pid)], timeout=timeout)
        return True
    except Exception:
        return False


def is_leftover_process(pid, name, cmdline, current_pid=None):
    """判断一个进程是不是本程序拉起后该清掉的残留。

    绝不匹配 current_pid（默认是本进程）。GUI 自己的命令行含
    tunnel_gui.py，也不匹配。socks_aggregator.py / http_bridge.py
    跑在 python.exe / pythonw.exe 下，只看命令行。
    """
    if current_pid is None:
        current_pid = os.getpid()
    try:
        pid = int(pid)
        current_pid = int(current_pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0 or pid == current_pid:
        return False
    name_l = (name or "").strip().lower()
    cmd_l = (cmdline or "").lower()
    for image in IMAGE_LEFTOVERS:
        if name_l == image.lower():
            return True
    if "tunnel_gui.py" in cmd_l:
        return False
    if name_l in PYTHON_NAMES:
        for needle in CMDLINE_NEEDLES:
            if needle.lower() in cmd_l:
                return True
    return False


def _cim_processes():
    """Win32_Process → [(pid, name, cmdline), ...]。失败返回 []。"""
    if not IS_WIN:
        return []
    ps = (
        "Get-CimInstance Win32_Process | "
        "Where-Object { $_.ProcessId } | "
        "ForEach-Object { '{0}`t{1}`t{2}' -f $_.ProcessId, $_.Name, $_.CommandLine }"
    )
    try:
        out = run_hidden(
            ["powershell", "-NoProfile", "-Command", ps],
            timeout=20, text=True).stdout
    except Exception:
        return []
    rows = []
    for line in (out or "").splitlines():
        parts = line.split("\t", 2)
        if len(parts) < 2 or not parts[0].strip().isdigit():
            continue
        cmd = parts[2] if len(parts) > 2 else ""
        rows.append((int(parts[0].strip()), parts[1].strip(), cmd))
    return rows


def list_processes():
    """优先 CIM（带命令行）。CIM 不可用时退回映像名，python 脚本会漏掉。"""
    rows = _cim_processes()
    if rows:
        return rows
    found = []
    for image in IMAGE_LEFTOVERS:
        for pid in pids_by_image(image, timeout=5):
            found.append((pid, image, ""))
    return found


def sweep_leftovers(log=None, processes=None, current_pid=None, kill_fn=None):
    """退出兜底。processes / kill_fn 供测试注入，避免真的 taskkill。

    返回被杀掉的 PID 列表。current_pid 永远不会出现在里面。
    """
    if current_pid is None:
        current_pid = os.getpid()
    if processes is None:
        processes = list_processes()
    killer = kill_fn or kill_pid
    killed = []
    for pid, name, cmd in processes:
        if not is_leftover_process(pid, name, cmd, current_pid):
            continue
        try:
            if killer(pid):
                killed.append(int(pid))
                if log:
                    log("清理残留 PID %d" % int(pid))
        except Exception:
            pass
    return killed


def tun_adapter_cleanup_ps(stop_tun=None):
    """停 sing-box 并卸 sing-tun/wintun 网卡。

    stop_tun 给出 stop-tun.ps1 路径时，同一条命令里再跑 --tun-only。
    管理员路径不传这个参数，随后单独调用脚本。
    """
    body = (
        "Get-Process sing-box -ErrorAction SilentlyContinue | Stop-Process -Force; "
        "Start-Sleep -Milliseconds 800; "
        "Get-NetAdapter -ErrorAction SilentlyContinue | "
        "Where-Object { $_.InterfaceDescription -match 'sing-tun|wintun' } | "
        "ForEach-Object { "
        "Disable-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue; "
        "Remove-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue }"
    )
    if stop_tun:
        body += "; & '%s' --tun-only" % stop_tun.replace("'", "''")
        body += "; ipconfig /flushdns"
    else:
        body += "; ipconfig /flushdns | Out-Null"
    return body


def cleanup_tun_adapter(stop_tun=None, timeout=25):
    """执行网卡清理。stop_tun 默认不带；需要和路由一起清时传入 STOP_TUN。"""
    ps = tun_adapter_cleanup_ps(stop_tun)
    try:
        run_hidden(["powershell", "-NoProfile", "-Command", ps], timeout=timeout)
        return True
    except Exception:
        return False


def run_stop_tun(elevated_runas=None, timeout=20):
    """调用 stop-tun.ps1 --tun-only。elevated_runas(cmd) 用于非管理员提权。"""
    if not os.path.exists(STOP_TUN):
        return False
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
           "-File", STOP_TUN, "--tun-only"]
    try:
        if elevated_runas:
            return bool(elevated_runas(cmd))
        popen(cmd).wait(timeout=timeout)
        return True
    except Exception:
        return False


def is_admin():
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def runas(cmd_args):
    """以管理员启动（触发 UAC）。返回 True 表示已发起。"""
    try:
        import ctypes
        exe = cmd_args[0]
        params = subprocess.list2cmdline(cmd_args[1:])
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, params, CLIENT_DIR, 0)
        return rc > 32
    except Exception:
        return False


def tun_adapter_left():
    """是否还有 sing-tun / wintun 网卡。"""
    ps = (
        "Get-NetAdapter -ErrorAction SilentlyContinue | "
        "Where-Object { $_.InterfaceDescription -match 'sing-tun|wintun' } | "
        "Measure-Object | Select-Object -ExpandProperty Count"
    )
    try:
        out = run_hidden(
            ["powershell", "-NoProfile", "-Command", ps],
            timeout=8, text=True).stdout
        return out.strip().isdigit() and int(out.strip()) > 0
    except Exception:
        return False
