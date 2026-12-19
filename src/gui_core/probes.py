# -*- coding: utf-8 -*-
"""端口、SOCKS5、逐路吞吐探针。逐路探测并行，避免 4 路串行把监控卡到约 4 倍超时。"""
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from gui_core.config import (
    PROBE_HOST, PROBE_PATH, PROBE_WORKERS, ROUTE_PROBE_HOST,
    ROUTE_PROBE_PATH, THR_MAX_FIRST_BYTE_MS)
from gui_core.proc import run_hidden


def port_listening(port, timeout=0.3):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    except Exception:
        return False
    finally:
        s.close()


def socks_ok(port, timeout=1.5):
    s = socket.socket()
    try:
        s.settimeout(timeout)
        s.connect(("127.0.0.1", port))
        s.sendall(b"\x05\x01\x00")
        return s.recv(2) == b"\x05\x00"
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def http_via_socks(port, timeout=5.0):
    """穿隧道取数据。返回 (ok, ms)。"""
    started = time.time()
    deadline = started + timeout
    s = socket.socket()
    try:
        s.settimeout(timeout)
        s.connect(("127.0.0.1", port))

        def rx(n):
            buf = b""
            while len(buf) < n:
                r = deadline - time.time()
                if r <= 0:
                    raise socket.timeout("dl")
                s.settimeout(r)
                c = s.recv(n - len(buf))
                if not c:
                    raise ConnectionError("eof")
                buf += c
            return buf

        s.sendall(b"\x05\x01\x00")
        if rx(2) != b"\x05\x00":
            return (False, 0)
        h = PROBE_HOST.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h +
                  struct.pack(">H", 80))
        hd = rx(4)
        if hd[1] != 0:
            return (False, 0)
        if hd[3] == 1:
            rx(6)
        elif hd[3] == 3:
            ln = rx(1)[0]
            rx(ln + 2)
        elif hd[3] == 4:
            rx(18)
        s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\n"
                   "Connection: close\r\n\r\n" % (PROBE_PATH, PROBE_HOST)).encode())
        d = s.recv(64)
        return (bool(d), int((time.time() - started) * 1000))
    except Exception:
        return (False, int((time.time() - started) * 1000))
    finally:
        try:
            s.close()
        except Exception:
            pass


def count_conns(port):
    try:
        kw_cmd = ["netstat", "-ano", "-p", "TCP"]
        out = run_hidden(kw_cmd, timeout=5, text=True).stdout
    except Exception:
        return 0
    needle = ":%d" % port
    n = 0
    for line in out.splitlines():
        p = line.split()
        if len(p) < 4:
            continue
        if p[3].upper() != "ESTABLISHED":
            continue
        if p[1].endswith(needle):
            n += 1
    return n


def route_throughput(port, timeout=8.0, host=None, path=None):
    """经指定 SOCKS5 端口发一个 HTTP 请求，返回 (ok, kbps, ms)。

    判据是「首字节在 THR_MAX_FIRST_BYTE_MS 内到达」。
    隧道卡死时 SOCKS 握手能过、TCP 能建，但请求发出去后数据永远不来，
    首字节时间会顶到超时 —— 这是区分通/卡死最灵敏的指标。

    为什么不用「下载够 N 字节」：探针打的都是小页面
    （门户首页几 KB、generate_204 响应体为空），
    按字节数判会把健康路全判成卡死。
    """
    host = host or ROUTE_PROBE_HOST
    path = path or ROUTE_PROBE_PATH
    started = time.time()
    deadline = started + timeout
    s = socket.socket()
    try:
        s.settimeout(timeout)
        s.connect(("127.0.0.1", port))

        def rx(n):
            buf = b""
            while len(buf) < n:
                r = deadline - time.time()
                if r <= 0:
                    raise socket.timeout("dl")
                s.settimeout(r)
                c = s.recv(n - len(buf))
                if not c:
                    raise ConnectionError("eof")
                buf += c
            return buf

        s.sendall(b"\x05\x01\x00")
        if rx(2) != b"\x05\x00":
            return (False, 0.0, 0)

        h = host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h +
                  struct.pack(">H", 80))
        hd = rx(4)
        if hd[1] != 0:
            return (False, 0.0, int((time.time() - started) * 1000))
        if hd[3] == 1:
            rx(6)
        elif hd[3] == 3:
            rx(rx(1)[0] + 2)
        elif hd[3] == 4:
            rx(18)

        req_at = time.time()
        s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\n"
                   "User-Agent: probe/1.0\r\nConnection: close\r\n\r\n"
                   % (path, host)).encode())

        # 首字节等待必须给到阈值长度（THR_MAX_FIRST_BYTE_MS）。
        # 拿到首字节之后收余下数据才用短超时。
        got = 0
        first_at = None
        fb_window = THR_MAX_FIRST_BYTE_MS / 1000.0
        while True:
            left = deadline - time.time()
            if left <= 0:
                break
            if first_at is None:
                s.settimeout(min(left, fb_window))
            else:
                s.settimeout(min(left, 1.5))
            try:
                d = s.recv(8192)
            except socket.timeout:
                if first_at is None:
                    break
                break
            if not d:
                break
            if first_at is None:
                first_at = time.time()
            got += len(d)
            if got >= 2048 or (first_at and time.time() - first_at > 0.5):
                break

        total_ms = int((time.time() - started) * 1000)
        if first_at is None:
            return (False, 0.0, total_ms)

        first_ms = int((first_at - req_at) * 1000)
        span = time.time() - first_at
        kbps = (got / 1024.0) / span if span > 0.01 else float(got)
        ok = first_ms <= THR_MAX_FIRST_BYTE_MS
        return (ok, kbps, first_ms)
    except Exception:
        return (False, 0.0, int((time.time() - started) * 1000))
    finally:
        try:
            s.close()
        except Exception:
            pass


def _probe_one(port, timeout):
    if not port_listening(port):
        return port, ("未监听", 0.0), True
    ok, kbps, _ms = route_throughput(port, timeout=timeout)
    label = "%.0fKB/s" % kbps if ok else "卡死"
    return port, (label, kbps), (not ok)


def probe_all_routes(base_port, count, timeout=6.0):
    """并行探测 base_port .. base_port+count-1，返回 (dead_ports, stats)。

    只探聚合口会被健康路掩盖：聚合器按「活跃连接数最少」分配，
    卡死的那条路因为挂着长连接活跃数高，探针反而被分到空闲的健康路。
    所以要绕开聚合器，直接连每一路。

    4 路各超时 timeout 时，串行最坏约 4*timeout；这里最多 4 个工人一起探，
    墙钟时间约 1 倍 timeout。dead 仍按端口升序返回。
    """
    count = int(count or 0)
    if count <= 0:
        return ([], {})
    ports = [base_port + i for i in range(count)]
    workers = max(1, min(PROBE_WORKERS, count))
    dead = []
    stats = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_probe_one, port, timeout) for port in ports]
        rows = [f.result() for f in futs]
    for port, st, is_dead in sorted(rows, key=lambda r: r[0]):
        stats[port] = st
        if is_dead:
            dead.append(port)
    return (dead, stats)
