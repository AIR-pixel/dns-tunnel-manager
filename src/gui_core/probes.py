# -*- coding: utf-8 -*-
"""端口、SOCKS5、逐路吞吐探针。逐路探测并行，避免 4 路串行把监控卡到约 4 倍超时。

【这个文件是干什么的】
    回答一个问题：“隧道现在到底通不通？” 提供由浅到深的几种检查：
      1. port_listening  本地端口有没有程序在监听（最浅，只能说明进程活着）
      2. socks_ok        端口能不能完成 SOCKS5 握手（说明它确实是个 SOCKS5 服务）
      3. http_via_socks  经 SOCKS5 真正访问一个网站并拿到数据（最可靠，“真出网”）
      4. probe_all_routes 绕开聚合器，逐条检查每一路隧道有没有卡死
    GUI 的状态栏和自动重连就是根据这些结果决定的。

【为什么要分三层】
    DNS 隧道经常出现“假死”：进程没退出、端口还开着、SOCKS5 握手也能成功，
    但数据发出去以后永远回不来。只看端口会误以为一切正常，所以必须真正穿过隧道取一次数据。

【为什么 DNS 隧道能在校园网门户认证前工作（背景）】
    校园网/酒店 Wi-Fi 的 Captive Portal 在你登录前通常会拦截网页（HTTP/HTTPS），
    但为了让设备能解析登录页域名，往往仍放行 DNS（UDP 53）查询。
    DNS 隧道把要传输的数据编码进“对某个特定子域名的 DNS 查询”里，
    查询会被网络的 DNS 解析器转发到该域名的权威服务器（也就是你的隧道服务端），
    服务端再把响应数据塞回 DNS 应答里。于是数据借 DNS 这条仍被放行的通道进出。
    代价是速度慢、延迟高，所以本项目同时开多条隧道并用聚合器合并。
"""
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from gui_core.config import (
    PROBE_HOST, PROBE_PATH, PROBE_WORKERS, ROUTE_PROBE_HOST,
    ROUTE_PROBE_PATH, THR_MAX_FIRST_BYTE_MS)
from gui_core.proc import run_hidden


# 第 1 层：尝试 TCP 连接 127.0.0.1:port，连上就说明有程序在监听。只检查本机，不经过隧道。
def port_listening(port, timeout=0.3):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    except Exception:
        return False
    finally:
        s.close()


# 第 2 层：SOCKS5 握手。发送 05 01 00（版本 5、1 种认证方式、无需认证），
# 对方回 05 00（选择了无需认证）才算是正常的 SOCKS5 服务。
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


# 第 3 层：真出网探测。返回 (是否成功, 总耗时毫秒)。
# 目标由 config.json 的 probe_host / probe_path 决定。
def http_via_socks(port, timeout=5.0):
    """穿隧道取数据。返回 (ok, ms)。"""
    started = time.time()
    deadline = started + timeout
    s = socket.socket()
    try:
        s.settimeout(timeout)
        s.connect(("127.0.0.1", port))

        # 精确读取 n 个字节：SOCKS5 应答长度不固定，必须按字段长度读，读不够就等到超时。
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
        # SOCKS5 CONNECT 请求：05 01 00（连接） 03（目标是域名） + 域名长度 + 域名 + 端口 80。
        # 用域名而不是 IP，是为了让解析也走隧道，避免本地 DNS 泄露或被门户劫持。
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h +
                  struct.pack(">H", 80))
        # 读应答前 4 字节：第 2 字节是结果码，0 表示连接成功；第 4 字节是返回地址类型，
        # 决定后面还要再读多少字节（IPv4 6 字节、域名 1+长度+2、IPv6 18 字节）。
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


# 统计本机有多少条 ESTABLISHED 连接的本地端口是 port，用于 GUI 状态栏显示“连接数”。
# 依赖 Windows 的 netstat 输出格式；失败时返回 0，只影响显示，不影响隧道。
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


# 对“某一条”隧道客户端端口做探测，返回 (是否正常, KB/s, 首字节毫秒)。
# 目标由 config.json 的 route_probe_host / route_probe_path 决定。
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

        # 等待首字节时最多等 3 秒；收到首字节后，剩余数据只再等很短时间，避免探测拖慢监控。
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
            # 收到 2KB 或首字节后过了 0.5 秒就停止接收，探测只需要确认“有数据回来”。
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


# 探测单个端口：没监听 -> “未监听”；监听了但首字节超时 -> “卡死”；否则显示速度。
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
