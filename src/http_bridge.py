#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
http_bridge.py —— SOCKS5 转 HTTP 代理

为什么需要这个：
    Windows 的「系统代理」只对读 WinINET/WinHTTP 的程序生效。
    Chrome/Edge 会读，但 Java、Node、Go、Python、游戏、命令行工具
    完全不看系统代理 —— 这就是「只有浏览器能用」的原因。

    而且 Windows 对 `socks=` 前缀支持极差，很多程序只认
    `http=` 和 `https=`。

    所以加一层：本地开一个 HTTP 代理，把请求转成 SOCKS5
    发给 dnstt 的聚合器。然后系统代理填 `http=127.0.0.1:8080`，
    兼容性立刻好一个数量级。

支持的请求类型：
    CONNECT host:port HTTP/1.1      HTTPS / 任意 TCP（主要路径）
    GET http://host/path HTTP/1.1   纯 HTTP（转成绝对 URI 转发）
    GET /path HTTP/1.1 + Host:     纯 HTTP（补全成绝对 URI）

用法：
    python http_bridge.py                          # 8080 -> 7000
    python http_bridge.py --listen 8080 --socks 7000
    python http_bridge.py --listen 8080 --socks 7000 --verbose

配合：
    python socks_aggregator.py --upstreams 7001-7004 --listen 7000   # 先起聚合器
    python http_bridge.py --listen 8080 --socks 7000   # 再起桥
    系统代理填  http=127.0.0.1:8080
【操作提示】
    GUI 启动隧道时会自动启动本脚本，一般不需要手动运行。
    启动成功后，在浏览器或应用里把 HTTP 代理设为 127.0.0.1:8080；支持 SOCKS5 的应用也可以直接填
    127.0.0.1:7000。本程序不会替你修改 Windows 系统代理，停止隧道后记得关掉你手动设置的代理，
    否则浏览器还会去连这个已经关闭的端口。
    改端口请改根目录的 config.json（http_port / agg_port），不要只改这里的后备默认值。
    本桥只转发 TCP，不转发 UDP。上面提到的 dnstt 是早期用法，当前 GUI 使用 Slipstream；
    两者只要在本地提供 SOCKS5 端口，都能接在聚合器后面。

"""

import argparse
import os
import socket
import sys
import threading
import time

# 每次转发最多读取 64 KB。这只是本机转发缓冲区，不改变隧道本身的 DNS 报文大小。
BUF = 65536

# 默认端口跟 gui_core.config 走。单独拷走这个文件时仍用原来的 8080 / 7000。
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
try:
    from gui_core.config import AGG_PORT as DEFAULT_SOCKS
    from gui_core.config import HTTP_PORT as DEFAULT_LISTEN
except ImportError:
    DEFAULT_LISTEN = 8080
    DEFAULT_SOCKS = 7000
# CONNECT_TIMEOUT：等待 SOCKS5 建连的秒数。DNS 隧道延迟较高，所以给了 20 秒。
# IDLE_TIMEOUT：连接建立后，连续多少秒没有任何数据就关闭，用来回收废弃的空闲连接。
CONNECT_TIMEOUT = 20
IDLE_TIMEOUT = 300

# 每个连接由一个线程处理，多个线程会同时修改统计数字，所以用锁保护。
stats_lock = threading.Lock()
stats = {"conn": 0, "active": 0, "bytes": 0, "err": 0}


# 只在命令行加 --verbose 时输出详细日志，方便单独排查某个网站为什么打不开。
def log(verbose, *a):
    if verbose:
        print(*a, flush=True)


# ---------------------------------------------------------------
# SOCKS5
# ---------------------------------------------------------------

def socks5_connect(proxy_port, host, dport, timeout=CONNECT_TIMEOUT):
    """
    连到本地 SOCKS5，请求连 host:dport。
    成功返回 socket（已就绪），失败返回 None。
    """
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect(("127.0.0.1", proxy_port))
        # 握手：无认证
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            s.close()
            return None

        # 域名原样交给 SOCKS5，由隧道远端解析，不依赖当前网络的本地 DNS（门户网络可能把域名解析到登录页）。
        # 请求：优先用域名（让远端解析），纯 IP 就直接发 IP
        try:
            socket.inet_aton(host)
            is_ip = True
        except OSError:
            is_ip = False

        if is_ip:
            req = b"\x05\x01\x00\x01" + socket.inet_aton(host)
        else:
            # 中文域名要先转成 DNS 使用的 punycode（idna）编码。
            hb = host.encode("idna") if host.isascii() is False else host.encode()
            if len(hb) > 255:
                s.close()
                return None
            req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb
        req += dport.to_bytes(2, "big")
        s.sendall(req)

        r = s.recv(10)
        if len(r) < 2 or r[1] != 0:
            s.close()
            return None
        return s
    except Exception:
        try:
            s.close()
        except Exception:
            pass
        return None


# ---------------------------------------------------------------
# 双向转发
# ---------------------------------------------------------------

def pump(src, dst, counter=None):
    """src -> dst 单向搬运，返回搬运字节数"""
    n = 0
    try:
        while True:
            d = src.recv(BUF)
            if not d:
                break
            dst.sendall(d)
            n += len(d)
            if counter is not None:
                with stats_lock:
                    stats["bytes"] += len(d)
    except Exception:
        pass
    finally:
        # 半关闭：告诉对端我这边发完了
        try:
            dst.shutdown(socket.SHUT_WR)
        except Exception:
            pass
    return n


def relay(client, remote):
    """在 client 和 remote 之间双向转发，直到两边都关"""
    t = threading.Thread(target=pump, args=(client, remote, True),
                         daemon=True)
    t.start()
    pump(remote, client, True)
    # 另开一个线程转发“客户端 -> 远端”，当前线程转发“远端 -> 客户端”。
    # 一个方向结束后最多再等 2 秒就关闭两端，避免线程一直挂着。
    t.join(timeout=2)
    for s in (client, remote):
        try:
            s.close()
        except Exception:
            pass


# ---------------------------------------------------------------
# 请求解析
# ---------------------------------------------------------------

def read_head(sock, limit=65536):
    """
    读到 \r\n\r\n 为止，返回 (head_bytes, rest_bytes)。
    rest 是头部之后多读到的数据，不能丢。
    """
    buf = b""
    while b"\r\n\r\n" not in buf:
        # 请求头超过 64 KB 就放弃，防止异常客户端一直发送数据导致内存不断增长。
        if len(buf) > limit:
            return (None, b"")
        try:
            d = sock.recv(4096)
        except socket.timeout:
            return (None, b"")
        except Exception:
            return (None, b"")
        if not d:
            return (None, b"")
        buf += d
    head, rest = buf.split(b"\r\n\r\n", 1)
    return (head, rest)


def parse_target(method, url, headers):
    """
    从请求行 + 头部算出 (host, port, path)。
    返回 (host, port, path) 或 None。
    """
    host = None
    port = None
    path = url

    if method == "CONNECT":
        # CONNECT host:port
        if ":" in url:
            h, p = url.rsplit(":", 1)
            host = h
            try:
                port = int(p)
            except ValueError:
                return None
        else:
            host = url
            port = 443
        return (host, port, None)

    # 普通请求：可能带绝对 URI，也可能是相对路径
    if url.startswith("http://"):
        rest = url[7:]
        if "/" in rest:
            hp, path = rest.split("/", 1)
            path = "/" + path
        else:
            hp, path = rest, "/"
        if ":" in hp:
            host, p = hp.rsplit(":", 1)
            try:
                port = int(p)
            except ValueError:
                port = 80
        else:
            host, port = hp, 80
    elif url.startswith("https://"):
        rest = url[8:]
        if "/" in rest:
            hp, path = rest.split("/", 1)
            path = "/" + path
        else:
            hp, path = rest, "/"
        if ":" in hp:
            host, p = hp.rsplit(":", 1)
            try:
                port = int(p)
            except ValueError:
                port = 443
        else:
            host, port = hp, 443
    else:
        # 相对路径，靠 Host 头
        path = url
        host = headers.get("host")
        if not host:
            return None
        if ":" in host:
            h, p = host.rsplit(":", 1)
            try:
                port = int(p)
            except ValueError:
                port = 80
            host = h
        else:
            port = 80

    if not host:
        return None
    return (host, port, path)


# 处理一个 HTTP 代理连接：读请求头 -> 找目标主机和端口 -> 经 SOCKS5 连接目标 -> 双向转发。
def handle(client, addr, socks_port, verbose):
    with stats_lock:
        stats["conn"] += 1
        stats["active"] += 1
    remote = None
    try:
        # 客户端连上后，30 秒内必须把请求头发完。
        client.settimeout(30)
        head, rest = read_head(client)
        if head is None:
            return

        try:
            # iso-8859-1 能把每个字节一一对应成字符，编码回去也不会丢数据，所以用它处理 HTTP 头。
            text = head.decode("iso-8859-1")
        except Exception:
            return
        lines = text.split("\r\n")
        if not lines:
            return
        parts = lines[0].split(" ")
        if len(parts) < 2:
            return
        method = parts[0].upper()
        url = parts[1]

        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                # HTTP 头名称不区分大小写，统一转成小写保存。注意：同名请求头只保留最后一个。
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        # 请求格式不对返回 400；目标能解析出来、但经隧道连不上，返回 502。
        # 看到 502 时，先确认隧道已启动，再看 src/_logs/client-*.log。
        target = parse_target(method, url, headers)
        if target is None:
            client.sendall(b"HTTP/1.1 400 Bad Request\r\n"
                           b"Content-Length: 0\r\n\r\n")
            return
        host, port, path = target

        log(verbose, "  {} {}:{}".format(method, host, port))

        remote = socks5_connect(socks_port, host, port)
        if remote is None:
            with stats_lock:
                stats["err"] += 1
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n"
                           b"Content-Length: 0\r\n"
                           b"Connection: close\r\n\r\n")
            return

        if method == "CONNECT":
            # CONNECT 主要用于 HTTPS：之后浏览器和目标网站之间直接进行 TLS 握手，本桥不解密内容。
            # 告诉客户端隧道已建立，之后纯字节流
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            client.settimeout(IDLE_TIMEOUT)
            remote.settimeout(IDLE_TIMEOUT)
            if rest:
                remote.sendall(rest)
            relay(client, remote)
            remote = None
            return

        # 普通 HTTP：重建请求行（用绝对 URI 或原始形式都行，
        # 目标是源站，用相对路径 + Host 头最通用）
        new_lines = ["{} {} HTTP/1.1".format(method, path)]
        # Proxy-* 请求头只给代理看，不应转发给目标网站。
        # 普通 HTTP 请求统一加 Connection: close，让一次请求对应一条连接，处理更简单。
        skip = {"proxy-connection", "proxy-authorization"}
        for k, v in headers.items():
            if k in skip:
                continue
            new_lines.append("{}: {}".format(k, v))
        if "host" not in headers:
            hp = host if port == 80 else "{}:{}".format(host, port)
            new_lines.append("Host: {}".format(hp))
        new_lines.append("Connection: close")
        payload = ("\r\n".join(new_lines) + "\r\n\r\n").encode("iso-8859-1")

        remote.sendall(payload)
        if rest:
            remote.sendall(rest)
        client.settimeout(IDLE_TIMEOUT)
        remote.settimeout(IDLE_TIMEOUT)
        relay(client, remote)
        remote = None

    except Exception as e:
        log(verbose, "  err {}".format(type(e).__name__))
    finally:
        with stats_lock:
            stats["active"] -= 1
        for s in (client, remote):
            if s is None:
                continue
            try:
                s.close()
            except Exception:
                pass


# ---------------------------------------------------------------

# 手动运行时每 5 秒打印一次连接数和流量；GUI 启动时带 --no-stats。
def stats_printer(stop, verbose):
    last = 0
    last_t = time.time()
    while not stop.is_set():
        time.sleep(5)
        with stats_lock:
            cur = stats["bytes"]
            conn = stats["conn"]
            active = stats["active"]
            err = stats["err"]
        now = time.time()
        rate = (cur - last) / max(0.5, now - last_t) / 1024
        print("  [{}] 连接 {}  活跃 {}  失败 {}  {:.0f} KB/s".format(
            time.strftime("%H:%M:%S"), conn, active, err, rate), flush=True)
        last, last_t = cur, now


# 命令行参数：--listen 是给浏览器填的 HTTP 端口，--socks 是上游 SOCKS5 端口。
def build_arg_parser():
    ap = argparse.ArgumentParser(
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("--listen", type=int, default=DEFAULT_LISTEN,
                    help="HTTP 代理监听端口")
    ap.add_argument("--socks", type=int, default=DEFAULT_SOCKS,
                    help="上游 SOCKS5 端口（dnstt 聚合器）")
    # 注意事项：默认只在本机监听。这个代理没有用户名和密码，改成 0.0.0.0 会让同一局域网的其他设备也能用你的隧道，
    # 除非清楚后果并配置了防火墙，否则保持 127.0.0.1。
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--no-stats", action="store_true")
    return ap


# 命令行入口：创建监听套接字，每来一个连接就开一个守护线程处理，按 Ctrl+C 退出。
def main():
    args = build_arg_parser().parse_args()

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((args.bind, args.listen))
    except OSError as e:
        print(" 绑定 {}:{} 失败: {}".format(args.bind, args.listen, e))
        return 1
    srv.listen(128)

    print("=" * 66)
    print(" SOCKS5 -> HTTP 代理桥")
    print("=" * 66)
    print(" 监听      http://{}:{}".format(args.bind, args.listen))
    print(" 上游      socks5://127.0.0.1:{}".format(args.socks))
    print()
    print(" 系统代理填:  http=127.0.0.1:{}".format(args.listen))
    print(" （不要写 socks=，Windows 对它支持极差）")
    print()
    print(" Ctrl+C 停止")
    print("=" * 66)
    print()

    stop = threading.Event()
    if not args.no_stats:
        t = threading.Thread(target=stats_printer, args=(stop, args.verbose),
                             daemon=True)
        t.start()

    try:
        while True:
            try:
                c, a = srv.accept()
            except OSError:
                break
            t = threading.Thread(target=handle,
                                 args=(c, a, args.socks, args.verbose),
                                 daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\n 停止中...")
    finally:
        stop.set()
        try:
            srv.close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
