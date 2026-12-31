#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
resolver_bench.py -- 并发 DNS Resolver 测速与自动优选（纯 Python 标准库）

【这个文件是干什么的】
    给一组候选 DNS 解析器（Resolver）分别发几次真实的 DNS 查询，记录响应时间和成功率，
    排出“最快且可用”的那个。GUI 的「优选 Resolver」按钮和命令行都调用这里。

【为什么 DNS 隧道要挑 Resolver】
    隧道数据是装在 DNS 查询/应答里的，每一个数据包都要经过你指定的 Resolver 转发。
    Resolver 慢、丢包或拒绝转发，隧道就会慢甚至不通。不同网络（校园网、家里、手机热点）
    下最快的 Resolver 往往不同，所以换网络后建议重新优选一次。

【为什么检查 EDNS0】
    传统 DNS 的 UDP 响应上限是 512 字节。EDNS0 允许客户端声明自己能接收更大的 UDP 响应，
    DNS 隧道靠这一点在每个应答里带回更多数据。如果 Resolver 不支持 EDNS0，
    下行数据会被截断或改走 TCP，速度明显下降，所以排序时优先选支持 EDNS0 的。

【注意】
    这里测的是“直接向该 Resolver 发普通 DNS 查询”的速度和支持情况，
    并不等于隧道实际速度；它是一个快速筛选手段。

功能：
  1. 纯标准库构造/解析 RFC 1035 UDP DNS 查询包，支持 A / NS / TXT 记录类型。
  2. 支持附加 EDNS0 OPT 伪记录（RFC 6891），实测上游 Resolver 是否支持大 UDP 载荷
     （DNS 隧道高度依赖 EDNS0 大载荷与低抖动响应）。
  3. 使用线程池并发探测多个候选 Resolver，统计中位 RTT、最小 RTT、成功率、
     RCODE 合法性与 EDNS0 支持度，按综合质量排序并返回最优 Resolver。

用法：
  python -m src.gui_core.resolver_bench
  python src/gui_core/resolver_bench.py --domain example.com --qtype TXT --attempts 3
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
import json
import math
import os
import random
import socket
import statistics
import struct
import sys
import time
from typing import Optional

# 仅使用公开通用 DNS Resolver 作为默认候选列表，不含任何个人或内网地址。
# 默认候选列表。想加入校园网分配给你的 DNS 或其它解析器，可以命令行用 --resolvers 指定；
# GUI 按钮固定测这里的列表，另外会把你当前使用的 resolver 也加进去一起比较。
DEFAULT_RESOLVERS = (
    "8.8.8.8:53",
    "1.1.1.1:53",
    "9.9.9.9:53",
    "208.67.222.222:53",
    "4.2.2.1:53",
    "4.2.2.2:53",
)

# 支持的查询类型。默认用 TXT，因为 DNS 隧道常用 TXT 这类能携带较多数据的记录。
QTYPE_MAP = {
    "A": 1,
    "NS": 2,
    "TXT": 16,
}

OPT_RECORD_TYPE = 41
RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

# 对隧道连通性测速而言，NOERROR(0) 和 NXDOMAIN(3) 说明解析链路本身可达；
# SERVFAIL(2) / REFUSED(5) / FORMERR(1) 视为不可用。
DEFAULT_VALID_RCODES = (0, 3)


@dataclass(frozen=True)
class ResolverResult:
    resolver: str
    host: str
    port: int
    ok: bool
    attempts: int
    success_count: int
    success_rate: float
    min_ms: float
    median_ms: float
    rcode: Optional[int]
    rcode_name: str
    edns0_ok: bool
    edns0_udp_size: int
    error: str = ""

    def to_dict(self):
        d = asdict(self)
        for key in ("min_ms", "median_ms", "success_rate"):
            val = d.get(key)
            if isinstance(val, float) and not math.isfinite(val):
                d[key] = None
        return d


def parse_resolver(spec):
    """把 '8.8.8.8' 或 '8.8.8.8:53' 或 '[::1]:5353' 规范化为 (host, port, 'host:port')。"""
    raw = str(spec).strip()
    if not raw:
        raise ValueError("empty resolver spec")
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            raise ValueError("invalid IPv6 resolver spec: %r" % (spec,))
        host = raw[1:end]
        rest = raw[end + 1:]
        if rest.startswith(":"):
            port = int(rest[1:])
        elif not rest:
            port = 53
        else:
            raise ValueError("invalid resolver port: %r" % (spec,))
        return host, port, "[%s]:%d" % (host, port)

    if raw.count(":") == 1:
        host, port_s = raw.rsplit(":", 1)
        port = int(port_s)
    elif ":" in raw:
        host, port = raw, 53
    else:
        host, port = raw, 53

    host = host.strip()
    if not host or not (1 <= port <= 65535):
        raise ValueError("invalid resolver spec: %r" % (spec,))
    normalized = "[%s]:%d" % (host, port) if ":" in host else "%s:%d" % (host, port)
    return host, port, normalized


# DNS 域名编码：每一段前面写一个长度字节，最后以 0 结束。例如 www.a.com -> 3www 1a 3com 0。
def encode_qname(domain):
    """将域名编码为 RFC 1035 标签序列。"""
    name = str(domain).strip().rstrip(".")
    if not name:
        return b"\x00"
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("idna")
        if not (1 <= len(raw) <= 63):
            raise ValueError("invalid DNS label length: %r" % (label,))
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def build_dns_query(domain, qtype="TXT", tx_id=None, edns0=True, edns0_payload=1232):
    """构造 RFC 1035 UDP DNS 查询报文（可选附加 EDNS0 OPT 记录）。

    返回 (tx_id, wire_bytes)。
    """
    qtype_key = str(qtype).upper()
    if qtype_key not in QTYPE_MAP:
        raise ValueError("unsupported qtype %r (supported: %s)" % (
            qtype, ", ".join(sorted(QTYPE_MAP))))
    qtype_num = QTYPE_MAP[qtype_key]
    if tx_id is None:
        tx_id = random.randint(0, 0xFFFF)
    tx_id = int(tx_id) & 0xFFFF

    # RD=1 表示请求 Resolver 帮我们递归查询到底，普通客户端查询都这样设置。
    flags = 0x0100  # RD=1 (Recursion Desired)
    arcount = 1 if edns0 else 0
    header = struct.pack("!HHHHHH", tx_id, flags, 1, 0, 0, arcount)
    question = encode_qname(domain) + struct.pack("!HH", qtype_num, 1)  # IN class = 1

    if edns0:
        # 声明可接收的 UDP 大小，限制在 512..4096；默认 1232 是兼顾不分片的常用值。
        udp_size = max(512, min(int(edns0_payload), 4096))
        # OPT RR: NAME=0x00 (root), TYPE=41, CLASS=udp_payload_size, TTL=0, RDLEN=0
        opt_rr = b"\x00" + struct.pack("!HHIH", OPT_RECORD_TYPE, udp_size, 0, 0)
        return tx_id, header + question + opt_rr
    return tx_id, header + question


def _skip_dns_name(data, offset):
    """跳过 RFC 1035 域名（兼容 0xC0 压缩指针），返回新的偏移量。"""
    n = len(data)
    pos = offset
    jumped = 0
    while pos < n:
        length = data[pos]
        if length == 0:
            return pos + 1
        # DNS 响应里重复出现的域名会用“压缩指针”（前两位为 11）指向前面出现过的位置，
        # 遇到指针说明这个名字到此结束，跳过 2 字节即可。
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= n:
                raise ValueError("truncated compression pointer")
            return pos + 2
        if length & 0xC0:
            raise ValueError("invalid label prefix")
        pos += 1 + length
        jumped += 1
        if jumped > 128 or pos > n:
            raise ValueError("malformed DNS name")
    raise ValueError("unterminated DNS name")


def parse_dns_response(data, expected_tx_id=None):
    """解析 RFC 1035 DNS 响应头与附加段中的 EDNS0 OPT 记录。"""
    if not data or len(data) < 12:
        raise ValueError("DNS response too short (%d bytes)" % len(data or b""))

    tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    # 核对事务 ID：防止把别人的响应或伪造的响应误当成我们这次查询的结果。
    if expected_tx_id is not None and tx_id != (int(expected_tx_id) & 0xFFFF):
        raise ValueError("transaction ID mismatch: got %d expected %d" % (tx_id, expected_tx_id))

    is_response = bool(flags & 0x8000)
    if not is_response:
        raise ValueError("packet is not a DNS response (QR=0)")

    truncated = bool(flags & 0x0200)
    rcode = flags & 0x000F

    edns0_ok = False
    edns0_udp_size = 0
    pos = 12
    try:
        for _ in range(qdcount):
            pos = _skip_dns_name(data, pos)
            if pos + 4 > len(data):
                raise ValueError("truncated question section")
            pos += 4

        # 跳过 Answer 与 Authority 段
        for _ in range(ancount + nscount):
            pos = _skip_dns_name(data, pos)
            if pos + 10 > len(data):
                raise ValueError("truncated RR header")
            _rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
            pos += 10 + rdlen
            if pos > len(data):
                raise ValueError("truncated RR rdata")

        # 扫描 Additional 段寻找 OPT (TYPE=41)
        for _ in range(arcount):
            pos = _skip_dns_name(data, pos)
            if pos + 10 > len(data):
                raise ValueError("truncated additional RR header")
            rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
            pos += 10 + rdlen
            if pos > len(data):
                raise ValueError("truncated additional RR rdata")
            if rtype == OPT_RECORD_TYPE:
                edns0_ok = True
                edns0_udp_size = max(edns0_udp_size, int(rclass))
    except ValueError:
        # 即使附加段被截断，头部 RCODE 仍可用，但 EDNS0 标记保持 False。
        pass

    return {
        "tx_id": tx_id,
        "flags": flags,
        "rcode": rcode,
        "rcode_name": RCODE_NAMES.get(rcode, "RCODE_%d" % rcode),
        "truncated": truncated,
        "qdcount": qdcount,
        "ancount": ancount,
        "nscount": nscount,
        "arcount": arcount,
        "edns0_ok": edns0_ok,
        "edns0_udp_size": edns0_udp_size,
    }


# 发一个 UDP 包并等待响应，返回 (响应内容, 耗时毫秒)。地址含冒号时按 IPv6 处理。
def _udp_exchange(host, port, packet, timeout):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        t0 = time.perf_counter()
        sock.sendto(packet, (host, port))
        resp, _addr = sock.recvfrom(4096)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return resp, elapsed_ms
    finally:
        sock.close()


def probe_resolver(resolver, domain="example.com", qtype="TXT", attempts=3,
                   timeout=2.0, edns0=True, edns0_payload=1232,
                   valid_rcodes=DEFAULT_VALID_RCODES):
    """对单个 DNS Resolver 执行多次 UDP 探测并汇总指标。"""
    host, port, norm = parse_resolver(resolver)
    attempts = max(1, int(attempts))
    rtts = []
    last_rcode = None
    last_rcode_name = "NONE"
    edns0_seen = False
    edns0_size = 0
    last_error = ""

    for _ in range(attempts):
        tx_id, pkt = build_dns_query(
            domain, qtype=qtype, edns0=edns0, edns0_payload=edns0_payload)
        try:
            resp, ms = _udp_exchange(host, port, pkt, timeout)
            parsed = parse_dns_response(resp, expected_tx_id=tx_id)
            last_rcode = parsed["rcode"]
            last_rcode_name = parsed["rcode_name"]
            if parsed["edns0_ok"]:
                edns0_seen = True
                edns0_size = max(edns0_size, parsed["edns0_udp_size"])
            if parsed["rcode"] in valid_rcodes:
                rtts.append(ms)
            else:
                last_error = "RCODE=%s" % parsed["rcode_name"]
        except socket.timeout:
            last_error = "timeout"
        except OSError as e:
            last_error = str(e)
        except ValueError as e:
            last_error = str(e)

    success_count = len(rtts)
    success_rate = success_count / float(attempts)
    ok = success_count > 0
    min_ms = round(min(rtts), 2) if rtts else float("inf")
    median_ms = round(statistics.median(rtts), 2) if rtts else float("inf")

    return ResolverResult(
        resolver=norm,
        host=host,
        port=port,
        ok=ok,
        attempts=attempts,
        success_count=success_count,
        success_rate=round(success_rate, 4),
        min_ms=min_ms,
        median_ms=median_ms,
        rcode=last_rcode,
        rcode_name=last_rcode_name,
        edns0_ok=edns0_seen,
        edns0_udp_size=edns0_size,
        error="" if ok else (last_error or "no valid response"),
    )


# 排序规则（依次比较）：可用的优先 -> 支持 EDNS0 的优先 -> 成功率高的优先 ->
# 中位延迟低的优先 -> 最小延迟低的优先。用中位数而不是平均值，减少偶发慢查询的影响。
def _rank_key(result, prefer_edns0=True):
    return (
        0 if result.ok else 1,
        0 if (not prefer_edns0 or result.edns0_ok) else 1,
        -result.success_rate,
        result.median_ms,
        result.min_ms,
        result.resolver,
    )


def benchmark_resolvers(resolvers=None, domain="example.com", qtype="TXT",
                        attempts=3, timeout=2.0, edns0=True,
                        edns0_payload=1232, max_workers=8,
                        valid_rcodes=DEFAULT_VALID_RCODES):
    """并发测速多个候选 Resolver，按综合可用性与延迟从优到劣排序返回。"""
    candidates = list(resolvers) if resolvers is not None else list(DEFAULT_RESOLVERS)
    # 去重并保持顺序
    seen = set()
    unique = []
    for item in candidates:
        _, _, norm = parse_resolver(item)
        if norm not in seen:
            seen.add(norm)
            unique.append(norm)

    if not unique:
        return []

    workers = max(1, min(int(max_workers), len(unique)))
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(
                probe_resolver,
                r,
                domain=domain,
                qtype=qtype,
                attempts=attempts,
                timeout=timeout,
                edns0=edns0,
                edns0_payload=edns0_payload,
                valid_rcodes=valid_rcodes,
            ): r
            for r in unique
        }
        for fut in as_completed(futs):
            results.append(fut.result())

    results.sort(key=lambda res: _rank_key(res, prefer_edns0=edns0))
    return results


def select_best_resolver(results):
    """从排序后的测速结果里返回最优可用 ResolverResult，无可用项则返回 None。"""
    for r in results:
        if r.ok:
            return r
    return None


def format_results_table(results):
    lines = [
        " {:<20} {:<6} {:>9} {:>9} {:>7} {:<9} {:<10}".format(
            "Resolver", "Status", "Median", "Min", "Rate", "RCODE", "EDNS0"),
        " " + "-" * 76,
    ]
    for r in results:
        status = "OK" if r.ok else "FAIL"
        med = "%.1fms" % r.median_ms if r.ok else "-"
        mn = "%.1fms" % r.min_ms if r.ok else "-"
        rate = "%d%%" % int(round(r.success_rate * 100))
        edns = "YES(%d)" % r.edns0_udp_size if r.edns0_ok else "NO"
        lines.append(" {:<20} {:<6} {:>9} {:>9} {:>7} {:<9} {:<10}".format(
            r.resolver, status, med, mn, rate, r.rcode_name, edns))
    return "\n".join(lines)


def build_arg_parser():
    ap = argparse.ArgumentParser(
        description="Concurrent DNS resolver benchmarker & auto-selector (pure stdlib)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    ap.add_argument(
        "--resolvers",
        default=",".join(DEFAULT_RESOLVERS),
        help="Comma-separated list of candidate resolvers (host or host:port)",
    )
    ap.add_argument("--domain", default="example.com", help="Probe domain")
    ap.add_argument("--qtype", default="TXT", choices=sorted(QTYPE_MAP.keys()),
                    help="DNS record type to query")
    ap.add_argument("--attempts", type=int, default=3,
                    help="Number of UDP probes per resolver")
    ap.add_argument("--timeout", type=float, default=2.0,
                    help="Per-probe UDP timeout in seconds")
    ap.add_argument("--no-edns0", action="store_true",
                    help="Disable EDNS0 OPT pseudo-record in probe queries")
    ap.add_argument("--edns0-size", type=int, default=1232,
                    help="Advertised EDNS0 UDP payload size")
    ap.add_argument("--workers", type=int, default=8,
                    help="Max concurrent worker threads")
    ap.add_argument("--json", action="store_true",
                    help="Output results as JSON")
    return ap


# 命令行入口。退出码：0 = 找到可用 Resolver；2 = 一个都不可用；1 = 参数错误。
def main(argv=None):
    args = build_arg_parser().parse_args(argv)
    candidates = [x.strip() for x in args.resolvers.split(",") if x.strip()]
    if not candidates:
        sys.stderr.write("[!] No candidate resolvers specified\n")
        return 1

    results = benchmark_resolvers(
        resolvers=candidates,
        domain=args.domain,
        qtype=args.qtype,
        attempts=args.attempts,
        timeout=args.timeout,
        edns0=not args.no_edns0,
        edns0_payload=args.edns0_size,
        max_workers=args.workers,
    )
    best = select_best_resolver(results)

    if args.json:
        payload = {
            "best": best.to_dict() if best else None,
            "results": [r.to_dict() for r in results],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False))
    else:
        print(format_results_table(results))
        if best:
            print("\nBest resolver: %s (median %.1fms, EDNS0=%s)" % (
                best.resolver,
                best.median_ms,
                "YES(%d)" % best.edns0_udp_size if best.edns0_ok else "NO",
            ))
        else:
            print("\nNo working resolver found.")
    return 0 if best else 2


if __name__ == "__main__":
    # 允许直接 python src/gui_core/resolver_bench.py 运行
    sys.exit(main())
