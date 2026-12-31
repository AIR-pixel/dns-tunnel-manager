#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
socks_aggregator.py —— SOCKS5 多路聚合器（延迟感知选路 + 自动熔断隔离）

【这个文件是干什么的】
    对外只开一个 SOCKS5 端口（默认 127.0.0.1:7000），背后连着多条隧道客户端
    （7001、7002 …）。每进来一个连接，就挑一条合适的隧道转过去。
    它只在本机端口之间转发 TCP 字节，不解析 SOCKS5 内容，所以上游是什么 SOCKS5 服务都可以
    （Slipstream、dnstt 等在本地开 SOCKS5 端口的客户端都能接）。

【为什么不用简单轮询】
    各条 DNS 隧道的速度和稳定性不一样。轮询会把连接平均分给慢的那条；
    这里用 score = (当前活跃连接数 + 1) × 平均延迟，分数越低越优先，
    又快又空闲的隧道会分到更多连接。

【熔断器的三种状态】
    closed（正常）  -> 连续连接失败达到阈值 -> open（隔离，暂时不分配新连接）
    open 冷却期满   -> half_open（半开，只放一个连接去试）
    半开成功 -> closed；半开失败 -> 重新 open 再冷却一轮。

问题：
    单条 DNS 隧道吞吐与抖动受限；多开 N 条隧道并行能显著叠加带宽，
    但每个实例占一个本地端口，浏览器/应用只能填一个，且某一路变慢或挂掉时
    单纯轮询或朴素最少连接仍会把新请求反复撞向故障路。

解法：
    在 127.0.0.1:7000 监听，把进来的 TCP 连接按「EWMA 延迟感知最少连接」
    （score = (active + 1) * ewma_latency_ms）分发到上游隧道；
    同时为每路上游维护自动熔断器：连续失败达到 failure_threshold 次即隔离
    cooldown_sec 秒，冷却期满自动放行一次半开（half-open）探测，恢复后平滑归队。

用法：
    python socks_aggregator.py --upstreams 7001,7002,7003,7004 --listen 7000
    python socks_aggregator.py --upstreams 7001-7008 --listen 7000 --stats

选项：
    --upstreams          上游端口列表，支持 7001,7002 或 7001-7008 区间写法
    --listen             监听端口，默认 7000
    --strategy           least（延迟感知最少连接，默认）/ round（轮询）
    --failure-threshold  连续失败多少次触发熔断隔离，默认 3
    --cooldown           熔断冷却秒数，默认 15.0
    --ewma-alpha         EWMA 延迟平滑系数，默认 0.3
    --stats              每 3 秒打印各路连接数、延迟、熔断状态与吞吐
    --no-retry           只用选中的上游，连不上就断开，不重试其它
"""

import argparse
import os
import socket
import sys
import threading
import time

# BUF：每次转发最多读取的字节数。
# MIN_LATENCY_MS：延迟下限，防止延迟为 0 时评分失去区分度。
# DEFAULT_INITIAL_LATENCY_MS：还没测到延迟时的初始估计值。
# DEFAULT_EWMA_ALPHA：EWMA 平滑系数，越大越看重新测到的延迟（反应快但更容易抖）。
# DEFAULT_FAILURE_THRESHOLD / DEFAULT_COOLDOWN_SEC：连续失败几次熔断、隔离多少秒。
BUF = 65536
MIN_LATENCY_MS = 0.5
DEFAULT_INITIAL_LATENCY_MS = 100.0
DEFAULT_EWMA_ALPHA = 0.3
DEFAULT_FAILURE_THRESHOLD = 3
DEFAULT_COOLDOWN_SEC = 15.0

# 默认端口跟 gui_core.config 走。单独拷走这个文件时仍用原来的 7000 / 7001-7004。
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
try:
    from gui_core.config import AGG_PORT as DEFAULT_LISTEN
    from gui_core.config import ROUTE_UPSTREAM_SPEC as DEFAULT_UPSTREAMS
except ImportError:
    DEFAULT_LISTEN = 7000
    DEFAULT_UPSTREAMS = "7001-7004"


def parse_ports(spec):
    """解析 '7001,7002' 或 '7001-7008' 或混写"""
    out = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            out.extend(range(int(a), int(b) + 1))
        else:
            out.append(int(part))
    return out


# 代表一条上游隧道（一个本地端口），保存它的连接数、流量、延迟估计和熔断状态。
class Upstream:
    def __init__(self, port, initial_latency_ms=DEFAULT_INITIAL_LATENCY_MS,
                 ewma_alpha=DEFAULT_EWMA_ALPHA,
                 failure_threshold=DEFAULT_FAILURE_THRESHOLD,
                 cooldown_sec=DEFAULT_COOLDOWN_SEC):
        self.port = port
        self.active = 0
        self.total = 0
        self.bytes_in = 0     # 客户端 -> 上游
        self.bytes_out = 0    # 上游 -> 客户端
        self.fails = 0
        self.ewma_latency_ms = max(MIN_LATENCY_MS, float(initial_latency_ms))
        self.ewma_alpha = min(1.0, max(0.01, float(ewma_alpha)))
        self.latency_samples = 0
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_sec = max(0.0, float(cooldown_sec))
        self.quarantined_until = 0.0
        self.half_open_probe_in_flight = False
        self.lock = threading.Lock()

    def score_locked(self):
        """调用方已持有 self.lock 时的选路评分，越低越优先。"""
        return (self.active + 1) * self.ewma_latency_ms

    def score(self):
        with self.lock:
            return self.score_locked()

    # 根据隔离截止时间判断状态：没被隔离 -> closed；还没到截止 -> open；已过截止 -> half_open。
    def circuit_state_locked(self, now):
        if self.quarantined_until <= 0.0:
            return "closed"
        if now < self.quarantined_until:
            return "open"
        return "half_open"

    def circuit_state(self, now=None):
        t = time.monotonic() if now is None else now
        with self.lock:
            return self.circuit_state_locked(t)

    # 更新 EWMA 延迟：新值 = alpha × 本次测量 + (1 - alpha) × 旧值。第一次直接采用测量值。
    def record_latency(self, latency_ms):
        val = max(MIN_LATENCY_MS, float(latency_ms))
        with self.lock:
            if self.latency_samples == 0:
                self.ewma_latency_ms = val
            else:
                a = self.ewma_alpha
                self.ewma_latency_ms = a * val + (1.0 - a) * self.ewma_latency_ms
            self.latency_samples += 1

    def record_failure(self, now=None):
        t = time.monotonic() if now is None else now
        with self.lock:
            # 半开探测又失败时，不用再累计到阈值，直接重新隔离。
            was_half_open = (self.quarantined_until > 0.0 and t >= self.quarantined_until)
            self.fails += 1
            self.half_open_probe_in_flight = False
            if was_half_open or self.fails >= self.failure_threshold:
                self.quarantined_until = t + self.cooldown_sec

    def record_success(self):
        with self.lock:
            self.fails = 0
            self.quarantined_until = 0.0
            self.half_open_probe_in_flight = False

    def try_claim_half_open(self, now=None):
        """如果是半开状态，原子占坑单次探测机会，避免并发请求一拥而上。"""
        t = time.monotonic() if now is None else now
        with self.lock:
            state = self.circuit_state_locked(t)
            if state == "open":
                return False
            if state == "half_open":
                if self.half_open_probe_in_flight:
                    return False
                self.half_open_probe_in_flight = True
            return True

    def snapshot(self, now=None):
        t = time.monotonic() if now is None else now
        with self.lock:
            state = self.circuit_state_locked(t)
            left = max(0.0, self.quarantined_until - t) if state == "open" else 0.0
            return {
                "port": self.port,
                "active": self.active,
                "total": self.total,
                "in": self.bytes_in,
                "out": self.bytes_out,
                "fails": self.fails,
                "ewma_ms": round(self.ewma_latency_ms, 2),
                "state": state,
                "quarantined_left": round(left, 2),
            }


class Aggregator:
    def __init__(self, ports, listen_port, strategy="least", retry_all=True,
                 stats=False, quiet=False,
                 failure_threshold=DEFAULT_FAILURE_THRESHOLD,
                 cooldown_sec=DEFAULT_COOLDOWN_SEC,
                 ewma_alpha=DEFAULT_EWMA_ALPHA,
                 initial_latency_ms=DEFAULT_INITIAL_LATENCY_MS,
                 clock=time.monotonic):
        self.clock = clock
        self.ups = [
            Upstream(
                p,
                initial_latency_ms=initial_latency_ms,
                ewma_alpha=ewma_alpha,
                failure_threshold=failure_threshold,
                cooldown_sec=cooldown_sec,
            )
            for p in ports
        ]
        self.listen_port = listen_port
        self.strategy = strategy
        self.retry_all = retry_all
        self.stats = stats
        self.quiet = quiet
        self.rr = 0
        self.lock = threading.Lock()
        self.stop = threading.Event()

    # ---- 选上游 ----
    def pick(self, now=None):
        order = self.pick_order(now=now)
        return order[0] if order else None

    # round 策略：按轮询顺序排，跳过隔离中的。
    # least 策略：半开的排前面（优先给机会试探恢复），其余按评分从低到高排。
    def pick_order(self, now=None):
        """按优先级返回当前可尝试的上游列表（自动跳过熔断隔离期内的上游）。"""
        t = self.clock() if now is None else now
        if self.strategy == "round":
            with self.lock:
                start = self.rr % len(self.ups)
                self.rr += 1
            ordered = self.ups[start:] + self.ups[:start]
            out = []
            for u in ordered:
                with u.lock:
                    state = u.circuit_state_locked(t)
                    if state == "open":
                        continue
                    if state == "half_open" and u.half_open_probe_in_flight:
                        continue
                out.append(u)
            return out

        half_open = []
        closed = []
        for u in self.ups:
            with u.lock:
                state = u.circuit_state_locked(t)
                if state == "open":
                    continue
                if state == "half_open":
                    if u.half_open_probe_in_flight:
                        continue
                    half_open.append((u.quarantined_until, u.port, u))
                else:
                    closed.append((u.score_locked(), u.fails, u.port, u))

        half_open.sort(key=lambda item: (item[0], item[1]))
        closed.sort(key=lambda item: (item[0], item[1], item[2]))
        return [item[2] for item in half_open] + [item[3] for item in closed]

    # ---- 单条连接 ----
    # 处理一个客户端连接：按顺序尝试上游，成功就双向转发，全部失败就断开客户端。
    def handle(self, client, addr):
        now = self.clock()
        ups = self.pick_order(now=now)
        if not self.retry_all:
            ups = ups[:1]

        upstream = None
        up_sock = None
        for u in ups:
            if not u.try_claim_half_open(now=self.clock()):
                continue
            t0 = self.clock()
            try:
                # 连接本地隧道客户端端口，最多等 8 秒。
                s = socket.create_connection(("127.0.0.1", u.port), timeout=8)
                # 关闭 Nagle 算法，小数据包立即发出，减少交互式请求的延迟。
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.settimeout(None)
                connect_ms = (self.clock() - t0) * 1000.0
                # 连接本机端口通常不到 1 毫秒；只有明显偏慢（>= 5ms）时才拿它更新延迟，
                # 避免本机连接时间把真正反映隧道速度的首字节延迟冲淡。
                if connect_ms >= 5.0:
                    u.record_latency(connect_ms)
                upstream, up_sock = u, s
                break
            except Exception:
                u.record_failure(now=self.clock())
                continue

        if upstream is None:
            if not self.quiet:
                sys.stderr.write("[!] 所有上游都连不上或处于熔断隔离期\n")
            client.close()
            return

        upstream.record_success()
        with upstream.lock:
            upstream.active += 1
            upstream.total += 1

        try:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.pipe(client, up_sock, upstream)
        except Exception:
            pass
        finally:
            with upstream.lock:
                upstream.active -= 1
            for s in (client, up_sock):
                try:
                    s.close()
                except Exception:
                    pass

    # a 是客户端，b 是上游。in = 客户端发给上游，out = 上游回给客户端。
    def pipe(self, a, b, u):
        """双向搬运，并统计首字节往返延迟（TTFB）用于更新 EWMA 选路权重。"""
        timing = {"req_t": None, "recorded": False}

        def pump(src, dst, direction):
            try:
                while not self.stop.is_set():
                    d = src.recv(BUF)
                    if not d:
                        break
                    if direction == "in" and timing["req_t"] is None:
                        timing["req_t"] = self.clock()
                    elif direction == "out" and not timing["recorded"]:
                        timing["recorded"] = True
                        if timing["req_t"] is not None:
                            # 首字节往返延迟 = 客户端发出第一批数据 到 上游返回第一批数据 的时间，最能反映这条隧道的快慢。
                            ttfb_ms = (self.clock() - timing["req_t"]) * 1000.0
                            u.record_latency(ttfb_ms)
                    dst.sendall(d)
                    with u.lock:
                        if direction == "in":
                            u.bytes_in += len(d)
                        else:
                            u.bytes_out += len(d)
            except Exception:
                pass
            finally:
                # 一个方向读到结束时，只关闭另一个方向的“写”，让对端知道数据发完了，另一个方向仍可继续收。
                # 半关闭：让另一端也能收尾
                try:
                    dst.shutdown(socket.SHUT_WR)
                except Exception:
                    pass

        t1 = threading.Thread(target=pump, args=(a, b, "in"), daemon=True)
        t2 = threading.Thread(target=pump, args=(b, a, "out"), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

    # ---- 统计 ----
    # --stats 时每 3 秒打印一行：端口后面的 * 表示活跃连接数，括号里是 EWMA 延迟，
    # [OPEN] 表示正在熔断隔离，[HALF] 表示半开等待试探。
    def reporter(self):
        last = {}
        while not self.stop.wait(3.0):
            now = self.clock()
            rows = [u.snapshot(now=now) for u in self.ups]
            total_active = sum(r["active"] for r in rows)
            total_out = sum(r["out"] for r in rows)
            prev_out = last.get("out", total_out)
            kbs = (total_out - prev_out) / 3.0 / 1024
            last["out"] = total_out

            parts = []
            for r in rows:
                tag = "[OPEN]" if r["state"] == "open" else (
                    "[HALF]" if r["state"] == "half_open" else "")
                parts.append("{}{}({:.0f}ms){}".format(
                    r["port"], "*" * min(r["active"], 5), r["ewma_ms"], tag))
            print("  活跃 {:>3}  下行 {:>7.1f} KB/s   上游 {}".format(
                total_active, kbs, " ".join(parts)), flush=True)

    # ---- 主循环 ----
    def run(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            # 只监听 127.0.0.1（本机），局域网里的其他设备连不进来，更安全。
            srv.bind(("127.0.0.1", self.listen_port))
        except OSError as e:
            print("[!] 绑定 127.0.0.1:{} 失败: {}".format(self.listen_port, e))
            return 1
        srv.listen(128)

        print("=" * 68)
        print(" SOCKS5 多路聚合器（EWMA 延迟感知 + 熔断隔离）")
        print(" 监听   127.0.0.1:{}".format(self.listen_port))
        print(" 上游   {} 路: {}".format(
            len(self.ups), ",".join(str(u.port) for u in self.ups)))
        print(" 策略   {}".format("延迟感知最少连接" if self.strategy == "least"
                                else "轮询"))
        print("=" * 68)
        print(" 浏览器/程序设 SOCKS5 127.0.0.1:{}".format(self.listen_port))
        print(" Ctrl+C 退出")
        print()

        if self.stats:
            threading.Thread(target=self.reporter, daemon=True).start()

        try:
            while not self.stop.is_set():
                try:
                    c, addr = srv.accept()
                except OSError:
                    break
                threading.Thread(target=self.handle, args=(c, addr),
                                 daemon=True).start()
        except KeyboardInterrupt:
            print("\n 退出中...")
        finally:
            self.stop.set()
            srv.close()

        # 汇总
        rows = [u.snapshot(now=self.clock()) for u in self.ups]
        print()
        print("=" * 68)
        print(" 本次汇总")
        print("=" * 68)
        print(" {:>6} {:>8} {:>9} {:>10} {:>10} {:>8}".format(
            "端口", "连接数", "EWMA", "上行", "下行", "失败"))
        print(" " + "-" * 58)
        for r in rows:
            print(" {:>6} {:>8} {:>7.1f}ms {:>9.1f}M {:>9.1f}M {:>8}".format(
                r["port"], r["total"], r["ewma_ms"],
                r["in"] / 1048576, r["out"] / 1048576, r["fails"]))
        print()
        print(" 合计下行 {:.1f} MB".format(
            sum(r["out"] for r in rows) / 1048576))
        return 0


def build_arg_parser():
    ap = argparse.ArgumentParser(
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("--upstreams", default=DEFAULT_UPSTREAMS,
                    help="上游端口，如 7001,7002 或 7001-7004")
    ap.add_argument("--listen", type=int, default=DEFAULT_LISTEN,
                    help="聚合器监听端口")
    ap.add_argument("--strategy", default="least",
                    choices=["least", "round"])
    ap.add_argument("--failure-threshold", type=int,
                    default=DEFAULT_FAILURE_THRESHOLD,
                    help="连续失败触发熔断隔离的次数阈值")
    ap.add_argument("--cooldown", type=float, default=DEFAULT_COOLDOWN_SEC,
                    help="熔断隔离冷却时间（秒）")
    ap.add_argument("--ewma-alpha", type=float, default=DEFAULT_EWMA_ALPHA,
                    help="EWMA 延迟平滑系数 (0.01~1.0)")
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--no-retry", action="store_true",
                    help="只用选中的上游，连不上就断开，不重试其它")
    ap.add_argument("--quiet", action="store_true")
    return ap


def main():
    args = build_arg_parser().parse_args()

    ports = parse_ports(args.upstreams)
    if not ports:
        print("[!] --upstreams 解析为空")
        return 1

    agg = Aggregator(
        ports,
        args.listen,
        args.strategy,
        retry_all=not args.no_retry,
        stats=args.stats,
        quiet=args.quiet,
        failure_threshold=args.failure_threshold,
        cooldown_sec=args.cooldown,
        ewma_alpha=args.ewma_alpha,
    )
    return agg.run()


if __name__ == "__main__":
    sys.exit(main())
