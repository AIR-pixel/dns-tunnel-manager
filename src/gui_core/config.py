# -*- coding: utf-8 -*-
"""共享常量与用户配置加载。

【这个文件是干什么的】
    整个项目的“总开关面板”：读取你的 config.json，做类型/范围/端口冲突校验，
    再把结果导出成 DOMAIN、RESOLVER、AGG_PORT 等常量，供 GUI 和各个子模块统一使用。
    外部程序（slipstream-client.exe、证书、sing-box.exe、stop-tun.ps1）的路径也在这里定位。

【为什么要这么设计】
    - 所有路径都按“本文件所在位置”推算，不看当前工作目录，所以整个文件夹拷到 U 盘、
      换盘符、从任意目录启动都能找到配置和程序。
    - 配置写错（比如端口写成字符串、两个端口撞车）不会让程序崩溃，而是忽略该项、
      回退默认值，并把原因作为警告写进 GUI 日志，方便你对照修改。

【你最可能要改的地方】
    不要直接改本文件里的 DEFAULTS，而是复制仓库根目录的 config.example.json 为
    config.json 再修改（详见下面 DEFAULTS 每一项旁边的说明）。

路径全部按本文件位置计算，不依赖进程的工作目录，整个目录可以随意搬动。

用户配置：仓库根目录的 `config.json`（从 `config.example.json` 复制后修改）。
没有 config.json 时使用下面的占位默认值。也可以用环境变量
`DNS_TUNNEL_MANAGER_CONFIG` 指定其它配置文件路径。
"""
import json
import os
import subprocess

# 三个目录常量：本文件在 src/gui_core/，所以往上一层是 src/，再往上一层是仓库根目录。
# 以后如果你移动文件，只要保持 src/gui_core/ 这层结构不变即可。
PKG_DIR = os.path.dirname(os.path.abspath(__file__))
CLIENT_DIR = os.path.dirname(PKG_DIR)          # src/
REPO_ROOT = os.path.dirname(CLIENT_DIR)        # 仓库根目录

# 环境变量名：设置了它就只从它指定的路径读配置（适合想同时保存多套配置的情况）。
# MAX_THREADS：GUI 里“线程数”（= 同时开几条隧道）的上限，也是 default_routes 的上限。
CONFIG_ENV = "DNS_TUNNEL_MANAGER_CONFIG"
MAX_THREADS = 32

# 占位默认值：全部是示例域名 / 文档保留地址，使用前在 config.json 里改成自己的。
# ===== 配置项说明（对应 config.json 里的同名键）=====
# domain            你的隧道域名，必须是服务端已经托管、且 NS 指向隧道服务器的子域名，
#                   例如 t.example.com。填错会导致隧道握手失败、一直连不上。
# resolver          转发 DNS 查询的解析器，格式 IP:端口，例如 8.8.8.8:53。
#                   校园网/门户网络里，公共解析器可能被拦截或劫持，这时可以点 GUI 的
#                   「优选 Resolver」自动挑一个能用且快的；也可以填校园网自己下发的 DNS。
# congestion        传给 slipstream-client 的 --congestion-control 参数（默认 bbr）。
#                   一般不用改；除非你明确知道要换成别的拥塞控制算法。
# probe_host/probe_path
#                   “真出网”健康探测的目标：经 SOCKS5 访问 http://probe_host+probe_path，
#                   收到任何响应就算通。默认 cp.cloudflare.com/generate_204 返回 204 空响应，
#                   流量小。注意：如果这个站在你的网络里本身就打不开，会被误判为隧道异常。
# route_probe_host/route_probe_path
#                   逐路探测（直接连 7001、7002…）用的目标网站。默认 www.example.com，
#                   如果从你的服务器访问它不稳定，可换成一个稳定、返回内容不大的网站。
# agg_port          聚合器监听端口，也就是给浏览器/应用填的 SOCKS5 端口（默认 7000）。
# client_base       第一条隧道客户端监听的本地端口（默认 7001），第 i 条用 client_base+i-1。
# default_routes    GUI “线程数”的初始值（默认 4 条）。路数越多并发越好，但也会多开进程、
#                   多发 DNS 查询；校园网里建议先用 2~4 条试。
# http_port         HTTP 桥监听端口（默认 8080），给只支持 HTTP 代理的程序用。
# 端口规则：agg_port、http_port 不能相同，也不能落在 client_base .. client_base+路数-1 之间。
# 如果改了 agg_port，记得同步修改 src/singbox-tun-global.json 里 socks 出站的 server_port。
DEFAULTS = {
    "domain": "t.example.com",
    "resolver": "8.8.8.8:53",
    "congestion": "bbr",
    "probe_host": "cp.cloudflare.com",
    "probe_path": "/generate_204",
    "route_probe_host": "www.example.com",
    "route_probe_path": "/",
    "agg_port": 7000,
    "client_base": 7001,
    "default_routes": 4,
    "http_port": 8080,
}

# 整数配置项的合法范围。端口 1..65535；路数 1..MAX_THREADS。
INT_BOUNDS = {
    "agg_port": (1, 65535),
    "client_base": (1, 65535),
    "default_routes": (1, MAX_THREADS),
    "http_port": (1, 65535),
}


# 注意：JSON 里的 true/false 在 Python 里是 bool，而 bool 是 int 的子类，
# 所以这里专门先拒绝 bool，避免 "agg_port": true 被当成 1。
def checked_int(value, name, low, high):
    """严格整数校验：拒绝 bool、非法类型与越界值，失败抛出 ValueError。"""
    if isinstance(value, bool):
        raise ValueError("%s 不能是布尔值" % name)
    if isinstance(value, int):
        n = value
    elif isinstance(value, str) and value.strip():
        try:
            n = int(value.strip())
        except ValueError as e:
            raise ValueError("%s 不是合法整数: %r" % (name, value)) from e
    else:
        raise ValueError("%s 必须是整数: %r" % (name, value))
    if n < low or n > high:
        raise ValueError("%s 超出范围 [%d, %d]: %d" % (name, low, high, n))
    return n


def validate_local_ports(base, count, agg_port, http_port):
    """交叉校验本地端口段与聚合/HTTP 端口，防止越界或端口冲突。"""
    base = checked_int(base, "client_base", 1, 65535)
    count = checked_int(count, "default_routes", 1, MAX_THREADS)
    agg_port = checked_int(agg_port, "agg_port", 1, 65535)
    http_port = checked_int(http_port, "http_port", 1, 65535)
    end = base + count - 1
    if end > 65535:
        raise ValueError("client_base(%d) + routes(%d) - 1 超出 65535" % (base, count))
    if agg_port == http_port:
        raise ValueError("agg_port(%d) 不能与 http_port(%d) 相同" % (agg_port, http_port))
    if base <= agg_port <= end:
        raise ValueError("agg_port(%d) 与客户端端口段 %d-%d 冲突" % (agg_port, base, end))
    if base <= http_port <= end:
        raise ValueError("http_port(%d) 与客户端端口段 %d-%d 冲突" % (http_port, base, end))
    return base, end


# 配置文件查找顺序：环境变量 > 仓库根目录 config.json > src/config.json。
# 推荐放在仓库根目录（和 config.example.json 同级）。
def config_candidates():
    env = os.environ.get(CONFIG_ENV)
    if env:
        return [env]
    return [
        os.path.join(REPO_ROOT, "config.json"),
        os.path.join(CLIENT_DIR, "config.json"),
    ]


def load_user_config(paths=None):
    """读取第一个存在的配置文件，返回 (dict, path_or_None, error_or_None)。

    文件不存在、不是 JSON 对象或解析失败时返回空 dict，调用方退回默认值；
    解析失败会带上错误信息，GUI 启动时写进日志。
    """
    for p in (paths if paths is not None else config_candidates()):
        if not p or not os.path.isfile(p):
            continue
        try:
            # 用 utf-8-sig 打开：Windows 记事本保存的 UTF-8 文件可能带 BOM，这样也能正常解析。
            with open(p, encoding="utf-8-sig") as f:
                data = json.load(f)
        except Exception as e:  # noqa: BLE001 - 配置坏了不能让 GUI 起不来
            return {}, p, "配置文件解析失败: %s (%s)" % (p, e)
        if not isinstance(data, dict):
            return {}, p, "配置文件顶层必须是 JSON 对象: %s" % p
        return data, p, None
    return {}, None, None


def merge_config_with_warnings(user):
    """默认值 + 用户值，带严格类型与范围校验，返回 (merged_dict, warnings_list)。"""
    out = dict(DEFAULTS)
    warnings = []
    for k, v in (user or {}).items():
        # 以 _ 开头的键（如 _comment）当注释忽略；不认识的键也忽略，拼错键名不会报错，
        # 但也不会生效——改完发现没变化时，先检查键名拼写。
        if k.startswith("_") or k not in DEFAULTS:
            continue
        if isinstance(DEFAULTS[k], int):
            low, high = INT_BOUNDS[k]
            try:
                v = checked_int(v, k, low, high)
            except ValueError as e:
                warnings.append("配置项已忽略: %s" % e)
                continue
        elif not isinstance(v, str) or not v.strip():
            warnings.append("配置项已忽略: %s 必须是非空字符串" % k)
            continue
        else:
            v = v.strip()
        out[k] = v

    try:
        validate_local_ports(
            out["client_base"], out["default_routes"],
            out["agg_port"], out["http_port"],
        )
    except ValueError as e:
        warnings.append("配置项已忽略: %s，端口组已回退默认值" % e)
        out["client_base"] = DEFAULTS["client_base"]
        out["default_routes"] = DEFAULTS["default_routes"]
        out["agg_port"] = DEFAULTS["agg_port"]
        out["http_port"] = DEFAULTS["http_port"]

    return out, warnings


def merge_config(user):
    """默认值 + 用户值。忽略以 '_' 开头的注释键；类型不符或越界的值忽略。"""
    out, _warnings = merge_config_with_warnings(user)
    return out


# 模块被导入时就读取一次配置。所以修改 config.json 后必须重启 GUI 才会生效。
USER_CONFIG, CONFIG_PATH, CONFIG_ERROR = load_user_config()
_C, CONFIG_WARNINGS = merge_config_with_warnings(USER_CONFIG)

DOMAIN = _C["domain"]
RESOLVER = _C["resolver"]
CONGESTION = _C["congestion"]
PROBE_HOST = _C["probe_host"]
PROBE_PATH = _C["probe_path"]
ROUTE_PROBE_HOST = _C["route_probe_host"]
ROUTE_PROBE_PATH = _C["route_probe_path"]

# 端口：聚合 7000，默认 4 路 7001..7004，HTTP 桥 8080。
AGG_PORT = _C["agg_port"]
CLIENT_BASE = _C["client_base"]
DEFAULT_ROUTES = _C["default_routes"]
ROUTE_PORTS = tuple(range(CLIENT_BASE, CLIENT_BASE + DEFAULT_ROUTES))
ROUTE_UPSTREAM_SPEC = "%d-%d" % (ROUTE_PORTS[0], ROUTE_PORTS[-1])
HTTP_PORT = _C["http_port"]

# 下面这些是监控/探测的时间参数，一般不用改。想调整“多久判定为异常、多久自动重建”时看这里：
# 探针与监控。健康判据：首字节 3000ms、慢速 2500ms、连续 3 次才重建。
# PORT_LISTEN_TIMEOUT   检测本地端口是否在监听的超时（秒）。
PORT_LISTEN_TIMEOUT = 0.3
# SOCKS_OK_TIMEOUT      SOCKS5 握手检测超时（秒）。
SOCKS_OK_TIMEOUT = 1.5
# ROUTE_PROBE_TIMEOUT   单路吞吐/卡死探测的总超时（秒）。
ROUTE_PROBE_TIMEOUT = 6.0
# HTTP_PROBE_TIMEOUT    经聚合口做真出网探测的超时（秒）。
HTTP_PROBE_TIMEOUT = 5.0
# THR_MAX_FIRST_BYTE_MS 单路探测首字节超过 3000ms 视为卡死。
THR_MAX_FIRST_BYTE_MS = 3000
# HEALTH_SLOW_MS        聚合口出网延迟 >= 2500ms 视为“慢”。
HEALTH_SLOW_MS = 2500
# HEALTH_FAILS_BEFORE_REBUILD 连续异常多少次才自动重建（默认 3，防止偶发抖动就重启）。
HEALTH_FAILS_BEFORE_REBUILD = 3
# CLIENT_LISTEN_WAIT    启动后最多等隧道客户端端口监听多少秒。
CLIENT_LISTEN_WAIT = 12
# AGG_LISTEN_WAIT       启动后最多等聚合器端口监听多少秒。
AGG_LISTEN_WAIT = 8
# MONITOR_IDLE_SEC      隧道和 TUN 都没开时，监控线程的休眠间隔（秒）。
MONITOR_IDLE_SEC = 15
# MONITOR_STOPPED_SEC   隧道未运行时的检查间隔（秒）。
MONITOR_STOPPED_SEC = 2
# MONITOR_ACTIVE_SEC    隧道运行中，两轮健康检查之间的间隔（秒）。
MONITOR_ACTIVE_SEC = 5
# PROBE_WORKERS         逐路探测最多同时用几个线程。
PROBE_WORKERS = 4

# Windows 专用：启动子进程时不弹出黑色控制台窗口。GUI 用 pythonw 启动，本身没有控制台，
# 如果不加这个标志，每启动一个客户端/聚合器都会闪出一个黑框。
CREATE_NO_WINDOW = 0x08000000
IS_WIN = os.name == "nt"

if IS_WIN:
    STARTUPINFO = subprocess.STARTUPINFO()
    STARTUPINFO.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    STARTUPINFO.wShowWindow = 0
else:
    STARTUPINFO = None


# 按顺序在 src/ 下找外部文件，找到第一个存在的就用；都没有时返回第一个候选路径，
# 这样报错信息里显示的是推荐放置位置。
def find_client(*rel):
    """在 src/ 下找第一个存在的相对路径，否则返回第一个候选。"""
    for r in rel:
        p = os.path.join(CLIENT_DIR, r)
        if os.path.exists(p):
            return p
    return os.path.join(CLIENT_DIR, rel[0])


# 【需要你准备】slipstream-client.exe 放在 src/、src/bin/ 或 src/_slipstream_win/ 任一处。
# 仓库不附带 exe，需从 https://github.com/EndPositive/slipstream/releases 下载。
CLIENT_EXE = find_client(
    "slipstream-client.exe",
    os.path.join("bin", "slipstream-client.exe"),
    os.path.join("_slipstream_win", "slipstream-client.exe"))
# 【需要你准备】slipstream-cert.pem 是服务端的证书，用来验证隧道服务端身份，由服务端提供。
# 放在 src/ 或 src/bin/。
CERT_FILE = find_client(
    "slipstream-cert.pem",
    os.path.join("bin", "slipstream-cert.pem"))
AGG_SCRIPT = os.path.join(CLIENT_DIR, "socks_aggregator.py")
BRIDGE_SCRIPT = os.path.join(CLIENT_DIR, "http_bridge.py")
TUN_GUARD_SCRIPT = os.path.join(CLIENT_DIR, "tun_guard.py")
# 【可选】只有要用 TUN 全局模式才需要 sing-box.exe，放在 src/_tun/ 或 src/bin/。
SINGBOX_EXE = find_client(
    os.path.join("_tun", "sing-box.exe"),
    os.path.join("bin", "sing-box.exe"))
# 为什么不自动用示例配置：示例里的 203.0.113.10 是文档保留地址，直接拿来跑会让隧道自身流量
# 被 TUN 再次抓进隧道，造成死循环。所以必须由你复制成 singbox-tun-global.json 并改好再启用。
# 正式 TUN 配置：绝不静默回退到 singbox-tun-global.example.json。
TUN_CONF = os.path.join(CLIENT_DIR, "singbox-tun-global.json")
STOP_TUN = os.path.join(CLIENT_DIR, "scripts", "stop-tun.ps1")
