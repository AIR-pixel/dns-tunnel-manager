# -*- coding: utf-8 -*-
"""共享常量与用户配置加载。

路径全部按本文件位置计算，不依赖进程的工作目录，整个目录可以随意搬动。

用户配置：仓库根目录的 `config.json`（从 `config.example.json` 复制后修改）。
没有 config.json 时使用下面的占位默认值。也可以用环境变量
`DNS_TUNNEL_MANAGER_CONFIG` 指定其它配置文件路径。
"""
import json
import os
import subprocess

PKG_DIR = os.path.dirname(os.path.abspath(__file__))
CLIENT_DIR = os.path.dirname(PKG_DIR)          # src/
REPO_ROOT = os.path.dirname(CLIENT_DIR)        # 仓库根目录

CONFIG_ENV = "DNS_TUNNEL_MANAGER_CONFIG"
MAX_THREADS = 32

# 占位默认值：全部是示例域名 / 文档保留地址，使用前在 config.json 里改成自己的。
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

INT_BOUNDS = {
    "agg_port": (1, 65535),
    "client_base": (1, 65535),
    "default_routes": (1, MAX_THREADS),
    "http_port": (1, 65535),
}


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

# 探针与监控。健康判据：首字节 3000ms、慢速 2500ms、连续 3 次才重建。
PORT_LISTEN_TIMEOUT = 0.3
SOCKS_OK_TIMEOUT = 1.5
ROUTE_PROBE_TIMEOUT = 6.0
HTTP_PROBE_TIMEOUT = 5.0
THR_MAX_FIRST_BYTE_MS = 3000
HEALTH_SLOW_MS = 2500
HEALTH_FAILS_BEFORE_REBUILD = 3
CLIENT_LISTEN_WAIT = 12
AGG_LISTEN_WAIT = 8
MONITOR_IDLE_SEC = 15
MONITOR_STOPPED_SEC = 2
MONITOR_ACTIVE_SEC = 5
PROBE_WORKERS = 4

CREATE_NO_WINDOW = 0x08000000
IS_WIN = os.name == "nt"

if IS_WIN:
    STARTUPINFO = subprocess.STARTUPINFO()
    STARTUPINFO.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    STARTUPINFO.wShowWindow = 0
else:
    STARTUPINFO = None


def find_client(*rel):
    """在 src/ 下找第一个存在的相对路径，否则返回第一个候选。"""
    for r in rel:
        p = os.path.join(CLIENT_DIR, r)
        if os.path.exists(p):
            return p
    return os.path.join(CLIENT_DIR, rel[0])


CLIENT_EXE = find_client(
    "slipstream-client.exe",
    os.path.join("bin", "slipstream-client.exe"),
    os.path.join("_slipstream_win", "slipstream-client.exe"))
CERT_FILE = find_client(
    "slipstream-cert.pem",
    os.path.join("bin", "slipstream-cert.pem"))
AGG_SCRIPT = os.path.join(CLIENT_DIR, "socks_aggregator.py")
BRIDGE_SCRIPT = os.path.join(CLIENT_DIR, "http_bridge.py")
TUN_GUARD_SCRIPT = os.path.join(CLIENT_DIR, "tun_guard.py")
SINGBOX_EXE = find_client(
    os.path.join("_tun", "sing-box.exe"),
    os.path.join("bin", "sing-box.exe"))
# 正式 TUN 配置：绝不静默回退到 singbox-tun-global.example.json。
TUN_CONF = os.path.join(CLIENT_DIR, "singbox-tun-global.json")
STOP_TUN = os.path.join(CLIENT_DIR, "scripts", "stop-tun.ps1")
