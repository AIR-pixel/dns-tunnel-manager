# DNS Tunnel Manager (Experimental / Alpha)

> **实验状态声明（Experimental / Alpha）**：本项目目前处于实验阶段，不建议直接作为稳定版在重要办公或远程管理主机上以管理员权限运行网络修改功能。纯 Python 核心逻辑与本地回环集成测试、Linux PowerShell 7.4 测试、以及 **Windows 11 原生 PowerShell 5.1 只读预检与全量 77/77 单元/故障注入测试（0 跳过）** 均已实机通过（详见 [`docs/WINDOWS_VALIDATION.md`](docs/WINDOWS_VALIDATION.md)）；**管理员权限下的真实网络修改/回滚与 TUN 异常终止恢复尚未在隔离快照 VM 完成实机验证**，请先在可恢复快照的测试环境中只读预检。

Windows 下的 DNS 隧道运行时与客户端管理器，配合外部二进制 [Slipstream](https://github.com/EndPositive/slipstream) 客户端（以及可选的 `sing-box.exe`）使用。Python 代码部分**零第三方 Python 包依赖**（纯 Python 3.8+ 标准库），把 **Resolver 并发优选 → 延迟感知多路聚合（含熔断隔离）→ 三层健康探测与代际守卫自愈 → 受控 TUN 状态校验** 串成闭环。

主要面向受限网络 / Captive Portal 场景下的传输研究，以及你有权使用和管理的网络环境。

[English](README_EN.md)

想了解代码是怎么运行的、自己需要改哪里，请看 [代码导读与操作指南](docs/CODE_WALKTHROUGH.md)。

---

## 整体闭环架构

```mermaid
flowchart LR
    BENCH["1. Resolver 并发优选<br/>resolver_bench.py<br/>RFC 1035 + EDNS0 OPT"]
    APP["浏览器 / 应用"]
    HTTP["HTTP 桥<br/>http_bridge.py<br/>127.0.0.1:8080"]
    TUN["sing-box TUN<br/>可选全局模式"]
    AGG["2. 延迟感知 SOCKS5 聚合器<br/>socks_aggregator.py<br/>EWMA + 自动熔断隔离"]
    C1["隧道客户端 #1<br/>127.0.0.1:7001"]
    C2["隧道客户端 #2<br/>127.0.0.1:7002"]
    CN["隧道客户端 #N<br/>127.0.0.1:700N"]
    SRV["远端隧道服务端"]

    BENCH -->|"筛出最快且支持 EDNS0<br/>的可用 Resolver"| C1
    APP -->|"HTTP 代理"| HTTP --> AGG
    APP -->|"SOCKS5"| AGG
    TUN -->|"SOCKS5"| AGG
    AGG -->|"score=(active+1)*EWMA<br/>失败熔断 / 半开恢复"| C1
    AGG --> C2
    AGG --> CN
    C1 -->|"DNS 查询"| SRV
    C2 -->|"DNS 查询"| SRV
    CN -->|"DNS 查询"| SRV

    GUI["tunnel_gui.py<br/>Tkinter 控制面"]
    MON["3. 三层探测 + 代际自愈<br/>probes.py + GenerationGuard"]
    GUARD["4. TUN 代际清理守护<br/>tun_guard.py + stop-tun.ps1"]

    GUI -->|"优选 / 启动 / 停止 / 重建"| BENCH
    GUI --> C1
    GUI --> AGG
    GUI --> TUN
    MON -->|"三层真出网 + 逐路并行探测<br/>校验代际号防误杀"| AGG
    MON -->|"连续异常 → 代际安全重建"| GUI
    GUARD -->|"核对代际与 PID 后停止<br/>本实例进程 + 只读诊断"| TUN
```

## 四大闭环能力

1. **并发 DNS Resolver 测速与自动优选（`src/gui_core/resolver_bench.py`）**
   - 纯 Python 标准库构造和解析 RFC 1035 UDP DNS 查询报文，支持 `A` / `NS` / `TXT` 记录类型，并附加 **EDNS0 OPT 伪记录**，实测上游 Resolver 是否支持 DNS 隧道依赖的大 UDP 载荷。
   - 使用线程池并发探测候选 Resolver，统计中位 RTT、最小 RTT、成功率、RCODE 合法性与 EDNS0 支持度并综合排序。
   - 同时提供命令行入口和 GUI「优选 Resolver」按钮，一键测速并应用最快可用 Resolver；默认候选全部为公开标准解析器（`8.8.8.8`、`1.1.1.1`、`9.9.9.9`、`208.67.222.222`、`4.2.2.1`、`4.2.2.2`）。
2. **延迟感知多路聚合与自动熔断隔离（`src/socks_aggregator.py`）**
   - 在 `127.0.0.1:7000` 提供单一 SOCKS5 入口，路由评分升级为 **EWMA 延迟感知最少连接**（`score = (active + 1) * ewma_latency_ms`），按真实首字节往返延迟动态倾斜流量，更快的隧道路承担更多请求。
   - 内置**自动熔断器**：某路上游连续建连失败达到 `failure_threshold`（默认 3 次）即进入隔离期 `cooldown_sec`（默认 15 秒），新连接直接跳过故障路；冷却期满后自动放行单次 **半开（half-open）探测**，恢复后平滑归队，若仍失败则立即重新隔离，避免雪崩与重复超时。
3. **三层健康探测 + 代际防误杀自愈（`probes.py` + `GenerationGuard`）**
   - **三层探测**：本地端口监听 → SOCKS5 握手（`05 00`）→ 经隧道发起真实 HTTP 出网请求，排除「端口开着但隧道已假死」的误判。
   - **并行逐路探测**：绕开聚合器直查每一路端口，以首字节延迟识别卡死路，防止坏路躲在健康路后面。
   - **分级恢复 + 代际守卫（`GenerationGuard`）**：区分超时、慢速（≥ 2500 ms）与卡死路，连续 3 次异常才重建；同时为每次启停/重建分配单调递增代际号，后台慢探针或旧代际自动重建回调若发现代际已更新，会直接丢弃操作，显著降低快速停止/重启时旧代际回调干扰新隧道的风险。
4. **TUN 代际清理守护与便携运行（`tun_guard.py` + `stop-tun.ps1`）**
   - `tun_guard.py` 是由 GUI 管理的内部组件（由 GUI 携带 `--parent`、`--generation`、`--instance-id` 拉起，不作为独立命令行工具使用）。看门狗与清理脚本共用 **操作系统内核托管的跨进程文件锁（`<state_path>.lock`，Windows `msvcrt.locking` / POSIX `flock`；进程异常退出时由内核自动释放，残留锁文件不会阻塞后续操作）** 与 **fail-closed（默认拒绝）** 协议：启动时生成唯一 UUID `instance_id` 与代际号（`version = 2`），拒绝覆盖其他活动实例的状态文件；`pid_alive()` 采用三态查询（查询返回 `UNKNOWN` 时绝不触发破坏性清理）。调用 `stop-tun.ps1` 时显式传入 `-ExpectedGeneration` 与 `-ExpectedInstanceId`，脚本在锁内双重核验代际、`instance_id`、进程名（`sing-box`/`sing_box`）与 `StartTime` 后才终止已登记 PID，并将非 `ObjectNotFound` 的进程查询错误归类为 `UNKNOWN`；对网卡、路由、DNS 与系统代理均只做**只读诊断**，且普通权限窗口不再拉起无法接管的独立提权 TUN 实例。TUN 进程身份校验（代际、`instance_id`、`StartTime`）仍属**实验性**实现：**原生 Windows 实机验证与 GUI / 看门狗异常终止场景的验证尚未完成**。
   - 隧道与 TUN 两个开关完全独立；所有路径按文件位置解析，零第三方运行时依赖，不写开机自启。
   - **完整单元测试与故障注入套件**（77 项测试，含真实本地回环 Mock UDP DNS、Mock TCP 服务端、fail-closed 状态校验，以及 PowerShell 7 / Windows PowerShell 5.1 语法与回滚失败保快照模拟测试）。

## 目录结构

```
dns-tunnel-manager/
├── README.md
├── README_EN.md
├── LICENSE
├── config.example.json            # 复制为 config.json 后修改
├── requirements.txt               # 仅测试需要 pytest
├── launch_gui.bat                 # 启动 GUI（不提权）
├── launch_gui.vbs                 # 启动 GUI（默认普通权限直接启动，不生成临时脚本）
├── src/
│   ├── tunnel_gui.py              # Tkinter 主界面（含优选 Resolver 与代际监控）
│   ├── socks_aggregator.py        # EWMA 延迟感知 + 熔断隔离 SOCKS5 多路聚合器
│   ├── http_bridge.py             # SOCKS5 转 HTTP 代理
│   ├── tun_guard.py               # 带代际校验的 TUN 看门狗与清理
│   ├── singbox-tun-global.example.json
│   ├── gui_core/
│   │   ├── config.py              # 共享常量与配置加载
│   │   ├── resolver_bench.py      # 纯标准库 RFC 1035/EDNS0 并发 Resolver 测速优选
│   │   ├── probes.py              # 端口 / SOCKS5 / 出网 / 逐路并行探测
│   │   ├── proc.py                # 进程启动、列举与残留清扫
│   │   ├── tunnel.py              # 多路隧道生命周期与 GenerationGuard
│   │   └── tun.py                 # TUN 全局模式与代际同步
│   └── scripts/
│       └── stop-tun.ps1           # 管理员权限下清理 TUN
├── extras/
│   └── dual-nic/                  # 可选双网卡双路由分流脚本（实验性，独立于主程序）
└── tests/
    ├── conftest.py
    ├── test_manager.py            # 基础配置 / 端口校验 / 探测 / 进程 / 聚合器 / 桥接测试
    ├── test_upgrades.py           # Resolver 测速 / GenerationGuard / EWMA 与熔断 / 生命周期测试
    ├── test_dual_nic.py           # 双网卡配置校验与跨进程持久化 PowerShell 故障注入测试
    ├── test_stop_tun.py           # stop-tun.ps1 行为契约模拟测试
    └── test_gui_lifecycle.py      # GUI 关闭 / 取消关闭 / 在途任务排空 / Monitor 恢复生命周期测试
```

## 快速开始

### 1. 准备

- Windows 10 / 11
- Python 3.8 或更高版本，安装时勾选 **tcl/tk and IDLE**（GUI 使用标准库 tkinter）
- 运行本项目本身**不需要安装任何第三方 Python 包**

### 2. 获取隧道客户端

本仓库**不附带**任何可执行文件。请从上游发布页下载 Windows 版 `slipstream-client.exe`：

- Slipstream：<https://github.com/EndPositive/slipstream/releases>

把 `slipstream-client.exe` 和服务端提供的 `slipstream-cert.pem` 放到 `src/` 下（也可以放在 `src/bin/`）。

如果要使用 TUN 全局模式，再从 [sing-box Releases](https://github.com/SagerNet/sing-box/releases) 下载 `sing-box.exe`，放到 `src/_tun/` 或 `src/bin/`。

> 聚合器、HTTP 桥和 Resolver 测速工具都是通用组件，也可以单独配合 [dnstt](https://www.bamsoftware.com/software/dnstt/) 这类在本地开 SOCKS5 端口的 DNS 隧道客户端使用；GUI 本身目前按 Slipstream 客户端的命令行参数启动。

### 3. 写配置

把 `config.example.json` 复制为仓库根目录下的 `config.json`，改成你自己的隧道域名和解析器：

```json
{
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
  "http_port": 8080
}
```

以 `_` 开头的键会被忽略。也可以用环境变量 `DNS_TUNNEL_MANAGER_CONFIG` 指定其它配置文件路径。没有 `config.json` 时使用占位默认值。

TUN 配置：把 `src/singbox-tun-global.example.json` 复制为 `src/singbox-tun-global.json`，把 `route_exclude_address` 里的 `203.0.113.10/32` 换成你的真实服务端地址（或解析器地址），避免 TUN 把隧道自身的流量再绕回隧道。

### 4. 启动 GUI

- 双击 `launch_gui.vbs` 或 `launch_gui.bat`：默认以普通权限启动（仅运行本地 SOCKS5 / HTTP 隧道，不修改系统网络）；
- 如需测试实验性 TUN 模式，请显式以管理员身份打开终端并运行 `pythonw.exe src\tunnel_gui.py`（普通权限窗口会拒绝拉起独立提权 TUN 实例）；
- 或者命令行：`cd src && python tunnel_gui.py`

启动后可先点「优选 Resolver」自动测速并应用最快解析器，再选择路数点「启动」。成功后：

- SOCKS5 代理：`127.0.0.1:7000`
- HTTP 代理：`127.0.0.1:8080`

### 5. 单独使用命令行组件

```bat
# 并发测速并优选 DNS Resolver（支持模块方式或直接运行脚本）
python -m src.gui_core.resolver_bench --domain example.com --qtype TXT --attempts 3
python src/gui_core/resolver_bench.py --resolvers 8.8.8.8,1.1.1.1,9.9.9.9 --json

# 启动延迟感知 + 熔断隔离 SOCKS5 聚合器与 HTTP 桥
cd src
python socks_aggregator.py --upstreams 7001-7004 --listen 7000 --failure-threshold 3 --cooldown 15 --stats
python http_bridge.py --listen 8080 --socks 7000
```

`tun_guard.py` 是由 GUI 内部管理的 TUN 看门狗组件，由 GUI 在启动 TUN 时携带 `--parent`、`--generation` 与 `--instance-id` 拉起，不建议单独手动运行。

TUN 出现残留时，以管理员身份运行：

```bat
powershell -NoProfile -ExecutionPolicy Bypass -File src\scripts\stop-tun.ps1 -ExpectedGeneration <gen> -ExpectedInstanceId <uuid>
```

`--tun-only` 是保留的旧版兼容参数：脚本本来就只处理状态文件中登记的那个 TUN 实例，该参数不会扩大清理范围；脚本从不按进程名或端口全局清扫第三方进程，也不修改 DNS、路由、网卡或系统代理。

## 运行测试

```bat
pip install -r requirements.txt
python -m pytest -q
# 或使用纯标准库 unittest
python -m unittest discover -s tests
```

所有纯 Python 单元测试均可跨平台运行，不需要 Windows 或隧道客户端二进制（无 tkinter 环境自动使用占位模块）；在安装 PowerShell 7（`pwsh`）或 Windows 原生 PowerShell 5.1（`powershell`）的环境中，还会自动执行 `.ps1` 语法检查与故障注入模拟测试（共 77 项，详见 [`docs/WINDOWS_VALIDATION.md`](docs/WINDOWS_VALIDATION.md)）。

## 可选扩展：双网卡双路由分流 (`extras/dual-nic/`)

如果一台 Windows 工作站同时连接两个网络（例如主网卡接外网上行、副网卡接内部局域网），副网卡可能抢走默认路由。可选扩展 [`extras/dual-nic/`](extras/dual-nic/README.md) 提供一个独立的 PowerShell 脚本：

- 通过接口跃点分离，让默认路由留在主网卡；
- 把指定的解析器主机路由（`/32`）或内网网段（CIDR）钉到副网卡网关；
- `-DryRun` 预览所有变更；`apply` / `rollback` 使用操作系统内核托管的文件句柄锁（`.dual_nic_router.lock`，`FileShare.None`）防并发，进程崩溃时由内核自动释放；`apply` 在动系统前保存 `version = 3` 且绑定 `InterfaceGuid` 的快照，并先做 JSON 往返 + 完整 schema 校验，每次修改前原子落盘 `status = "applying"`，改后回读再写 `applied`；拒绝覆盖已有冲突路由且禁用实验期动态 IPv6 路由删除。`rollback` 只接受 `version = 3`：旧版 `version = 2` 快照一律拒绝自动回滚并原样保留供人工核查；`applying` / `unknown` 项绝不跳过，GUID 不存在或有歧义时绝不回退旧网卡名，回滚末尾做独立回读验证。
- 退出码：`0` = 正常完成（或没有快照、无需回滚）；`1` = 配置 / 环境 / 权限 / 锁占用 / schema / 运行时错误（包括旧版 `version = 2` 快照被拒绝自动回滚）；`2` = 部分回滚失败、存在待处理的 `applying` / `unknown` 项或恢复回读验证失败。任何非零退出码都表示系统**可能仍处于修改后状态**，此时必须保留快照并人工核查。

它与主程序相互独立，不影响上面的核心功能和测试。

## 免责声明

本项目是一个客户端管理工具，仅用于网络传输研究、教学，以及在你拥有或已获得授权的网络环境中测试。请遵守所在地法律法规和你所使用网络的使用条款。使用者需自行承担使用本项目的全部责任，作者不对任何滥用或由此产生的后果负责。

## 致谢

- 感谢 [@NovaJuly](https://github.com/NovaJuly) 协助完成部分测试工作。
- 感谢 [@2708104313](https://github.com/2708104313) 提供部分资源支持。

## 许可证

[MIT](LICENSE)
