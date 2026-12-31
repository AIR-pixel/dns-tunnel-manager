# DNS Tunnel Manager 代码导读与操作指南

这份文档帮助你看懂项目是怎么运行的，以及你需要改哪里、为什么要改。安装步骤见 [README](../README.md)。下面的端口均为默认值。

## 1. 原理

DNS 隧道把应用的数据编码后放进 DNS 查询。电脑把查询发给 DNS 解析器，解析器根据域名的 NS 委派，把它转交给你的隧道服务器；服务器再把返回的数据放进 DNS 应答。

有些网络（例如尚未完成门户登录的校园网或公共 Wi-Fi）限制普通网页访问，但仍放行部分 DNS 查询，因此在这些网络上可能观察到 DNS 隧道还能工作。这取决于具体网络的策略。请只在自己有权使用和管理的网络中使用。

```text
浏览器 / 应用
  ├─ SOCKS5 ───────────────────────────────┐
  ├─ HTTP ──> 127.0.0.1:8080 HTTP 桥 ───────┤
  └─ TUN（可选）> sing-box 虚拟网卡 ─────────┤
                                             v
                             SOCKS5 聚合器 127.0.0.1:7000
                                   │ 每个连接选一条
                    ┌──────────────┼──────────────┐
                 7001            7002  ...      7004
                    slipstream-client（多条并行）
                                   │ DNS 查询
                                   v
                        DNS 解析器（resolver）
                                   v
                        隧道服务端（domain） ──> 目标网站
```

单条 DNS 隧道速度慢、延迟高，所以同时开多条。聚合器把**不同的连接**分配给不同的隧道；同一个连接从建立到结束只走一条隧道。

当前 GUI 按 **Slipstream** 的命令行参数启动客户端。聚合器和 HTTP 桥也可以单独配合 dnstt 等提供本地 SOCKS5 端口的客户端使用。

## 2. 第一次使用：你要做什么

| 步骤 | 你要做的事 | 为什么 |
| --- | --- | --- |
| 1 | 准备 Slipstream 服务端，把一个子域名（如 `t.example.com`）通过 NS 记录委派到该服务器 | DNS 解析器需要知道把这个子域名的查询交给哪台服务器 |
| 2 | 下载 `slipstream-client.exe`，和服务端提供的 `slipstream-cert.pem` 一起放到 `src/` | 仓库不附带可执行文件；证书用于确认连接的是你的服务器 |
| 3 | 复制 `config.example.json` 为根目录的 `config.json`，填写 `domain` 和 `resolver` | 示例中的域名只是占位值 |
| 4 | 双击 `launch_gui.vbs` | 普通代理模式不需要管理员权限 |

`config.json`、证书和日志都已加入 `.gitignore`。不要把真实配置或服务器私钥提交到仓库。

## 3. 从双击启动到隧道连通

1. **找到 Python。** `launch_gui.vbs` 或 `launch_gui.bat` 依次查找项目内 `.venv`、PATH 中的 `pythonw`、`pyw`，然后启动 `src/tunnel_gui.py`。
   - `launch_gui.vbs` 不创建控制台窗口，适合日常使用。
   - `launch_gui.bat` 找不到 Python 时会暂停并显示错误，适合排查问题。
2. **加载配置。** 导入 `src/gui_core/config.py` 时读取配置并检查端口。配置只读取这一次，**修改 `config.json` 后要重启 GUI**。
3. **显示窗口。** `tunnel_gui.py` 的 `main()` 先检查客户端程序是否存在，再创建窗口、启动后台监控，并进行一次只读的残留检查。此时还没有连接隧道。
4. **可选：优选解析器。** 点击「优选 Resolver」，`resolver_bench.py` 会并发测试多个解析器。如果隧道已经在运行，需要点击「重建」才会切换。
5. **点击「启动」。** `gui_core/tunnel.py` 的 `Tunnel.start()` 依次执行：
   1. 检查隧道条数、端口、客户端和证书；
   2. 增加代际号，停止本实例上一轮的子进程；
   3. 启动 N 个 `slipstream-client.exe`，监听 7001、7002……，最多等待 12 秒；
   4. 启动 `socks_aggregator.py`，监听 7000，最多等待 8 秒；
   5. 启动 `http_bridge.py`，监听 8080。HTTP 桥启动失败只会记录警告，SOCKS5 仍可使用。
6. **监控确认连通。** 日志显示“已启动”只代表本地进程已经起来。监控线程还会通过聚合口发送真实的 HTTP 请求，并逐条检查每一路隧道。状态显示“已连接”，才表示数据确实穿过了隧道。
7. **设置应用代理。** 在应用中填写 SOCKS5 `127.0.0.1:7000` 或 HTTP `127.0.0.1:8080`。本程序不会自动修改 Windows 系统代理。
8. **退出。** 关闭窗口并确认。程序先关闭本实例的 TUN，再停止隧道，并确认相关进程退出。无法确认时会保留窗口并提示原因。

### 自动重连

隧道运行时，监控线程每轮检查后等待 5 秒。出现以下任一情况，记为一次异常：

- 通过聚合口的 HTTP 探测失败；
- 这次探测耗时达到 2500 毫秒；
- 任意一条隧道没有监听，或超过 3000 毫秒没有返回首字节。

勾选「自动重连」时，连续 3 次异常会重建全部隧道。这样可以避免偶尔的网络抖动就断开所有连接。

每次启动、停止、重建，**代际号**都会加 1。后台任务执行前会核对代际号；如果你已经手动停止隧道，之前安排的自动重建就不会执行。

## 4. 目录和文件

| 路径 | 作用 |
| --- | --- |
| `launch_gui.vbs`、`launch_gui.bat` | Windows 启动入口，默认普通权限 |
| `config.example.json` | 主配置模板，复制为根目录 `config.json` 后使用 |
| `src/tunnel_gui.py` | 图形界面、按钮事件、监控与自动重连、退出流程 |
| `src/gui_core/config.py` | 配置默认值、校验、外部程序路径、监控时间参数 |
| `src/gui_core/resolver_bench.py` | 构造 DNS 查询，测试解析器的延迟、成功率和 EDNS0 支持 |
| `src/gui_core/tunnel.py` | 启动和停止隧道、聚合器、HTTP 桥；管理代际号 |
| `src/gui_core/probes.py` | 检查端口连接、SOCKS5 握手和真实出网，以及逐路探测 |
| `src/gui_core/proc.py` | 隐藏窗口启动子进程、查询进程、调用清理脚本 |
| `src/gui_core/tun.py` | 可选 TUN 模式的开启和关闭 |
| `src/socks_aggregator.py` | 统一的 SOCKS5 入口，按延迟和连接数选路，隔离故障隧道 |
| `src/http_bridge.py` | 把 HTTP 代理请求转换为 SOCKS5 |
| `src/tun_guard.py` | GUI 意外退出时清理 TUN；提供状态文件和跨进程锁 |
| `src/scripts/stop-tun.ps1` | 核对身份后结束本实例的 sing-box，并只读检查网络 |
| `src/singbox-tun-global.example.json` | TUN 配置模板 |
| `extras/dual-nic/` | 独立的可选双网卡分流脚本 |
| `tests/` | 自动测试；`tests/_tkstub/` 让没有 tkinter 的环境也能导入 GUI 模块 |
| `docs/WINDOWS_VALIDATION.md` | Windows 验证记录 |

运行日志在 `src/_logs/`，例如 `client-7001.log` 是第一条隧道的日志。停止 TUN 的日志在 `src/.stop-tun.log`。

## 5. 配置项

配置查找顺序：环境变量 `DNS_TUNNEL_MANAGER_CONFIG` 指定的文件 → 根目录 `config.json` → `src/config.json`。只读取第一个存在的文件。

| 键 | 默认值 | 怎么填 |
| --- | --- | --- |
| `domain` | `t.example.com` | 服务端使用的隧道域名，只填域名，不带 `http://` |
| `resolver` | `8.8.8.8:53` | 当前网络能访问的 DNS 解析器，格式为 `IP:端口` |
| `congestion` | `bbr` | 传给 Slipstream 的 `--congestion-control`，通常保持默认 |
| `probe_host`、`probe_path` | `cp.cloudflare.com`、`/generate_204` | 整体出网检查的目标，固定使用 HTTP 80 端口，收到任意数据即算成功 |
| `route_probe_host`、`route_probe_path` | `www.example.com`、`/` | 逐条检查每路隧道的目标，同样固定使用 HTTP 80 端口 |
| `agg_port` | `7000` | 给应用使用的 SOCKS5 端口 |
| `client_base` | `7001` | 第一条隧道的端口，后面依次加 1 |
| `default_routes` | `4` | 初始隧道条数，范围 1–32。条数越多，进程和 DNS 查询也越多 |
| `http_port` | `8080` | 给应用使用的 HTTP 代理端口 |

所有本地端口不能重叠。端口冲突时，程序会把整组端口恢复为默认值，并在 GUI 日志中警告。拼错的键名会被忽略；如果修改后没有生效，先看日志中显示的配置路径和警告。

## 6. 三种使用方式

### 普通代理

在需要走隧道的应用中设置代理，或者手动设置 Windows 代理。默认所有代理只监听 `127.0.0.1`，局域网中的其他设备无法连接。停止隧道后，记得关闭手动设置的代理。

Windows 和许多程序对 HTTP 代理的支持更好，所以项目提供了 8080 端口的 HTTP 桥。HTTPS 通过 `CONNECT` 建立通道，桥只转发加密后的数据。

### TUN 全局模式（实验性）

TUN 创建虚拟网卡，接管不读取代理设置的程序的流量。

1. 把 `sing-box.exe` 放到 `src/_tun/` 或 `src/bin/`。
2. 复制 `src/singbox-tun-global.example.json` 为 `src/singbox-tun-global.json`。程序不会直接使用示例文件。
3. 修改正式配置：
   - TUN `inbounds` 中的 `route_exclude_address`：把 `203.0.113.10/32` 换成真实的服务端或解析器地址。**更换 `resolver` 或使用优选出的其他解析器后，也要把对应 IP 加进来**，否则隧道自己的 DNS 查询可能再次进入隧道，形成循环。程序不会自动同步这两处。
   - `outbounds` 中 `socks-out` 的 `server_port`：必须与 `agg_port` 一致。
   - `mtu` 默认 1400，略小于常见的 1500，为额外封装留出空间。
   - `stack` 为 `gvisor`，`auto_route` 为 `true`，由 sing-box 自动设置路由。
   - `route.rules` 让 `slipstream-client.exe` 和内网地址直连，其余流量默认走 SOCKS5。
   - 配置中还有一个 `127.0.0.1:10809` 的混合代理入口，避免其他程序占用这个端口。
4. 以管理员身份打开终端，进入项目根目录运行 `pythonw.exe src\tunnel_gui.py`（或指定 Python 的完整路径）。
5. **先启动隧道**，等显示已连接后，再点击「开启 TUN」。
6. 用完后**先关闭 TUN**，再停止隧道。

普通权限的窗口不能开启 TUN。TUN 和隧道是两个独立的开关，只点击「停止」不会关闭 TUN。

启动 TUN 时，程序把进程身份写入 `src/_logs/.tun_state.json`，并启动 `tun_guard.py`。关闭时会核对代际号、实例 ID、PID、进程名和进程启动时间，避免误关你自己运行的其他 sing-box。清理脚本不会删除网卡，也不会修改 DNS 或系统代理。

### 双网卡分流（可选、独立）

适用于同时连接两个网络的电脑：主网卡负责默认上网，只有指定地址走副网卡。

1. 复制 `extras/dual-nic/dual_nic_config.example.json` 为同目录的 `dual_nic_config.json`。
2. 用 `Get-NetAdapter` 查看网卡的 `Name`，填入 `primary_adapter` 和 `secondary_adapter`；填写 `secondary_gateway`（可留空自动探测）和 `pinned_prefixes`。示例 IP 都是文档保留地址，必须替换。
3. 在该目录运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action status
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action apply -DryRun
# 确认预览内容后，在管理员 PowerShell 中执行
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action apply
# 不再使用时恢复
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action rollback
```

脚本修改前会保存 `dual_nic_state.json`。新增路由是持久路由，重启后仍然存在。需要更换配置时，先回滚再重新应用。失败时不要删除快照，先人工检查。详见 [双网卡说明](../extras/dual-nic/README.md)。

## 7. 最可能需要修改的地方

| 想改什么 | 改哪里 | 注意事项 |
| --- | --- | --- |
| 域名、解析器、端口、隧道条数 | 根目录 `config.json` | 改后重启 GUI；修改 `agg_port` 时同步修改 TUN 配置 |
| 长期使用优选出的解析器 | 手动写入 `config.json` 的 `resolver` | GUI 优选结果只保存在内存中 |
| GUI 优选的候选解析器 | `src/gui_core/resolver_bench.py` 的 `DEFAULT_RESOLVERS` | 当前使用的解析器也会加入比较 |
| 使用指定的 Python | `launch_gui.vbs` 和 `launch_gui.bat` | 两个文件一起改，保持行为一致 |
| 外部程序或证书的位置 | 优先放到 `src/`；否则修改 `src/gui_core/config.py` 的 `CLIENT_EXE`、`CERT_FILE`、`SINGBOX_EXE` | 按顺序使用第一个存在的文件 |
| 自动重连灵敏度 | `src/gui_core/config.py` 的 `HEALTH_SLOW_MS`、`THR_MAX_FIRST_BYTE_MS`、`HEALTH_FAILS_BEFORE_REBUILD`、`MONITOR_ACTIVE_SEC` | 界面中“异常 (1/3)”的分母写在 `src/tunnel_gui.py`，修改次数时一起改 |
| 熔断和选路 | `src/socks_aggregator.py` 的 `DEFAULT_FAILURE_THRESHOLD`、`DEFAULT_COOLDOWN_SEC`、`DEFAULT_EWMA_ALPHA` | GUI 不传这些参数，所以要修改默认常量；单独运行时也可用命令行参数 |
| HTTP 桥超时 | `src/http_bridge.py` 的 `CONNECT_TIMEOUT`、`IDLE_TIMEOUT` | 网络延迟高时可以增大 |
| 换成其他隧道客户端 | `src/gui_core/tunnel.py` 的 `Tunnel._start_client()` | 还要同步 `config.py` 的文件查找、`proc.py` 的诊断特征和 TUN 配置中的进程名 |
| 窗口大小和缩放 | `src/tunnel_gui.py` 的 `App.__init__()` 和 `main()` | 只影响界面 |

保存两个 `.ps1` 文件时，必须保留 **UTF-8 BOM**，否则 Windows PowerShell 5.1 读取中文会乱码。

## 8. 常见问题排查

| 现象 | 检查方法 |
| --- | --- |
| 双击 VBS 没有反应 | 双击 `launch_gui.bat`，或在终端运行 `python src\tunnel_gui.py` 查看报错；确认 Python 安装了 tkinter |
| 找不到客户端或证书 | 检查 `src/slipstream-client.exe` 和 `src/slipstream-cert.pem`。证书只会在 `src/` 和 `src/bin/` 中查找 |
| 显示已启动但一直异常 | 查看 `src/_logs/client-7001.log`；核对 `domain`、DNS 委派、证书和服务器；更换解析器后点击「重建」 |
| 聚合器端口没有打开 | 可能有其他程序占用了端口。用 `netstat -ano` 查到 PID，确认是什么程序后再处理，或修改 `config.json` |
| 频繁自动重建 | 检查探测网站能否从服务端通过 HTTP 访问；网络本身较慢时，可按上表放宽阈值 |
| 浏览器报 502 | 隧道或聚合器未连通，先看 GUI 状态 |
| TUN 提示已有状态文件 | GUI 重启后不再持有原来的 sing-box 进程句柄，界面可能把残留进程显示为外部实例。打开 `src/_logs/.tun_state.json`，用其中的 `generation` 和 `instance_id`，在管理员终端运行 README 中的 `stop-tun.ps1` 命令。该脚本不删除状态文件；确认进程已退出并查看 `src/.stop-tun.log` 后，再处理残留的状态文件 |
| 开启 TUN 后断网 | 先关闭 TUN；检查 `route_exclude_address` 是否包含当前解析器或服务端地址 |

## 9. 修改后验证

```bash
python -m py_compile src/tunnel_gui.py
python -m pytest -q
```

测试不需要真实的隧道服务器。提交前用 `git status` 确认没有把本地配置或日志加入提交。
