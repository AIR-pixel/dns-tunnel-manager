# 可选扩展：双网卡双路由分流 / Optional: Dual-NIC Split Routing

这个目录是 `dns-tunnel-manager` 的**可选**扩展，和主程序相互独立：主程序不依赖它，它也不依赖主程序。

This directory is an **optional** add-on for `dns-tunnel-manager`. It is independent of the main application: neither depends on the other.

---

## 中文说明

### 适用场景

一台 Windows 工作站**同时**连接两个网络，例如：

- 主网卡（如 `Wi-Fi`）：外网上行，负责日常上网；
- 副网卡（如 `Ethernet`）：内部局域网（企业内网、实验室网络等），只能访问特定解析器或网段。

问题在于：Windows 按「总跃点 = 路由跃点 + 接口跃点」选择默认路由，有线网卡的自动跃点通常比 Wi-Fi 低。插上网线后，副网卡可能**抢走默认路由**，把所有流量送进内部网络，导致整机无法正常上网。

### 设计

```
                 ┌──────────────────────────────────────┐
                 │          多宿主 Windows 工作站          │
                 │                                      │
  外网上行 ──────┤  Wi-Fi (primary)     接口跃点 10        │
                 │     └─ 0.0.0.0/0 默认路由              │
                 │                                      │
  内部局域网 ────┤  Ethernet (secondary) 接口跃点 9000     │
                 │     ├─ 203.0.113.53/32  钉住的解析器    │
                 │     └─ 198.51.100.0/24  钉住的内网网段   │
                 └──────────────────────────────────────┘
```

1. **接口跃点分离**：把副网卡接口跃点调高（默认 `9000`），可选把主网卡调低，保证默认路由留在主网卡。
2. **钉住路由（pinned routes）**：把配置里的解析器主机路由（`/32`）或内网网段（CIDR）以低路由跃点指向副网卡网关；最长前缀匹配会让这些目标优先走副网卡。
3. **可选 IPv6 处理**：副网卡如果学到了 IPv6 默认路由 `::/0`，可选择移除，避免 AAAA 流量走进内部网络。
4. **Dry-run 预览**：`-DryRun` 只打印计划中的跃点和路由变更，不修改路由表、不写状态文件，也不需要管理员权限。
5. **原子状态备份 + 失败保快照回滚**：`apply` 在任何修改之前，要求完整采集主/副两张网卡的 IPv4 跃点快照，使用唯一 GUID 临时文件与非覆盖原子移动写入同目录的 `dual_nic_state.json`；若检测到已有冲突路由则直接中止，不静默覆盖。`rollback` 先校验快照版本（`version=1`）和必需字段，再逐项恢复；**仅当全部恢复步骤均成功时才删除快照，任一步失败都会保留快照并退出码 `2`**。
6. **防止覆盖原始快照**：如果快照已存在，再次 `apply` 会直接拒绝，避免把「已应用后的状态」当成原始状态保存；请先 `rollback`。

### 使用

```powershell
cd extras\dual-nic
copy dual_nic_config.example.json dual_nic_config.json
# 编辑 dual_nic_config.json：改成你的网卡名、副网卡网关和要钉住的地址/网段

# 查看当前状态（不需要管理员）
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action status

# 预览将要做的修改
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action apply -DryRun

# 应用（需要管理员 PowerShell）
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action apply

# 一键回滚（需要管理员 PowerShell）
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action rollback
```

用 `-ConfigPath <path>` 可以指定其它配置文件。

### 配置项

| 键 | 说明 |
| --- | --- |
| `primary_adapter` | 主网卡名称（默认路由应留在这里），如 `Wi-Fi` |
| `secondary_adapter` | 副网卡名称（内部网络），如 `Ethernet` |
| `primary_metric` | 主网卡接口跃点；留空则不修改 |
| `secondary_metric` | 副网卡接口跃点，默认 `9000` |
| `secondary_gateway` | 副网卡网关；留空则自动读取副网卡的默认网关 |
| `route_metric` | 钉住路由的路由跃点，默认 `1` |
| `pinned_prefixes` | 要钉到副网卡的 IPv4 地址或 CIDR 列表，单个地址自动视为 `/32` |
| `remove_secondary_ipv6_default_route` | 是否移除副网卡上的 IPv6 默认路由，默认 `false` |

示例配置只使用 RFC 5737 文档保留地址（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）。`dual_nic_config.json` 和 `dual_nic_state.json` 已加入 `.gitignore`。

### 注意

- 钉住路由写入持久存储（`PersistentStore`），重启后仍保留；回滚会一并删除。
- 副网卡上的 IPv6 默认路由如果被路由器的 RA 广播重新下发，可能会再次出现。
- 为避免破坏已有路由或动态 DHCP/RA 路由语义，当前实验版默认**拒绝覆盖已有冲突路由**，并**禁用自动删除动态 IPv6 默认路由**（`remove_secondary_ipv6_default_route` 必须为 JSON 布尔值 `false`）。
- 脚本已通过 Linux PowerShell 7.4 语法检查与回滚故障注入模拟测试，但**尚未在真实 Windows 10/11 主机上实机验证**；首次使用前请先在可恢复环境中运行 `-Action status` 和 `-Action apply -DryRun`。

---

## English

### Use case

A Windows workstation is connected to **two networks at the same time**, for example:

- primary adapter (e.g. `Wi-Fi`): the external uplink used for normal Internet access;
- secondary adapter (e.g. `Ethernet`): an internal LAN (corporate intranet, lab network, ...) that only reaches specific resolvers or subnets.

Windows selects the default route by *total metric = route metric + interface metric*, and a wired adapter usually has a lower automatic metric than Wi-Fi. Plugging in the cable can therefore let the secondary adapter **take over the default route** and send all traffic into the internal network, breaking general connectivity.

### Design

1. **Interface metric separation**: raise the secondary adapter's interface metric (default `9000`) and optionally lower the primary adapter's, so the default route stays on the primary adapter.
2. **Pinned routes**: send the configured resolver host routes (`/32`) or internal subnets (CIDR) to the secondary adapter's gateway with a low route metric; longest-prefix match then prefers the secondary adapter for those destinations.
3. **Optional IPv6 handling**: if the secondary adapter learned an IPv6 default route (`::/0`), it can be removed so AAAA traffic does not drift into the internal network.
4. **Dry-run preview**: `-DryRun` prints the planned metric and route changes without touching the routing table or writing state, and does not require administrator rights.
5. **Atomic state backup + one-click rollback**: before changing anything, `apply` saves the original interface metric settings (including whether automatic metric was enabled), routes it is about to replace, and IPv6 default routes it is about to remove into `dual_nic_state.json` next to the script (written to a temp file, then moved into place). `rollback` reads the snapshot, removes the pinned routes added by the script, restores replaced routes, removed IPv6 default routes and the original metric settings, then deletes the snapshot.
6. **Snapshot protection**: if a snapshot already exists, `apply` refuses to run so the original settings are never overwritten by an already-applied state. Run `rollback` first.

### Usage

```powershell
cd extras\dual-nic
copy dual_nic_config.example.json dual_nic_config.json
# Edit dual_nic_config.json: adapter names, secondary gateway, prefixes to pin

powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action status
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action apply -DryRun
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action apply      # admin PowerShell
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action rollback   # admin PowerShell
```

Use `-ConfigPath <path>` to point at a different config file.

### Configuration keys

| Key | Meaning |
| --- | --- |
| `primary_adapter` | Adapter that should keep the default route, e.g. `Wi-Fi` |
| `secondary_adapter` | Adapter connected to the internal network, e.g. `Ethernet` |
| `primary_metric` | Interface metric for the primary adapter; empty = unchanged |
| `secondary_metric` | Interface metric for the secondary adapter, default `9000` |
| `secondary_gateway` | Secondary gateway; empty = auto-detect from the secondary adapter's default route |
| `route_metric` | Route metric of pinned routes, default `1` |
| `pinned_prefixes` | IPv4 addresses or CIDRs to pin to the secondary adapter; a bare address means `/32` |
| `remove_secondary_ipv6_default_route` | Remove the IPv6 default route on the secondary adapter, default `false` |

The example config only uses RFC 5737 documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). `dual_nic_config.json` and `dual_nic_state.json` are git-ignored.

### Notes

- Pinned routes are stored persistently (`PersistentStore`) and survive reboots; rollback removes them.
- A removed IPv6 default route on the secondary adapter may come back if the router re-advertises it (Router Advertisement).
- If a pinned prefix already had a route via another adapter, `apply` saves and removes it first, and `rollback` restores it.
