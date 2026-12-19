# 双网卡双路由分流（可选扩展 / 实验性）

> **实验状态说明**：本脚本目前处于 **Experimental / Alpha** 阶段，已在 Linux PowerShell 7.4 下通过语法检查与跨进程持久化状态模拟故障注入测试，**尚未在真实 Windows 10/11（Windows PowerShell 5.1 / PowerShell 7）主机上完成实机验证**。请先在可恢复快照的测试环境中运行 `-Action status` 和 `-Action apply -DryRun`。

适用于同时连接两张网卡的 Windows 工作站（例如主网卡接外网上行，副网卡接内部局域网）且希望：

- 默认路由留在**主网卡**（不被副网卡抢走）；
- 只有明确指定的解析器主机路由（`/32`）或内网网段（CIDR）走**副网卡网关**。

本目录与仓库主程序完全独立，不影响主程序的使用和测试。

### 设计要点

1. **接口跃点分离**：给副网卡设较大的接口跃点（默认 `9000`），可选给主网卡设较小的跃点，使主网卡在默认路由竞争中胜出。
2. **精确分流（Pinned Routes）**：把配置里列出的主机（`/32`）或子网（CIDR）路由钉到副网卡网关并设较低路由跃点；若前缀已存在冲突路由，`apply` 会直接中止，拒绝静默覆盖。
3. **动态 IPv6 路由保持禁用**：当前实验版本明确禁用 `remove_secondary_ipv6_default_route`（设为 `true` 会直接报错中止），直到在真实 Windows 主机上验证完 RA / DHCPv6 恢复语义。
4. **互斥锁与 `version = 2` GUID 快照**：`apply` / `rollback` 均使用互斥锁文件 `.dual_nic_router.lock` 防止并发执行；改动前通过唯一临时文件和非覆盖原子移动保存双网卡的 `InterfaceGuid` 与原始 IPv4 跃点配置（区分 `before` / `planned` / `applied`）。
5. **可验证回滚与防盲覆**：`rollback` 严格校验快照 `version = 2`，按 `InterfaceGuid` 定位网卡，跳过 `apply` 未修改的接口，拒绝盲目覆盖被外部修改过的跃点值，区分路由查询的 `ABSENT` 与 `UNKNOWN`，并在回滚末尾执行独立的回读验证（`Test-RestoredState`）。只有所有步骤成功且回读验证通过才会删除快照；否则保留 `dual_nic_state.json` 并返回退出码 `2`。

### 使用方法

```powershell
cd extras\dual-nic
copy dual_nic_config.example.json dual_nic_config.json
# 编辑 dual_nic_config.json：填主副网卡名、副网卡网关（留空自动探测）、要钉到副网卡的前缀

powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action status
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action apply -DryRun
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action apply      # 需要管理员权限
powershell -ExecutionPolicy Bypass -File .\dual_nic_router.ps1 -Action rollback   # 需要管理员权限
```

可用 `-ConfigPath <路径>` 指定其它配置文件。

### 配置字段

| 字段 | 说明 |
| --- | --- |
| `primary_adapter` | 主网卡名（通过 `Get-NetAdapter` 查看），例如 `Wi-Fi` |
| `secondary_adapter` | 副网卡名，例如 `Ethernet` |
| `primary_metric` | 主网卡接口跃点；留空 / `null` 表示不改动（`rollback` 也不会触碰主网卡） |
| `secondary_metric` | 副网卡接口跃点，默认 `9000` |
| `secondary_gateway` | 副网卡网关；留空时自动从副网卡当前默认路由探测 |
| `route_metric` | 钉死路由的路由跃点，默认 `1` |
| `pinned_prefixes` | 要钉到副网卡的 IPv4 地址或网段列表；不带掩码按 `/32` 处理 |
| `remove_secondary_ipv6_default_route` | 当前实验版本必须为 `false`（设为 `true` 将拒绝执行） |

示例配置只使用 RFC 5737 文档保留地址段（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）。`dual_nic_config.json`、`dual_nic_state.json` 与 `.dual_nic_router.lock` 已加入 `.gitignore`。

---

## Dual-NIC Split Routing (Optional Extra / Experimental)

> **Experimental Status**: This script is **Experimental / Alpha**. It has passed PowerShell 7.4 syntax validation and persistent-state cross-process mock fault-injection tests on Linux, and **has not yet been verified on real Windows 10/11 (Windows PowerShell 5.1 / PowerShell 7) hosts**. Run `-Action status` and `-Action apply -DryRun` in a snapshot-backed test environment first.

For multi-homed Windows workstations with a primary adapter connected to an external uplink and a secondary adapter connected to an internal LAN, when you want:

- the default route to stay on the **primary adapter**;
- only explicitly listed resolver host routes (`/32`) or internal subnets (CIDR) to use the **secondary adapter's gateway**.

This folder is standalone and does not affect the main manager or its core tests.

### Design

1. **Interface metric separation**: raise the secondary adapter's interface metric (default `9000`) and optionally set the primary adapter's metric so the primary keeps the lowest-metric default route.
2. **Pinned routes**: add configured IPv4 host (`/32`) or subnet (CIDR) routes via the secondary gateway with a low route metric. If a conflicting pre-existing route is present for any prefix, `apply` aborts instead of overwriting it.
3. **Dynamic IPv6 route removal disabled**: `remove_secondary_ipv6_default_route` is explicitly disabled in this experimental release (setting it to `true` aborts) until real Windows RA/DHCPv6 restoration semantics are verified.
4. **Operation lockfile, `applying` write-ahead state & `version = 2` GUID-verified snapshot**: `apply` and `rollback` acquire an exclusive lockfile (`.dual_nic_router.lock`). Before making changes, `apply` writes a `version = 2` snapshot (`dual_nic_state.json`) recording distinct normalized `InterfaceGuid` values and `before` / `planned` / `applied` / `status` fields via a non-overwriting atomic move. Before each metric or route mutation, `apply` re-verifies the adapter's unique `InterfaceGuid`, persists `status = "applying"` atomically, executes the change by confirmed `InterfaceIndex`, reads back the live system state, and only then persists `status = "applied"` / `applied = true`.
5. **Strict GUID-only verified rollback & external-change protection**: `rollback` validates schema `version = 2` (including normalized GUID uniqueness, route-to-secondary GUID binding, and valid status transitions), NEVER skips items left in `applying` or `unknown` state, NEVER falls back to old interface aliases when an `InterfaceGuid` is `ABSENT` or ambiguous, refuses to blindly overwrite externally modified metrics, distinguishes `ABSENT` from `UNKNOWN` query failures, and runs an independent post-rollback verification pass (`Test-RestoredState`). The snapshot is removed ONLY when all steps succeed and verification passes; otherwise `dual_nic_state.json` is preserved and the script exits with code `2`.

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
| `primary_metric` | Interface metric for the primary adapter; `null` / empty = unchanged (skipped on rollback) |
| `secondary_metric` | Interface metric for the secondary adapter, default `9000` |
| `secondary_gateway` | Secondary gateway; empty = auto-detect from the secondary adapter's default route |
| `route_metric` | Route metric of pinned routes, default `1` |
| `pinned_prefixes` | IPv4 addresses or CIDRs to pin to the secondary adapter; a bare address means `/32` |
| `remove_secondary_ipv6_default_route` | Must be `false` in this experimental release (`true` is rejected) |

The example config only uses RFC 5737 documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). `dual_nic_config.json`, `dual_nic_state.json`, and `.dual_nic_router.lock` are git-ignored.

### Notes

- Pinned routes are written to `PersistentStore` and queried across both `PersistentStore` and `ActiveStore` during rollback and post-rollback verification; real Windows reboot persistence and recovery behavior still require Windows host verification.
- If a pinned prefix already has a conflicting route via another adapter, `apply` refuses to modify it and exits non-zero.
