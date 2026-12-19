# DNS Tunnel Manager (Experimental / Alpha)

> **Experimental Status**: This project is currently **Experimental / Alpha** and is not yet recommended as a Stable release for elevated network modifications on production or remote-managed hosts. Pure-Python loopback/mock unit tests, Linux PowerShell 7.4 tests, and **native Windows 11 (`zh-CN`) Windows PowerShell 5.1 read-only prechecks + the full `77/77` unit & fault-injection suite (`0` skipped)** all pass (see [`docs/WINDOWS_VALIDATION.md`](docs/WINDOWS_VALIDATION.md)), while **elevated real network modifications/rollback and live TUN abnormal-termination recovery in an isolated snapshot VM are still pending**.

A Windows runtime and client manager for DNS tunnels, designed to work with external binaries ([Slipstream](https://github.com/EndPositive/slipstream) and optionally `sing-box.exe`). The Python runtime requires **zero third-party Python packages** (100% Python 3.8+ standard library) and connects **Concurrent Resolver Auto-Bench → EWMA Latency-Aware Multi-Route Aggregation (with Circuit-Breaker Quarantine) → 3-Layer Health Probing & Generation-Guarded Self-Healing → Fail-Closed TUN State Guard**.

Intended for transport research on restricted networks and captive portals, and for testing on networks you are authorized to use and manage.

[中文](README.md)

---

## Closed-Loop Architecture

```mermaid
flowchart LR
    BENCH["1. Resolver Auto-Bench<br/>resolver_bench.py<br/>RFC 1035 + EDNS0 OPT"]
    APP["Browser / Apps"]
    HTTP["HTTP Bridge<br/>http_bridge.py<br/>127.0.0.1:8080"]
    TUN["sing-box TUN<br/>Optional global mode"]
    AGG["2. Latency-Aware Aggregator<br/>socks_aggregator.py<br/>EWMA + Circuit Breaker"]
    C1["Tunnel client #1<br/>127.0.0.1:7001"]
    C2["Tunnel client #2<br/>127.0.0.1:7002"]
    CN["Tunnel client #N<br/>127.0.0.1:700N"]
    SRV["Remote tunnel server"]

    BENCH -->|"Selects fastest working<br/>EDNS0-capable resolver"| C1
    APP -->|"HTTP proxy"| HTTP --> AGG
    APP -->|"SOCKS5"| AGG
    TUN -->|"SOCKS5"| AGG
    AGG -->|"score=(active+1)*EWMA<br/>Quarantine & half-open probe"| C1
    AGG --> C2
    AGG --> CN
    C1 -->|"DNS queries"| SRV
    C2 -->|"DNS queries"| SRV
    CN -->|"DNS queries"| SRV

    GUI["tunnel_gui.py<br/>Tkinter control plane"]
    MON["3. 3-Layer Probe & Generation Guard<br/>probes.py + GenerationGuard"]
    GUARD["4. TUN State Guard<br/>tun_guard.py + stop-tun.ps1"]

    GUI -->|"Bench / Start / Stop / Rebuild"| BENCH
    GUI --> C1
    GUI --> AGG
    GUI --> TUN
    MON -->|"3-layer + parallel per-route<br/>Generation-checked recovery"| AGG
    MON -->|"3 consecutive failures → rebuild"| GUI
    GUARD -->|"Generation & PID checked stop<br/>owned process + read-only diagnostics"| TUN
```

## Key Capabilities

1. **Concurrent DNS Resolver Benchmarker & Auto-Selector (`src/gui_core/resolver_bench.py`)**
   - Pure-stdlib RFC 1035 UDP DNS query encoder/decoder supporting `A`, `NS`, and `TXT` queries plus **EDNS0 OPT** pseudo-records to verify UDP payload size compatibility required by DNS tunnels.
   - Benchmarks candidate resolvers concurrently via `ThreadPoolExecutor`, measuring median/min RTT, packet success rate, RCODE validity, and EDNS0 support, then ranks them automatically.
   - Usable both from the CLI and directly from the GUI ("优选 Resolver" button). Default presets contain standard public resolvers only (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`, `208.67.222.222`, `4.2.2.1`, `4.2.2.2`).
2. **EWMA Latency-Aware Aggregation & Automatic Circuit-Breaker (`src/socks_aggregator.py`)**
   - Exposes a single SOCKS5 entry point on `127.0.0.1:7000` and routes new connections by **EWMA latency-aware least-connections** (`score = (active + 1) * ewma_latency_ms`) measured from real first-byte round-trip times, sending proportionally more traffic to faster routes.
   - **Circuit-breaker quarantine**: after `failure_threshold` consecutive dial failures (default 3), an upstream is quarantined for `cooldown_sec` (default 15 s) and immediately skipped for new connections. Once cooldown expires, a single **half-open probe** is allowed so recovered routes rejoin cleanly without thundering herds.
3. **3-Layer Health Probing & Generation-Guarded Self-Healing (`probes.py` + `GenerationGuard`)**
   - **3-layer probe**: local port listening → SOCKS5 handshake (`05 00`) → real HTTP request through the tunnel, reducing false positives when a port is open but the tunnel is stalled.
   - **Parallel per-route probing**: bypasses the aggregator to inspect each route directly by first-byte latency so stalled routes do not hide behind healthy ones.
   - **Tiered auto-recovery + `GenerationGuard`**: distinguishes timeouts, slow responses (≥ 2500 ms), and stalled routes, rebuilding only after 3 consecutive failures. Every start/stop/rebuild advances a thread-safe monotonic generation counter so stale background probes or callbacks from generation `N` are discarded when generation `N+1` is active, significantly reducing cross-generation race conditions during rapid stop/restart cycles.
4. **Fail-Closed TUN State Guard & Read-Only Network Diagnostics (`tun_guard.py` + `stop-tun.ps1`)**
   - `tun_guard.py` is an internal component managed by the GUI (launched by the GUI with `--parent`, `--generation`, and `--instance-id`; not meant as a standalone CLI). The GUI, watchdog, and cleanup script share an **OS-held cross-process file lock (`<state_path>.lock`, Windows `msvcrt.locking` / POSIX `flock`; released by the kernel if a process dies, so a leftover lock file never blocks later operations)** and a **fail-closed** ownership protocol (schema `version = 2`): each TUN launch allocates a monotonic generation token and unique UUID `instance_id`, refuses to clobber an existing active state file, and uses tri-state `pid_alive()` (never triggering destructive cleanup on `UNKNOWN`).
   - `stop-tun.ps1` requires explicit `-ExpectedGeneration` and `-ExpectedInstanceId` inside the lock, verifies both against `.tun_state.json` as well as process image name (`sing-box`/`sing_box`) and recorded `StartTime`, and treats unexpected `Get-Process` errors as `UNKNOWN` rather than "already exited". All adapter, route, DNS, and system-proxy checks remain **strictly read-only**, and non-elevated GUI sessions refuse to spawn unmanaged detached elevated TUN instances. TUN process-identity checks (generation, `instance_id`, `StartTime`) remain **experimental**: **native Windows host validation and abnormal-termination scenarios are still pending**.
   - Independent tunnel and TUN toggles, zero third-party runtime dependencies, fully relative path resolution, no auto-start entries.
   - **Comprehensive unit & fault-injection test suite** (77 tests covering loopback mock UDP DNS, loopback mock TCP upstreams, fail-closed state validation, and PowerShell 7 / Windows PowerShell 5.1 persistent-state behavioral mock tests).

## Layout

```
dns-tunnel-manager/
├── README.md
├── README_EN.md
├── LICENSE
├── config.example.json            # Copy to config.json and customize
├── requirements.txt               # pytest only (for tests)
├── launch_gui.bat                 # Launch GUI (standard privileges)
├── launch_gui.vbs                 # Launch GUI (standard privileges, no temp scripts)
├── src/
│   ├── tunnel_gui.py              # Tkinter GUI (Resolver bench + generation-guarded monitor)
│   ├── socks_aggregator.py        # EWMA latency-aware + circuit-breaker SOCKS5 aggregator
│   ├── http_bridge.py             # SOCKS5-to-HTTP proxy bridge
│   ├── tun_guard.py               # Fail-closed generation-guarded TUN watchdog
│   ├── singbox-tun-global.example.json
│   ├── gui_core/
│   │   ├── config.py              # Shared constants, config loader & port cross-validation
│   │   ├── resolver_bench.py      # Pure-stdlib RFC 1035/EDNS0 resolver benchmarker
│   │   ├── probes.py              # Port / SOCKS5 / egress / parallel per-route probes
│   │   ├── proc.py                # Owned process helpers & read-only diagnostics
│   │   ├── tunnel.py              # Multi-route tunnel lifecycle & GenerationGuard
│   │   └── tun.py                 # Experimental admin-only TUN lifecycle
│   └── scripts/
│       └── stop-tun.ps1           # Ownership-verified TUN PID stop & read-only diagnostics
├── extras/dual-nic/               # Optional experimental dual-NIC split-routing script
└── tests/
    ├── conftest.py
    ├── test_manager.py            # Config / port validation / probes / proc / aggregator / bridge
    ├── test_upgrades.py           # Resolver bench / GenerationGuard / EWMA & circuit breaker / lifecycle
    ├── test_dual_nic.py           # Dual-NIC config & persistent-state PowerShell fault injection
    ├── test_stop_tun.py           # stop-tun.ps1 PowerShell behavioral contract tests
    └── test_gui_lifecycle.py      # GUI close / cancel-close / in-flight worker drain / monitor restart lifecycle tests
```

## Quick Start

### 1. Prerequisites

- Windows 10 / 11
- Python 3.8+ with **tcl/tk and IDLE** enabled (the GUI uses stdlib `tkinter`)
- No third-party Python packages are required to run the manager

### 2. Obtain the tunnel client binary

This repository ships **no executables**. Download `slipstream-client.exe` for Windows from upstream:

- Slipstream: <https://github.com/EndPositive/slipstream/releases>

Place `slipstream-client.exe` and your server's `slipstream-cert.pem` inside `src/` (or `src/bin/`).

For optional experimental TUN mode, also download `sing-box.exe` from [sing-box Releases](https://github.com/SagerNet/sing-box/releases) and place it in `src/_tun/` or `src/bin/`.

> `socks_aggregator.py`, `http_bridge.py`, and `resolver_bench.py` are transport-agnostic and work with any DNS tunnel client that exposes local SOCKS5 ports (such as [dnstt](https://www.bamsoftware.com/software/dnstt/)); the GUI currently invokes Slipstream CLI flags.

### 3. Configure

Copy `config.example.json` to `config.json` at the repository root and set your tunnel domain and resolver. Keys starting with `_` are ignored, and `DNS_TUNNEL_MANAGER_CONFIG` can point to an alternate config file.

For experimental TUN mode, copy `src/singbox-tun-global.example.json` to `src/singbox-tun-global.json` and replace `203.0.113.10/32` in `route_exclude_address` with your actual server or resolver IP (the manager will never fall back to the example file).

### 4. Launch

- Double-click `launch_gui.vbs` or `launch_gui.bat` to start with standard privileges (local SOCKS5 `127.0.0.1:7000` and HTTP `127.0.0.1:8080`, no system network changes).
- To test experimental TUN mode, explicitly launch `pythonw.exe src\tunnel_gui.py` from an elevated Administrator terminal.

## Running Tests

```bat
pip install -r requirements.txt
python -m pytest -q
# or pure stdlib unittest:
python -m unittest discover -s tests
```

All pure-Python tests run cross-platform without Windows or external binaries. When PowerShell 7 (`pwsh`) or native Windows PowerShell 5.1 (`powershell`) is available, syntax validation and persistent-state behavioral mock tests for `dual_nic_router.ps1` and `stop-tun.ps1` run automatically as well (77 tests total; see [`docs/WINDOWS_VALIDATION.md`](docs/WINDOWS_VALIDATION.md)).

## Optional Extra: Dual-NIC Split Routing (`extras/dual-nic/`)

For multi-homed Windows workstations connected to an external uplink on a primary adapter and an internal LAN on a secondary adapter, see [`extras/dual-nic/README.md`](extras/dual-nic/README.md). It is independent of the core manager, uses an OS-held exclusive file-handle lock (`.dual_nic_router.lock`, `FileShare.None`, released by the kernel on crash) and `version = 3` GUID-verified snapshots with a write-ahead `applying` status validated by a JSON round-trip schema check before any system change, keeps dynamic IPv6 default route removal disabled in this experimental release, refuses automatic rollback of legacy `version = 2` snapshots while preserving them for manual inspection, never skips `applying` / `unknown` items, and preserves the snapshot on any rollback or post-rollback verification failure. Exit codes: `0` = completed cleanly (or no snapshot, nothing to roll back); `1` = config / environment / privilege / lock contention / schema / runtime error (including a legacy `version = 2` snapshot refused for automatic rollback); `2` = partial rollback failure, pending `applying` / `unknown` item, or post-rollback restore verification failure. Any non-zero exit means the system **may still be modified**, and the snapshot must be kept for manual inspection.

## Disclaimer

This project is a client management tool for network transport research, education, and testing on networks you own or are authorized to use. Comply with applicable laws and network terms of service. Users bear full responsibility for their use of this software.

## Acknowledgments

- Thanks to [@NovaJuly](https://github.com/NovaJuly) for helping with testing.
- Thanks to [@2708104313](https://github.com/2708104313) for providing resource support.

## License

[MIT](LICENSE)
