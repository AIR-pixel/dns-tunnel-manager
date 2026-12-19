# DNS Tunnel Manager (Experimental / Alpha)

> **Experimental Status**: This project is currently **Experimental / Alpha** and is not yet recommended as a Stable release for elevated network modifications on production or remote-managed hosts. All pure-Python loopback/mock unit tests and Linux PowerShell 7.4 syntax + fault-injection mock tests pass, while **real Windows 10/11 (Windows PowerShell 5.1 / PowerShell 7) host verification is still pending**.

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
    GUARD["4. TUN Cleanup Guard<br/>tun_guard.py + stop-tun.ps1"]

    GUI -->|"Bench / Start / Stop / Rebuild"| BENCH
    GUI --> C1
    GUI --> AGG
    GUI --> TUN
    MON -->|"3-layer + parallel per-route<br/>Generation-checked recovery"| AGG
    MON -->|"3 consecutive failures → rebuild"| GUI
    GUARD -->|"Generation-checked cleanup<br/>adapter / routes / DNS"| TUN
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
   - **3-layer probe**: local port listening → SOCKS5 handshake (`05 00`) → real HTTP request through the tunnel, eliminating false positives when a port is open but the tunnel is stalled.
   - **Parallel per-route probing**: bypasses the aggregator to inspect each route directly by first-byte latency so stalled routes cannot hide behind healthy ones.
   - **Tiered auto-recovery + `GenerationGuard`**: distinguishes timeouts, slow responses (≥ 2500 ms), and stalled routes, rebuilding only after 3 consecutive failures. Every start/stop/rebuild advances a thread-safe monotonic generation counter so stale background probes or callbacks from generation `N` can never kill or overwrite generation `N+1`.
4. **Generation-Guarded TUN Cleanup & Portability (`tun_guard.py` + `stop-tun.ps1`)**
   - If `sing-box` TUN exits abnormally or is force-killed, the watchdog verifies the current TUN generation token before running `stop-tun.ps1 --tun-only`, cleaning up leftover Wintun adapters, routes, and DNS without racing against a freshly restarted TUN instance.
   - Independent tunnel and TUN toggles, zero third-party runtime dependencies, fully relative path resolution, no auto-start entries.
   - **41 unit tests** (including live loopback mock UDP DNS and mock TCP servers) covering all core components.

## Layout

```
dns-tunnel-manager/
├── README.md
├── README_EN.md
├── LICENSE
├── config.example.json            # Copy to config.json and customize
├── requirements.txt               # pytest only (for tests)
├── launch_gui.bat                 # Launch GUI (standard privileges)
├── launch_gui.vbs                 # Launch GUI (elevated by default; /normal for standard)
├── src/
│   ├── tunnel_gui.py              # Tkinter GUI (Resolver bench + generation-guarded monitor)
│   ├── socks_aggregator.py        # EWMA latency-aware + circuit-breaker SOCKS5 aggregator
│   ├── http_bridge.py             # SOCKS5-to-HTTP proxy bridge
│   ├── tun_guard.py               # Generation-guarded TUN watchdog & cleanup
│   ├── singbox-tun-global.example.json
│   ├── gui_core/
│   │   ├── config.py              # Shared constants and config loader
│   │   ├── resolver_bench.py      # Pure-stdlib RFC 1035/EDNS0 resolver benchmarker
│   │   ├── probes.py              # Port / SOCKS5 / egress / parallel per-route probes
│   │   ├── proc.py                # Process launch, listing, and leftover sweeping
│   │   ├── tunnel.py              # Multi-route tunnel lifecycle & GenerationGuard
│   │   └── tun.py                 # TUN global mode & generation sync
│   └── scripts/
│       └── stop-tun.ps1           # Elevated TUN cleanup script
└── tests/
    ├── conftest.py
    ├── test_manager.py            # Core config / probe / proc / aggregator / bridge tests
    └── test_upgrades.py           # Resolver bench / GenerationGuard / EWMA & circuit-breaker tests
```

## Quick Start

### 1. Prerequisites

- Windows 10 / 11
- Python 3.8+ with **tcl/tk and IDLE** enabled (stdlib `tkinter`)
- **Zero third-party Python packages** are required at runtime

### 2. Obtain tunnel binaries

No third-party binaries are bundled. Download `slipstream-client.exe` for Windows from upstream releases:

- Slipstream: <https://github.com/EndPositive/slipstream/releases>

Place `slipstream-client.exe` and your server's `slipstream-cert.pem` under `src/` (or `src/bin/`).
For optional TUN global mode, download `sing-box.exe` from [sing-box Releases](https://github.com/SagerNet/sing-box/releases) into `src/_tun/` or `src/bin/`.

### 3. Configure

Copy `config.example.json` to `config.json` at the repository root and fill in your tunnel domain and resolver. For TUN mode, copy `src/singbox-tun-global.example.json` to `src/singbox-tun-global.json` and replace `203.0.113.10/32` in `route_exclude_address` with your actual server/resolver IP.

### 4. Run GUI or standalone CLI tools

```bat
# Benchmark & select the fastest EDNS0-capable DNS resolver
python -m src.gui_core.resolver_bench --domain example.com --qtype TXT --attempts 3
python src/gui_core/resolver_bench.py --resolvers 8.8.8.8,1.1.1.1,9.9.9.9 --json

# Standalone aggregator, HTTP bridge, and TUN watchdog
cd src
python socks_aggregator.py --upstreams 7001-7004 --listen 7000 --failure-threshold 3 --cooldown 15 --stats
python http_bridge.py --listen 8080 --socks 7000
python tun_guard.py --watch-name sing-box --generation 1
```

## Running Tests

```bat
pip install -r requirements.txt
python -m pytest -q
# Or stdlib unittest:
python -m unittest discover -s tests
```

All pure-Python unit tests run cross-platform without Windows or external tunnel binaries; when `pwsh` is installed, PowerShell syntax and dual-NIC rollback fault-injection mock tests also run automatically.

## Optional Add-on: Dual-NIC Split Routing (`extras/dual-nic/`)

When a Windows workstation is connected to two networks at once (for example a primary adapter on the external uplink and a secondary adapter on an internal LAN), the secondary adapter may take over the default route. The optional add-on [`extras/dual-nic/`](extras/dual-nic/README.md) ships a standalone PowerShell script that:

- separates interface metrics so the default route stays on the primary adapter;
- pins selected resolver host routes (`/32`) or internal subnets (CIDR) to the secondary adapter's gateway;
- previews every change with `-DryRun`, atomically snapshots the original metrics and routes before `apply`, and restores them with one `rollback`.

It is independent of the main application and does not affect the core features or tests above.

## Disclaimer

This project is a client management tool intended solely for network transport research, education, and testing on networks you own or are explicitly authorized to use. Comply with all applicable local laws and network terms of service. Users assume full responsibility for how they use this software.

## License

[MIT](LICENSE)
