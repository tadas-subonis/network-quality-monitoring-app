<div align="center">

<img src="assets/icon.png" alt="NetMonitor Icon" width="96" height="96" />

# NetMonitor — Network Quality Monitoring App

**Catch silent Wi-Fi drops, packet loss, jitter, DNS timeouts, and ISP outages before your next video call or game crashes.**

A lightweight, native **Windows desktop network monitor** built with **Rust** and **[iced](https://iced.rs/)** — no Electron bloat, no cloud accounts, and 100% local telemetry logs.

[![CI](https://github.com/tadas-subonis/network-quality-monitoring-app/actions/workflows/ci.yml/badge.svg)](https://github.com/tadas-subonis/network-quality-monitoring-app/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tadas-subonis/network-quality-monitoring-app?include_prereleases&label=release&color=00c8ff)](https://github.com/tadas-subonis/network-quality-monitoring-app/releases)
[![Crates.io](https://img.shields.io/crates/v/netmonitor?color=fc8d62&logo=rust)](https://crates.io/crates/netmonitor)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%2F%2011-0078D6?logo=windows&logoColor=white)](https://github.com/tadas-subonis/network-quality-monitoring-app)
[![Built with Rust](https://img.shields.io/badge/built%20with-Rust%202024-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![GUI: iced 0.14](https://img.shields.io/badge/GUI-iced%200.14-38bdf8)](https://iced.rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e)](LICENSE)
[![Stars](https://img.shields.io/github/stars/tadas-subonis/network-quality-monitoring-app?style=social)](https://github.com/tadas-subonis/network-quality-monitoring-app/stargazers)
[![Last Commit](https://img.shields.io/github/last-commit/tadas-subonis/network-quality-monitoring-app?color=64748b)](https://github.com/tadas-subonis/network-quality-monitoring-app/commits/main)

<br />

<img src="docs/screenshots/overview.png" alt="NetMonitor Overview Dashboard — real-time link score gauge, ping latency sparklines, Wi-Fi signal strength, availability timeline, and latency spectrum chart" width="100%" />

</div>

---

## Stop Guessing Whether It's Your Wi-Fi or Your ISP

When your connection stutters, standard speed tests only tell you what happened for 10 seconds *after* the problem is already gone. **NetMonitor** runs continuously in the background on your Windows PC, measuring every layer of your network stack every 5–60 seconds and writing timestamped evidence straight to disk.

- **Zoom / Teams / Discord freezing?** Spot micro packet loss and jitter spikes the moment they happen.
- **Router vs. ISP blame game?** Compare your local default gateway against `1.1.1.1`, `8.8.8.8`, and `9.9.9.9` side by side.
- **Web pages stalling despite "good ping"?** Detect slow or failing **uncached DNS** lookups via direct UDP port-53 queries.
- **Need proof for ISP support?** Every outage, recovery duration, traceroute hop, and Windows Wi-Fi event is saved automatically in readable JSONL files.

---

## Key Features

- **Real-Time Link Score & Dashboard (`Overview`)**
  - At-a-glance 0–100 **Link Score** gauge, live status indicator (`ONLINE`, `DEGRADED`, `OFFLINE`, `PAUSED`).
  - Sparkline cards for **Average Ping**, **DNS Lookup**, **Wi-Fi Signal**, and **Throughput (RX/TX Mbps)**.
  - Color-coded **Availability Timeline** with rolling uptime percentage and outage bars.
  - Multi-series **Latency Spectrum** chart comparing your Gateway, Cloudflare (`1.1.1.1`), Google (`8.8.8.8`), and Quad9 (`9.9.9.9`).
- **Automated Incident Detection (`Incidents`)**
  - Automatically flags disconnects, recoveries (with outage duration), partial packet loss, gateway timeouts, latency spikes, DNS failures, Wi-Fi drops/roaming, and interface error/discard deltas.
  - Filterable by `All`, `Critical`, and `Warnings` — each card includes a **plain-English troubleshooting hint**.
- **Traceroute & Windows Event Log Correlation (`Event Logs`)**
  - Automatically triggers a **traceroute** during outages or severe packet loss (plus a manual **Run Traceroute** button) to pinpoint which hop dropped.
  - Pulls relevant Windows network events (`WLAN-AutoConfig`, `DNS-Client`, `Tcpip`, `NDIS`, and Wi-Fi driver warnings/errors) right beside your telemetry timeline.
- **Persistent Local History (`Raw Stream`)**
  - Every probe snapshot, incident, event log, and traceroute is appended locally as newline-delimited JSON (`.jsonl`) so you can inspect it in Excel, PowerShell, Python, or `jq`.
- **Lightweight & Native**
  - Single Windows executable compiled in Rust with hardware-accelerated UI via `iced 0.14`.
  - Configurable polling interval (`5s`, `10s`, `30s`, `60s`), instant **Check Now**, **Pause**, and one-click **Logs Dir** access.
  - Zero telemetry phoning home — your network data never leaves your machine.

---

## Screenshots

### Automated Incident Detection & Actionable Hints
Filter critical outages from latency/packet-loss warnings and see immediately whether the issue is your local Wi-Fi adapter, router, DNS, or upstream ISP.

<img src="docs/screenshots/incidents.png" alt="NetMonitor Incidents tab showing critical outage, Wi-Fi disconnect, packet loss, latency spike, and recovery alerts with diagnostic hints" width="100%" />

### Automatic Traceroute & Windows Event Logs
Correlate network drops with hop-by-hop traceroute diagnostics and Windows `WLAN-AutoConfig`, `DNS-Client`, `Tcpip`, and Wi-Fi adapter warnings.

<img src="docs/screenshots/event-logs.png" alt="NetMonitor Event Logs tab showing auto-captured traceroute hops alongside Windows DNS-Client, WLAN-AutoConfig, and Tcpip events" width="100%" />

---

## How It Works

Each polling cycle runs asynchronously without freezing the UI:

```text
┌─────────────────────────────────────────────────────────────────────┐
│                     NetMonitor Probe Cycle (5s–60s)                   │
├─────────────────┬─────────────────┬────────────────┬────────────────┤
│ Burst ICMP Ping │ Direct UDP DNS  │ Wi-Fi & NIC    │ Windows Events │
│ • Local Gateway │ • 1.1.1.1 (raw) │ • netsh wlan   │ • WLAN-AutoCfg │
│ • 1.1.1.1 (CF)  │ • Gateway (raw) │ • SSID / BSSID │ • DNS-Client   │
│ • 8.8.8.8 (G)   │ • OS Resolver   │ • Signal / Ch  │ • Tcpip / NDIS │
│ • 9.9.9.9 (Q9)  │   comparison    │ • 64-bit stats │ • Driver warns │
└────────┬────────┴────────┬────────┴───────┬────────┴────────┬───────┘
         └─────────────────┴────────────────┴─────────────────┘
                                    │
                                    ▼
         ┌─────────────────────────────────────────────────────┐
         │  Health Classifier & Anomaly Detector               │
         │  • Healthy / Degraded / Offline + 0–100 Link Score  │
         │  • Outage duration, loss %, jitter, spike detection │
         │  • Auto-traceroute on outage / severe packet loss   │
         └──────────────────────────┬──────────────────────────┘
                                    │
                                    ▼
         ┌─────────────────────────────────────────────────────┐
         │  Local JSONL Storage (data/)                        │
         │  • health-history.jsonl   • system-logs.jsonl       │
         │  • incidents.jsonl        • traceroutes.jsonl       │
         └─────────────────────────────────────────────────────┘
```

### What Gets Measured

| Layer | Targets / Source | Metrics Collected |
| :--- | :--- | :--- |
| **Ping (Burst ICMP)** | Auto-detected Gateway, `1.1.1.1`, `8.8.8.8`, `9.9.9.9` (+ optional IPv6 `2606:4700:4700::1111`) | RTT (avg / min / max), jitter, packet loss %, sent/received counts |
| **HTTP Reachability** | `cp.cloudflare.com/generate_204`, `connectivitycheck.gstatic.com/generate_204` | Pure-Rust HTTP/1.1 `HEAD` status code & latency (catches captive portals / proxy failures) |
| **DNS Resolution** | Direct UDP port 53 (`1.1.1.1`, Gateway) + OS resolver (`cloudflare.com`, `google.com`, `example.com`) | Uncached vs. cached lookup latency, resolved IP, failure count |
| **Wi-Fi Radio** | `netsh wlan show interfaces` | SSID, BSSID, adapter, signal %, radio type (`802.11ax`/`ac`/etc.), band, channel, RX/TX link rates |
| **Interface Health** | Windows 64-bit adapter counters (`netstat` / PowerShell fallback) | RX/TX throughput (Mbps), error & discard deltas |
| **Diagnostics** | Windows Event Log & `tracert` | `WLAN-AutoConfig`, `DNS-Client`, `Tcpip`, `NDIS`, driver alerts, hop-by-hop traceroutes |

---

## Quick Start

### Option 1: Download Pre-Built Executable (Recommended)
1. Grab the latest `NetMonitor-v*-windows-x64.zip` from **[Releases](https://github.com/tadas-subonis/network-quality-monitoring-app/releases)** (or download the latest CI build artifact from the **[Actions](https://github.com/tadas-subonis/network-quality-monitoring-app/actions)** tab).
2. Extract it to any folder on your Windows 10/11 PC.
3. Run **`NetMonitor.exe`** — no installer or admin rights required for standard monitoring.

### Option 2: Install via Cargo

```powershell
cargo install netmonitor
```

### Option 3: Build from Source

**Prerequisites:**
- Windows 10 or Windows 11
- [Rust](https://rustup.rs/) (stable toolchain supporting Edition 2024)
- Visual Studio Build Tools with C++ workload (for MSVC linker & `rc.exe` icon embedding)

From a **Developer PowerShell / Command Prompt for Visual Studio**:

```powershell
git clone https://github.com/tadas-subonis/network-quality-monitoring-app.git
cd network-quality-monitoring-app
cargo run --release
```

Run the unit test suite:

```powershell
cargo test
```

### Companion CLI (`netmonitor-cli`)

Prefer headless background monitoring or automated reports? NetMonitor also ships with `netmonitor-cli`:

```powershell
netmonitor-cli probe                      # Single snapshot (ICMP, DNS, HTTP)
netmonitor-cli probe --ipv6 --json        # Add dual-stack IPv6 check & output JSON
netmonitor-cli monitor --interval 10 --quiet
netmonitor-cli report --last 2h           # Human-readable outage summary
netmonitor-cli report --last 2h --csv > network.csv   # Export CSV for Excel / ISP support
netmonitor-cli serve --bind 0.0.0.0:9876  # Start lightweight TCP speedtest server
netmonitor-cli speedtest 127.0.0.1:9876 --duration 3 --json  # Ping, download & upload Mbps
```

---

## Where Your Logs Are Stored

Click **Logs Dir** inside the app header to open the `data/` folder next to the executable:

| File | Contents |
| :--- | :--- |
| `data/health-history.jsonl` | Every probe snapshot (pings, DNS, Wi-Fi, interface stats) |
| `data/incidents.jsonl` | Detected outages, recoveries, packet loss, spikes, and Wi-Fi drops |
| `data/system-logs.jsonl` | Deduplicated Windows network event log entries |
| `data/traceroutes.jsonl` | Auto-captured and manual hop-by-hop traceroute reports |

> **Privacy note:** All logs stay strictly on your local disk. NetMonitor does not collect analytics, send crash reports, or connect to any third-party backend.

---

## Roadmap Ideas

- [x] CSV outage report export for sharing directly with ISP support (`netmonitor-cli report --csv`)
- [x] HTTP application-layer reachability checks & optional dual-stack IPv6 probing
- [x] Built-in pure-Rust TCP client/server throughput speedtest (`serve` / `speedtest`)
- [ ] Configurable ping targets, DNS domains, and alert thresholds
- [ ] System tray minimization & native Windows toast notifications on outages
- [ ] Multi-adapter & Ethernet link speed dashboards

Have an idea or ran into an issue? **[Open an issue](https://github.com/tadas-subonis/network-quality-monitoring-app/issues)** or submit a pull request!

---

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feat/your-feature`)
3. Run `cargo test` to verify everything passes
4. Open a Pull Request describing your changes

---

## License

Licensed under the **[MIT License](LICENSE)** © 2026 Tadas Subonis.

---

<div align="center">
  <sub>If NetMonitor helped you catch an annoying Wi-Fi drop or prove an ISP outage, consider giving it a ⭐ on GitHub!</sub>
</div>
