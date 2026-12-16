<p align="center">
  <a href="https://yutthaphon.github.io/PacketWeir/">
    <img src="docs/images/hero-banner.svg" alt="PacketWeir — Open-Source Windows Firewall, Shaper, Multi-WAN & Privacy Suite" width="100%" />
  </a>
</p>

<p align="center">
  <strong>🇬🇧 English</strong> &nbsp;·&nbsp;
  <a href="README.th.md">🇹🇭 ภาษาไทย (Thai README)</a> &nbsp;·&nbsp;
  <a href="https://yutthaphon.github.io/PacketWeir/">🌐 Official Website (GitHub Pages)</a> &nbsp;·&nbsp;
  <a href="https://github.com/yutthaphon/PacketWeir/releases/latest">⬇ Download v0.2.6</a>
</p>

<p align="center">
  <a href="https://github.com/yutthaphon/PacketWeir/releases/latest"><img src="https://img.shields.io/badge/release-v0.2.6-22d3ee?style=flat-square" alt="Release v0.2.6" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-10b981?style=flat-square" alt="GPL-3.0-only" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20x64-0ea5e9?style=flat-square" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/stack-Rust%20%2B%20Tauri%20v2%20%2B%20Svelte%205-f59e0b?style=flat-square" alt="Rust + Tauri v2 + Svelte 5" />
  <a href="https://yutthaphon.github.io/PacketWeir/"><img src="https://img.shields.io/badge/docs-GitHub%20Pages-6366f1?style=flat-square" alt="GitHub Pages" /></a>
</p>

---

**PacketWeir** is a 100% open-source (`GPL-3.0-only`) Windows **Application Firewall, Per-App Bandwidth Shaper, 5-Band QoS Prioritizer, Multi-Interface (Multi-WAN) Router, Per-App Split DNS Proxy, Adblock Engine, and Long-Term Usage Monitor** built with **Rust**, **Native Windows Filtering Platform (WFP)**, **Selective WinDivert 2.2**, and an ultra-lean **Tauri v2 + Svelte 5** interface.

Instead of paying for multiple closed-source subscriptions or chaining separate utilities together, PacketWeir unifies the core workflows of **NetLimiter**, **Safing Portmaster**, **GlassWire**, **Fort Firewall**, **simplewall**, and **ProxiFyre** into a single lightweight, auditable Windows desktop suite — complete with a **Zero-RAM Tray Mode** (`0 MB` WebView2 RAM when the dashboard window is closed) and **Game / Anti-Cheat Safe Mode** (100% native WFP with `WinDivert` unloaded).

---

## Screenshots (v0.2.6)

<table>
  <tr>
    <td width="50%">
      <img src="docs/images/live-monitor-en.png" alt="PacketWeir Live Monitor" /><br/>
      <sub><strong>Live Monitor &amp; Authenticode Inspector</strong> — 60fps real-time speed graph, per-app Up/Down telemetry, offline digital signature &amp; risky path warnings, VIP stars, status &amp; sort filters.</sub>
    </td>
    <td width="50%">
      <img src="docs/images/firewall-rules-en.png" alt="PacketWeir Firewall Rules & In-Place Editor" /><br/>
      <sub><strong>Firewall Rules &amp; Full In-Place Editing</strong> — Per-app, per-<code>svchost.exe</code> Service SID, GeoIP country, child-process inheritance, multi-port ranges, schedule, speed &amp; NIC controls.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/images/firewall-simulator-en.png" alt="PacketWeir 10-Stage Rule Simulator" /><br/>
      <sub><strong>10-Stage Rule Simulator ("Why Is This Blocked?")</strong> — Traces any app + domain/IP + port through all 10 evaluation stages to explain the exact verdict without guesswork.</sub>
    </td>
    <td width="50%">
      <img src="docs/images/multiwan-qos-en.png" alt="PacketWeir Multi-Interface & Smart Auto-Failover" /><br/>
      <sub><strong>Multi-Interface (Multi-WAN) &amp; Smart Failover</strong> — Pin apps to Ethernet, Wi-Fi, 5G Hotspot, or VPN with live Ping/Jitter/Loss monitoring, Smart Quality Auto-Failover &amp; Strict Kill-Switch.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/images/dns-adblock-en.png" alt="PacketWeir Split DNS & Adblock Engine" /><br/>
      <sub><strong>Split DNS, Anti-DoH &amp; Adblock Suite</strong> — 5 dedicated sub-tabs for Global DNS catalog, Per-App Split DNS (UDP/TCP/DoT/DoH), Brave <code>adblock-rust</code> filter lists, Live DNS Inspector &amp; 1-Click Whitelist.</sub>
    </td>
    <td width="50%">
      <img src="docs/images/prompt-hold-en.png" alt="PacketWeir True Packet-Hold Ask Mode" /><br/>
      <sub><strong>True Packet-Hold Interactive Ask Mode</strong> — Holds initial packets in RAM (zero data leak, no instant disconnect error) with Authenticode status, GeoIP/ASN, "Allow Until Exit" &amp; per-prompt NIC selection.</sub>
    </td>
  </tr>
</table>

---

## Core Capabilities

### 1. Kernel WFP Application Firewall & True Packet-Hold Ask Mode
- **Granular Process & Service Identity**: Filter by `.exe` path, isolated Windows Services inside `svchost.exe` (`wuauserv`, `DiagTrack`, `BITS` via real `LookupAccountNameW` Service SIDs), Microsoft Store (UWP) Package Family Name, or Global rules.
- **Full In-Place Editing & Rule Precedence**: Edit any rule's name, target, `ALLOW / BLOCK / ASK` action, `Inbound / Outbound / Both` direction, protocol (`TCP / UDP / ICMP / Custom 0–255`), IP/CIDR/IP ranges, multi-port remote & local specs (`80, 443, 8000-8080`), Priority Order (`1–100`), network profile scope, and schedules without recreating rules.
- **True In-RAM Packet-Hold Queue**: In Ask Mode, first packets from unknown applications are paused in memory until you decide (`Allow Always`, `Allow Until Process Exits`, `Allow 15m`, `Allow Once`, `Block Once`, or `Block Always`) — preventing instant "No Internet" timeouts and zero-byte leaks.
- **Parent → Child Rule Inheritance & GeoIP Country Rules**: Inherit firewall/shaper rules onto spawned child processes and allow/block destinations by ISO-2 country code offline via DB-IP Lite `.mmdb`.
- **Stale / Uninstalled App & Service Cleaner**: Automatically highlights rules, traffic policies, per-app whitelists, and VIP entries whose `.exe`, Windows Service, or UWP Store package has been uninstalled or deleted — with instant `"Missing / Uninstalled"` filtering and 1-click batch cleanup.

### 2. Per-App Bandwidth Shaper & 5-Band QoS
- **Smooth Upload & Download Caps**: Dedicated non-blocking `pw-pacer` Token Bucket thread for outbound shaping plus **RFC 7323 TCP Window Scale-aware `rwnd` clamping** for smooth download throttling without causing packet-drop storms.
- **5-Band Traffic Priority + DSCP Marking**: `Realtime` (`EF 46`), `High` (`CS4 32`), `Normal` (`CS0`), `Low` (`AF11`), and `Background` (`CS1`) with 1-click **Gaming Mode** to curb background bufferbloat.
- **Daily & Monthly Data Quotas**: Per-app data budgets with automatic `Alert`, `Throttle`, or `Block` enforcement on exceed.
- **Local LAN / NAS / SMB Kernel Fast-Path Shaping Bypass**: Exempts RFC1918 private LAN, link-local, multicast, and IPv6 ULA traffic at the WinDivert kernel filter layer so Gigabit/10GbE NAS & SMB transfers run at full line rate while WAN limits remain enforced.
- **Dedicated About Page & Automatic GitHub Update Notifier**: Runs safe background release checks against `yutthaphon/PacketWeir` in the unprivileged UI process, notifies with a dismissible update banner + sidebar/topbar badges, shows release notes & GPL-3.0 license, and links directly to Setup `.exe` & Portable `.zip` downloads.

### 3. Multi-Interface (Multi-WAN) Routing & Smart Failover
- **Per-App NIC Pinning**: Route specific apps over Ethernet, Wi-Fi, 5G USB Hotspot, or VPN tunnels using `IP_UNICAST_IF` / `IPV6_UNICAST_IF` transparent relay + Kernel WFP `IP_LOCAL_INTERFACE` binding.
- **Live Per-NIC Health Telemetry**: Continuous Ping, Jitter, and Packet Loss monitoring on every adapter (and inside the floating Mini Speed Widget).
- **Strict Kill-Switch vs. Smart Quality Auto-Failover**: Choose strict zero-leak blocking when a VPN/secondary NIC drops, or automatic rerouting when link status drops **or** Ping/Packet Loss crosses your thresholds.

### 4. Per-App Split DNS Proxy & Brave `adblock-rust` Engine
- **Embedded Local DNS Proxy (`hickory-dns`)**: Assign different `UDP`, `TCP`, `DoT`, or `DoH` upstreams per application and route corporate/private domain suffixes (e.g. `*.corp.internal`) to custom internal resolvers.
- **Anti-DoH Bypass Protection**: Stops browsers from silently bypassing your local Adblock and Split DNS via hardcoded public DoH endpoints (`1.1.1.1:443`, `8.8.8.8:443`, etc.).
- **High-Speed Adblock & Threat-Intel Engine**: Powered by **Brave `adblock-rust`**, Hosts/Domain-Suffix maps, and IP/CIDR threat blocklists (curated presets including OISD, AdGuard DNS, HaGeZi, StevenBlack, URLHaus, Phishing Filter, Feodo C2) with **1-Click Whitelist** from both Blocked Log and Live DNS Inspector.

### 5. Security, Authenticode Trust, IDS & Emergency Lockdown
- **Offline Authenticode & Risky Path Checks**: Verifies executable digital signatures offline (`WinVerifyTrust` + Windows Catalog) and highlights unsigned binaries launching from `%TEMP%` or `Downloads`.
- **SHA-256 Binary Tamper Detection**: Alerts immediately if a previously trusted executable changes on disk, with 1-click trust approval after legitimate updates.
- **Inbound Port-Scan & Flood IDS**: Detects inbound port scans and connection floods and optionally inserts automatic 30-minute WFP block rules.
- **1-Click Emergency Internet Lockdown (VIP-Only)**: Immediately blocks all non-VIP network traffic at the Kernel WFP layer while keeping starred `⭐ VIP` apps connected.

### 6. 10-Stage Rule Simulator & Live DNS Inspector
- **10-Stage "Why Is This Blocked?" Simulator**: Enter any executable path, optional parent process, target domain/IP, port, protocol, and direction to inspect all 10 pipeline stages step by step.
- **Live DNS & Passive SNI Inspector**: View domains resolved via the DNS proxy alongside passive TLS `ClientHello` SNI and HTTP `Host` headers, with 1-click Whitelist or Split DNS prefill.

### 7. Long-Term Usage History & Zero-RAM Desktop UX
- **SQLite WAL 4-Tier Time-Series Rollup**: Permanently tracks usage (`1s RAM → 1m [48h] → 1h [90d] → 1d [Forever]`) with breakdown sub-tabs by Application, Country, Domain, and Interface, server-side App/NIC drill-down filters, and UTF-8 BOM CSV export for Excel.
- **Zero-RAM Tray Architecture**: Closing the dashboard destroys the WebView2 process (`window.destroy()`) and stops telemetry pushing (`0 Hz`), dropping GUI RAM usage to `0 MB` while the lightweight Rust service keeps enforcing rules in the background.
- **Game / Anti-Cheat Safe Mode**: Switch to 100% native WFP enforcement with `WinDivert` completely unloaded from memory for strict kernel anti-cheat games.
- **Instant Bilingual UI (EN / TH)**: Switch between English and Thai live across the main dashboard, floating Mini Widget, Ask Prompt, System Tray menu, and Rule Simulator.

---

## Feature Comparison

| Feature / Capability | **PacketWeir** | NetLimiter 5 | Safing Portmaster | GlassWire | Fort Firewall | simplewall | ProxiFyre / ForceBindIP |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **License & Pricing** | **100% Free (`GPL-3.0`)** | Paid (Proprietary) | Open-Core (Paid SPN) | Freemium / Paid | Free (`GPL-3.0`) | Free (`GPL-3.0`) | Free (`MIT` / Freeware) |
| **Per-App Firewall (Inbound & Outbound)** | ✅ Kernel WFP | ✅ | ✅ | ✅ (Windows FW) | ✅ Kernel Driver | ✅ Kernel WFP | ❌ |
| **Isolated `svchost.exe` Service SID Rules** | ✅ Real Service SIDs | ⚠️ Partial | ⚠️ Partial | ❌ | ✅ | ⚠️ Partial | ❌ |
| **True RAM Packet-Hold Ask Prompt** | ✅ Zero-Leak Queue | ✅ | ✅ | ⚠️ Basic Alert | ⚠️ Basic | ✅ | ❌ |
| **Per-App Upload & Download Speed Caps** | ✅ Token Bucket + RFC 7323 `rwnd` | ✅ | ❌ | ❌ | ✅ Group Limits | ❌ | ❌ |
| **5-Band Traffic Priority (QoS) + DSCP + Gaming Mode** | ✅ | ✅ Priorities | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Per-App Multi-WAN / Multi-Interface Binding** | ✅ `IP_UNICAST_IF` + WFP | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ Binding Only |
| **Smart Ping/Loss Auto-Failover & Strict Kill-Switch** | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Per-App Split DNS (`UDP/TCP/DoT/DoH`) + Anti-DoH** | ✅ `hickory-dns` | ❌ | ✅ Global/App DoT | ❌ | ❌ | ❌ | ❌ |
| **Built-in Adblock & Threat-Intel Filter Lists** | ✅ Brave `adblock-rust` | ❌ | ✅ | ❌ | ⚠️ Zones/IPs | ⚠️ Blocklist | ❌ |
| **10-Stage "Why Is This Blocked?" Simulator** | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Offline GeoIP Country Firewall & ASN Flags** | ✅ Offline `.mmdb` | ⚠️ Basic Geo | ✅ | ⚠️ Paid | ✅ Zones | ❌ | ❌ |
| **Authenticode + SHA-256 Tamper + Port-Scan IDS** | ✅ | ❌ | ⚠️ Partial | ⚠️ Paid | ❌ | ❌ | ❌ |
| **1-Click VIP-Only Emergency Lockdown** | ✅ Kernel WFP | ❌ | ⚠️ Block All | ⚠️ Paid | ⚠️ Block All | ⚠️ Block All | ❌ |
| **4-Tier Permanent Usage History + CSV Export** | ✅ SQLite WAL | ✅ | ⚠️ Recent Only | ✅ Paid | ✅ | ❌ | ❌ |
| **Game / Anti-Cheat Safe Mode (Native WFP Only)** | ✅ Unloads WinDivert | ❌ | ❌ | ✅ (Windows FW) | ❌ Custom Driver | ✅ | ❌ |
| **Zero-RAM Tray Mode (`0 MB` UI when closed)** | ✅ Destroys WebView2 | ⚠️ Resident UI | ⚠️ Electron/UI | ⚠️ Heavy UI | ✅ Native C++ | ✅ Native C | ✅ CLI |
| **Instant Bilingual UI (English / Thai)** | ✅ Live Sync | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

> Legend: ✅ Full built-in support · ⚠️ Partial or paid-tier only · ❌ Not available

---

## Architecture & Kernel Fail-Safe Hardening

```mermaid
flowchart TD
    UI["PacketWeir UI (Tauri v2 + Svelte 5 + Canvas)<br/>~101 kB gzipped · Zero-RAM Tray (0 MB GUI when closed)"]
    Pipe["Named Pipe IPC (\\\\.\\pipe\\PacketWeirIPC)<br/>Authenticated Users + Medium-IL DACL · Auto In-Process Fallback"]
    Engine["PacketWeir Core Engine (Rust / Tokio)"]
    WFP["Native Windows Filtering Platform (Fwpm* Dynamic Session)<br/>Priority Weights: Loopback 15 > Self 14 > OS Core 13 > User/IDS 5..11 > LAN 3"]
    WD["Dynamic WinDivert 2.2 (libloading) + Non-Blocking pw-pacer<br/>Unloaded cleanly in Game / Anti-Cheat Safe Mode"]
    DNS["Local Split DNS Proxy (hickory-dns + Brave adblock-rust)"]
    DB["SQLite WAL 4-Tier Rollup DB (busy_timeout 5s)"]

    UI <--> Pipe
    Pipe <--> Engine
    Engine --> WFP
    Engine --> WD
    Engine --> DNS
    Engine --> DB
```

PacketWeir is engineered so a crash or misconfiguration can **never permanently sever your internet**:
1. **WFP Dynamic Dead-Man's Switch**: Filters live in a `FWPM_SESSION_FLAG_DYNAMIC` session. If `PacketWeirService` ever stops or terminates unexpectedly, the Windows kernel automatically purges every PacketWeir WFP filter instantly.
2. **Strict Kernel Priority Hierarchy**: `Loopback (15)` → `PacketWeir Self & Sibling Binaries (14)` → `OS DNS / DHCPv4 / DHCPv6 / ICMPv6 (13)` → `User Rules & IDS (5..11)` → `LAN / Printer / SMB / mDNS Safe (3)`. Core OS networking and DNS/DHCP remain protected from accidental self-lockout.
3. **Service SCM Auto-Recovery & Crash-Loop Safe Mode**: Registered with Windows SCM automatic restart (`5s / 15s / 60s`), `StopPending` graceful teardown, and automatic Safe Mode fallback if repeated startup crashes occur.
4. **1-Command Emergency Reset**: Run `packetweir-service.exe --panic-reset` (or click **Emergency Panic Reset** in Settings) to purge every filter and unload WinDivert immediately.

---

## Download & Installation

### Recommended: Single-File Windows Setup Wizard (`v0.2.6`)
Download from [**GitHub Releases (v0.2.6)**](https://github.com/yutthaphon/PacketWeir/releases/latest):

| Artifact | Size | Description |
|---|---:|---|
| [**`PacketWeir-Setup-v0.2.6-x64.exe`**](https://github.com/yutthaphon/PacketWeir/releases/download/v0.2.6/PacketWeir-Setup-v0.2.6-x64.exe) | `23.79 MB` | Native Win32 Setup Wizard & Uninstaller (installs UI, `SYSTEM` Service, signed WinDivert, offline GeoIP/ASN `.mmdb`, shortcuts & auto-start option) |
| [**`PacketWeir-v0.2.6-win64.zip`**](https://github.com/yutthaphon/PacketWeir/releases/download/v0.2.6/PacketWeir-v0.2.6-win64.zip) | `23.05 MB` | Portable ZIP bundle with PowerShell install/uninstall scripts & `SHA256SUMS.txt` |
| [`PacketWeir-Setup-v0.2.6-x64.exe.sha256`](https://github.com/yutthaphon/PacketWeir/releases/download/v0.2.6/PacketWeir-Setup-v0.2.6-x64.exe.sha256) | — | SHA-256 checksum (`b48fc798dc013e977da85ba83ccfc1bd0b75681c07be96c5c9911a7cb17ec760`) |

#### Silent Unattended Install / Uninstall & Emergency CLI
```powershell
# Silent install / upgrade (Administrator)
.\PacketWeir-Setup-v0.2.6-x64.exe /S

# Silent uninstall (Administrator)
"C:\Program Files\PacketWeir\uninstall.exe" /S

# Emergency Fail-Safe: purge all WFP filters & unload WinDivert immediately
"C:\Program Files\PacketWeir\packetweir-service.exe" --panic-reset
```

---

## Build from Source

### Prerequisites
- Windows 10 / 11 (x64)
- Rust toolchain (`x86_64-pc-windows-msvc` + Visual Studio C++ Build Tools)
- Node.js 20+ & `pnpm`

### Steps
```powershell
# 1. Fetch signed WinDivert 2.2 runtime and offline DB-IP Lite Country/ASN MMDB databases
powershell -ExecutionPolicy Bypass -File scripts\fetch-assets.ps1

# 2. Typecheck and build the Svelte 5 frontend
pnpm --dir ui install --frozen-lockfile
pnpm --dir ui check
pnpm --dir ui build

# 3. Run all 42 Rust unit & integration tests and compile release binaries
cargo test --workspace
cargo build --workspace --release

# 4. (Optional) Build the standalone Setup .exe and portable ZIP bundle in dist/
powershell -ExecutionPolicy Bypass -File scripts\build-setup.ps1
powershell -ExecutionPolicy Bypass -File scripts\build-release-bundle.ps1
```

---

## Open-Source Components & Credits
- **[WinDivert](https://reqrypt.org/windivert.html)** (`LGPL-3.0`) — Signed Windows packet diversion runtime
- **[Brave `adblock-rust`](https://github.com/brave/adblock-rust)** (`MPL-2.0`) — High-speed Adblock filter engine
- **[Hickory DNS](https://github.com/hickory-dns/hickory-dns)** (`MIT / Apache-2.0`) — Async UDP/TCP/DoT/DoH resolver & proxy
- **[DB-IP Lite](https://db-ip.com/)** (`CC-BY-4.0`) — Offline Country & ASN `.mmdb` databases
- **[Tauri v2](https://v2.tauri.app/)** & **[Svelte 5](https://svelte.dev/)** (`MIT / Apache-2.0`) — Lightweight native UI runtime
- **[`windows-rs`](https://github.com/microsoft/windows-rs)** & **[`windows-service-rs`](https://github.com/mullvad/windows-service-rs)** (`MIT / Apache-2.0`)

## License
Licensed under the **GNU General Public License v3.0** (`GPL-3.0-only`). See [LICENSE](LICENSE) for details.
