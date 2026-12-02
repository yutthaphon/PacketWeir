# PacketWeir — Master Engineering Plan & 21-Feature Checklist

**PacketWeir** is an open-source (`GPL-3.0`) Windows Application Firewall, Per-App Bandwidth Limiter, QoS Traffic Prioritizer, Multi-Interface Router, Per-App Split DNS Proxy, Adblock Filter Engine, and Long-Term Usage Monitor built in **Rust** + **Ultra-Lean Tauri v2 (Svelte 5 + HTML5 Canvas)**.

---

## สถาปัตยกรรมหลัก (Architecture Summary)

- **Core Daemon (`packetweir-service.exe`)**: Windows Service (`SYSTEM`) + Named Pipe IPC (`\\.\pipe\PacketWeirIPC`, Authenticated Users + Medium-IL DACL) + CLI (`--service`, `--console`, `--install`, `--install-and-start`, `--uninstall`, `--start`, `--stop`, `--panic-reset`).
- **Dual-Mode Resilience**: `packetweir-ui.exe` เชื่อมต่อกับ Service ผ่าน Named Pipe อัตโนมัติ และหากยังไม่ได้ติดตั้ง Service จะเปิดเอนจินแบบ In-Process ทำงานได้ทันทีโดยไม่แครช (พร้อมโหมด Unprivileged Live Monitor และโหมด Admin Kernel Enforcement).
- **Hybrid Kernel Stack**:
  - **Windows Filtering Platform (`Fwpm*`)** with `FWPM_SESSION_FLAG_DYNAMIC` (OS-level Dead-Man's Switch): บล็อก/อนุญาตรายโปรแกรม, `svchost.exe` Service SID, Inbound/Outbound, IP/CIDR/Port/Protocol, Strict Interface LUID Kill-Switch, และ Anti-DoH Bypass โดยแทบไม่กิน CPU.
  - **Dynamic `WinDivert 2.2` (`libloading`)**: โหลดแบบไดนามิกพร้อม Packet Worker (SNI/HTTP Host, Token Bucket, TCP `rwnd` Clamping, DSCP) และรองรับ **Game / Anti-Cheat Safe Mode** (สลับไปใช้ WFP-only และถอดไดรเวอร์ออกทันที).
- **Ultra-Lean Tauri v2 UI (`ui/` + `packetweir-ui`)**:
  - **Svelte 5 (Runes) + Pure HTML5 Canvas 2D Charts + Virtualized Lists** (`43.6 kB` gzipped JS / `1.92 kB` CSS).
  - **Zero-RAM Tray Mode**: ปิดหน้าต่างหลักจะสั่ง `window.destroy()` คืน RAM ฝั่ง WebView2 เป็น `0 MB` ทันที และสร้างใหม่ใน ~150ms เมื่อคลิกจาก System Tray.
  - **Adaptive Delta IPC**: หยุดส่ง Telemetry stream ทันทีเมื่อไม่มีหน้าต่างเปิดอยู่ (`0 Hz` idle).

---

## รายการตรวจสอบฟีเจอร์ทั้งหมด (21 Features Checklist)

### ฟีเจอร์หลัก 12 ข้อ (Core Requirements)
- [x] **1. อนุญาต/บล็อกรายโปรแกรม + ตั้งเวลา (Per-App Firewall + Scheduler)** — ระบุตัวตนระดับ `.exe`, `svchost.exe` ราย Service, UWP App + ตั้งเวลาวัน/ชั่วโมง และกฎชั่วคราว (15 นาที / 1 ชม.)
- [x] **2. เลือกฝั่ง Inbound / Outbound** — กรองแยกทิศทาง `ALE_AUTH_RECV_ACCEPT` และ `ALE_AUTH_CONNECT`
- [x] **3. อนุญาตราย IP / Port / Protocol** — รองรับ Single IP, CIDR, IP Range, Port Range, TCP/UDP/ICMP/Custom
- [x] **4. แจ้งเตือนเมื่อเชื่อมต่อ IP แปลก + Interactive Ask Mode** — ตรวจจับแอปใหม่, ประเทศใหม่, Threat IP, และหน้าต่าง Popup ถามก่อนอนุญาต
- [x] **5. แปลง IP เป็น Host แบบ 3 ชั้น** — Passive DNS Snooping + Zero-copy TLS `ClientHello` SNI / HTTP `Host` + Async Reverse DNS (`PTR`)
- [x] **6. ธงบอกประเทศ + ASN** — Offline `maxminddb` memory-mapped Country & ASN lookup + Offline SVG/Emoji Flags (`dbip-country-lite.mmdb` + `dbip-asn-lite.mmdb`)
- [x] **7. ปรับความสำคัญของ Traffic (Priority QoS)** — คิว 5 ระดับ (`Realtime` -> `Background`) + CoDel AQM ลด Bufferbloat + ตีตรา DSCP
- [x] **8. ปรับความเร็วของ Traffic (Speed Limit)** — Token Bucket แยก Upload/Download รายโปรแกรมและ Global + TCP `rwnd` Clamping + ACK Pacing
- [x] **9. แยกอินเทอร์เน็ตหลายช่องทาง (Multi-Interface)** — บังคับโปรแกรมออก NIC เป้าหมายด้วย `socket2` (`IP_UNICAST_IF`/`IPV6_UNICAST_IF`) + Transparent Relay
- [x] **10. รองรับ Filter List (Adblock)** — เอนจิน Brave `adblock-rust` + Reversed-Label Hosts Map + IP CIDR Threat List + Presets & Auto-Update
- [x] **11. DNS รายโปรแกรม / Split DNS** — Local DNS Proxy (`hickory`) รองรับ UDP, TCP, DoT, DoH + แยกโดเมนและแยกตาม PID/App
- [x] **12. ติดตามการใช้งาน/ความเร็ว & เก็บประวัติระยะยาว** — กราฟสด 60fps + SQLite WAL 4-Tier Time-Series Rollup (`1s RAM -> 1m -> 1h -> 1d Forever`)

### ฟีเจอร์เสริมความแข็งแกร่ง 9 ข้อ (Production Enhancements)
- [x] **13. Background Windows Service + Fail-Safe Dead-Man's Switch** — แยก Service ออกจาก UI + WFP Dynamic Session + Panic Hook + Crash-Loop Safe Mode + CLI `--panic-reset`
- [x] **14. แยกย่อย `svchost.exe` (Windows Service) + Binary SHA-256 Tamper Check** — แยก `wuauserv` / `Dnscache` / `BITS` + แจ้งเตือนเมื่อไฟล์ `.exe` ถูกแก้ไข
- [x] **15. ป้องกันการทะลวงกฎ (Anti-DoH Bypass + Dual-Stack IPv4/IPv6)** — สกัด Browser DoH ไปหา Resolver สาธารณะ + คุมทั้ง IPv4 และ IPv6
- [x] **16. โหมดโปรไฟล์เครือข่ายอัตโนมัติ (Home / Metered / Public / Gaming Mode)** — ตรวจจับเน็ต Metered/Hotspot สลับกฎอัตโนมัติ + ปุ่ม Gaming Mode
- [x] **17. นโยบาย Multi-Interface: Strict Kill-Switch vs Auto-Failover** — ป้องกันเน็ตรั่วด้วย WFP `IP_LOCAL_INTERFACE` หรือสลับกลับสายหลักอัตโนมัติ
- [x] **18. เพดานปริมาณเน็ต (Data Quota / Cap)** — ตั้งโควต้ารายวัน/รายเดือนพร้อม Action (`Alert`, `Throttle`, `Block`)
- [x] **19. คุ้มครอง Loopback (`127.0.0.1`) & สวิตช์ LAN Discovery** — ป้องกันเผลอบล็อก IPC ภายในเครื่อง, SMB, ปริ้นเตอร์, mDNS
- [x] **20. Floating Mini Speed Widget + หน้า "Blocked Log & 1-Click Whitelist"** — วิดเจ็ตลอยจิ๋วและระบบปลดบล็อก Adblock/Firewall ในคลิกเดียว
- [x] **21. Backup/Import JSON, Starter Presets & Game Safe Mode (WFP Only)** — ส่งออก/นำเข้ากฎ, ชุดกฎเริ่มต้น และโหมดปลด WinDivert สำหรับเกม Anti-Cheat เข้มงวด

---

## แผนการดำเนินงานตามขั้นตอน (Execution Phases)

- [x] **Phase 1**: Workspace Scaffold, GPL-3.0 License, `PLAN.md`, `packetweir-proto` models & IPC codec (`4/4` tests passed)
- [x] **Phase 2**: `packetweir-sys` — Privilege, Named Pipe SDDL DACL, `proc_net` (TCP/UDP/NIC/`svchost`/SHA-256/Icons), Native WFP Engine, Dynamic `WinDivert` loader (`5/5` tests passed)
- [x] **Phase 3**: `packetweir-core` (Part 1) — TLS SNI/HTTP Host, Offline GeoIP/ASN, Brave `adblock` + Hosts Map + CIDR lists, Per-App Split DNS Proxy (`hickory`)
- [x] **Phase 4**: `packetweir-core` (Part 2) — Token Bucket Shaper, TCP `rwnd` Clamping, 5-Band CoDel QoS + DSCP, Data Quotas, Multi-Interface Relay (`IP_UNICAST_IF`) + Kill-Switch/Failover
- [x] **Phase 5**: `packetweir-core` (Part 3) — Firewall Evaluator, Scheduler, Auto Network Profiles, Anomaly/Tamper/Ask Alerts, SQLite WAL 4-Tier Storage, Watchdog, Orchestrator Engine + Active WinDivert Packet Worker (`14/14` tests passed)
- [x] **Phase 6**: `packetweir-service` — Windows Service (`windows-service`), Emergency `--panic-reset` CLI, Tokio Named Pipe IPC Server/Client (`1/1` test passed)
- [x] **Phase 7**: `ui/` + `packetweir-ui` — Ultra-Lean Tauri v2 + Svelte 5 (`43.6 kB` gzipped, 0 errors/warnings) + Canvas Charts + Zero-RAM Tray + All 8 Views + Floating Mini Widget
- [x] **Phase 8**: Open-Source Assets fetched (`WinDivert 2.2.2-A`, `dbip-country-lite.mmdb`, `dbip-asn-lite.mmdb`), Static CRT (`+crt-static` in `.cargo/config.toml`), Full `cargo test --workspace` (`24/24`), Release Build (`packetweir-service.exe`, `packetweir-ui.exe`), `README.md`, and **Real Windows 11 Hyper-V (`VMTF-HV`) Kernel Verification PASSED (5/5)**:
  - `PacketWeirService` (`NT AUTHORITY\SYSTEM`, `Automatic`) running at **`20.5 MB` RAM** (`wfp_active=True`, `windivert_active=True`, `dns_proxy=127.0.0.1:15353`, `geoip_mmdb=True`, `asn_mmdb=True`).
  - Real Kernel WFP Per-App Block/Unblock verified on `curl.exe` (`HTTP=301 exit=0` → `HTTP=000 exit=7` blocked → `HTTP=301 exit=0` restored).
  - Real Per-App DNS Adblock Sinkhole verified (`ads.doubleclick.net -> 0.0.0.0`, attributed to `powershell.exe` and logged in SQLite).
  - Real Game / Anti-Cheat Safe Mode verified (`windivert_active=False` while `wfp_active=True`, then restored to `StandardFull`).

---

## v1.1 User Feedback & Bugfix Checklist (`comment.txt` — 9 Items)

- [x] **1. Per-App Live แยกปุ่ม Outbound/Inbound + หน้า Process Connections แยกเฉพาะพร้อมปุ่ม Allow/Block ราย IP** — ตารางเต็มจอแยกปุ่ม `↑ Allow/Block` (Outbound) และ `↓ Allow/Block` (Inbound) รายโปรแกรม/Service; คลิกที่โปรแกรมเพื่อเข้าหน้า Process Connections ที่มีปุ่ม `✓ Allow IP` / `✕ Block IP` แยกราย IP
- [x] **2. First-Run Profile Setup Wizard + ป๊อปอัปถามการเชื่อมต่อใหม่ (NetLimiter / Portmaster style)** — หน้าเลือกโปรไฟล์ครั้งแรก (ดึงกฎจาก Windows Firewall เดิม / โปรไฟล์ทั่วไปแนะนำ / โหมดเข้มงวด Ask Mode) + ป๊อปอัป standalone ทำงานได้แม้พับหน้าต่างลง System Tray (`0 MB` GUI RAM)
- [x] **3. ตั้งค่าจำกัดความเร็ว (Speed Limit) & QoS จากหน้ารายการ Firewall Rules โดยตรง** — เพิ่มช่อง Speed Limit / QoS ในฟอร์มสร้างกฎและปุ่ม `🎛 สปีด / สายเน็ต` แก้ไขได้ทันทีทุกบรรทัดในตารางกฎ
- [x] **4. เลือก Multi-Interface จากป๊อปอัป & Firewall Rules + ค่าเริ่มต้นกรณีสายเน็ตเสริมหลุด** — เพิ่มตัวเลือกสายเน็ตในป๊อปอัปและหน้ากฎไฟร์วอลล์ พร้อมตั้งค่า Global Default Fallback Policy (`Auto-Failover` vs `Strict Kill-Switch`)
- [x] **5. คลัง Filter List (15 ลิสต์) และ Public DNS (12 ผู้ให้บริการ) แบ่งตามหมวดหมู่พร้อมลิงก์ดาวน์โหลด** — แยกหมวด `Ads / Trackers / Malware / Telemetry / Family` และ DNS แยกหมวด `เร็ว & ทั่วไป / ความปลอดภัย / บล็อกโฆษณา / ครอบครัว` พร้อมปุ่มตั้งเป็น Global DNS หรือใส่ฟอร์ม Per-App ในคลิกเดียว
- [x] **6. แก้บั๊กหน้า Alerts ว่างเปล่า (ทั้งที่มี Badge แจ้งเตือน)** — อัปเกรด Named Pipe IPC เป็น 8 Concurrent Acceptors + Client Retry บน `ERROR_PIPE_BUSY (231)`, ปรับ `app_id` เป็น 53-bit JS-safe และเพิ่มปุ่มรับทราบทั้งหมด/ล้างประวัติ
- [x] **7. แก้บั๊กหน้า Usage History ไม่แสดงข้อมูล** — ปรับรอบบันทึก SQLite จาก 60 วินาทีเป็น 5 วินาที พร้อมกระจายไบต์ลง `By Country` / `By Domain` / `By Interface` และ rollup สดทุกช่วงเวลา (`1 ชม.` – `ตลอดระยะเวลา`)
- [x] **8. แก้บั๊ก Mini Widget เปิดแล้วขึ้นหน้าต่างสีขาว** — แก้ WebView2 `additionalBrowserArgs` ให้ตรงกับหน้าต่างหลัก (`WEBVIEW_DIET_ARGS`) + พื้นหลังเข้ม + ตรวจจับหน้าต่างด้วย `getCurrentWebviewWindow().label` + ปุ่มเปิดหน้าหลักและปิดวิดเจ็ต
- [x] **9. ตั้งค่าเปิดโปรแกรมอัตโนมัติพร้อม Windows (`--minimized`)** — เพิ่มสวิตช์ลงทะเบียน `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` ให้เริ่มทำงานพับลง System Tray ทันที (Zero-RAM GUI)
- [x] **Real Windows 11 Hyper-V (`VMTF-HV`) Verification PASSED (9/9)** — Service `19.6 MB` RAM, 10/10 Concurrent Named Pipe Burst 0 errors, 68 Alerts JS-safe, Usage History 24h & AllTime populated (`28 apps / 15 countries / 36 domains`), 15 Filter Lists, 86 Windows Firewall rules imported cleanly.

---

## v1.2 Power, Security, Diagnostics & Open-Source Release Checklist (10 Features)

- [x] **1. Authenticode Digital Signature Verification & Risky Path Warning** — ตรวจสอบลายเซ็นดิจิทัลแบบ Offline 100% ด้วย `WinVerifyTrust` (`WTD_CACHE_ONLY_URL_RETRIEVAL` + OS Catalog Fallback) แสดงป้าย `✓ Signed` / `⚠ Unsigned` และเตือน `🚨 Risky Path` สำหรับไฟล์รันจาก Temp/Downloads/AppData
- [x] **2. GeoIP Country Firewall Rules** — สร้างกฎ Allow/Block ตามรหัสประเทศ ISO-2 (`remote_countries`) พร้อมชิปประเทศด่วน บังคับใช้แบบ Real-Time ผ่าน `WinDivert` + `GeoIpResolver`
- [x] **3. 1-Click Emergency Internet Lockdown / VIP-Only Mode** — ล็อกดาวน์อินเทอร์เน็ตทั้งเครื่องในคลิกเดียว (Topbar & System Tray) ผ่าน Kernel WFP (Weight 14/13 Permit เฉพาะ PacketWeir, OS DNS/DHCP และแอป ⭐ VIP + Weight 2 Catch-All Block)
- [x] **4. Inbound Port-Scan & Connection Flood Detector + 30m Auto-Block** — ตรวจจับการสแกนพอร์ตขาเข้า (`>=6` พอร์ตหรือ `>=45` ครั้งใน 15 วินาที) แจ้งเตือนระดับ Critical พร้อมตัวเลือกสร้างกฎบล็อกอัตโนมัติ 30 นาที
- [x] **5. Parent → Child Process Tree & Rule/Policy Inheritance** — ติดตามความสัมพันธ์ Process แม่-ลูกด้วย `TH32CS_SNAPPROCESS`, มุมมอง `🌳 Process Tree` ใน Live Monitor, และสืบทอดกฎ Firewall/Speed/QoS สู่โปรเซสลูก (`match_child_processes`)
- [x] **6. Rule Simulator & "Why Is This Blocked?" Troubleshooter** — เครื่องมือจำลองการเชื่อมต่อ 10 ด่าน (Engine Mode → Lockdown → Adblock → LAN → Anti-DoH → Threat IP → GeoIP → Rules → Policy/KillSwitch → Ask Mode) วิเคราะห์สาเหตุทันทีในหน้า Firewall Rules
- [x] **7. "Allow Until Process Exits" Ephemeral Verdict** — ปุ่ม `Allow จนกว่าปิดแอป` ในป๊อปอัป Interactive Ask Mode เก็บสิทธิ์ใน RAM และเพิกถอนอัตโนมัติเมื่อ `.exe` ปิดตัวลง
- [x] **8. Live Per-NIC Latency (Ping ms), Jitter & Packet Loss + Smart Quality Auto-Failover** — วัด Ping/Jitter/Loss รายการ์ดเน็ตผ่าน `IP_UNICAST_IF` ทุก 5 วินาที แสดงบนการ์ด NIC และ Mini Widget พร้อมสลับสายอัตโนมัติเมื่อคุณภาพสายเกินเกณฑ์
- [x] **9. Live DNS & Domain Query Inspector** — บันทึก DNS Query สดและ Passive TLS SNI/HTTP Host (500 รายการใน RAM) พร้อมปุ่ม 1-Click Whitelist และ Split DNS
- [x] **10. Instant TH / EN Language Switcher (i18n) + CSV History Export + Automated Release Bundle & Installers** — สลับภาษาไทย/อังกฤษทันที, ส่งออก Usage History เป็น UTF-8 BOM CSV, และสคริปต์ `install-packetweir.ps1` / `uninstall-packetweir.ps1` / `build-release-bundle.ps1` (`dist/PacketWeir-v0.2.0-win64.zip`)
- [x] **Real Windows 11 Hyper-V (`VMTF-HV`) Verification PASSED (5/5 + UI/Widget)** — `cargo test --workspace` (`31/31`), `svelte-check` (`0 errors / 0 warnings`, `66.95 kB` gzipped), Live Hyper-V (`V12_ALL_FEATURES_VERIFIED_OK` + `WIDGET_LIVE_VERIFIED_OK`): Authenticode (`14/15` signed), Process Tree (`13/15` parent-linked), Live NIC Ping (`10ms`), Lockdown blocked non-VIP (`Exit=7` in `0ms`) & passed VIP (`HTTP=301`), GeoIP Country Block (`AU` dropped real `curl` traffic & recovered on delete), 10-stage Adblock Simulator, Live DNS Inspector (`ads.doubleclick.net` sinkholed & logged), and CSV Export (`3,206 rows`).
- [x] **Self-Contained Windows Setup & Uninstaller (`PacketWeir-Setup-v0.2.0-x64.exe`)** — Pure-Rust Native Win32 GUI Wizard + Silent CLI (`crates/packetweir-setup`, zero external NSIS/WiX/Inno dependencies, `23.57 MB` single-file SFX + `601 KB` clean `uninstall.exe` stub, automatic UAC elevation, Start Menu & Desktop shortcuts, `HKLM\...\Uninstall\PacketWeir` Installed Apps registration, `HKLM\...\Run` `--minimized` Auto-Start). Verified end-to-end on Windows 11 Hyper-V (`verify-setup-guest.ps1` → `SETUP_E2E_VERIFIED_OK`: Win32 GUI render, clean install to `C:\Program Files\PacketWeir` + live WFP `22.7 MB` RAM, clean self-deleting uninstall preserving `packetweir.db`, and re-install + Session 1 UI/Mini Widget launch).
- [x] **Deep Stability, Kernel Coexistence & Process/Service Compatibility Audit (8 Hardening Fixes)** — Audited all 6 Rust crates and fixed: (1) WFP filter weight hierarchy (`Loopback=15`, `PacketWeir Self+Sibling=14`, `OS DNS/DHCPv4/DHCPv6/ICMPv6=13`, `User/Auto-Block=5..11`, `LAN Safe=3` with Public-Lockdown RFC1918 guard); (2) Strict `svchost.exe` Service SID refusal when unresolvable + expanded Ask-Hold exclusions for OS/AD/RDP/SSH/Hyper-V/WSL (`lsass.exe`, `TermService`, `WinRM`, `sshd.exe`, `vmcompute.exe`, `wslservice.exe`, etc.); (3) Removed inbound TCP diversion from `WinDivert` to eliminate `SYN-ACK` vs WFP `ALE_AUTH_RECV_ACCEPT` collision when Speed Limits + Inbound Block coexist, paired with RFC 7323 TCP Window Scale tracking on outbound ACKs; (4) Companion non-blocking `pw-pacer` thread replacing `std::thread::sleep` so throttled apps never cause Head-of-Line stalls for unthrottled traffic/VoIP/games; (5) Win32 Single-Instance Guard (`Local\PacketWeirUiSingleInstance` + `Local\PacketWeirUiShowMainEvent`) waking existing Tray window on shortcut re-launch; (6) 60-second periodic cache pruning (`proc_net`, `HostResolverCache`, `port_to_app`, `app_identities`, `nat_table`) for 24/7 bounded RAM; (7) SQLite `busy_timeout(5000ms)` + UTF-8 safe hash slicing + `Once`-guarded panic failsafe hook + healthy-uptime crash counter reset; (8) Windows Service SCM in-place `change_config()`, `StopPending` reporting, explicit error logging, and automatic `sc.exe failure` crash recovery. Verified by `cargo test --workspace` (`34/34` passed, 0 warnings) and live on Windows 11 Hyper-V (`verify-audit-guest.ps1` → `AUDIT_ALL_CHECKS_VERIFIED_OK`).
- [x] **v0.2.1 Full 100% TH/EN Bilingual Localization & Visible Version Badge** — Added visible `v0.2.1` version badge in topbar & Diagnostics, bumped `tauri.conf.json`/`package.json`/`packetweir-setup` to `0.2.1`, added `pnpm --dir ui build` to `scripts/build-setup.ps1`, broadcast `lang-changed` across `main`/`widget`/`prompt` windows + live Windows System Tray menu localization (`MenuItem::set_text`), localized 100% of all 8 views + `OnboardingWizard` + `PromptModal` + `MiniWidget` + `SpeedCanvas` + `flags.ts` + `format.ts` (`th-TH`/`en-US`) + backend 10-Stage Rule Simulator (`engine.rs`). Verified via `svelte-check` (0 errors/0 warnings), UTF-8 i18n regex audit (`0 bare Thai strings outside tr()`), `cargo test --workspace` (`34/34`), and live upgrade on `VMTF-HV` (`verify-i18n-upgrade-guest.ps1` → `V021_I18N_UPGRADE_VERIFIED_OK`).
- [x] **v0.2.2 UX Overhaul: Global Flex-Scroll Fix, Sub-Tabs, Order Filters & Live Filter List URLs** — Fixed root-cause flex-shrink table clipping globally in `app.css` (`.view-shell`, `.view-scroll`, `.table-card`, `.table-scroll`, `.subtabs`, `th.sortable`, `.filter-bar`) + `App.svelte` + `OnboardingWizard`/`PromptModal`; added Order/Status Filters & clickable sortable headers across `LiveMonitor`, `FirewallRules` (3 Sub-Tabs), `DnsAdblock` (5 Sub-Tabs), `UsageHistory` (4 Sub-Tabs + App/Interface server filters + drill-down + full-height table), `ShaperQos` (2 Sub-Tabs), `MultiInterface` (2 Sub-Tabs), `SecurityAlerts` (2 Sub-Tabs), and `SettingsSystem` (3 Sub-Tabs); replaced all 6 broken Filter List URLs (`404`/`410`/TLS errors) in `filter_engine.rs` with verified `HTTP 200 OK` sources + automatic SQLite preset URL migration on startup in `engine.rs`; aligned `Cargo.toml` workspace version to `0.2.2`. Verified via `svelte-check` (0 errors/0 warnings), UTF-8 i18n check (0 bare Thai strings), `cargo test --workspace` (`34/34`), all 14 preset URLs `HTTP 200 OK`, and live upgrade + 6/6 live IPC `refresh_filter_list` on `VMTF-HV` (`V022_ALL_VERIFIED_OK`).
- [x] **v0.2.3 Full In-Place Editing for Firewall Rules, Traffic Policies & Filter Lists** — Added full in-place Edit Mode (`✏ แก้ไข / Edit`) to `FirewallRules.svelte` preserving rule `id`/`enabled`/`created_at`/`days_mask` and supporting all fields (`app_selector` exe/service+host/UWP/global, `action`, `direction`, `protocol` including custom IP protocol numbers, CIDR + IP ranges, multi-port remote & local port specs, `priority_order`, GeoIP countries, child process inheritance, time schedule + expiry, and non-destructive paired `TrafficPolicy` updates); also added in-place `✏ Edit` & non-destructive `TrafficPolicy` merging to `ShaperQos.svelte`, `MultiInterface.svelte`, and `DnsAdblock.svelte` (Per-App Split DNS + Custom Filter Lists). Verified via `svelte-check` (0 errors/0 warnings), UTF-8 i18n audit (0 bare Thai strings), `cargo test --workspace` (`34/34`), and live upgrade + IPC create→edit→simulate (`block`→`allow`, `ports=2`) on `VMTF-HV` (`V023_EDIT_VERIFIED_OK`).
- [x] **v0.2.4 Permanent Fix for WebView2 `Out of Memory` Crash** — Eliminated all 4 root causes of Chromium/WebView2 renderer OOM crashes on real busy Windows desktops: (1) removed the fatal `--js-flags=--max-old-space-size=96` 96 MB V8 hard abort ceiling from `WEBVIEW_DIET_ARGS` (`crates/packetweir-ui/src/main.rs`) and `tauri.conf.json`; (2) replaced the blind 1.2s background `app.emit("telemetry-snapshot")` `ExecuteScript` firehose with single-in-flight, visibility-aware pull polling (`App.svelte`) plus a `<2 KB` `get_widget_snapshot` command for the Mini Widget and zero-payload `prompts-changed` wake events; (3) stripped inline `icon_png_base64` from periodic `TelemetrySnapshot` payloads and capped `snapshot.flows` to top 200 (4096 in `latest_flows` + `total_flow_count`), backed by on-demand `GetAppIcons` (capped 600-entry UI cache) & `GetAppFlows` IPC/Tauri commands; (4) switched large immutable Svelte 5 fetched arrays/snapshots to `$state.raw` across all views and guarded `<canvas>` dimension reallocation + hidden-tab timers in `UsageHistory.svelte`. Verified via `svelte-check` (0 errors/0 warnings), `cargo test --workspace` (`34/34`), and live upgrade + 12s soak on `VMTF-HV` (`V024_OOM_FIX_VERIFIED_OK`: `snapBytes=55083`, `iconsFetched=8`, `sampleAppFlows=2`, `maxOldSpaceFlagFound=0`, `uiMemMB=28.8`, zero crashes).
