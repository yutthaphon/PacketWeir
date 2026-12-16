<p align="center">
  <a href="https://yutthaphon.github.io/PacketWeir/?lang=th">
    <img src="docs/images/hero-banner.svg" alt="PacketWeir — ไฟร์วอลล์ คุมความเร็ว แยกสายเน็ต และบล็อกโฆษณาโอเพนซอร์สสำหรับ Windows" width="100%" />
  </a>
</p>

<p align="center">
  <a href="README.md">🇬🇧 English (README)</a> &nbsp;·&nbsp;
  <strong>🇹🇭 ภาษาไทย</strong> &nbsp;·&nbsp;
  <a href="https://yutthaphon.github.io/PacketWeir/?lang=th">🌐 เว็บไซต์โครงการ (GitHub Pages)</a> &nbsp;·&nbsp;
  <a href="https://github.com/yutthaphon/PacketWeir/releases/latest">⬇ ดาวน์โหลด v0.2.6</a>
</p>

<p align="center">
  <a href="https://github.com/yutthaphon/PacketWeir/releases/latest"><img src="https://img.shields.io/badge/release-v0.2.6-22d3ee?style=flat-square" alt="Release v0.2.6" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-10b981?style=flat-square" alt="GPL-3.0-only" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20x64-0ea5e9?style=flat-square" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/stack-Rust%20%2B%20Tauri%20v2%20%2B%20Svelte%205-f59e0b?style=flat-square" alt="Rust + Tauri v2 + Svelte 5" />
  <a href="https://yutthaphon.github.io/PacketWeir/?lang=th"><img src="https://img.shields.io/badge/website-GitHub%20Pages-6366f1?style=flat-square" alt="GitHub Pages" /></a>
</p>

---

**PacketWeir** คือชุดเครื่องมือควบคุมเครือข่ายบน Windows แบบโอเพนซอร์ส 100% (`GPL-3.0-only`) ที่รวม **Application Firewall ระดับ Kernel**, **ตัวจำกัดความเร็วรายโปรแกรม (Bandwidth Shaper)**, **ระบบจัดลำดับความสำคัญ 5 ระดับ (QoS + DSCP)**, **ระบบผูกโปรแกรมแยกสายอินเทอร์เน็ต (Multi-WAN Router)**, **Split DNS Proxy รายแอป**, **เอนจินบล็อกโฆษณาและมัลแวร์** และ **ประวัติการใช้เน็ตระยะยาว** ไว้ในโปรแกรมเดียว พัฒนาด้วย **Rust** + **Native Windows Filtering Platform (WFP)** + **Selective WinDivert 2.2** และหน้าจอที่เบามากด้วย **Tauri v2 + Svelte 5**

รวมจุดเด่นของ **NetLimiter**, **Safing Portmaster**, **GlassWire**, **Fort Firewall**, **simplewall** และ **ProxiFyre** ไว้ครบจบในที่เดียวโดยไม่ต้องเสียค่าสมาชิกรายปี มาพร้อม **โหมด Zero-RAM Tray** (ปิดหน้าต่าง = คืน RAM ของ WebView2 เหลือ `0 MB`) และ **โหมดเกมปลอดภัย / Anti-Cheat Safe Mode** (ใช้ WFP แท้ 100% และถอด `WinDivert` ออกจากหน่วยความจำทันที)

---

## ภาพตัวอย่างหน้าจอจริง (v0.2.6)

<table>
  <tr>
    <td width="50%">
      <img src="docs/images/live-monitor-th.png" alt="หน้า Live Monitor ของ PacketWeir" /><br/>
      <sub><strong>Live Monitor &amp; ตรวจสอบลายเซ็นดิจิทัล</strong> — กราฟความเร็วสด 60fps, แสดงความเร็ว Download/Upload รายแอป, ตรวจลายเซ็นดิจิทัล Authenticode &amp; เตือนพาธเสี่ยง, ปักหมุด VIP และตัวกรอง/เรียงลำดับครบครัน</sub>
    </td>
    <td width="50%">
      <img src="docs/images/firewall-rules-th.png" alt="หน้าจัดการและแก้ไขกฎไฟร์วอลล์ของ PacketWeir" /><br/>
      <sub><strong>กฎไฟร์วอลล์ &amp; แก้ไขกฎได้ทันที</strong> — แยกคุมราย <code>.exe</code>, แยก Service ใน <code>svchost.exe</code>, กรองประเทศ GeoIP, สืบทอดกฎโปรเซสลูก, ตั้งหลายพอร์ต, ตั้งเวลา และกด <code>✏ แก้ไข</code> / <code>🎛 สปีด / สายเน็ต</code> ได้ทุกแถว</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/images/firewall-simulator-th.png" alt="เครื่องมือจำลองกฎ 10 ขั้นตอนของ PacketWeir" /><br/>
      <sub><strong>เครื่องมือจำลองกฎ 10 ด่าน ("Why Is This Blocked?")</strong> — ใส่ชื่อโปรแกรม + โดเมน/IP + พอร์ต เพื่อไล่ดูทีละขั้นตอนว่าทำไมการเชื่อมต่อถูกอนุญาตหรือถูกบล็อกโดยไม่ต้องเดา</sub>
    </td>
    <td width="50%">
      <img src="docs/images/multiwan-qos-th.png" alt="หน้าแยกสายอินเทอร์เน็ต Multi-WAN และ Auto-Failover" /><br/>
      <sub><strong>แยกสายเน็ต Multi-Interface &amp; สลับสายอัตโนมัติ</strong> — ผูกแอปออกคนละสาย (LAN / Wi-Fi / 5G Hotspot / VPN) พร้อมวัด Ping/Jitter/Loss สด, Smart Quality Auto-Failover และ Strict Kill-Switch ห้ามเน็ตรั่ว</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/images/dns-adblock-th.png" alt="หน้า DNS & Adblock แยก 5 แท็บย่อย" /><br/>
      <sub><strong>Split DNS, ป้องกันทะลวง DoH &amp; คลัง Adblock</strong> — แยก 5 แท็บย่อยสะอาดตา: คลัง DNS &amp; Anti-DoH, แยก DNS รายแอป (UDP/TCP/DoT/DoH), Filter Lists (Brave <code>adblock-rust</code>), ตรวจสอบ DNS สด และปลดบล็อกในคลิกเดียว</sub>
    </td>
    <td width="50%">
      <img src="docs/images/prompt-hold-th.png" alt="หน้าต่าง Ask Mode กักแพ็กเก็ตไว้ใน RAM" /><br/>
      <sub><strong>Interactive Ask Mode แบบกักแพ็กเก็ตจริง</strong> — กักแพ็กเก็ตแรกไว้ใน RAM (ไม่มีข้อมูลรั่วและแอปไม่เด้ง No Internet ทันที) พร้อมแสดงลายเซ็น, ประเทศ/ASN, ปุ่มอนุญาตจนปิดแอป และเลือกสายเน็ตจากป๊อปอัปได้เลย</sub>
    </td>
  </tr>
</table>

---

## ความสามารถหลักทั้ง 7 ด้าน

### 1. ไฟร์วอลล์ระดับ Kernel WFP และ Ask Mode แบบกักแพ็กเก็ตจริง
- **ระบุตัวตนแอปและ Service ได้ละเอียด**: ตั้งกฎแยกตาม `.exe`, แยก Windows Service ภายใต้ `svchost.exe` (`wuauserv`, `DiagTrack`, `BITS` ด้วย Service SID จริงจาก `LookupAccountNameW`), แอป Microsoft Store (UWP) หรือกฎระดับทั้งเครื่อง
- **แก้ไขกฎที่ตั้งไปแล้วได้ครบทุกฟิลด์**: กด `✏ แก้ไข` เพื่อปรับชื่อกฎ, เป้าหมาย, คำสั่ง (`BLOCK / ALLOW / ASK`), ทิศทาง (`ขาเข้า / ขาออก / ทั้งสองฝั่ง`), โปรโตคอล (`TCP / UDP / ICMP / กำหนดเลขเอง 0–255`), IP/CIDR/ช่วง IP, Remote Port & Local Port หลายช่วง (`80, 443, 8000-8080`), ลำดับความสำคัญ (`Priority 1–100`), โปรไฟล์เครือข่าย และเวลาทำงานได้ทันทีโดยไม่สร้างกฎซ้ำ
- **คิวกักแพ็กเก็ตใน RAM (True Packet-Hold Queue)**: เมื่อเปิด Ask Mode แพ็กเก็ตแรกของแอปไม่รู้จักจะถูกพักไว้จนกว่าผู้ใช้กดเลือก (`อนุญาตถาวร`, `อนุญาตจนปิดแอป`, `อนุญาต 15 นาที`, `อนุญาตครั้งนี้`, `บล็อกครั้งนี้`, `บล็อกถาวร`)
- **สืบทอดกฎสู่โปรเซสลูก & กฎตามประเทศ GeoIP**: สืบทอดกฎจากโปรแกรมแม่ไปยังโปรเซสลูกที่ถูกเรียกเปิด และอนุญาต/บล็อกปลายทางตามรหัสประเทศ ISO-2 แบบออฟไลน์ด้วยฐานข้อมูล DB-IP Lite `.mmdb`
- **ตัวกรองและล้างกฎของแอป/บริการที่ถูกลบไปแล้ว (Stale Cleaner)**: ตรวจจับกฎไฟร์วอลล์, นโยบายสปีด/สายเน็ต/DNS, Whitelist รายแอป และแอป VIP ที่ไฟล์ `.exe`, บริการ Windows หรือแอป UWP ถูกถอนการติดตั้งไปแล้ว พร้อมตัวกรองเฉพาะรายการเก่าและปุ่มเคลียร์ทิ้งแบบกลุ่มในคลิกเดียว

### 2. จำกัดความเร็วรายโปรแกรม (Bandwidth Shaper) และจัดลำดับ QoS 5 ระดับ
- **คุมสปีดขาอัปโหลดและดาวน์โหลดอย่างนุ่มนวล**: ใช้เธรด `pw-pacer` (Token Bucket) แยกต่างหากไม่หน่วงแอปอื่น พร้อมเทคนิค **RFC 7323 Scale-Aware TCP Receive Window (`rwnd`) Clamping** บีบความเร็วขาดาวน์โหลดได้เนียนโดยไม่ทำให้แพ็กเก็ตหล่น
- **QoS 5 ระดับ + ตีตรา DSCP + โหมดเกม**: จัดลำดับ `Realtime` (`EF 46`), `High` (`CS4 32`), `Normal` (`CS0`), `Low` (`AF11`), `Background` (`CS1`) พร้อมปุ่ม **Gaming Mode** ลดอาการปิงพุ่ง (Bufferbloat) ในคลิกเดียว
- **โควตาปริมาณข้อมูลรายวัน / รายเดือน**: กำหนดเพดานเป็น GB ต่อวันหรือต่อเดือน พร้อมเลือกให้ `แจ้งเตือน`, `ลดสปีด` หรือ `บล็อกทันที` เมื่อใช้เกิน
- **ยกเว้นจำกัดสปีดวง LAN / NAS / SMB ระดับเคอร์เนล (Kernel Fast-Path)**: ปล่อยทราฟฟิกเครือข่ายภายใน (RFC1918, Link-Local, Multicast, IPv6 ULA) วิ่งเต็มสปีดสาย LAN/10GbE ตั้งแต่ชั้นฟิลเตอร์ WinDivert โดยยังคุมสปีดออกเน็ต WAN ได้แม่นยำ
- **หน้าเกี่ยวกับ & แจ้งเตือนอัปเดตจาก GitHub อัตโนมัติ**: ตรวจสอบเวอร์ชันใหม่จาก `yutthaphon/PacketWeir` อัตโนมัติเมื่อเปิดโปรแกรมผ่านโปรเซส UI ที่ไม่ยกระดับสิทธิ์ พร้อมแถบแจ้งเตือน ป้ายบนแถบเมนู อ่าน Release Notes และลิงก์ดาวน์โหลด Setup `.exe` / ZIP ได้ทันที

### 3. แยกสายอินเทอร์เน็ต Multi-Interface (Multi-WAN) & สลับสายอัตโนมัติ
- **บังคับแอปออกคนละสายเน็ต**: เลือกให้เกมออก LAN, โหลดบิตออก 5G Hotspot หรือเบราว์เซอร์ออก VPN แยกกันด้วย `IP_UNICAST_IF` / `IPV6_UNICAST_IF` + Kernel WFP `IP_LOCAL_INTERFACE`
- **วัดคุณภาพสายเน็ตสดราย Adapter**: แสดงค่า Ping, Jitter และ Packet Loss ของทุกการ์ดเครือข่ายแบบเรียลไทม์ทั้งในหน้า Multi-Interface และบน Mini Speed Widget
- **Strict Kill-Switch หรือ Smart Quality Auto-Failover**: เลือกระหว่างตัดเน็ตโปรแกรมนั้นทันทีห้ามรั่วเมื่อ VPN/สายรองหลุด หรือให้สลับกลับสายหลักอัตโนมัติเมื่อสายหลุด **หรือ** เมื่อ Ping/Packet Loss เกินเกณฑ์ที่ตั้งไว้

### 4. แยก DNS รายโปรแกรม (Split DNS) และเอนจิน Adblock (`adblock-rust`)
- **Local DNS Proxy ในตัว (`hickory-dns`)**: กำหนด Upstream แบบ `UDP`, `TCP`, `DoT` หรือ `DoH` แยกตามโปรแกรม และตั้ง Split Domain (เช่น `*.corp.internal`) ให้วิ่งไป DNS ภายในองค์กร
- **ป้องกัน Browser แอบทะลวง DNS (Anti-DoH Bypass)**: สกัดไม่ให้เบราว์เซอร์แอบใช้ Public DoH ข้ามกฎ Adblock และ Split DNS ของคุณ
- **เอนจินบล็อกโฆษณา & มัลแวร์ความเร็วสูง**: ใช้ **Brave `adblock-rust`** ผสาน Hosts / Domain List / Threat-Intel IP Blocklist (พร้อมคลัง Preset ที่ตรวจสอบลิงก์ใช้งานได้จริง 100% เช่น OISD, AdGuard, HaGeZi, StevenBlack, URLHaus, Phishing Filter, Feodo C2) และปุ่ม **ปลดบล็อก (1-Click Whitelist)**

### 5. ระบบความปลอดภัย ตรวจลายเซ็นดิจิทัล IDS และล็อกดาวน์ฉุกเฉิน
- **ตรวจลายเซ็นดิจิทัล Authenticode แบบออฟไลน์ & เตือนพาธเสี่ยง**: ใช้ `WinVerifyTrust` + OS Catalog ตรวจความน่าเชื่อถือของไฟล์ `.exe` พร้อมเตือนไฟล์ที่ไม่มีลายเซ็นหรือรันจาก `%TEMP%` / `Downloads`
- **ตรวจจับไฟล์ถูกแก้ไข (SHA-256 Binary Tamper Detection)**: แจ้งเตือนทันทีเมื่อแฮชของโปรแกรมที่เคยอนุญาตเปลี่ยนไป และกดรับรองแฮชใหม่ได้ในคลิกเดียวหลังอัปเดตปกติ
- **ตรวจจับ Port Scan / Connection Flood ขาเข้า**: เตือนเมื่อมี IP ภายนอกสุ่มสแกนพอร์ตและบล็อก IP ผู้โจมตีอัตโนมัติ 30 นาที
- **ปุ่มล็อกดาวน์อินเทอร์เน็ตฉุกเฉิน (VIP-Only Lockdown)**: กดปุ่มเดียวตัดเน็ตทั้งเครื่องระดับ Kernel WFP เหลือผ่านได้เฉพาะแอปที่ติดดาว `⭐ VIP`

### 6. เครื่องมือจำลองกฎ 10 ด่าน & ตรวจสอบ DNS สด
- **10-Stage Rule Simulator**: จำลองการเชื่อมต่อเพื่อดูเหตุผลทีละด่านอย่างละเอียดว่าติดกฎข้อไหน, Filter List ตัวไหน หรือ GeoIP ประเทศใด
- **Live DNS Inspector**: ดูโดเมนที่ทุกโปรแกรมเรียกแบบสด ๆ (ทั้งจาก DNS Proxy และ Passive TLS SNI / HTTP Host) พร้อมปุ่มกด Whitelist หรือส่งไปสร้าง Split DNS ได้ทันที

### 7. ประวัติการใช้งานระยะยาว & สถาปัตยกรรมประหยัด RAM
- **SQLite WAL 4-Tier Time-Series Rollup**: เก็บสถิติระยะยาว (`1 วิใน RAM → 1 นาที [48 ชม.] → 1 ชม. [90 วัน] → 1 วัน [ถาวร]`) แยกดูได้ตามโปรแกรม, ประเทศ, โดเมน และสายเน็ต พร้อมตัวกรองเจาะดูรายแอป/รายสาย และส่งออกไฟล์ CSV (UTF-8 BOM เปิดใน Excel ภาษาไทยไม่เพี้ยน)
- **Zero-RAM Tray Mode**: ปิดหน้าต่างแดชบอร์ด = ทำลายโปรเซส WebView2 คืน RAM ฝั่งหน้าจอเหลือ `0 MB` ทันที โดย Windows Service พื้นหลังยังคงทำงานเฝ้าและบังคับกฎต่อเนื่อง
- **Game / Anti-Cheat Safe Mode**: สลับไปใช้โหมด WFP แท้ 100% และถอดไดรเวอร์ `WinDivert` ออกจากหน่วยความจำ เหมาะสำหรับเกมที่มี Kernel Anti-Cheat เข้มงวด
- **รองรับภาษาไทย / อังกฤษ สลับสด 100%**: เปลี่ยนภาษาได้ทันทีทั้งหน้าต่างหลัก, Mini Speed Widget, ป๊อปอัป Ask Mode, เมนู System Tray และผลจำลองกฎ

---

## ตารางเปรียบเทียบความสามารถกับโปรแกรมอื่น

| ความสามารถ / ฟีเจอร์ | **PacketWeir** | NetLimiter 5 | Safing Portmaster | GlassWire | Fort Firewall | simplewall | ProxiFyre / ForceBindIP |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **ลิขสิทธิ์และราคา** | **ฟรี 100% (`GPL-3.0`)** | เสียเงิน (Closed-Source) | Open-Core (SPN เสียเงิน) | ฟรีจำกัด / เสียเงิน | ฟรี (`GPL-3.0`) | ฟรี (`GPL-3.0`) | ฟรี (`MIT` / Freeware) |
| **ไฟร์วอลล์รายโปรแกรม (ขาเข้า/ขาออก)** | ✅ Kernel WFP | ✅ | ✅ | ✅ (Windows FW) | ✅ Kernel Driver | ✅ Kernel WFP | ❌ |
| **แยกกฎ Service ใน `svchost.exe` ด้วย SID จริง** | ✅ | ⚠️ บางส่วน | ⚠️ บางส่วน | ❌ | ✅ | ⚠️ บางส่วน | ❌ |
| **Ask Mode แบบกักแพ็กเก็ตไว้ใน RAM (ไม่รั่ว)** | ✅ | ✅ | ✅ | ⚠️ เตือนอย่างเดียว | ⚠️ พื้นฐาน | ✅ | ❌ |
| **จำกัดความเร็ว Download/Upload รายโปรแกรม** | ✅ Token Bucket + RFC 7323 `rwnd` | ✅ | ❌ | ❌ | ✅ จำกัดเป็นกลุ่ม | ❌ | ❌ |
| **QoS 5 ระดับ + ตีตรา DSCP + Gaming Mode** | ✅ | ✅ Priority | ❌ | ❌ | ❌ | ❌ | ❌ |
| **ผูกโปรแกรมแยกสายเน็ต (Multi-WAN / Multi-NIC)** | ✅ `IP_UNICAST_IF` + WFP | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ ผูกสายอย่างเดียว |
| **สลับสายตามคุณภาพ Ping/Loss & Strict Kill-Switch** | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **แยก DNS รายแอป (`UDP/TCP/DoT/DoH`) + Anti-DoH** | ✅ `hickory-dns` | ❌ | ✅ Global/App DoT | ❌ | ❌ | ❌ | ❌ |
| **Adblock & Threat-Intel Blocklists ในตัว** | ✅ Brave `adblock-rust` | ❌ | ✅ | ❌ | ⚠️ โซน/IP | ⚠️ Blocklist | ❌ |
| **เครื่องมือจำลองกฎ 10 ด่าน ("Why Is This Blocked?")** | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **กรองประเทศ GeoIP & แสดง ASN แบบออฟไลน์** | ✅ `.mmdb` ออฟไลน์ | ⚠️ พื้นฐาน | ✅ | ⚠️ รุ่นเสียเงิน | ✅ โซนประเทศ | ❌ | ❌ |
| **ตรวจลายเซ็น Authenticode + แฮช SHA-256 + Port-Scan IDS** | ✅ | ❌ | ⚠️ บางส่วน | ⚠️ รุ่นเสียเงิน | ❌ | ❌ | ❌ |
| **ปุ่มล็อกดาวน์ฉุกเฉิน 1 คลิก (ผ่านเฉพาะ VIP)** | ✅ Kernel WFP | ❌ | ⚠️ บล็อกทั้งหมด | ⚠️ รุ่นเสียเงิน | ⚠️ บล็อกทั้งหมด | ⚠️ บล็อกทั้งหมด | ❌ |
| **ประวัติการใช้เน็ตระยะยาว 4-Tier + ส่งออก CSV** | ✅ SQLite WAL | ✅ | ⚠️ เฉพาะล่าสุด | ✅ รุ่นเสียเงิน | ✅ | ❌ | ❌ |
| **โหมดเกม Anti-Cheat Safe (ใช้ WFP แท้ ถอดไดรเวอร์)** | ✅ ถอด WinDivert ทันที | ❌ | ❌ | ✅ (Windows FW) | ❌ ไดรเวอร์เฉพาะ | ✅ | ❌ |
| **Zero-RAM Tray Mode (ปิดหน้าต่างเหลือ GUI 0 MB)** | ✅ ทำลาย WebView2 | ⚠️ UI ค้างใน RAM | ⚠️ UI ใช้ RAM สูง | ⚠️ UI ใช้ RAM สูง | ✅ Native C++ | ✅ Native C | ✅ CLI |
| **รองรับภาษาไทย / อังกฤษ สลับทันทีทั้งระบบ** | ✅ สลับสด 100% | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

> คำอธิบายสัญลักษณ์: ✅ รองรับเต็มรูปแบบในตัว · ⚠️ รองรับบางส่วนหรือต้องซื้อรุ่นเสียเงิน · ❌ ไม่มีฟีเจอร์นี้

---

## สถาปัตยกรรมและระบบป้องกันเน็ตค้าง (Fail-Safe)

```mermaid
flowchart TD
    UI["PacketWeir UI (Tauri v2 + Svelte 5 + Canvas)<br/>~101 kB gzipped · Zero-RAM Tray (ปิดหน้าต่าง = คืน RAM GUI 0 MB)"]
    Pipe["Named Pipe IPC (\\\\.\\pipe\\PacketWeirIPC)<br/>Authenticated Users + Medium-IL DACL · สลับโหมด In-Process อัตโนมัติ"]
    Engine["PacketWeir Core Engine (Rust / Tokio)"]
    WFP["Native Windows Filtering Platform (Fwpm* Dynamic Session)<br/>ลำดับน้ำหนัก: Loopback 15 > ตนเอง 14 > OS Core 13 > กฎผู้ใช้/IDS 5..11 > LAN 3"]
    WD["Dynamic WinDivert 2.2 (libloading) + เธรด pw-pacer แยกต่างหาก<br/>ถอดออกสะอาดทันทีในโหมด Game / Anti-Cheat Safe"]
    DNS["Local Split DNS Proxy (hickory-dns + Brave adblock-rust)"]
    DB["SQLite WAL 4-Tier Rollup DB (busy_timeout 5s)"]

    UI <--> Pipe
    Pipe <--> Engine
    Engine --> WFP
    Engine --> WD
    Engine --> DNS
    Engine --> DB
```

PacketWeir ออกแบบระบบความปลอดภัยหลายชั้นเพื่อป้องกันอาการเน็ตตัดถาวรหากเกิดเหตุไม่คาดคิด:
1. **WFP Dynamic Dead-Man's Switch**: ทุกกฎถูกติดตั้งใน `FWPM_SESSION_FLAG_DYNAMIC` หาก `PacketWeirService` หยุดทำงานหรือปิดตัวผิดปกติ Kernel ของ Windows จะล้างกฎไฟร์วอลล์ทั้งหมดให้อัตโนมัติทันที
2. **ลำดับความสำคัญใน Kernel ที่ปลอดภัย**: `Loopback (15)` → `ตัว PacketWeir เอง (14)` → `OS DNS / DHCPv4 / DHCPv6 / ICMPv6 (13)` → `กฎผู้ใช้และ IDS (5..11)` → `LAN / ปริ้นเตอร์ / SMB / mDNS (3)` ทำให้ระบบพื้นฐานของ Windows ไม่โดนบล็อกโดยไม่ตั้งใจ
3. **SCM Auto-Recovery & Crash-Loop Safe Mode**: ตั้งค่าให้ Windows Service กู้ตัวเองอัตโนมัติ (`5 วิ / 15 วิ / 60 วิ`) และเข้าสู่ Safe Mode อัตโนมัติหากเปิดเครื่องแล้วแครชซ้ำ
4. **คำสั่งกู้คืนฉุกเฉินใน 1 คำสั่ง**: รัน `packetweir-service.exe --panic-reset` (หรือกด **รีเซ็ตฉุกเฉิน** ในหน้าตั้งค่า) เพื่อล้างทุกกฎและถอด WinDivert คืนค่าเน็ตปกติทันที

---

## การดาวน์โหลดและติดตั้ง

### แนะนำ: ตัวติดตั้ง Windows Setup ไฟล์เดียว (`v0.2.6`)
ดาวน์โหลดได้จากหน้า [**GitHub Releases (v0.2.6)**](https://github.com/yutthaphon/PacketWeir/releases/latest):

| ไฟล์ดาวน์โหลด | ขนาด | รายละเอียด |
|---|---:|---|
| [**`PacketWeir-Setup-v0.2.6-x64.exe`**](https://github.com/yutthaphon/PacketWeir/releases/download/v0.2.6/PacketWeir-Setup-v0.2.6-x64.exe) | `23.79 MB` | ตัวติดตั้ง Native Win32 พร้อมตัวถอนการติดตั้ง (ติดตั้ง UI, Windows Service สิทธิ์ `SYSTEM`, ไดรเวอร์ WinDivert ที่มีลายเซ็น, ฐานข้อมูล GeoIP/ASN ออฟไลน์ และชอร์ตคัตครบชุด) |
| [**`PacketWeir-v0.2.6-win64.zip`**](https://github.com/yutthaphon/PacketWeir/releases/download/v0.2.6/PacketWeir-v0.2.6-win64.zip) | `23.05 MB` | ชุดพกพา ZIP พร้อมสคริปต์ติดตั้ง/ถอนการติดตั้งและไฟล์ตรวจสอบ `SHA256SUMS.txt` |
| [`PacketWeir-Setup-v0.2.6-x64.exe.sha256`](https://github.com/yutthaphon/PacketWeir/releases/download/v0.2.6/PacketWeir-Setup-v0.2.6-x64.exe.sha256) | — | ค่า SHA-256 (`b48fc798dc013e977da85ba83ccfc1bd0b75681c07be96c5c9911a7cb17ec760`) |

#### คำสั่งติดตั้ง/ถอนการติดตั้งแบบเงียบ (Silent) และกู้คืนฉุกเฉิน
```powershell
# ติดตั้งหรืออัปเกรดแบบเงียบอัตโนมัติ (Administrator)
.\PacketWeir-Setup-v0.2.6-x64.exe /S

# ถอนการติดตั้งแบบเงียบ (Administrator)
"C:\Program Files\PacketWeir\uninstall.exe" /S

# รีเซ็ตฉุกเฉิน: ล้างกฎ WFP ทั้งหมดและถอด WinDivert ทันที
"C:\Program Files\PacketWeir\packetweir-service.exe" --panic-reset
```

---

## การคอมไพล์จากซอร์สโค้ด (Build from Source)

### สิ่งที่ต้องมี
- Windows 10 / 11 (x64)
- Rust toolchain (`x86_64-pc-windows-msvc` + Visual Studio C++ Build Tools)
- Node.js 20+ และ `pnpm`

### ขั้นตอนการ Build
```powershell
# 1. ดาวน์โหลดไดรเวอร์ WinDivert 2.2 ที่มีลายเซ็น และฐานข้อมูล GeoIP/ASN ออฟไลน์
powershell -ExecutionPolicy Bypass -File scripts\fetch-assets.ps1

# 2. ตรวจสอบและ Build หน้าจอ Svelte 5
pnpm --dir ui install --frozen-lockfile
pnpm --dir ui check
pnpm --dir ui build

# 3. รัน Unit/Integration Tests ทั้งหมด 42 ข้อ และคอมไพล์ Release
cargo test --workspace
cargo build --workspace --release

# 4. (เสริม) สร้างตัวติดตั้ง Setup .exe และแพ็กเกจ ZIP ลงโฟลเดอร์ dist/
powershell -ExecutionPolicy Bypass -File scripts\build-setup.ps1
powershell -ExecutionPolicy Bypass -File scripts\build-release-bundle.ps1
```

---

## โครงการโอเพนซอร์สที่ใช้ร่วมกันและเครดิต
- **[WinDivert](https://reqrypt.org/windivert.html)** (`LGPL-3.0`) — ไดรเวอร์ดักจับและปรับแต่งแพ็กเก็ตบน Windows
- **[Brave `adblock-rust`](https://github.com/brave/adblock-rust)** (`MPL-2.0`) — เอนจินบล็อกโฆษณาประสิทธิภาพสูง
- **[Hickory DNS](https://github.com/hickory-dns/hickory-dns)** (`MIT / Apache-2.0`) — เอนจิน DNS / DoT / DoH
- **[DB-IP Lite](https://db-ip.com/)** (`CC-BY-4.0`) — ฐานข้อมูล GeoIP ประเทศและ ASN แบบออฟไลน์
- **[Tauri v2](https://v2.tauri.app/)** & **[Svelte 5](https://svelte.dev/)** (`MIT / Apache-2.0`) — เฟรมเวิร์กหน้าจอขนาดเบา
- **[`windows-rs`](https://github.com/microsoft/windows-rs)** & **[`windows-service-rs`](https://github.com/mullvad/windows-service-rs)** (`MIT / Apache-2.0`)

## ลิขสิทธิ์ (License)
เผยแพร่ภายใต้ลิขสิทธิ์ **GNU General Public License v3.0** (`GPL-3.0-only`) อ่านรายละเอียดในไฟล์ [LICENSE](LICENSE)
