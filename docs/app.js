(function () {
  const STORAGE_KEY = "packetweir_docs_lang";

  const WORKBENCH_PANELS = [
    {
      id: "live",
      imgBase: "live-monitor",
      titleEn: "Live Monitor, Authenticode Trust & Instant Sort Filters",
      titleTh: "Live Monitor, ตรวจลายเซ็นดิจิทัล & เรียงลำดับได้ทันที",
      descEn:
        "Inspect every active process, svchost.exe Windows service, and child process tree alongside a zero-allocation 60fps speed canvas. Filter by status, VIP, speed limit, or risky path in one click.",
      descTh:
        "ดูทุกโปรเซส, Windows Service ภายใต้ svchost.exe และโครงสร้างโปรเซสลูกแบบเรียลไทม์พร้อมกราฟ 60fps กรองตามสถานะ VIP, จำกัดความเร็ว หรือพาธเสี่ยงได้ในคลิกเดียว",
      bulletsEn: [
        "Offline Authenticode signature checks (WinVerifyTrust + OS Catalog) and risky %TEMP%/Downloads badges.",
        "Order by live speed, total traffic, connection count, name, allow/block status, or VIP/Limit.",
        "One-click VIP star for Emergency Lockdown, plus drill-down connection & GeoIP/ASN inspection.",
      ],
      bulletsTh: [
        "ตรวจลายเซ็นดิจิทัล .exe แบบออฟไลน์ (WinVerifyTrust) พร้อมป้ายเตือนไฟล์ไม่ลงนามหรือรันจาก %TEMP%/Downloads",
        "เรียงลำดับตามความเร็วปัจจุบัน, ปริมาณรวม, จำนวนการเชื่อมต่อ, ชื่อ, สถานะ หรือ VIP/Limit",
        "ติดดาว VIP สำหรับโหมดล็อกดาวน์ฉุกเฉิน และคลิกดูรายละเอียดปลายทาง + ธงประเทศ GeoIP/ASN ของแต่ละแอป",
      ],
    },
    {
      id: "rules",
      imgBase: "firewall-rules",
      titleEn: "Kernel WFP Firewall Rules & Full In-Place Editing",
      titleTh: "กฎไฟร์วอลล์ระดับ Kernel WFP และแก้ไขกฎเดิมได้ครบทุกฟิลด์",
      descEn:
        "Build and edit per-app, isolated svchost.exe Service SID, UWP, or global firewall rules with full support for GeoIP countries, child process inheritance, multi-port ranges, schedules, and paired speed/NIC policies.",
      descTh:
        "สร้างและแก้ไขกฎไฟร์วอลล์รายแอป, แยก Service SID ใน svchost.exe, แอป UWP หรือกฎทั้งเครื่อง รองรับกรองประเทศ GeoIP, สืบทอดกฎโปรเซสลูก, หลายพอร์ต, ตั้งเวลา และผูกสปีด/สายเน็ต",
      bulletsEn: [
        "Click Edit on any rule to modify action, direction, protocol, IP/CIDR/ranges, remote & local ports, or priority order without recreating rules.",
        "Inline Speed / QoS / Multi-Interface quick drawer directly inside the Active Rules table.",
        "Built-in Loopback & LAN Discovery safety toggles plus 1-click Windows Firewall import and Starter Presets.",
      ],
      bulletsTh: [
        "กดปุ่ม 'แก้ไข' ในทุกแถวเพื่อปรับคำสั่ง, ทิศทาง, โปรโตคอล, IP/CIDR/ช่วง IP, Remote/Local Port และ Priority ได้ทันที",
        "แผงตั้งค่าด่วน Speed Limit / QoS / แยกสายเน็ต เปิดแก้ได้จากแถวกฎโดยตรง",
        "ปุ่มคุ้มครอง Loopback & LAN/ปริ้นเตอร์ พร้อมนำเข้ากฎจาก Windows Firewall เดิมและ Starter Presets",
      ],
    },
    {
      id: "simulator",
      imgBase: "firewall-simulator",
      titleEn: '10-Stage Rule Simulator ("Why Is This Blocked?")',
      titleTh: 'เครื่องมือจำลองกฎ 10 ด่าน ("ทำไมการเชื่อมต่อนี้จึงถูกบล็อก?")',
      descEn:
        "Stop guessing why an app or website is blocked. Enter any executable path, optional parent process, domain or IP, port, and protocol to trace all 10 kernel and DNS evaluation stages transparently.",
      descTh:
        "ไม่ต้องเดาอีกต่อไปว่าแอปหรือเว็บติดบล็อกที่ด่านไหน แค่ใส่ Path โปรแกรม, โปรเซสแม่ (ถ้ามี), โดเมนหรือ IP, พอร์ต และโปรโตคอล ระบบจะไล่ผลครบทั้ง 10 ขั้นตอนทันที",
      bulletsEn: [
        "Traces Engine Mode, Emergency Lockdown, Adblock/DNS Filter, Loopback/LAN Safety, Anti-DoH, Threat-Intel IP, GeoIP, User Rules, Traffic Policy, and Final Verdict.",
        "Tests Parent → Child process rule inheritance before launching the child executable.",
        "100% localized step descriptions in both English and Thai.",
      ],
      bulletsTh: [
        "ไล่ตรวจสอบครบทั้ง โหมดเอนจิน, ล็อกดาวน์, Adblock/DNS, Loopback/LAN, Anti-DoH, Threat-Intel, GeoIP, กฎผู้ใช้, นโยบายสปีด/สายเน็ต และผลสรุป",
        "ทดสอบการสืบทอดกฎจากโปรเซสแม่สู่โปรเซสลูกได้ก่อนรันจริง",
        "แสดงคำอธิบายรายละเอียดทั้ง 10 ด่านครบทั้งภาษาไทยและภาษาอังกฤษ",
      ],
    },
    {
      id: "multiwan",
      imgBase: "multiwan-qos",
      titleEn: "Multi-Interface (Multi-WAN) Routing & Smart Failover",
      titleTh: "แยกสายอินเทอร์เน็ต Multi-WAN และสลับสายอัตโนมัติตามคุณภาพ",
      descEn:
        "Pin different applications to different network adapters — send games over Ethernet, torrents over 5G USB Hotspot, or work apps over WireGuard VPN — with live Ping, Jitter, and Packet Loss telemetry.",
      descTh:
        "บังคับแต่ละโปรแกรมออกคนละสายอินเทอร์เน็ต เช่น เกมออกสาย LAN, โหลดไฟล์ออก 5G Hotspot หรือแอปทำงานออก VPN พร้อมวัดค่า Ping, Jitter และ Packet Loss สดทุกการ์ด",
      bulletsEn: [
        "Enforces interface binding with IP_UNICAST_IF / IPV6_UNICAST_IF plus Kernel WFP IP_LOCAL_INTERFACE.",
        "Smart Quality Auto-Failover reroutes automatically when Ping or Packet Loss breaches your thresholds.",
        "Strict Kill-Switch blocks traffic instantly if a pinned VPN or secondary NIC drops — zero leaks.",
      ],
      bulletsTh: [
        "บังคับเส้นทางด้วย IP_UNICAST_IF / IPV6_UNICAST_IF ควบคู่ Kernel WFP IP_LOCAL_INTERFACE",
        "Smart Quality Auto-Failover สลับกลับสายหลักอัตโนมัติเมื่อค่า Ping หรือ Packet Loss เกินเกณฑ์แม้สายยังไม่ขาด",
        "Strict Kill-Switch ตัดเน็ตแอปนั้นทันทีเมื่อ VPN หรือสายรองหลุด ป้องกันข้อมูลรั่ว 100%",
      ],
    },
    {
      id: "dns",
      imgBase: "dns-adblock",
      titleEn: "Per-App Split DNS Proxy, Anti-DoH & Adblock Engine",
      titleTh: "Split DNS รายโปรแกรม, ป้องกันทะลวง DoH และเอนจิน Adblock",
      descEn:
        "Organized into 5 clean sub-tabs: Global DNS Catalog & Anti-DoH, Per-App Split DNS (UDP/TCP/DoT/DoH), Brave adblock-rust Filter Lists, Live DNS & SNI Inspector, and Blocked Log with 1-Click Whitelist.",
      descTh:
        "จัดระเบียบเป็น 5 แท็บย่อยที่ใช้งานง่าย: คลัง DNS & Anti-DoH, แยก DNS รายแอป (UDP/TCP/DoT/DoH), คลัง Filter Lists (Brave adblock-rust), Live DNS Inspector และประวัติบล็อกพร้อม 1-Click Whitelist",
      bulletsEn: [
        "Route internal domains (*.corp.internal) to private resolvers while sending public lookups over DoH/DoT.",
        "Anti-DoH Bypass blocks hardcoded browser DoH endpoints so Adblock & Split DNS cannot be bypassed.",
        "14 verified, live-tested built-in presets (OISD, AdGuard, HaGeZi, StevenBlack, URLHaus, Phishing Filter, Feodo C2).",
      ],
      bulletsTh: [
        "แยกโดเมนภายในองค์กร (*.corp.internal) ไป DNS ภายใน ขณะที่เว็บทั่วไปวิ่งผ่าน DoH/DoT ที่เข้ารหัส",
        "Anti-DoH Bypass สกัดเบราว์เซอร์ไม่ให้แอบข้าม DNS Proxy และ Adblock",
        "คลัง Filter List สำเร็จรูป 14 ชุดที่ตรวจสอบลิงก์ใช้งานได้จริง 100% (OISD, AdGuard, HaGeZi, URLHaus, Phishing, Feodo)",
      ],
    },
    {
      id: "prompt",
      imgBase: "prompt-hold",
      titleEn: "True In-RAM Packet-Hold Interactive Ask Prompt",
      titleTh: "Interactive Ask Mode แบบกักแพ็กเก็ตจริงใน RAM",
      descEn:
        "When an unknown executable attempts its first outbound connection, PacketWeir holds the packets in memory rather than dropping them immediately — giving you time to inspect trust signals and choose an interface.",
      descTh:
        "เมื่อโปรแกรมใหม่ที่ไม่รู้จักพยายามเชื่อมต่ออินเทอร์เน็ต PacketWeir จะพักแพ็กเก็ตแรกไว้ใน RAM แทนที่จะตัดทิ้งทันที เพื่อให้คุณตรวจสอบลายเซ็นและเลือกสายเน็ตได้โดยไม่มีข้อมูลรั่ว",
      bulletsEn: [
        "Shows Authenticode signature, Risky Path alert, Parent process, destination hostname, GeoIP country flag, and ASN.",
        "Supports Allow Always, Allow Until Process Exits, Allow 15m, Allow Once, Block Once, and Block Always.",
        "Bind the app to a specific NIC with Auto-Failover or Strict Kill-Switch directly inside the prompt.",
      ],
      bulletsTh: [
        "แสดงสถานะลายเซ็นดิจิทัล, คำเตือนพาธเสี่ยง, โปรเซสแม่, โดเมนปลายทาง, ธงประเทศ GeoIP และผู้ให้บริการ ASN",
        "เลือกได้ทั้ง อนุญาตถาวร, อนุญาตจนปิดแอป, อนุญาต 15 นาที, อนุญาตครั้งนี้, บล็อกครั้งนี้ หรือบล็อกถาวร",
        "เลือกผูกสายอินเทอร์เน็ต (Auto-Failover / Strict Kill-Switch) ให้แอปได้ทันทีจากหน้าป๊อปอัป",
      ],
    },
  ];

  let currentLang = "en";
  let currentTab = "live";

  function detectInitialLang() {
    const params = new URLSearchParams(window.location.search);
    const q = params.get("lang");
    if (q === "th" || q === "en") return q;
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "th" || saved === "en") return saved;
    const nav = (navigator.language || "").toLowerCase();
    return nav.startsWith("th") ? "th" : "en";
  }

  function applyLang(lang) {
    currentLang = lang === "th" ? "th" : "en";
    localStorage.setItem(STORAGE_KEY, currentLang);
    document.documentElement.lang = currentLang;

    document.title =
      currentLang === "th"
        ? "PacketWeir — ไฟร์วอลล์ คุมสปีด QoS แยกสายเน็ต Split DNS และ Adblock โอเพนซอร์สสำหรับ Windows"
        : "PacketWeir — Open-Source Windows Firewall, Bandwidth Shaper, Multi-WAN & Privacy Suite";

    document.querySelectorAll("[data-en][data-th]").forEach((el) => {
      const val = el.getAttribute(currentLang === "th" ? "data-th" : "data-en");
      if (val !== null) el.textContent = val;
    });

    document.querySelectorAll("img[data-img-base]").forEach((img) => {
      const base = img.getAttribute("data-img-base");
      if (base) {
        img.src = `images/${base}-${currentLang}.png`;
      }
    });

    const toggleBtn = document.getElementById("lang-toggle-btn");
    if (toggleBtn) {
      toggleBtn.textContent = currentLang === "th" ? "🌐 ไทย (TH)" : "🌐 English (EN)";
    }

    renderWorkbenchPanel(currentTab);
  }

  function renderWorkbenchPanel(tabId) {
    const panel = WORKBENCH_PANELS.find((p) => p.id === tabId) || WORKBENCH_PANELS[0];
    currentTab = panel.id;

    document.querySelectorAll(".wb-tab").forEach((btn) => {
      const active = btn.getAttribute("data-tab") === panel.id;
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });

    const img = document.getElementById("wb-image");
    if (img) {
      img.setAttribute("data-img-base", panel.imgBase);
      img.src = `images/${panel.imgBase}-${currentLang}.png`;
      img.alt = currentLang === "th" ? panel.titleTh : panel.titleEn;
    }

    const titleEl = document.getElementById("wb-title");
    const descEl = document.getElementById("wb-desc");
    const bulletsEl = document.getElementById("wb-bullets");

    if (titleEl) titleEl.textContent = currentLang === "th" ? panel.titleTh : panel.titleEn;
    if (descEl) descEl.textContent = currentLang === "th" ? panel.descTh : panel.descEn;
    if (bulletsEl) {
      const items = currentLang === "th" ? panel.bulletsTh : panel.bulletsEn;
      bulletsEl.innerHTML = items
        .map((txt) => `<li><span class="spec-bullet">›</span><span>${txt}</span></li>`)
        .join("");
    }
  }

  function bindEvents() {
    const toggleBtn = document.getElementById("lang-toggle-btn");
    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        applyLang(currentLang === "th" ? "en" : "th");
      });
    }

    const tabs = Array.from(document.querySelectorAll(".wb-tab"));
    tabs.forEach((btn, idx) => {
      btn.addEventListener("click", () => {
        renderWorkbenchPanel(btn.getAttribute("data-tab") || "live");
      });
      btn.addEventListener("keydown", (ev) => {
        if (ev.key === "ArrowRight") {
          const next = tabs[(idx + 1) % tabs.length];
          next.focus();
          renderWorkbenchPanel(next.getAttribute("data-tab") || "live");
        } else if (ev.key === "ArrowLeft") {
          const prev = tabs[(idx - 1 + tabs.length) % tabs.length];
          prev.focus();
          renderWorkbenchPanel(prev.getAttribute("data-tab") || "live");
        }
      });
    });

    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const targetId = btn.getAttribute("data-copy-target");
        const el = targetId ? document.getElementById(targetId) : null;
        if (!el) return;
        try {
          await navigator.clipboard.writeText(el.textContent || "");
          const origEn = btn.getAttribute("data-en") || "Copy";
          const origTh = btn.getAttribute("data-th") || "คัดลอก";
          btn.textContent = currentLang === "th" ? "✓ คัดลอกแล้ว" : "✓ Copied";
          setTimeout(() => {
            btn.textContent = currentLang === "th" ? origTh : origEn;
          }, 1600);
        } catch {
          // Ignore clipboard errors in restricted frames
        }
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    applyLang(detectInitialLang());
  });
})();
