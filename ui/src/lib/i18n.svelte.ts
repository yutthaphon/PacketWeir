export type Lang = "th" | "en";

export const APP_VERSION = "0.2.5";

export const i18n = $state<{ lang: Lang }>({ lang: "th" });

export function setLang(lang: string | null | undefined) {
  i18n.lang = lang === "en" ? "en" : "th";
}

export function tr(th: string, en: string): string {
  return i18n.lang === "en" ? en : th;
}

export function engineModeLabel(mode: string): string {
  switch (mode) {
    case "standard_full":
      return tr("โหมดเต็มระบบ", "FULL ENGINE");
    case "game_safe_wfp_only":
      return tr("โหมดเกมปลอดภัย (WFP)", "GAME SAFE (WFP)");
    case "paused":
      return tr("หยุดชั่วคราว", "PAUSED");
    default:
      return mode.toUpperCase();
  }
}

export function profileLabel(profile: string): string {
  switch (profile) {
    case "home":
      return tr("บ้าน/ทำงาน", "HOME");
    case "metered":
      return tr("ประหยัดเน็ต", "METERED");
    case "public":
      return tr("สาธารณะ", "PUBLIC");
    case "gaming":
      return tr("เล่นเกม", "GAMING");
    case "all":
      return tr("ทุกโปรไฟล์", "ALL");
    default:
      return profile.toUpperCase();
  }
}

export function directionLabel(dir: string): string {
  switch (dir) {
    case "outbound":
      return tr("ขาออก", "OUTBOUND");
    case "inbound":
      return tr("ขาเข้า", "INBOUND");
    case "both":
      return tr("เข้า-ออก", "BOTH");
    default:
      return dir.toUpperCase();
  }
}

export function actionLabel(act: string): string {
  switch (act) {
    case "allow":
      return tr("อนุญาต", "ALLOW");
    case "block":
      return tr("บล็อก", "BLOCK");
    case "ask":
      return tr("ถามก่อน", "ASK");
    default:
      return act.toUpperCase();
  }
}

export function priorityLabel(prio: string): string {
  switch (prio) {
    case "realtime":
      return tr("เรียลไทม์", "REALTIME");
    case "high":
      return tr("สูง", "HIGH");
    case "normal":
      return tr("ปกติ", "NORMAL");
    case "low":
      return tr("ต่ำ", "LOW");
    case "background":
      return tr("เบื้องหลัง", "BACKGROUND");
    default:
      return prio.toUpperCase();
  }
}

export function simStatusLabel(st: string): string {
  switch (st) {
    case "allow":
      return tr("อนุญาต", "ALLOW");
    case "block":
      return tr("บล็อก", "BLOCK");
    case "ask":
      return tr("ถามก่อน", "ASK");
    case "pass":
      return tr("ผ่าน", "PASS");
    case "info":
      return tr("ข้อมูล", "INFO");
    default:
      return st.toUpperCase();
  }
}

export function alertSeverityLabel(sev: string): string {
  switch (sev) {
    case "critical":
      return tr("วิกฤต", "CRITICAL");
    case "warning":
      return tr("คำเตือน", "WARNING");
    case "info":
      return tr("ข้อมูล", "INFO");
    default:
      return sev.toUpperCase();
  }
}

export function alertKindLabel(kind: string): string {
  switch (kind) {
    case "new_app_first_connect":
      return tr("แอปต่อเน็ตครั้งแรก", "New App Connect");
    case "binary_hash_changed":
      return tr("ไฟล์ .exe ถูกแก้ไข", "Binary Hash Changed");
    case "new_country_connect":
      return tr("เชื่อมต่อประเทศใหม่", "New Country");
    case "threat_intel_hit":
      return tr("พบ IP/โดเมนอันตราย", "Threat-Intel Hit");
    case "quota_exceeded":
      return tr("เกินโควตาเน็ต", "Quota Exceeded");
    case "interface_failover":
      return tr("สลับสายเน็ต/Kill-Switch", "Interface Failover");
    case "safe_mode_fallback":
      return tr("สลับเข้าโหมดปลอดภัย", "Safe Mode Fallback");
    case "port_scan_detected":
      return tr("ตรวจพบ Port Scan", "Port Scan Detected");
    default:
      return kind;
  }
}

export function staleReasonLabel(reason: string): string {
  switch (reason) {
    case "executable_not_found":
      return tr("ไม่พบไฟล์ .exe", "Exe Missing");
    case "service_not_found":
      return tr("ไม่พบบริการ Windows", "Service Missing");
    case "package_not_found":
      return tr("ไม่พบแอป UWP", "UWP Missing");
    default:
      return tr("ไม่มีอยู่ในเครื่องแล้ว", "Missing");
  }
}

export function staleKindLabel(kind: string): string {
  switch (kind) {
    case "firewall_rule":
      return tr("กฎไฟร์วอลล์", "Firewall Rule");
    case "traffic_policy":
      return tr("นโยบายสปีด / สายเน็ต / DNS", "Speed / NIC / DNS Policy");
    case "whitelist_entry":
      return tr("Whitelist รายแอป", "App Whitelist");
    case "vip_app":
      return tr("แอป VIP (Lockdown)", "VIP App (Lockdown)");
    default:
      return kind;
  }
}
