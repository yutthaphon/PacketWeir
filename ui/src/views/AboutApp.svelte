<script lang="ts">
  import { onMount } from "svelte";
  import type { AppAboutInfo, EngineSettings, UpdateCheckResult } from "../lib/types";
  import { api } from "../lib/api";
  import { APP_VERSION, tr } from "../lib/i18n.svelte";

  let {
    settings,
    updateStatus,
    checkingUpdate = false,
    onCheckUpdates,
    onToggleAutoCheck,
  }: {
    settings: EngineSettings | null;
    updateStatus: UpdateCheckResult | null;
    checkingUpdate?: boolean;
    onCheckUpdates: () => Promise<void> | void;
    onToggleAutoCheck: (enabled: boolean) => Promise<void> | void;
  } = $props();

  const FALLBACK_ABOUT: AppAboutInfo = {
    product_name: "PacketWeir",
    version: APP_VERSION,
    author: "Yutthaphon Inchaiya",
    copyright: "Copyright (C) 2026 Yutthaphon Inchaiya",
    license: "GNU General Public License v3.0 (GPL-3.0-only)",
    license_text: "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n\nSee LICENSE file in repository: https://github.com/yutthaphon/PacketWeir/blob/main/LICENSE",
    repository_url: "https://github.com/yutthaphon/PacketWeir",
    website_url: "https://yutthaphon.github.io/PacketWeir/",
    releases_url: "https://github.com/yutthaphon/PacketWeir/releases",
    issues_url: "https://github.com/yutthaphon/PacketWeir/issues",
    author_url: "https://github.com/yutthaphon",
    rust_edition: "Rust 2021",
    tauri_version: "2.x",
    arch: "x86_64",
  };

  const CREDITS = [
    {
      name: "Tauri v2 & Svelte 5",
      license: "MIT / Apache-2.0",
      th: "เฟรมเวิร์กหน้าต่างเดสก์ท็อปน้ำหนักเบาและโหมด Zero-RAM Tray",
      en: "Lightweight desktop shell & Zero-RAM System Tray lifecycle",
    },
    {
      name: "Windows Filtering Platform (WFP)",
      license: "Windows Kernel API",
      th: "เอนจินไฟร์วอลล์เคอร์เนลแท้ที่ปลอดภัยกับระบบกันโกง (Anti-Cheat Safe)",
      en: "Native kernel firewall layer for Anti-Cheat Safe Mode",
    },
    {
      name: "WinDivert 2.2",
      license: "LGPL-3.0 / GPL-2.0",
      th: "ตัวดักจับและกำหนดความเร็วแพ็กเก็ตแบบ Selective + LAN Kernel Fast-Path",
      en: "Selective user-mode packet shaper, 5-Band QoS & LAN Fast-Path",
    },
    {
      name: "Hickory DNS & Reqwest + Rustls",
      license: "MIT / Apache-2.0",
      th: "ระบบ Split DNS แยกรายแอปแบบ DoH/DoT และอัปเดตรายการกรองโฆษณา",
      en: "Per-app Split DNS proxy (DoH/DoT) & TLS filter list sync",
    },
    {
      name: "Rusqlite (SQLite WAL) & DB-IP Lite",
      license: "MIT / CC-BY-4.0",
      th: "ฐานข้อมูลเก็บประวัติการใช้งานและระบุประเทศ/ASN แบบออฟไลน์",
      en: "WAL usage history storage & offline GeoIP/ASN lookup",
    },
  ];

  let about = $state<AppAboutInfo>(FALLBACK_ABOUT);
  let copiedKey = $state<"version" | "license" | null>(null);
  let errorMsg = $state<string | null>(null);

  onMount(async () => {
    try {
      about = await api.getAppAboutInfo();
    } catch {
      // Fallback metadata already populated
    }
  });

  async function openUrl(url: string) {
    errorMsg = null;
    try {
      await api.openExternalUrl(url);
    } catch (e) {
      errorMsg = String(e);
    }
  }

  async function copyText(key: "version" | "license", text: string) {
    try {
      await navigator.clipboard.writeText(text);
      copiedKey = key;
      setTimeout(() => {
        if (copiedKey === key) copiedKey = null;
      }, 1800);
    } catch {
      // ignore clipboard errors
    }
  }

  function formatMb(bytes: number | null | undefined): string {
    if (!bytes || bytes <= 0) return "";
    return ` (${(bytes / (1024 * 1024)).toFixed(2)} MB)`;
  }

  function formatCheckedAt(unixSecs: number | undefined): string {
    if (!unixSecs) return "";
    try {
      return new Date(unixSecs * 1000).toLocaleString();
    } catch {
      return "";
    }
  }
</script>

<div class="view-shell">
  <div class="view-scroll col" style="gap:10px;">
    {#if errorMsg}
      <div class="badge rose" style="padding:6px 10px;">✕ {errorMsg}</div>
    {/if}

    <!-- Product Nameplate -->
    <div class="card row" style="justify-content:space-between; flex-wrap:wrap; gap:12px; border-color:rgba(34, 211, 238, 0.35);">
      <div class="row" style="gap:12px; min-width:0;">
        <div class="about-logo">◈</div>
        <div class="col" style="gap:4px; min-width:0;">
          <div class="row" style="gap:6px; flex-wrap:wrap;">
            <strong style="font-size:17px;">{about.product_name}</strong>
            <span class="badge cyan mono">v{about.version}</span>
            <span class="badge green mono">GPL-3.0-only</span>
            <span class="badge muted mono">{about.arch.toUpperCase()}</span>
          </div>
          <span class="muted" style="font-size:12px;">
            {tr(
              "ชุดไฟร์วอลล์รายแอป จำกัดความเร็ว 5-Band QoS แยกเน็ตหลายสาย Split DNS และบล็อกโฆษณาแบบโอเพนซอร์สสำหรับ Windows",
              "Open-source Windows Application Firewall, Per-App Bandwidth Shaper, 5-Band QoS, Multi-WAN Router, Per-App Split DNS & Adblock Suite"
            )}
          </span>
        </div>
      </div>

      <div class="row" style="gap:6px; flex-wrap:wrap;">
        <button class="sm primary" onclick={() => openUrl(about.repository_url)}>
          GitHub Repository ↗
        </button>
        <button class="sm" onclick={() => openUrl(about.website_url)}>
          🌐 {tr("เว็บไซต์ทางการ", "Official Website")} ↗
        </button>
        <button class="sm" onclick={() => openUrl(about.releases_url)}>
          🏷 {tr("เวอร์ชันทั้งหมด", "Releases")} ↗
        </button>
        <button class="sm" onclick={() => openUrl(about.issues_url)}>
          🐞 {tr("แจ้งปัญหา", "Issues")} ↗
        </button>
      </div>
    </div>

    <!-- Automatic GitHub Release Update Checker -->
    <div class="card col" style="gap:10px; border-color:{updateStatus?.update_available ? 'rgba(16, 185, 129, 0.5)' : 'var(--border)'};">
      <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:8px;">
        <strong>
          ✨ {tr("การอัปเดตซอฟต์แวร์ (ตรวจสอบจาก GitHub Repository อัตโนมัติ)", "Software Updates (Automatic GitHub Release Checker)")}
        </strong>
        <div class="row" style="gap:10px; flex-wrap:wrap;">
          <label class="row" style="cursor:pointer; font-size:12px;">
            <input
              type="checkbox"
              checked={settings?.auto_check_updates ?? true}
              onchange={(e) => onToggleAutoCheck(e.currentTarget.checked)}
            />
            <span>{tr("ตรวจหาอัปเดตอัตโนมัติเมื่อเปิดโปรแกรม", "Auto-check for updates on startup")}</span>
          </label>
          <button class="sm primary" disabled={checkingUpdate} onclick={() => onCheckUpdates()}>
            {checkingUpdate
              ? tr("⏳ กำลังตรวจสอบ...", "⏳ Checking...")
              : tr("🔄 ตรวจสอบอัปเดตเดี๋ยวนี้", "🔄 Check for Updates")}
          </button>
        </div>
      </div>

      <div class="spec-list">
        <div class="spec-row">
          <span class="muted">{tr("สถานะเวอร์ชัน", "Update Status")}</span>
          <span>
            {#if checkingUpdate}
              <span class="badge cyan mono">{tr("กำลังติดต่อ GitHub Releases...", "Contacting GitHub Releases...")}</span>
            {:else if updateStatus?.error}
              <span class="badge amber">⚠ {updateStatus.error}</span>
            {:else if updateStatus?.update_available && updateStatus.latest_version}
              <span class="badge green mono">
                ⬇ {tr(`พบเวอร์ชันใหม่ v${updateStatus.latest_version} พร้อมใช้งาน!`, `New version v${updateStatus.latest_version} available!`)}
              </span>
            {:else if updateStatus}
              <span class="badge green">
                ✓ {tr(`เป็นเวอร์ชันล่าสุดแล้ว (v${about.version})`, `Up to date (v${about.version})`)}
              </span>
            {:else}
              <span class="badge muted mono">
                {tr(`ติดตั้ง v${about.version} — กดปุ่มด้านบนเพื่อตรวจสอบ`, `Installed v${about.version} — click above to check`)}
              </span>
            {/if}
          </span>
        </div>

        {#if updateStatus}
          <div class="spec-row">
            <span class="muted">{tr("เวอร์ชันที่ติดตั้ง / ล่าสุดบน GitHub", "Installed / Latest GitHub Release")}</span>
            <span class="mono" style="font-size:12px;">
              v{updateStatus.current_version} → {updateStatus.latest_version ? `v${updateStatus.latest_version}` : "—"}
              {#if formatCheckedAt(updateStatus.checked_at_unix)}
                <span class="muted" style="font-size:11px; margin-left:6px;">
                  ({tr("ตรวจสอบเมื่อ", "Checked")}: {formatCheckedAt(updateStatus.checked_at_unix)})
                </span>
              {/if}
            </span>
          </div>
        {/if}
      </div>

      {#if updateStatus?.update_available}
        <div class="col" style="gap:8px; padding-top:4px;">
          <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:8px;">
            <div class="col" style="gap:2px;">
              <strong>{updateStatus.release_name ?? `PacketWeir v${updateStatus.latest_version}`}</strong>
              {#if updateStatus.published_at}
                <span class="muted mono" style="font-size:11px;">
                  {tr("เผยแพร่เมื่อ", "Published")}: {updateStatus.published_at.slice(0, 10)}
                </span>
              {/if}
            </div>
            <div class="row" style="gap:6px; flex-wrap:wrap;">
              {#if updateStatus.download_url}
                <button class="sm primary" onclick={() => openUrl(updateStatus!.download_url!)}>
                  ⬇ {tr("ดาวน์โหลดตัวติดตั้ง Setup (.exe)", "Download Setup (.exe)")}{formatMb(updateStatus.asset_size_bytes)}
                </button>
              {/if}
              {#if updateStatus.portable_download_url}
                <button class="sm" onclick={() => openUrl(updateStatus!.portable_download_url!)}>
                  📦 {tr("ดาวน์โหลดชุดพกพา (.zip)", "Portable (.zip)")}
                </button>
              {/if}
              <button class="sm" onclick={() => openUrl(updateStatus!.release_url)}>
                {tr("เปิดหน้า Release บน GitHub", "View on GitHub")} ↗
              </button>
            </div>
          </div>

          {#if updateStatus.release_notes}
            <pre class="license-box mono" style="max-height:190px;">{updateStatus.release_notes.trim()}</pre>
          {/if}
        </div>
      {/if}
    </div>

    <!-- 2-Column Metadata & Open-Source Credits -->
    <div class="about-grid">
      <div class="card col" style="gap:8px;">
        <strong>👤 {tr("ข้อมูลโปรแกรมและผู้จัดทำ", "Application & Author")}</strong>
        <div class="spec-list">
          <div class="spec-row">
            <span class="muted">{tr("เวอร์ชัน", "Version")}</span>
            <div class="row" style="gap:6px;">
              <span class="mono">v{about.version}</span>
              <button
                class="sm"
                onclick={() =>
                  copyText(
                    "version",
                    `${about.product_name} v${about.version} (${about.rust_edition}, Tauri v${about.tauri_version}, Windows ${about.arch})`
                  )
                }
              >
                {copiedKey === "version" ? tr("✓ คัดลอกแล้ว", "✓ Copied") : tr("คัดลอก", "Copy")}
              </button>
            </div>
          </div>
          <div class="spec-row">
            <span class="muted">{tr("ผู้จัดทำ", "Author")}</span>
            <div class="row" style="gap:6px;">
              <span>{about.author}</span>
              <button class="sm mono" onclick={() => openUrl(about.author_url)}>@yutthaphon ↗</button>
            </div>
          </div>
          <div class="spec-row">
            <span class="muted">{tr("สัญญาอนุญาต", "License")}</span>
            <span class="badge green mono">{about.license}</span>
          </div>
          <div class="spec-row">
            <span class="muted">{tr("ลิขสิทธิ์", "Copyright")}</span>
            <span class="mono" style="font-size:11.5px;">{about.copyright}</span>
          </div>
          <div class="spec-row">
            <span class="muted">{tr("สถาปัตยกรรม", "Runtime")}</span>
            <span class="mono muted" style="font-size:11.5px;">
              {about.rust_edition} · Tauri v{about.tauri_version} · Svelte 5 · WFP + WinDivert
            </span>
          </div>
        </div>
      </div>

      <div class="card col" style="gap:8px;">
        <strong>🧩 {tr("โอเพนซอร์สคอมโพเนนต์และเครดิต", "Open-Source Components & Credits")}</strong>
        <div class="spec-list">
          {#each CREDITS as item}
            <div class="spec-row" style="align-items:flex-start;">
              <div class="col" style="gap:2px; min-width:0;">
                <strong style="font-size:12px;">{item.name}</strong>
                <span class="muted" style="font-size:11px;">{tr(item.th, item.en)}</span>
              </div>
              <span class="badge muted mono" style="flex-shrink:0;">{item.license}</span>
            </div>
          {/each}
        </div>
      </div>
    </div>

    <!-- Full Verbatim GPL-3.0 License -->
    <div class="card col" style="gap:8px;">
      <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:8px;">
        <strong>⚖ {tr("สัญญาอนุญาตการใช้งานฉบับเต็ม (GNU GPL v3.0)", "Full License Text (GNU GPL v3.0)")}</strong>
        <button class="sm" onclick={() => copyText("license", about.license_text)}>
          {copiedKey === "license" ? tr("✓ คัดลอกแล้ว", "✓ Copied License") : tr("คัดลอกสัญญาอนุญาต", "Copy License")}
        </button>
      </div>
      <pre class="license-box mono">{about.license_text.trim()}</pre>
    </div>
  </div>
</div>

<style>
  .about-logo {
    width: 46px;
    height: 46px;
    border-radius: 10px;
    display: grid;
    place-items: center;
    background: var(--bg-0);
    border: 1px solid var(--cyan);
    color: var(--cyan);
    font-size: 22px;
    font-weight: 800;
    flex-shrink: 0;
  }

  .about-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
    gap: 10px;
    align-items: start;
  }

  .spec-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .spec-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 7px 10px;
    background: var(--bg-2);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-size: 12px;
  }

  .license-box {
    margin: 0;
    padding: 12px 14px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--text-1);
    font-size: 11px;
    line-height: 1.6;
    white-space: pre-wrap;
    overflow: auto;
    max-height: 260px;
    user-select: text;
  }
</style>
