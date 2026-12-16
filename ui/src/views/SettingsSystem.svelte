<script lang="ts">
  import { onMount } from "svelte";
  import type {
    AppSelector,
    EngineMode,
    EngineSettings,
    InterfaceFailMode,
    NetworkProfileKind,
    StaleEntryKind,
    StaleScanReport,
    StaleTargetItem,
    SystemConfigBackup,
    TelemetrySnapshot,
  } from "../lib/types";
  import { api } from "../lib/api";
  import { formatUptime } from "../lib/format";
  import {
    APP_VERSION,
    engineModeLabel,
    profileLabel,
    staleKindLabel,
    staleReasonLabel,
    tr,
  } from "../lib/i18n.svelte";

  type SettingsSubTab = "general" | "diagnostics" | "backup";

  let {
    snapshot,
    onOpenWizard,
    onSettingsSaved,
  }: {
    snapshot: TelemetrySnapshot | null;
    onOpenWizard?: () => void;
    onSettingsSaved?: (st: EngineSettings) => void;
  } = $props();

  let activeSubTab = $state<SettingsSubTab>("general");
  let settings = $state<EngineSettings | null>(null);
  let autostart = $state(false);
  let backupJson = $state("");
  let msg = $state<string | null>(null);
  let errorMsg = $state<string | null>(null);

  // Stale / uninstalled app & service cleaner state
  let staleScan = $state.raw<StaleScanReport | null>(null);
  let staleScanning = $state(false);
  let staleCleaning = $state(false);
  let staleKindFilter = $state<"all" | StaleEntryKind>("all");
  let staleSearch = $state("");
  let selectedStaleKeys = $state.raw<string[]>([]);

  function staleItemKey(item: StaleTargetItem): string {
    return `${item.kind}:${item.id}`;
  }

  function selectorSummary(sel: AppSelector): string {
    if (sel.kind === "exe_path") return sel.path;
    if (sel.kind === "service") return `svchost [${sel.service_name}] (${sel.exe_path})`;
    if (sel.kind === "package") return `UWP: ${sel.family_name}`;
    return "*";
  }

  let visibleStaleItems = $derived.by(() => {
    const items = staleScan?.items ?? [];
    const q = staleSearch.trim().toLowerCase();
    return items.filter((item) => {
      if (staleKindFilter !== "all" && item.kind !== staleKindFilter) return false;
      if (q) {
        const hay = `${item.name} ${selectorSummary(item.app_selector)}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  });

  let selectedKeySet = $derived(new Set(selectedStaleKeys));

  async function scanStale(showToast = false) {
    staleScanning = true;
    errorMsg = null;
    try {
      const report = await api.scanStaleTargets();
      staleScan = report;
      selectedStaleKeys = report.items.map(staleItemKey);
      if (showToast) {
        msg =
          report.items.length === 0
            ? tr(
                "ไม่พบกฎของโปรแกรมหรือบริการที่ถูกลบไปแล้ว — กฎทั้งหมดสะอาดเรียบร้อยดี",
                "No rules or policies for uninstalled/missing apps or services found"
              )
            : tr(
                `ตรวจพบรายการของแอป/บริการที่ไม่มีอยู่แล้ว ${report.items.length} รายการ`,
                `Found ${report.items.length} stale entries for missing/uninstalled apps or services`
              );
      }
    } catch (e) {
      errorMsg = tr(`สแกนหารายการค้างไม่สำเร็จ: ${e}`, `Failed to scan stale entries: ${e}`);
    } finally {
      staleScanning = false;
    }
  }

  function toggleStaleKey(key: string) {
    if (selectedKeySet.has(key)) {
      selectedStaleKeys = selectedStaleKeys.filter((k) => k !== key);
    } else {
      selectedStaleKeys = [...selectedStaleKeys, key];
    }
  }

  function selectAllVisibleStale() {
    const next = new Set(selectedStaleKeys);
    for (const item of visibleStaleItems) next.add(staleItemKey(item));
    selectedStaleKeys = [...next];
  }

  function deselectAllStale() {
    selectedStaleKeys = [];
  }

  async function cleanSelectedStale() {
    if (!staleScan || selectedStaleKeys.length === 0) return;
    staleCleaning = true;
    errorMsg = null;
    try {
      const chosen = staleScan.items.filter((i) => selectedKeySet.has(staleItemKey(i)));
      const res = await api.cleanStaleTargets({
        rule_ids: chosen.filter((i) => i.kind === "firewall_rule").map((i) => i.id),
        policy_ids: chosen.filter((i) => i.kind === "traffic_policy").map((i) => i.id),
        whitelist_ids: chosen.filter((i) => i.kind === "whitelist_entry").map((i) => i.id),
        vip_paths: chosen.filter((i) => i.kind === "vip_app").map((i) => i.id),
      });
      const total =
        res.deleted_rules + res.deleted_policies + res.deleted_whitelists + res.deleted_vip_apps;
      msg = tr(
        `ล้างรายการเก่าเรียบร้อยแล้วทั้งหมด ${total} รายการ (${res.deleted_rules} กฎไฟร์วอลล์, ${res.deleted_policies} นโยบาย, ${res.deleted_whitelists} Whitelist, ${res.deleted_vip_apps} แอป VIP)`,
        `Cleaned ${total} stale entries (${res.deleted_rules} rules, ${res.deleted_policies} policies, ${res.deleted_whitelists} whitelists, ${res.deleted_vip_apps} VIP apps)`
      );
      await scanStale(false);
      await refresh();
    } catch (e) {
      errorMsg = tr(`ลบรายการเก่าไม่สำเร็จ: ${e}`, `Failed to clean stale entries: ${e}`);
    } finally {
      staleCleaning = false;
    }
  }

  async function refresh() {
    errorMsg = null;
    try {
      const [st, auto] = await Promise.all([api.getSettings(), api.getAutostart()]);
      settings = st;
      autostart = auto;
    } catch (e) {
      errorMsg = tr(`โหลดการตั้งค่าระบบไม่สำเร็จ: ${e}`, `Failed to load system settings: ${e}`);
    }
  }

  onMount(refresh);

  async function toggleAutostart() {
    const next = !autostart;
    try {
      await api.setAutostart(next);
      autostart = next;
      msg = next
        ? tr(
            "เปิดเริ่มทำงานอัตโนมัติพร้อม Windows แล้ว (รันพับลง System Tray 0 MB RAM)",
            "Enabled auto-start with Windows (minimized to Zero-RAM System Tray)"
          )
        : tr("ปิดเริ่มทำงานอัตโนมัติพร้อม Windows แล้ว", "Disabled auto-start with Windows");
      await refresh();
    } catch (e) {
      errorMsg = tr(`ตั้งค่า Auto-Start ไม่สำเร็จ: ${e}`, `Failed to configure Auto-Start: ${e}`);
    }
  }

  async function updateDefaultFailMode(mode: InterfaceFailMode) {
    if (!settings) return;
    const next: EngineSettings = { ...settings, default_interface_fail_mode: mode };
    await api.updateSettings(next);
    settings = next;
    msg = tr(
      `บันทึกค่าเริ่มต้นเมื่อสายเน็ตเสริมหลุดเป็น ${mode === "auto_failover" ? "Auto-Failover" : "Strict Kill-Switch"} แล้ว`,
      `Saved default disconnect fallback as ${mode === "auto_failover" ? "Auto-Failover" : "Strict Kill-Switch"}`
    );
  }

  async function setMode(mode: EngineMode) {
    await api.setEngineMode(mode);
    msg = tr(
      `สลับโหมดเอนจินเป็น ${engineModeLabel(mode)} แล้ว`,
      `Switched engine mode to ${engineModeLabel(mode)}`
    );
    await refresh();
  }

  async function setProfile(profile: NetworkProfileKind) {
    await api.setActiveProfile(profile);
    msg = tr(
      `สลับโปรไฟล์เครือข่ายเป็น ${profileLabel(profile)} แล้ว`,
      `Switched network profile to ${profileLabel(profile)}`
    );
    await refresh();
  }

  async function toggleAutoProfile() {
    if (!settings) return;
    const next = { ...settings, auto_profile_switch: !settings.auto_profile_switch };
    await api.updateSettings(next);
    settings = next;
  }

  async function importWinFw() {
    const count = await api.importWindowsFirewallRules();
    msg = tr(
      `ดึงกฎจาก Windows Firewall เดิมเข้ามา ${count} รายการแล้ว`,
      `Imported ${count} rules from Windows Firewall`
    );
    await scanStale(false);
  }

  async function doExport() {
    const data = await api.exportBackup();
    backupJson = JSON.stringify(data, null, 2);
    msg = tr("ส่งออกการตั้งค่าและกฎทั้งหมดเป็น JSON แล้ว", "Exported all settings and rules as JSON");
  }

  async function doImport() {
    try {
      const parsed: SystemConfigBackup = JSON.parse(backupJson);
      await api.importBackup(parsed);
      msg = tr(
        `นำเข้าการตั้งค่าสำเร็จ (${parsed.rules.length} กฎ, ${parsed.policies.length} นโยบาย)`,
        `Imported backup successfully (${parsed.rules.length} rules, ${parsed.policies.length} policies)`
      );
      await refresh();
    } catch (e) {
      errorMsg = tr(`JSON ไม่ถูกต้อง: ${e}`, `Invalid JSON: ${e}`);
    }
  }

  async function doInstallService() {
    try {
      await api.installAndStartService();
      msg = tr(
        "ส่งคำขอติดตั้งและเริ่ม PacketWeirService (UAC Admin) แล้ว",
        "Requested PacketWeirService installation & startup (UAC Admin)"
      );
    } catch (e) {
      errorMsg = tr(`ไม่สามารถเรียกติดตั้ง Service: ${e}`, `Unable to invoke Service installer: ${e}`);
    }
  }

  async function doPanicReset() {
    await api.panicReset();
    msg = tr(
      "Emergency Panic Reset สำเร็จ — ล้างกฎ WFP และปลด WinDivert คืนค่าเน็ตปกติแล้ว!",
      "Emergency Panic Reset completed — cleared all WFP filters and unloaded WinDivert!"
    );
    await refresh();
  }
</script>

<div class="view-shell">
  <!-- Sub-Tabs -->
  <div class="subtabs">
    <button
      class="subtab-btn {activeSubTab === 'general' ? 'active' : ''}"
      onclick={() => (activeSubTab = "general")}
    >
      ⚙ {tr("ทั่วไป & โหมดทำงาน", "General & Engine Mode")}
    </button>
    <button
      class="subtab-btn {activeSubTab === 'diagnostics' ? 'active' : ''}"
      onclick={() => (activeSubTab = "diagnostics")}
    >
      🩺 {tr("สถานะระบบ & Service", "Diagnostics & Service")}
    </button>
    <button
      class="subtab-btn {activeSubTab === 'backup' ? 'active' : ''}"
      onclick={() => {
        activeSubTab = "backup";
        scanStale(false);
      }}
    >
      💾 {tr("สำรองข้อมูล, นำเข้า & ล้างกฎเก่า", "Backup, Import & Cleanup")}
    </button>
    <span class="badge cyan mono" style="margin-left:auto;">PacketWeir v{APP_VERSION}</span>
  </div>

  {#if errorMsg}
    <div class="badge rose" style="padding:6px 10px;">✕ {errorMsg}</div>
  {/if}
  {#if msg}
    <div class="badge green" style="padding:6px 10px;">✓ {msg}</div>
  {/if}

  {#if activeSubTab === "general"}
    <div class="view-scroll">
      <!-- Startup, Onboarding & Default Multi-Interface Fallback -->
      <div class="card col" style="border-color:rgba(34, 211, 238, 0.35);">
        <strong>
          🚀 {tr("การเริ่มทำงานพร้อม Windows & ค่าเริ่มต้น (Auto-Start, Setup Wizard & Fallback)", "Startup, Onboarding Wizard & Default Fallback")}
        </strong>
        <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:10px;">
          <label class="row" style="cursor:pointer;">
            <input type="checkbox" checked={autostart} onchange={toggleAutostart} />
            <span>
              <strong>{tr("เปิด PacketWeir อัตโนมัติเมื่อเปิดเครื่อง Windows", "Start PacketWeir automatically with Windows")}</strong>
              <span class="muted" style="font-size:11px;">
                {tr(" (รันแบบ --minimized ใน System Tray ใช้ RAM GUI 0 MB)", " (runs --minimized in System Tray with 0 MB GUI RAM)")}
              </span>
            </span>
          </label>
          <div class="row" style="gap:6px;">
            {#if onOpenWizard}
              <button class="sm primary" onclick={onOpenWizard}>🧭 {tr("เปิด Setup Wizard ตั้งค่าใหม่", "Reopen Setup Wizard")}</button>
            {/if}
          </div>
        </div>

        {#if settings}
          <label class="row" style="cursor:pointer; margin-top:2px;">
            <input
              type="checkbox"
              checked={settings.auto_check_updates ?? true}
              onchange={async (e) => {
                if (!settings) return;
                const next: EngineSettings = {
                  ...settings,
                  auto_check_updates: e.currentTarget.checked,
                };
                settings = next;
                await api.updateSettings(next);
                onSettingsSaved?.(next);
                msg = tr(
                  next.auto_check_updates
                    ? "เปิดการตรวจหาอัปเดตอัตโนมัติแล้ว"
                    : "ปิดการตรวจหาอัปเดตอัตโนมัติแล้ว",
                  next.auto_check_updates
                    ? "Automatic update checks enabled"
                    : "Automatic update checks disabled"
                );
              }}
            />
            <span>
              <strong>{tr("ตรวจหาอัปเดตเวอร์ชันใหม่จาก GitHub อัตโนมัติเมื่อเปิดโปรแกรม", "Automatically check GitHub Releases for updates on startup")}</strong>
            </span>
          </label>

          <div class="row" style="justify-content:space-between; flex-wrap:wrap; margin-top:4px;">
            <span style="font-size:12px;">
              <strong>🔀 {tr("ค่าเริ่มต้นเมื่อสายเน็ตเสริมหลุด (Multi-Interface Fallback):", "Default Multi-Interface Fallback on NIC Drop:")}</strong>
            </span>
            <select
              value={settings.default_interface_fail_mode ?? "auto_failover"}
              onchange={(e) => updateDefaultFailMode(e.currentTarget.value as InterfaceFailMode)}
              style="min-width:290px;"
            >
              <option value="auto_failover">
                {tr("Auto-Failover — สลับกลับเน็ตหลักอัตโนมัติ (แนะนำ)", "Auto-Failover — Reroute to default NIC (Recommended)")}
              </option>
              <option value="strict_kill_switch">
                {tr("Strict Kill-Switch — ตัดเน็ตโปรแกรมนั้นห้ามรั่ว", "Strict Kill-Switch — Block traffic (No leak)")}
              </option>
            </select>
          </div>
        {/if}
      </div>

      <!-- Engine Mode & Game / Anti-Cheat Safe Mode -->
      <div class="card col">
        <strong>{tr("โหมดการทำงานของเอนจิน (Engine Mode & Game / Anti-Cheat Safe Mode)", "Engine Mode & Game / Anti-Cheat Safe Mode")}</strong>
        <div class="row" style="flex-wrap:wrap; gap:8px;">
          <button
            class={settings?.mode === "standard_full" ? "primary" : ""}
            onclick={() => setMode("standard_full")}
          >
            ⚡ {tr("โหมดเต็มระบบ (WFP + Selective WinDivert ครบทุกฟีเจอร์)", "Standard Full Mode (WFP + Selective WinDivert)")}
          </button>
          <button
            class={settings?.mode === "game_safe_wfp_only" ? "success" : ""}
            onclick={() => setMode("game_safe_wfp_only")}
          >
            🛡 {tr("โหมดเกมปลอดภัย / Anti-Cheat Safe (ใช้ WFP แท้ 100% + ถอด WinDivert)", "Game / Anti-Cheat Safe Mode (100% Native WFP, WinDivert Unloaded)")}
          </button>
          <button
            class={settings?.mode === "paused" ? "danger" : ""}
            onclick={() => setMode("paused")}
          >
            ⏸ {tr("พักการกรองชั่วคราว (Pause)", "Pause Filtering")}
          </button>
        </div>
      </div>

      <!-- Network Profiles -->
      <div class="card col">
        <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
          <strong>{tr("โปรไฟล์เครือข่าย (Network Profiles)", "Network Profiles")}</strong>
          {#if settings}
            <label class="row" style="cursor:pointer;">
              <input type="checkbox" checked={settings.auto_profile_switch} onchange={toggleAutoProfile} />
              {tr("สลับโปรไฟล์อัตโนมัติตามชนิดอินเทอร์เน็ต (Home / Metered Hotspot / Public)", "Auto-switch profile by network type (Home / Metered Hotspot / Public)")}
            </label>
          {/if}
        </div>
        <div class="row" style="gap:8px; flex-wrap:wrap;">
          {#each (["home", "metered", "public", "gaming"] as NetworkProfileKind[]) as prof}
            <button
              class={settings?.active_profile === prof ? "primary" : ""}
              onclick={() => setProfile(prof)}
            >
              {profileLabel(prof)}
            </button>
          {/each}
        </div>
      </div>
    </div>
  {:else if activeSubTab === "diagnostics"}
    <div class="view-scroll">
      <!-- System Diagnostics & Resource Footprint -->
      <div class="card col">
        <div class="row" style="justify-content:space-between;">
          <strong>{tr("สถานะระบบ & การใช้ทรัพยากร (Diagnostics & Zero-RAM Architecture)", "System Diagnostics & Zero-RAM Architecture")}</strong>
          <button class="sm" onclick={refresh}>↻ {tr("รีเฟรช", "Refresh")}</button>
        </div>
        {#if snapshot}
          {@const st = snapshot.status}
          <div class="diag-grid mono">
            <div class="diag-item">
              <span class="muted">{tr("ระดับสิทธิ์:", "Privilege:")}</span>
              <span class="badge {st.privilege === 'administrator' ? 'green' : 'amber'}">
                {st.privilege === "administrator"
                  ? tr("ผู้ดูแลระบบ (Kernel เต็มรูปแบบ)", "ADMINISTRATOR (Full Kernel)")
                  : tr("ผู้ใช้ทั่วไป (โหมดมอนิเตอร์)", "STANDARD USER (Live Monitor)")}
              </span>
            </div>
            <div class="diag-item">
              <span class="muted">{tr("การเชื่อมต่อ Service IPC:", "Service IPC:")}</span>
              <span>
                {st.connected_via_service_ipc
                  ? tr("เชื่อมต่อแล้ว (SYSTEM Service)", "Connected (SYSTEM Service)")
                  : tr("เอนจินในตัว (In-Process)", "In-Process Embedded Engine")}
              </span>
            </div>
            <div class="diag-item">
              <span class="muted">{tr("ไฟร์วอลล์ WFP:", "WFP Firewall:")}</span>
              <span class="badge {st.wfp_active ? 'green' : 'muted'}">
                {st.wfp_active ? tr("ทำงานอยู่ (Dynamic Dead-Man)", "ACTIVE (Dynamic Dead-Man)") : tr("สแตนด์บาย", "STANDBY")}
              </span>
            </div>
            <div class="diag-item">
              <span class="muted">{tr("ไดรเวอร์ WinDivert:", "WinDivert Driver:")}</span>
              <span class="badge {st.windivert_active ? 'cyan' : 'muted'}">
                {st.windivert_active
                  ? (st.lan_bypass_active ?? true)
                    ? tr("กำลังทำงาน (เว้นวง LAN)", "ACTIVE (LAN Bypass)")
                    : tr("กำลังทำงาน", "ACTIVE")
                  : st.windivert_available
                    ? tr("พร้อมใช้ (ถอดพักไว้)", "READY (Unloaded)")
                    : tr("ไม่พบไฟล์ไดรเวอร์", "NOT FETCHED")}
              </span>
            </div>
            <div class="diag-item">
              <span class="muted">{tr("Local DNS Proxy:", "Local DNS Proxy:")}</span>
              <span>{st.dns_proxy_addr ?? tr("ปิดอยู่", "OFF")}</span>
            </div>
            <div class="diag-item">
              <span class="muted">GeoIP / ASN MMDB:</span>
              <span>
                {tr("ประเทศ", "Country")}: {st.geoip_loaded ? "MMDB" : tr("ในตัว", "Built-in")} · ASN: {st.asn_loaded ? "MMDB" : tr("ในตัว", "Built-in")}
              </span>
            </div>
            <div class="diag-item">
              <span class="muted">{tr("RAM เอนจิน / เวลาทำงาน:", "Engine RAM / Uptime:")}</span>
              <span style="color:var(--emerald);">{(st.process_ram_kb / 1024).toFixed(1)} MB · {formatUptime(st.uptime_secs)}</span>
            </div>
            <div class="diag-item">
              <span class="muted">{tr("โหมด Zero-RAM Tray:", "Zero-RAM Tray Mode:")}</span>
              <span style="color:var(--cyan);">
                {tr("เปิดใช้งาน (ปิดหน้าต่าง = คืน RAM GUI 0 MB)", "Active (closing window destroys WebView2 → 0 MB)")}
              </span>
            </div>
          </div>
        {/if}
      </div>

      <!-- Background Service & Emergency Fail-Safe -->
      <div class="card row" style="justify-content:space-between; flex-wrap:wrap; gap:10px;">
        <div class="col" style="gap:3px;">
          <strong>{tr("เซอร์วิสพื้นหลัง Windows & รีเซ็ตฉุกเฉิน (Service & Panic Fail-Safe)", "Windows Background Service & Emergency Fail-Safe")}</strong>
          <span class="muted" style="font-size:11.5px;">
            {tr(
              "ติดตั้ง packetweir-service.exe ให้รันสิทธิ์ SYSTEM ตั้งแต่บูตเครื่อง หรือกด Panic Reset เพื่อล้างกฎทั้งหมดทันทีหากเน็ตติดขัด",
              "Install packetweir-service.exe as a SYSTEM boot service, or trigger Panic Reset to purge all filters instantly."
            )}
          </span>
        </div>
        <div class="row" style="gap:8px;">
          <button class="primary" onclick={doInstallService}>⚙ {tr("ติดตั้ง & เริ่ม Service (Admin)", "Install & Start Service (Admin)")}</button>
          <button class="danger" onclick={doPanicReset}>🚨 {tr("รีเซ็ตฉุกเฉิน (Panic Reset)", "Emergency Panic Reset")}</button>
        </div>
      </div>
    </div>
  {:else}
    <div class="view-scroll">
      <!-- Import Windows Firewall -->
      <div class="card row" style="justify-content:space-between; flex-wrap:wrap; gap:10px;">
        <div class="col" style="gap:3px;">
          <strong>📥 {tr("นำเข้ากฎจาก Windows Defender Firewall เดิม", "Import Existing Windows Defender Firewall Rules")}</strong>
          <span class="muted" style="font-size:11.5px;">
            {tr(
              "อ่านกฎอนุญาต/บล็อกรายโปรแกรมที่เคยตั้งไว้ใน Windows Firewall แล้วนำเข้ามาเป็นกฎของ PacketWeir โดยอัตโนมัติ",
              "Reads existing per-app Allow/Block rules from Windows Defender Firewall and converts them into PacketWeir rules."
            )}
          </span>
        </div>
        <button class="primary" onclick={importWinFw}>📥 {tr("ดึงกฎ Windows Firewall", "Import Windows Firewall")}</button>
      </div>

      <!-- Stale / Uninstalled App & Service Cleaner -->
      <div class="card col" style="gap:8px; border-color:{(staleScan?.items.length ?? 0) > 0 ? 'rgba(244, 63, 94, 0.45)' : 'var(--border)'};">
        <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:8px;">
          <div class="col" style="gap:2px;">
            <strong>
              🧹 {tr(
                "ตรวจสอบและล้างกฎของแอปหรือบริการที่ถูกลบ / ถอนการติดตั้งไปแล้ว",
                "Scan & Clean Rules for Uninstalled or Deleted Apps & Services"
              )}
            </strong>
            <span class="muted" style="font-size:11.5px;">
              {tr(
                "ตรวจสอบไฟล์ .exe, Windows Services และแอป UWP ในกฎไฟร์วอลล์, นโยบายสปีด/สายเน็ต/DNS, Whitelist และรายการ VIP แล้วลบของเก่าทิ้งในคลิกเดียว",
                "Verifies .exe binaries, Windows Services, and UWP packages across Firewall Rules, Speed/NIC/DNS Policies, Whitelists, and VIP Apps."
              )}
            </span>
          </div>
          <div class="row" style="gap:6px;">
            <button class="sm primary" disabled={staleScanning} onclick={() => scanStale(true)}>
              🔍 {staleScanning ? tr("กำลังสแกน...", "Scanning...") : tr("สแกนหากฎค้าง", "Scan Now")}
            </button>
            {#if (staleScan?.items.length ?? 0) > 0}
              <button
                class="sm danger"
                disabled={staleCleaning || selectedStaleKeys.length === 0}
                onclick={cleanSelectedStale}
              >
                🗑 {staleCleaning
                  ? tr("กำลังลบ...", "Cleaning...")
                  : tr(`ลบที่เลือก (${selectedStaleKeys.length})`, `Delete Selected (${selectedStaleKeys.length})`)}
              </button>
            {/if}
          </div>
        </div>

        {#if staleScan}
          {#if staleScan.items.length === 0}
            <div class="badge green" style="padding:6px 10px;">
              ✓ {tr(
                "สะอาดเรียบร้อย — ไม่พบกฎหรือนโยบายของแอป/บริการที่ถูกลบไปแล้ว",
                "All clean — no stale rules or policies pointing to missing apps/services"
              )}
            </div>
          {:else}
            <div class="filter-bar">
              <input
                style="min-width:180px; flex:1; max-width:260px;"
                placeholder={tr("ค้นหาชื่อกฎ / Path / บริการ...", "Search rule / path / service...")}
                bind:value={staleSearch}
              />
              <select bind:value={staleKindFilter}>
                <option value="all">{tr(`ทุกประเภท (${staleScan.items.length})`, `All Types (${staleScan.items.length})`)}</option>
                <option value="firewall_rule">{tr(`กฎไฟร์วอลล์ (${staleScan.stale_rule_ids.length})`, `Firewall Rules (${staleScan.stale_rule_ids.length})`)}</option>
                <option value="traffic_policy">{tr(`นโยบายสปีด / สายเน็ต / DNS (${staleScan.stale_policy_ids.length})`, `Traffic Policies (${staleScan.stale_policy_ids.length})`)}</option>
                <option value="whitelist_entry">{tr(`Whitelist (${staleScan.stale_whitelist_ids.length})`, `Whitelists (${staleScan.stale_whitelist_ids.length})`)}</option>
                <option value="vip_app">{tr(`แอป VIP (${staleScan.stale_vip_paths.length})`, `VIP Apps (${staleScan.stale_vip_paths.length})`)}</option>
              </select>
              <button class="sm" onclick={selectAllVisibleStale}>{tr("เลือกทั้งหมด", "Select All")}</button>
              <button class="sm" onclick={deselectAllStale}>{tr("ไม่เลือกเลย", "Clear")}</button>
            </div>

            <div style="max-height:240px; overflow:auto; border:1px solid var(--border); border-radius:6px;">
              <table class="data-table">
                <thead>
                  <tr>
                    <th style="width:30px;"></th>
                    <th>{tr("ประเภท", "Type")}</th>
                    <th>{tr("ชื่อรายการ", "Entry Name")}</th>
                    <th>{tr("เป้าหมายเดิม", "Missing Target")}</th>
                    <th>{tr("สาเหตุ", "Reason")}</th>
                  </tr>
                </thead>
                <tbody>
                  {#each visibleStaleItems as item (staleItemKey(item))}
                    {@const key = staleItemKey(item)}
                    <tr>
                      <td>
                        <input
                          type="checkbox"
                          checked={selectedKeySet.has(key)}
                          onchange={() => toggleStaleKey(key)}
                        />
                      </td>
                      <td style="white-space:nowrap;">
                        <span class="badge muted">{staleKindLabel(item.kind)}</span>
                      </td>
                      <td style="font-weight:600;">{item.name}</td>
                      <td class="mono muted truncate" style="max-width:280px;" title={selectorSummary(item.app_selector)}>
                        {selectorSummary(item.app_selector)}
                      </td>
                      <td style="white-space:nowrap;">
                        <span class="badge rose">⚠ {staleReasonLabel(item.reason)}</span>
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        {/if}
      </div>

      <!-- JSON Backup Export / Import -->
      <div class="card col">
        <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
          <strong>{tr("สำรองและกู้คืนกฎทั้งหมด (Backup Export / Import JSON)", "Backup & Restore Configuration (JSON)")}</strong>
          <div class="row" style="gap:6px;">
            <button class="sm primary" onclick={doExport}>{tr("ส่งออก JSON", "Export JSON")}</button>
            <button class="sm success" onclick={doImport} disabled={!backupJson.trim()}>{tr("นำเข้า JSON", "Import JSON")}</button>
          </div>
        </div>
        <textarea
          rows="14"
          class="mono"
          style="width:100%; font-size:11px; resize:vertical;"
          placeholder={tr("กด ส่งออก JSON เพื่อสำรอง หรือวาง JSON ที่นี่แล้วกด นำเข้า JSON...", "Click Export JSON to back up, or paste JSON here and click Import JSON...")}
          bind:value={backupJson}
        ></textarea>
      </div>
    </div>
  {/if}
</div>

<style>
  .diag-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
    font-size: 12px;
  }
  .diag-item {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 6px 8px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: 6px;
  }
</style>
