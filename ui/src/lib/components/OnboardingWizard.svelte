<script lang="ts">
  import type { EngineSettings, InterfaceFailMode } from "../types";
  import { api } from "../api";
  import { tr } from "../i18n.svelte";

  let {
    settings,
    onComplete,
  }: {
    settings: EngineSettings;
    onComplete: (updated: EngineSettings, summary: string) => void;
  } = $props();

  type SetupChoice = "import_winfw" | "recommended" | "strict_ask";

  let choice = $state<SetupChoice>("recommended");
  let startWithWindows = $state(true);
  let defaultFailMode = $state<InterfaceFailMode>("auto_failover");
  let busy = $state(false);
  let errorMsg = $state<string | null>(null);

  async function applySetup() {
    busy = true;
    errorMsg = null;
    try {
      let summary = "";
      let askMode = false;

      if (choice === "import_winfw") {
        const count = await api.importWindowsFirewallRules();
        summary = tr(
          `ดึงกฎจาก Windows Firewall เดิมเข้ามา ${count} รายการแล้ว`,
          `Imported ${count} existing Windows Firewall rules`
        );
        askMode = false;
      } else if (choice === "recommended") {
        await api.applyStarterPreset("windows_telemetry_blocker");
        summary = tr(
          "ตั้งค่าโปรไฟล์แนะนำทั่วไป + บล็อก Telemetry เบื้องต้นเรียบร้อย",
          "Applied Recommended profile + Windows Telemetry Blocker preset"
        );
        askMode = false;
      } else {
        askMode = true;
        summary = tr(
          "เปิดโหมดเข้มงวด (Ask Mode) — เด้งป๊อปอัปถามทุกครั้งที่โปรแกรมใหม่ต่อเน็ต",
          "Enabled Strict Ask Mode — prompts whenever a new app connects"
        );
      }

      try {
        await api.setAutostart(startWithWindows);
      } catch {
        // Non-fatal if registry write restricted
      }

      const updated: EngineSettings = {
        ...settings,
        ask_mode_unknown_apps: askMode,
        alert_on_new_country: true,
        alert_on_binary_tamper: true,
        start_with_windows: startWithWindows,
        default_interface_fail_mode: defaultFailMode,
        onboarding_completed: true,
      };
      await api.updateSettings(updated);
      onComplete(updated, summary);
    } catch (e) {
      errorMsg = tr(`ตั้งค่าเริ่มต้นไม่สำเร็จ: ${e}`, `Initial setup failed: ${e}`);
    } finally {
      busy = false;
    }
  }

  async function skipWizard() {
    busy = true;
    try {
      const updated: EngineSettings = {
        ...settings,
        onboarding_completed: true,
      };
      await api.updateSettings(updated);
      onComplete(
        updated,
        tr(
          "ข้ามการตั้งค่าเริ่มต้นแล้ว (สามารถเปิดใหม่ได้ในหน้าตั้งค่าระบบ)",
          "Skipped initial setup (you can reopen the wizard anytime in System Settings)"
        )
      );
    } catch (e) {
      errorMsg = String(e);
    } finally {
      busy = false;
    }
  }
</script>

<div class="wizard-backdrop">
  <div class="wizard-card col">
    <div class="row" style="justify-content:space-between;">
      <div>
        <div style="font-size:18px; font-weight:800; color:var(--cyan);">
          ◈ {tr("ยินดีต้อนรับสู่ PacketWeir", "Welcome to PacketWeir")}
        </div>
        <div class="muted" style="font-size:12px;">
          {tr(
            "เลือกโปรไฟล์เริ่มต้นที่เหมาะกับการใช้งานของคุณ (ปรับเปลี่ยนภายหลังได้ทุกเมื่อ)",
            "Choose a starting profile that fits your workflow (changeable anytime)"
          )}
        </div>
      </div>
      <span class="badge cyan">{tr("ตั้งค่าครั้งแรก", "First-Run Setup")}</span>
    </div>

    {#if errorMsg}
      <div class="badge rose" style="padding:6px 10px;">✕ {errorMsg}</div>
    {/if}

    <div class="choice-grid">
      <button
        type="button"
        class="choice-card {choice === 'import_winfw' ? 'selected' : ''}"
        onclick={() => (choice = "import_winfw")}
      >
        <div class="row" style="justify-content:space-between; width:100%;">
          <strong>📥 {tr("ดึงกฎจาก Windows Firewall เดิม", "Import Existing Windows Firewall Rules")}</strong>
          <span class="badge muted">{tr("นำเข้า", "Import")}</span>
        </div>
        <p class="muted" style="font-size:11.5px; text-align:left;">
          {tr(
            "นำเข้ากฎ Allow/Block รายโปรแกรมและ Service ที่เคยตั้งไว้ใน Windows Defender Firewall เข้าสู่ PacketWeir ทันที",
            "Import per-app and per-service Allow/Block rules from Windows Defender Firewall into PacketWeir."
          )}
        </p>
      </button>

      <button
        type="button"
        class="choice-card {choice === 'recommended' ? 'selected' : ''}"
        onclick={() => (choice = "recommended")}
      >
        <div class="row" style="justify-content:space-between; width:100%;">
          <strong>⚡ {tr("โปรไฟล์ทั่วไป (แนะนำ)", "General Profile (Recommended)")}</strong>
          <span class="badge green">{tr("แนะนำ", "Recommended")}</span>
        </div>
        <p class="muted" style="font-size:11.5px; text-align:left;">
          {tr(
            "ใช้งานลื่นไหลไม่กวนใจ เปิดระบบแจ้งเตือน IP/ประเทศแปลก, ตรวจจับไฟล์แก้แฮช, บล็อกโฆษณา & Telemetry พื้นฐาน",
            "Smooth low-friction setup with anomaly/country alerts, SHA-256 tamper detection, and baseline Ad/Telemetry blocking."
          )}
        </p>
      </button>

      <button
        type="button"
        class="choice-card {choice === 'strict_ask' ? 'selected' : ''}"
        onclick={() => (choice = "strict_ask")}
      >
        <div class="row" style="justify-content:space-between; width:100%;">
          <strong>🛡 {tr("โหมดเข้มงวด (ถามทุกโปรแกรมใหม่)", "Strict Mode (Ask on New Apps)")}</strong>
          <span class="badge amber">{tr("โหมดถามก่อน", "Ask Mode")}</span>
        </div>
        <p class="muted" style="font-size:11.5px; text-align:left;">
          {tr(
            "เด้งป๊อปอัปสไตล์ NetLimiter / Portmaster ทุกครั้งที่มีโปรแกรมใหม่เชื่อมต่ออินเทอร์เน็ต ให้เลือก Allow / Block / สายเน็ตได้ทันที",
            "Holds new unknown app connections in a queue and prompts you to Allow, Block, or bind to a specific network interface."
          )}
        </p>
      </button>
    </div>

    <div class="card col" style="background:var(--bg-0); gap:8px;">
      <label class="row" style="cursor:pointer;">
        <input type="checkbox" bind:checked={startWithWindows} />
        <span>
          <strong>{tr("เปิด PacketWeir อัตโนมัติพร้อม Windows", "Start PacketWeir automatically with Windows")}</strong>
          <span class="muted" style="font-size:11px;">
            {tr(" (พับเก็บใน System Tray แบบ Zero-RAM 0 MB GUI)", " (minimized to Zero-RAM System Tray, 0 MB GUI)")}
          </span>
        </span>
      </label>

      <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
        <span style="font-size:12px;">
          <strong>🔀 {tr("ค่าเริ่มต้นเมื่อสายเน็ตเสริมหลุด (Multi-Interface Fallback):", "Default fallback when a pinned NIC drops:")}</strong>
        </span>
        <select bind:value={defaultFailMode} style="min-width:260px;">
          <option value="auto_failover">
            {tr("Auto-Failover — สลับกลับเน็ตหลักอัตโนมัติ (แนะนำ)", "Auto-Failover — Reroute to default NIC (Recommended)")}
          </option>
          <option value="strict_kill_switch">
            {tr("Strict Kill-Switch — ตัดเน็ตโปรแกรมนั้นทันทีห้ามรั่ว", "Strict Kill-Switch — Block traffic immediately (No leak)")}
          </option>
        </select>
      </div>
    </div>

    <div class="row" style="justify-content:space-between; margin-top:4px;">
      <button type="button" class="sm" disabled={busy} onclick={skipWizard}>
        {tr("ข้ามไปก่อน", "Skip for Now")}
      </button>
      <button type="button" class="primary" disabled={busy} onclick={applySetup}>
        {busy
          ? tr("กำลังตั้งค่า...", "Applying setup...")
          : tr("✓ บันทึกและเริ่มใช้งาน PacketWeir", "✓ Save & Start PacketWeir")}
      </button>
    </div>
  </div>
</div>

<style>
  .wizard-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(4, 8, 15, 0.84);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 1000;
  }
  .wizard-card {
    width: 640px;
    max-width: 94vw;
    max-height: 92vh;
    overflow-y: auto;
    background: var(--bg-1);
    border: 1px solid var(--cyan);
    border-radius: 12px;
    padding: 18px;
    box-shadow: 0 18px 50px rgba(0, 0, 0, 0.72);
    gap: 12px;
  }
  .choice-grid {
    display: grid;
    grid-template-columns: 1fr;
    gap: 8px;
  }
  .choice-card {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 4px;
    padding: 10px 12px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    border-radius: 8px;
    width: 100%;
  }
  .choice-card:hover {
    border-color: var(--border-hi);
    background: var(--bg-2);
  }
  .choice-card.selected {
    border-color: var(--cyan);
    background: rgba(34, 211, 238, 0.1);
  }
</style>
