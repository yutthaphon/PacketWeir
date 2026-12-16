<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import type { UnlistenFn } from "@tauri-apps/api/event";
  import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
  import type {
    EngineSettings,
    InteractiveVerdictChoice,
    InterfaceBinding,
    PromptScope,
    TelemetrySnapshot,
    UpdateCheckResult,
  } from "./lib/types";
  import { api } from "./lib/api";
  import {
    APP_VERSION,
    engineModeLabel,
    i18n,
    profileLabel,
    setLang,
    tr,
  } from "./lib/i18n.svelte";
  import MiniWidget from "./lib/components/MiniWidget.svelte";
  import PromptModal from "./lib/components/PromptModal.svelte";
  import OnboardingWizard from "./lib/components/OnboardingWizard.svelte";
  import LiveMonitor from "./views/LiveMonitor.svelte";
  import FirewallRules from "./views/FirewallRules.svelte";
  import ShaperQos from "./views/ShaperQos.svelte";
  import MultiInterface from "./views/MultiInterface.svelte";
  import DnsAdblock from "./views/DnsAdblock.svelte";
  import SecurityAlerts from "./views/SecurityAlerts.svelte";
  import UsageHistory from "./views/UsageHistory.svelte";
  import SettingsSystem from "./views/SettingsSystem.svelte";
  import AboutApp from "./views/AboutApp.svelte";

  function detectWindowRole(): "widget" | "prompt" | "main" {
    try {
      const lbl = getCurrentWebviewWindow().label;
      if (lbl === "widget") return "widget";
      if (lbl === "prompt") return "prompt";
    } catch {
      // Fallback when running in plain browser dev preview
    }
    const q = new URLSearchParams(window.location.search).get("window");
    if (q === "widget") return "widget";
    if (q === "prompt") return "prompt";
    return "main";
  }

  const windowRole = detectWindowRole();

  let activeTab = $state("live");
  let snapshot = $state.raw<TelemetrySnapshot | null>(null);
  let settings = $state<EngineSettings | null>(null);
  let showWizard = $state(false);
  let bannerMsg = $state<string | null>(null);
  let updateStatus = $state<UpdateCheckResult | null>(null);
  let checkingUpdate = $state(false);
  let dismissedUpdateBanner = $state(false);
  let unlistenPrompts: UnlistenFn | null = null;
  let unlistenLang: UnlistenFn | null = null;
  let unlistenUpdate: UnlistenFn | null = null;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  let pollInFlight = false;
  let destroyed = false;

  async function fetchSnapshotOnce(force = false) {
    if (destroyed || pollInFlight) return;
    if (!force && windowRole === "main" && document.visibilityState === "hidden") {
      return;
    }
    pollInFlight = true;
    try {
      snapshot =
        windowRole === "main"
          ? await api.getSnapshot()
          : await api.getWidgetSnapshot();
    } catch {
      // ignore transient errors or browser preview outside Tauri
    } finally {
      pollInFlight = false;
    }
  }

  function scheduleNextPoll() {
    if (destroyed) return;
    if (pollTimer) clearTimeout(pollTimer);
    const delayMs = windowRole === "widget" ? 1500 : 1200;
    pollTimer = setTimeout(async () => {
      await fetchSnapshotOnce(false);
      scheduleNextPoll();
    }, delayMs);
  }

  function handleVisibilityChange() {
    if (!destroyed && document.visibilityState === "visible") {
      fetchSnapshotOnce(true);
    }
  }

  let navItems = $derived([
    { id: "live", icon: "⚡", label: tr("มอนิเตอร์สด", "Live Monitor") },
    { id: "rules", icon: "🛡", label: tr("ไฟร์วอลล์ & จำลองกฎ", "Firewall & Simulator") },
    { id: "shaper", icon: "🎛", label: tr("ความเร็ว & QoS", "Speed & QoS") },
    { id: "multiwan", icon: "🔀", label: tr("แยกเน็ตหลายสาย", "Multi-Interface") },
    { id: "dns", icon: "🌐", label: tr("DNS & Adblock", "DNS & Adblock") },
    { id: "alerts", icon: "🚨", label: tr("แจ้งเตือน & ปลอดภัย", "Security Alerts") },
    { id: "history", icon: "📊", label: tr("ประวัติใช้งาน", "Usage History") },
    { id: "settings", icon: "⚙", label: tr("ตั้งค่าระบบ", "System Settings") },
    { id: "about", icon: "ℹ", label: tr("เกี่ยวกับ & อัปเดต", "About & Updates") },
  ]);

  let hasUpdate = $derived(
    Boolean(updateStatus?.update_available && updateStatus.latest_version)
  );
  let showUpdateBanner = $derived(
    hasUpdate &&
      !dismissedUpdateBanner &&
      activeTab !== "about" &&
      updateStatus?.latest_version !== (settings?.skipped_update_version ?? null)
  );

  onMount(async () => {
    api.reportWindowReady(windowRole).catch(() => {});
    document.addEventListener("visibilitychange", handleVisibilityChange);
    try {
      const [snap, st] = await Promise.all([
        windowRole === "main" ? api.getSnapshot() : api.getWidgetSnapshot(),
        api.getSettings(),
      ]);
      snapshot = snap;
      settings = st;
      setLang(st.language);
      if (windowRole === "main" && !st.onboarding_completed) {
        showWizard = true;
      }
      if (windowRole === "main") {
        api
          .getUpdateStatus()
          .then((res) => {
            if (res) updateStatus = res;
          })
          .catch(() => {});
      }
    } catch {
      // ignore if launched outside Tauri runtime
    }
    scheduleNextPoll();
    try {
      unlistenPrompts = await api.onPromptsChanged(() => {
        fetchSnapshotOnce(true);
      });
    } catch {
      // ignore outside Tauri
    }
    try {
      unlistenLang = await api.onLangChanged((lang) => {
        setLang(lang);
        if (settings) settings = { ...settings, language: lang };
      });
    } catch {
      // ignore outside Tauri
    }
    if (windowRole === "main") {
      try {
        unlistenUpdate = await api.onUpdateStatus((res) => {
          updateStatus = res;
        });
      } catch {
        // ignore outside Tauri
      }
    }
  });

  async function toggleLockdown() {
    if (!snapshot) return;
    const next = !snapshot.status.lockdown_mode;
    await api.setLockdownMode(next);
    snapshot = await api.getSnapshot();
    if (settings) settings = { ...settings, lockdown_mode: next };
  }

  async function toggleLanguage() {
    const next = i18n.lang === "th" ? "en" : "th";
    setLang(next);
    if (settings) {
      const updated = { ...settings, language: next };
      settings = updated;
      try {
        await api.updateSettings(updated);
      } catch {
        // ignore transient errors
      }
    }
  }

  async function handleCheckUpdates() {
    checkingUpdate = true;
    try {
      const res = await api.checkForUpdates();
      updateStatus = res;
      dismissedUpdateBanner = false;
    } catch (e) {
      updateStatus = {
        current_version: APP_VERSION,
        latest_version: null,
        release_name: null,
        update_available: false,
        release_url: "https://github.com/yutthaphon/PacketWeir/releases",
        download_url: null,
        asset_name: null,
        asset_size_bytes: null,
        portable_download_url: null,
        portable_asset_name: null,
        release_notes: null,
        published_at: null,
        checked_at_unix: Math.floor(Date.now() / 1000),
        error: String(e),
      };
    } finally {
      checkingUpdate = false;
    }
  }

  async function handleToggleAutoCheckUpdates(enabled: boolean) {
    if (!settings) return;
    const updated: EngineSettings = { ...settings, auto_check_updates: enabled };
    settings = updated;
    try {
      await api.updateSettings(updated);
    } catch {
      // ignore transient errors
    }
  }

  async function handleSkipUpdateVersion(ver: string) {
    dismissedUpdateBanner = true;
    if (!settings) return;
    const updated: EngineSettings = { ...settings, skipped_update_version: ver };
    settings = updated;
    try {
      await api.updateSettings(updated);
    } catch {
      // ignore transient errors
    }
  }

  onDestroy(() => {
    destroyed = true;
    document.removeEventListener("visibilitychange", handleVisibilityChange);
    if (pollTimer) clearTimeout(pollTimer);
    if (unlistenPrompts) unlistenPrompts();
    if (unlistenLang) unlistenLang();
    if (unlistenUpdate) unlistenUpdate();
  });

  async function handlePromptAnswer(
    promptId: string,
    choice: InteractiveVerdictChoice,
    options: {
      scope: PromptScope;
      bothDirections: boolean;
      interfaceBinding: InterfaceBinding | null;
    }
  ) {
    await api.answerPrompt(promptId, choice, options);
    snapshot = await api.getSnapshot();
    if (windowRole === "prompt" && (snapshot?.pending_prompts.length ?? 0) === 0) {
      await api.closePromptWindow();
    }
  }

  function handleWizardComplete(updated: EngineSettings, summary: string) {
    settings = updated;
    showWizard = false;
    bannerMsg = summary;
    setTimeout(() => {
      if (bannerMsg === summary) bannerMsg = null;
    }, 5000);
  }
</script>

{#if windowRole === "widget"}
  <MiniWidget {snapshot} />
{:else if windowRole === "prompt"}
  <PromptModal
    prompts={snapshot?.pending_prompts ?? []}
    interfaces={snapshot?.interfaces ?? []}
    defaultFailMode={settings?.default_interface_fail_mode ?? "auto_failover"}
    standalone={true}
    onAnswer={handlePromptAnswer}
  />
{:else}
  <div class="shell">
    <!-- Top Compact Status Bar -->
    <header class="topbar row">
      <div class="row" style="gap:8px;">
        <span class="brand">◈ PacketWeir</span>
        <button
          class="sm mono"
          style="padding:1px 7px; font-size:10px; border-radius:999px;"
          title={tr("เกี่ยวกับโปรแกรมและตรวจหาอัปเดต", "About PacketWeir & Software Updates")}
          onclick={() => (activeTab = "about")}
        >
          v{APP_VERSION}
        </button>
        {#if hasUpdate && updateStatus?.latest_version}
          <button
            class="sm success mono"
            style="padding:1px 7px; font-size:10px; border-radius:999px;"
            title={tr(`มีเวอร์ชันใหม่ v${updateStatus.latest_version} พร้อมใช้งาน`, `New version v${updateStatus.latest_version} available`)}
            onclick={() => (activeTab = "about")}
          >
            ⬇ v{updateStatus.latest_version}
          </button>
        {/if}
        {#if snapshot}
          <span class="badge {snapshot.status.engine_mode === 'paused' ? 'rose' : snapshot.status.engine_mode === 'game_safe_wfp_only' ? 'green' : 'cyan'}">
            {engineModeLabel(snapshot.status.engine_mode)}
          </span>
          <span class="badge muted">{profileLabel(snapshot.status.active_profile)}</span>
          {#if snapshot.status.lockdown_mode}
            <span class="badge rose" title={tr("เปิดโหมดล็อกดาวน์ฉุกเฉิน: อนุญาตเฉพาะแอป VIP", "Emergency Lockdown Active: VIP Apps Only")}>
              🔒 {tr("ล็อกดาวน์", "LOCKDOWN")}
            </span>
          {/if}
          {#if settings?.ask_mode_unknown_apps}
            <span class="badge amber" title={tr("กำลังเปิดโหมดถามก่อนเชื่อมต่อ (Ask Mode)", "Interactive Ask Mode is active")}>
              {tr("โหมดถามก่อน", "ASK MODE")}
            </span>
          {/if}
          {#if snapshot.status.privilege !== "administrator"}
            <span
              class="badge amber"
              title={tr("รันเป็นโหมดมอนิเตอร์ — คลิกตั้งค่าระบบเพื่อติดตั้ง Service สิทธิ์ Admin", "Running in Monitor Mode — open System Settings to install the Admin Service")}
            >
              {tr("โหมดมอนิเตอร์ (ไม่ใช่ Admin)", "Monitor Mode (Non-Admin)")}
            </span>
          {/if}
        {/if}
      </div>

      <div class="row" style="gap:6px;">
        {#if snapshot}
          <span class="mono muted" style="font-size:11px;">
            RAM {(snapshot.status.process_ram_kb / 1024).toFixed(1)} MB · {snapshot.status.filter_entry_count.toLocaleString()} {tr("รายการกรอง", "filters")}
          </span>
          <button
            class="sm {snapshot.status.lockdown_mode ? 'danger' : ''}"
            title={tr("ล็อกดาวน์อินเทอร์เน็ตฉุกเฉิน (อนุญาตเฉพาะแอป ⭐ VIP)", "Emergency Internet Lockdown (VIP Apps Only)")}
            onclick={toggleLockdown}
          >
            🔒 {snapshot.status.lockdown_mode ? tr("ปลดล็อกดาวน์", "Unlock") : tr("ล็อกดาวน์", "Lockdown")}
          </button>
          <button
            class="sm {snapshot.status.gaming_mode ? 'success' : ''}"
            onclick={() => api.setGamingMode(!snapshot!.status.gaming_mode)}
          >
            🎮 {tr("โหมดเกม", "Gaming")} {snapshot.status.gaming_mode ? tr("เปิด", "ON") : tr("ปิด", "OFF")}
          </button>
        {/if}
        <button
          class="sm"
          title={tr("สลับภาษา ไทย / English", "Switch Language TH / EN")}
          onclick={toggleLanguage}
        >
          🌐 {i18n.lang === "th" ? "ไทย (TH)" : "English (EN)"}
        </button>
        <button class="sm" onclick={() => api.toggleMiniWidget()}>
          ⧉ {tr("มินิวิดเจ็ต", "Mini Widget")}
        </button>
      </div>
    </header>

    {#if showUpdateBanner && updateStatus?.latest_version}
      <div class="badge green" style="border-radius:0; padding:6px 12px; justify-content:space-between; gap:8px; flex-wrap:wrap;">
        <span>
          ⬇ <strong>{tr(`พบเวอร์ชันใหม่ PacketWeir v${updateStatus.latest_version} พร้อมใช้งาน`, `New PacketWeir v${updateStatus.latest_version} is available`)}</strong>
          <span class="muted" style="margin-left:6px;">
            ({tr(`เวอร์ชันปัจจุบัน v${updateStatus.current_version}`, `Current: v${updateStatus.current_version}`)})
          </span>
        </span>
        <div class="row" style="gap:6px;">
          <button class="sm primary" onclick={() => (activeTab = "about")}>
            {tr("ดูรายละเอียด & ดาวน์โหลด", "View & Download")}
          </button>
          <button class="sm" onclick={() => handleSkipUpdateVersion(updateStatus!.latest_version!)}>
            {tr("ข้ามเวอร์ชันนี้", "Skip")}
          </button>
          <button class="sm" onclick={() => (dismissedUpdateBanner = true)}>✕</button>
        </div>
      </div>
    {/if}

    {#if bannerMsg}
      <div class="badge green" style="border-radius:0; padding:6px 12px; justify-content:space-between;">
        <span>✓ {bannerMsg}</span>
        <button class="sm" onclick={() => (bannerMsg = null)}>✕</button>
      </div>
    {/if}

    <div class="body-area">
      <!-- Compact Sidebar -->
      <aside class="sidebar">
        {#each navItems as item}
          <button
            class="nav-btn {activeTab === item.id ? 'active' : ''}"
            onclick={() => (activeTab = item.id)}
          >
            <span>{item.icon}</span>
            <span class="grow" style="text-align:left;">{item.label}</span>
            {#if item.id === "alerts" && (snapshot?.unread_alert_count ?? 0) > 0}
              <span class="badge rose" style="font-size:10px; padding:0 5px;">
                {snapshot?.unread_alert_count}
              </span>
            {:else if item.id === "about" && hasUpdate}
              <span class="badge green mono" style="font-size:9.5px; padding:0 5px;">
                NEW
              </span>
            {/if}
          </button>
        {/each}
      </aside>

      <!-- Active View -->
      <main class="content">
        {#if activeTab === "live"}
          <LiveMonitor {snapshot} onNavigate={(t) => (activeTab = t)} />
        {:else if activeTab === "rules"}
          <FirewallRules {snapshot} />
        {:else if activeTab === "shaper"}
          <ShaperQos />
        {:else if activeTab === "multiwan"}
          <MultiInterface {snapshot} />
        {:else if activeTab === "dns"}
          <DnsAdblock />
        {:else if activeTab === "alerts"}
          <SecurityAlerts unreadCount={snapshot?.unread_alert_count ?? 0} />
        {:else if activeTab === "history"}
          <UsageHistory />
        {:else if activeTab === "settings"}
          <SettingsSystem
            {snapshot}
            onOpenWizard={() => (showWizard = true)}
            onSettingsSaved={(st) => (settings = st)}
          />
        {:else if activeTab === "about"}
          <AboutApp
            {settings}
            {updateStatus}
            {checkingUpdate}
            onCheckUpdates={handleCheckUpdates}
            onToggleAutoCheck={handleToggleAutoCheckUpdates}
          />
        {/if}
      </main>
    </div>

    {#if showWizard && settings}
      <OnboardingWizard {settings} onComplete={handleWizardComplete} />
    {/if}

    <PromptModal
      prompts={snapshot?.pending_prompts ?? []}
      interfaces={snapshot?.interfaces ?? []}
      defaultFailMode={settings?.default_interface_fail_mode ?? "auto_failover"}
      onAnswer={handlePromptAnswer}
    />
  </div>
{/if}

<style>
  .shell {
    display: flex;
    flex-direction: column;
    height: 100vh;
    width: 100vw;
    overflow: hidden;
  }
  .topbar {
    height: 42px;
    padding: 0 12px;
    background: var(--bg-1);
    border-bottom: 1px solid var(--border);
    justify-content: space-between;
    flex-shrink: 0;
  }
  .brand {
    font-weight: 800;
    font-size: 15px;
    letter-spacing: 0.4px;
    color: var(--cyan);
  }
  .body-area {
    display: flex;
    flex: 1;
    min-height: 0;
  }
  .sidebar {
    width: 192px;
    background: var(--bg-1);
    border-right: 1px solid var(--border);
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    flex-shrink: 0;
  }
  .nav-btn {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 8px 10px;
    background: transparent;
    border: 1px solid transparent;
    color: var(--text-1);
    font-size: 12.5px;
  }
  .nav-btn:hover {
    background: var(--bg-2);
    color: var(--text-0);
  }
  .nav-btn.active {
    background: rgba(34, 211, 238, 0.12);
    border-color: rgba(34, 211, 238, 0.35);
    color: var(--cyan);
    font-weight: 600;
  }
  .content {
    flex: 1;
    min-width: 0;
    min-height: 0;
    display: flex;
    flex-direction: column;
    padding: 10px;
    overflow: hidden;
  }
</style>
