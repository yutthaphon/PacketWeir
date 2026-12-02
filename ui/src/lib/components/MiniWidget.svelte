<script lang="ts">
  import type { TelemetrySnapshot } from "../types";
  import { formatSpeed } from "../format";
  import { api } from "../api";
  import { profileLabel, tr } from "../i18n.svelte";
  import SpeedCanvas from "./SpeedCanvas.svelte";

  let { snapshot }: { snapshot: TelemetrySnapshot | null } = $props();

  let primaryPing = $derived.by(() => {
    const nics = (snapshot?.interfaces ?? []).filter(
      (i) => i.oper_up && i.if_type !== "loopback" && i.latency_ms !== null
    );
    const def = nics.find((i) => i.is_default_route) ?? nics[0];
    return def?.latency_ms ?? null;
  });

  async function toggleGaming() {
    if (!snapshot) return;
    await api.setGamingMode(!snapshot.status.gaming_mode);
  }

  async function togglePause() {
    if (!snapshot) return;
    const next = snapshot.status.engine_mode === "paused" ? "standard_full" : "paused";
    await api.setEngineMode(next);
  }

  async function openMain() {
    await api.openMainWindow();
  }

  async function closeWidget() {
    await api.toggleMiniWidget();
  }
</script>

<div class="mini-wrap" data-tauri-drag-region>
  <div class="row" style="justify-content:space-between; margin-bottom:4px;" data-tauri-drag-region>
    <div class="row" style="gap:6px;" data-tauri-drag-region>
      <strong style="color:var(--cyan); font-size:12px;" data-tauri-drag-region>◈ PacketWeir</strong>
      {#if snapshot}
        <span class="badge muted" style="font-size:10px;" data-tauri-drag-region>
          {profileLabel(snapshot.status.active_profile)}
        </span>
        {#if snapshot.status.lockdown_mode}
          <span class="badge rose" style="font-size:10px;" title={tr("ล็อกดาวน์ฉุกเฉิน", "Emergency Lockdown")} data-tauri-drag-region>🔒</span>
        {/if}
      {/if}
    </div>
    <div class="row" style="gap:3px;">
      <button
        class="sm {snapshot?.status.gaming_mode ? 'success' : ''}"
        title={tr("โหมดเล่นเกม (Gaming QoS)", "Gaming QoS Mode")}
        onclick={toggleGaming}
      >
        🎮
      </button>
      <button
        class="sm {snapshot?.status.engine_mode === 'paused' ? 'danger' : ''}"
        title={tr("พัก / ทำงานต่อ", "Pause / Resume")}
        onclick={togglePause}
      >
        {snapshot?.status.engine_mode === "paused" ? "▶" : "⏸"}
      </button>
      <button class="sm" title={tr("เปิดหน้าต่างหลัก", "Open Main Window")} onclick={openMain}>⤢</button>
      <button class="sm danger" title={tr("ปิดมินิวิดเจ็ต", "Close Mini Widget")} onclick={closeWidget}>✕</button>
    </div>
  </div>

  <div class="row mono" style="justify-content:space-between; font-size:12px; font-weight:600; margin-bottom:4px;" data-tauri-drag-region>
    <span style="color:var(--cyan);" data-tauri-drag-region>↓ {formatSpeed(snapshot?.global_down_bps ?? 0)}</span>
    <span style="color:var(--emerald);" data-tauri-drag-region>↑ {formatSpeed(snapshot?.global_up_bps ?? 0)}</span>
    {#if primaryPing !== null}
      <span
        style="font-size:11px; color:{primaryPing < 60 ? 'var(--emerald)' : primaryPing < 150 ? 'var(--amber)' : 'var(--rose)'};"
        data-tauri-drag-region
      >
        {primaryPing}ms
      </span>
    {/if}
  </div>

  <SpeedCanvas samples={snapshot?.speed_history_60s ?? []} height={56} compact={true} />
</div>

<style>
  .mini-wrap {
    width: 100vw;
    height: 100vh;
    padding: 8px 10px;
    background: #080d14;
    border: 1px solid var(--border-hi);
    border-radius: 8px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
</style>
