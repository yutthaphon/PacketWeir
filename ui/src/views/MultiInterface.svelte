<script lang="ts">
  import { onMount } from "svelte";
  import type {
    AppSelector,
    EngineSettings,
    InterfaceFailMode,
    StaleReason,
    StaleScanReport,
    TelemetrySnapshot,
    TrafficPolicy,
  } from "../lib/types";
  import { api } from "../lib/api";
  import { formatLinkMbps, formatSpeed, newUuid } from "../lib/format";
  import { staleReasonLabel, tr } from "../lib/i18n.svelte";

  type WanSubTab = "interfaces" | "bindings";
  type NicSortKey = "status" | "ping" | "speed" | "link" | "name";
  type BindSortKey = "name" | "interface" | "fail_mode";

  let { snapshot }: { snapshot: TelemetrySnapshot | null } = $props();

  let activeSubTab = $state<WanSubTab>("interfaces");
  let policies = $state.raw<TrafficPolicy[]>([]);
  let staleScan = $state.raw<StaleScanReport | null>(null);
  let settings = $state<EngineSettings | null>(null);
  let editingBinding = $state<TrafficPolicy | null>(null);
  let exePath = $state("");
  let selectedIfIdx = $state<number>(0);
  let failMode = $state<InterfaceFailMode>("auto_failover");
  let maxLatencyMs = $state(350);
  let maxLossPct = $state(25);
  let msg = $state<string | null>(null);
  let showCleanConfirm = $state(false);
  let cleaningStale = $state(false);

  // Interface sub-tab filters & order
  let nicSearch = $state("");
  let nicFilter = $state<"all" | "up" | "down" | "default" | "metered">("all");
  let nicSortKey = $state<NicSortKey>("status");
  let nicSortDir = $state<"asc" | "desc">("desc");

  // Bindings sub-tab filters & order
  let bindSearch = $state("");
  let bindModeFilter = $state<"all" | InterfaceFailMode | "missing">("all");
  let bindSortKey = $state<BindSortKey>("name");
  let bindSortDir = $state<"asc" | "desc">("asc");

  let interfaces = $derived(
    (snapshot?.interfaces ?? []).filter((i) => i.if_type !== "loopback")
  );
  let boundPolicies = $derived(policies.filter((p) => p.interface_binding !== null));

  function selectorText(sel: AppSelector): string {
    if (sel.kind === "exe_path") return sel.path;
    if (sel.kind === "service") return `svchost [${sel.service_name}]`;
    if (sel.kind === "package") return `UWP: ${sel.family_name}`;
    return "*";
  }

  function selectorsEqual(a: AppSelector, b: AppSelector): boolean {
    if (a.kind !== b.kind) return false;
    if (a.kind === "any") return true;
    if (a.kind === "exe_path" && b.kind === "exe_path") {
      return a.path.toLowerCase() === b.path.toLowerCase();
    }
    if (a.kind === "service" && b.kind === "service") {
      return (
        a.service_name.toLowerCase() === b.service_name.toLowerCase() &&
        a.exe_path.toLowerCase() === b.exe_path.toLowerCase()
      );
    }
    if (a.kind === "package" && b.kind === "package") {
      return a.family_name.toLowerCase() === b.family_name.toLowerCase();
    }
    return false;
  }

  let visibleInterfaces = $derived.by(() => {
    const q = nicSearch.trim().toLowerCase();
    const filtered = interfaces.filter((nic) => {
      if (nicFilter === "up" && !nic.oper_up) return false;
      if (nicFilter === "down" && nic.oper_up) return false;
      if (nicFilter === "default" && !nic.is_default_route) return false;
      if (nicFilter === "metered" && !nic.is_metered) return false;
      if (q) {
        const hay = `${nic.friendly_name} ${nic.description} ${nic.if_type} ${nic.ipv4_addrs.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const mul = nicSortDir === "desc" ? -1 : 1;
    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (nicSortKey === "status") {
        const scoreA = (a.is_default_route ? 4 : 0) + (a.oper_up ? 2 : 0);
        const scoreB = (b.is_default_route ? 4 : 0) + (b.oper_up ? 2 : 0);
        cmp = scoreA - scoreB;
      } else if (nicSortKey === "ping") {
        const pa = a.latency_ms ?? 999999;
        const pb = b.latency_ms ?? 999999;
        cmp = pa - pb;
      } else if (nicSortKey === "speed") {
        cmp = (a.rx_rate_bps + a.tx_rate_bps) - (b.rx_rate_bps + b.tx_rate_bps);
      } else if (nicSortKey === "link") {
        cmp = a.link_speed_bps - b.link_speed_bps;
      } else {
        cmp = a.friendly_name.localeCompare(b.friendly_name);
      }
      if (cmp !== 0) return cmp * mul;
      return a.friendly_name.localeCompare(b.friendly_name);
    });
  });

  let stalePolicyReasons = $derived.by(() => {
    const map = new Map<string, StaleReason>();
    for (const item of staleScan?.items ?? []) {
      if (item.kind === "traffic_policy") {
        map.set(item.id, item.reason);
      }
    }
    return map;
  });

  let staleBoundPolicies = $derived(boundPolicies.filter((p) => stalePolicyReasons.has(p.id)));

  let visibleBindings = $derived.by(() => {
    const q = bindSearch.trim().toLowerCase();
    const filtered = boundPolicies.filter((p) => {
      if (bindModeFilter === "missing") {
        if (!stalePolicyReasons.has(p.id)) return false;
      } else if (bindModeFilter !== "all" && p.interface_binding?.fail_mode !== bindModeFilter) {
        return false;
      }
      if (q) {
        const target = selectorText(p.app_selector);
        const ifName = p.interface_binding?.interface_name ?? "";
        if (
          !p.name.toLowerCase().includes(q) &&
          !target.toLowerCase().includes(q) &&
          !ifName.toLowerCase().includes(q)
        ) {
          return false;
        }
      }
      return true;
    });

    const mul = bindSortDir === "asc" ? 1 : -1;
    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (bindSortKey === "interface") {
        cmp = (a.interface_binding?.interface_name ?? "").localeCompare(
          b.interface_binding?.interface_name ?? ""
        );
      } else if (bindSortKey === "fail_mode") {
        cmp = (a.interface_binding?.fail_mode ?? "").localeCompare(
          b.interface_binding?.fail_mode ?? ""
        );
      } else {
        cmp = a.name.localeCompare(b.name);
      }
      if (cmp !== 0) return cmp * mul;
      return a.name.localeCompare(b.name);
    });
  });

  function toggleBindSort(key: BindSortKey) {
    if (bindSortKey === key) {
      bindSortDir = bindSortDir === "asc" ? "desc" : "asc";
    } else {
      bindSortKey = key;
      bindSortDir = "asc";
    }
  }

  function bindSortIndicator(key: BindSortKey): string {
    if (bindSortKey !== key) return "";
    return bindSortDir === "desc" ? " ▼" : " ▲";
  }

  async function refresh() {
    const [pols, st, scan] = await Promise.all([
      api.listPolicies(),
      api.getSettings(),
      api.scanStaleTargets(),
    ]);
    policies = pols;
    settings = st;
    staleScan = scan;
    if (!editingBinding) {
      failMode = st.default_interface_fail_mode ?? "auto_failover";
    }
    maxLatencyMs = st.failover_max_latency_ms ?? 350;
    maxLossPct = st.failover_max_loss_pct ?? 25;
    if (selectedIfIdx === 0 && interfaces.length > 0) {
      selectedIfIdx = interfaces[0].if_index;
    }
  }

  async function openCleanStaleFlow() {
    const scan = await api.scanStaleTargets();
    staleScan = scan;
    const staleIds = new Set(scan.stale_policy_ids);
    const matching = boundPolicies.filter((p) => staleIds.has(p.id));
    if (matching.length === 0) {
      showCleanConfirm = false;
      msg = tr(
        "ตรวจสอบแล้ว — รายการผูกสายเน็ตทั้งหมดชี้ไปยังแอปที่ยังติดตั้งอยู่ครบถ้วน",
        "Verified — all interface bindings point to installed apps"
      );
      return;
    }
    bindModeFilter = "missing";
    showCleanConfirm = true;
  }

  async function confirmCleanStaleBindings() {
    cleaningStale = true;
    try {
      const visibleIds = visibleBindings
        .filter((p) => stalePolicyReasons.has(p.id))
        .map((p) => p.id);
      const ids = visibleIds.length > 0 ? visibleIds : staleBoundPolicies.map((p) => p.id);
      const res = await api.cleanStaleTargets({ policy_ids: ids });
      showCleanConfirm = false;
      if (bindModeFilter === "missing") bindModeFilter = "all";
      msg = tr(
        `ลบการผูกสายเน็ตของแอปที่ไม่มีอยู่แล้ว ${res.deleted_policies} รายการแล้ว`,
        `Removed ${res.deleted_policies} stale interface bindings for uninstalled apps`
      );
      await refresh();
    } finally {
      cleaningStale = false;
    }
  }

  onMount(refresh);

  function startEditBinding(p: TrafficPolicy) {
    editingBinding = p;
    exePath = p.app_selector.kind === "exe_path" ? p.app_selector.path : selectorText(p.app_selector);
    selectedIfIdx = p.interface_binding?.interface_index ?? (interfaces[0]?.if_index ?? 0);
    failMode = p.interface_binding?.fail_mode ?? settings?.default_interface_fail_mode ?? "auto_failover";
    activeSubTab = "bindings";
  }

  function cancelEditBinding() {
    editingBinding = null;
    exePath = "";
    failMode = settings?.default_interface_fail_mode ?? "auto_failover";
  }

  async function toggleSmartQualityFailover() {
    if (!settings) return;
    const updated: EngineSettings = {
      ...settings,
      smart_quality_failover: !settings.smart_quality_failover,
      failover_max_latency_ms: Number(maxLatencyMs) || 350,
      failover_max_loss_pct: Number(maxLossPct) || 25,
    };
    await api.updateSettings(updated);
    settings = updated;
    msg = updated.smart_quality_failover
      ? tr(
          `เปิด Smart Quality Auto-Failover แล้ว (ปิง ≥ ${updated.failover_max_latency_ms}ms หรือ Loss ≥ ${updated.failover_max_loss_pct}%)`,
          `Enabled Smart Quality Auto-Failover (Ping ≥ ${updated.failover_max_latency_ms}ms or Loss ≥ ${updated.failover_max_loss_pct}%)`
        )
      : tr("ปิด Smart Quality Auto-Failover แล้ว", "Disabled Smart Quality Auto-Failover");
  }

  async function saveQualityThresholds() {
    if (!settings) return;
    const updated: EngineSettings = {
      ...settings,
      failover_max_latency_ms: Math.max(50, Number(maxLatencyMs) || 350),
      failover_max_loss_pct: Math.max(1, Math.min(100, Number(maxLossPct) || 25)),
    };
    await api.updateSettings(updated);
    settings = updated;
    msg = tr(
      `บันทึกเกณฑ์คุณภาพสายเน็ตแล้ว (ปิงสูงสุด ${updated.failover_max_latency_ms}ms · Loss สูงสุด ${updated.failover_max_loss_pct}%)`,
      `Saved NIC quality thresholds (Max Ping ${updated.failover_max_latency_ms}ms · Max Loss ${updated.failover_max_loss_pct}%)`
    );
  }

  async function setGlobalDefaultFailMode(mode: InterfaceFailMode) {
    if (!settings) return;
    const updated: EngineSettings = {
      ...settings,
      default_interface_fail_mode: mode,
    };
    await api.updateSettings(updated);
    settings = updated;
    failMode = mode;
    msg =
      mode === "auto_failover"
        ? tr(
            "ตั้งค่าเริ่มต้นเมื่อสายเน็ตเสริมหลุดเป็น Auto-Failover (สลับกลับเน็ตหลักอัตโนมัติ) แล้ว",
            "Set default fallback mode to Auto-Failover (reroute to default NIC)"
          )
        : tr(
            "ตั้งค่าเริ่มต้นเมื่อสายเน็ตเสริมหลุดเป็น Strict Kill-Switch (ตัดเน็ตห้ามรั่ว) แล้ว",
            "Set default fallback mode to Strict Kill-Switch (block traffic on drop)"
          );
  }

  async function bindApp() {
    const nic = interfaces.find((i) => i.if_index === Number(selectedIfIdx));
    if ((!exePath.trim() && !editingBinding) || !nic) return;

    const app_selector: AppSelector =
      editingBinding && editingBinding.app_selector.kind !== "exe_path"
        ? editingBinding.app_selector
        : { kind: "exe_path", path: exePath.trim() };

    const existing =
      editingBinding ?? policies.find((p) => selectorsEqual(p.app_selector, app_selector)) ?? null;

    const shortName =
      app_selector.kind === "exe_path"
        ? app_selector.path.split("\\").pop() || app_selector.path
        : selectorText(app_selector);
    const isEditing = editingBinding !== null;

    await api.upsertPolicy({
      id: existing?.id ?? newUuid(),
      name: existing?.name ?? `${shortName} → ${nic.friendly_name}`,
      enabled: existing?.enabled ?? true,
      app_selector,
      priority: existing?.priority ?? "normal",
      dscp_marking: existing?.dscp_marking ?? false,
      max_upload_bps: existing?.max_upload_bps ?? null,
      max_download_bps: existing?.max_download_bps ?? null,
      quota: existing?.quota ?? null,
      interface_binding: {
        interface_luid: nic.luid,
        interface_index: nic.if_index,
        interface_name: nic.friendly_name,
        fail_mode: failMode,
        currently_failed_over: false,
      },
      dns_policy: existing?.dns_policy ?? null,
      match_child_processes: existing?.match_child_processes ?? false,
    });
    cancelEditBinding();
    msg = isEditing
      ? tr(
          `อัปเดตการผูกสายเน็ตของ ${shortName} เป็น '${nic.friendly_name}' (${failMode === "auto_failover" ? "Auto-Failover" : "Strict Kill-Switch"}) แล้ว`,
          `Updated ${shortName} binding to '${nic.friendly_name}' (${failMode === "auto_failover" ? "Auto-Failover" : "Strict Kill-Switch"})`
        )
      : tr(
          `ผูก ${shortName} ออกทาง '${nic.friendly_name}' (${failMode === "auto_failover" ? "Auto-Failover" : "Strict Kill-Switch"}) แล้ว`,
          `Bound ${shortName} to '${nic.friendly_name}' (${failMode === "auto_failover" ? "Auto-Failover" : "Strict Kill-Switch"})`
        );
    await refresh();
  }

  async function unbindPolicy(pol: TrafficPolicy) {
    if (editingBinding?.id === pol.id) {
      cancelEditBinding();
    }
    const hasOther =
      pol.max_download_bps !== null ||
      pol.max_upload_bps !== null ||
      pol.priority !== "normal" ||
      pol.quota !== null ||
      pol.dns_policy !== null;
    if (hasOther) {
      await api.upsertPolicy({
        ...pol,
        interface_binding: null,
      });
    } else {
      await api.deletePolicy(pol.id);
    }
    msg = tr(`ปลดการผูกสายเน็ตของ ${pol.name} แล้ว`, `Unbound interface for ${pol.name}`);
    await refresh();
  }

  async function togglePolicyFailMode(pol: TrafficPolicy) {
    if (!pol.interface_binding) return;
    const nextMode: InterfaceFailMode =
      pol.interface_binding.fail_mode === "auto_failover"
        ? "strict_kill_switch"
        : "auto_failover";
    await api.upsertPolicy({
      ...pol,
      interface_binding: {
        ...pol.interface_binding,
        fail_mode: nextMode,
      },
    });
    msg = tr(
      `สลับโหมดสายหลุดของ ${pol.name} เป็น ${nextMode === "auto_failover" ? "Auto-Failover" : "Strict Kill-Switch"} แล้ว`,
      `Switched fail mode for ${pol.name} to ${nextMode === "auto_failover" ? "Auto-Failover" : "Strict Kill-Switch"}`
    );
    await refresh();
  }
</script>

<div class="view-shell">
  <!-- Sub-Tabs -->
  <div class="subtabs">
    <button
      class="subtab-btn {activeSubTab === 'interfaces' ? 'active' : ''}"
      onclick={() => (activeSubTab = "interfaces")}
    >
      📡 {tr("การ์ดเครือข่าย & สลับสายอัตโนมัติ", "Interfaces & Auto-Failover")}
      <span class="badge muted">{interfaces.length}</span>
    </button>
    <button
      class="subtab-btn {activeSubTab === 'bindings' ? 'active' : ''}"
      onclick={() => (activeSubTab = "bindings")}
    >
      🔀 {tr("แอปที่ผูกสายเน็ต (Pinned Apps)", "Pinned Apps")}
      <span class="badge muted">{boundPolicies.length}</span>
    </button>
  </div>

  {#if msg}
    <div class="badge green" style="padding:6px 10px; justify-content:space-between;">
      <span>✓ {msg}</span>
      <button class="sm" onclick={() => (msg = null)}>✕</button>
    </div>
  {/if}

  {#if activeSubTab === "interfaces"}
    <!-- Global Default Fallback & Smart Quality Auto-Failover -->
    <div class="card col" style="border-color:rgba(34, 211, 238, 0.35);">
      <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:8px;">
        <div>
          <strong>🛡 {tr("นโยบายเริ่มต้นเมื่อสายเน็ตเสริมหลุด (Default Fallback Policy)", "Default Fallback Policy on NIC Disconnect")}</strong>
          <div class="muted" style="font-size:11.5px;">
            {tr(
              "กำหนดพฤติกรรมมาตรฐานเมื่อสายเน็ตที่ผูกไว้ (5G / LAN2 / VPN) ขาดการเชื่อมต่อ",
              "Choose default behavior when a pinned NIC (5G / LAN2 / VPN) disconnects."
            )}
          </div>
        </div>
        <div class="row" style="gap:6px; flex-wrap:wrap;">
          <button
            class="sm {settings?.default_interface_fail_mode !== 'strict_kill_switch' ? 'primary' : ''}"
            onclick={() => setGlobalDefaultFailMode("auto_failover")}
          >
            🔄 {tr("Auto-Failover (สลับกลับเน็ตหลัก)", "Auto-Failover (Default NIC)")}
          </button>
          <button
            class="sm {settings?.default_interface_fail_mode === 'strict_kill_switch' ? 'danger' : ''}"
            onclick={() => setGlobalDefaultFailMode("strict_kill_switch")}
          >
            🔒 {tr("Strict Kill-Switch (ตัดเน็ตห้ามรั่ว)", "Strict Kill-Switch (Block)")}
          </button>
        </div>
      </div>

      {#if settings}
        <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:8px; padding-top:8px; border-top:1px solid var(--border); margin-top:2px;">
          <label class="row" style="cursor:pointer; font-size:12px;">
            <input
              type="checkbox"
              checked={settings.smart_quality_failover}
              onchange={toggleSmartQualityFailover}
            />
            <strong>⚡ Smart Quality Auto-Failover</strong>
            <span class="muted">
              {tr(
                "(สลับสายอัตโนมัติเมื่อ Ping หรือ Packet Loss เกินเกณฑ์)",
                "(Auto-reroute when Ping or Packet Loss exceeds thresholds)"
              )}
            </span>
          </label>
          <div class="row" style="gap:6px; font-size:12px;">
            <span class="muted">{tr("ปิงสูงสุด (ms):", "Max Ping (ms):")}</span>
            <input type="number" bind:value={maxLatencyMs} style="width:74px;" />
            <span class="muted">{tr("Loss สูงสุด (%):", "Max Loss (%):")}</span>
            <input type="number" bind:value={maxLossPct} style="width:68px;" />
            <button class="sm primary" onclick={saveQualityThresholds}>{tr("บันทึกเกณฑ์", "Save Thresholds")}</button>
          </div>
        </div>
      {/if}
    </div>

    <!-- Interface Filter & Order Toolbar -->
    <div class="card filter-bar">
      <input
        style="min-width:190px; flex:1; max-width:280px;"
        placeholder={tr("ค้นหาชื่อ Adapter, รุ่นการ์ด หรือ IP...", "Search NIC name, adapter, or IP...")}
        bind:value={nicSearch}
      />
      <select bind:value={nicFilter}>
        <option value="all">{tr("สถานะ: ทั้งหมด", "Status: All")}</option>
        <option value="up">{tr("ออนไลน์ (UP)", "Online (UP)")}</option>
        <option value="down">{tr("ออฟไลน์ (DOWN)", "Offline (DOWN)")}</option>
        <option value="default">{tr("เน็ตหลัก (Default GW)", "Default Gateway")}</option>
        <option value="metered">{tr("คิดตามปริมาณ (Metered)", "Metered")}</option>
      </select>
      <select bind:value={nicSortKey}>
        <option value="status">{tr("เรียง: สถานะ / เน็ตหลัก", "Order: Status / Default")}</option>
        <option value="ping">{tr("เรียง: ค่า Ping ต่ำสุด", "Order: Ping Latency")}</option>
        <option value="speed">{tr("เรียง: ความเร็วใช้งานปัจจุบัน", "Order: Active Speed")}</option>
        <option value="link">{tr("เรียง: Link Speed การ์ด", "Order: Link Speed")}</option>
        <option value="name">{tr("เรียง: ชื่อ Adapter (A–Z)", "Order: Name (A–Z)")}</option>
      </select>
      <button
        class="sm"
        onclick={() => (nicSortDir = nicSortDir === "desc" ? "asc" : "desc")}
        title={tr("สลับทิศทางการเรียง", "Toggle sort direction")}
      >
        {nicSortDir === "desc" ? "▼" : "▲"}
      </button>
      <span class="muted mono" style="margin-left:auto; font-size:11px;">
        {visibleInterfaces.length} / {interfaces.length}
      </span>
    </div>

    <!-- Scrollable NIC Cards Grid -->
    <div class="view-scroll">
      <div class="nic-grid">
        {#each visibleInterfaces as nic (nic.if_index)}
          <div class="card col" style="gap:5px; border-color:{nic.oper_up ? 'var(--border-hi)' : 'var(--border)'};">
            <div class="row" style="justify-content:space-between;">
              <strong class="truncate">{nic.friendly_name}</strong>
              <span class="badge {nic.oper_up ? 'green' : 'rose'}">
                {nic.oper_up ? tr("ออนไลน์", "UP") : tr("ออฟไลน์", "DOWN")}
              </span>
            </div>
            <div class="muted truncate" style="font-size:11px;">{nic.description}</div>
            <div class="row" style="gap:6px; flex-wrap:wrap;">
              <span class="badge cyan">{nic.if_type.toUpperCase()}</span>
              <span class="badge muted">{formatLinkMbps(nic.link_speed_bps)}</span>
              {#if nic.is_default_route}<span class="badge green">{tr("เน็ตหลัก", "DEFAULT GW")}</span>{/if}
              {#if nic.is_metered}<span class="badge amber">{tr("คิดตามปริมาณ", "METERED")}</span>{/if}
            </div>
            <div class="mono" style="font-size:11px;">
              IPv4: {nic.ipv4_addrs.join(", ") || "-"}
            </div>
            <div class="row mono" style="gap:6px; font-size:11px; flex-wrap:wrap;">
              {#if nic.latency_ms !== null}
                <span class="badge {nic.latency_ms < 60 ? 'green' : nic.latency_ms < 150 ? 'amber' : 'rose'}">
                  {tr("ปิง", "Ping")} {nic.latency_ms} ms
                </span>
              {:else}
                <span class="badge muted">{tr("ปิง -", "Ping -")}</span>
              {/if}
              <span class="muted">{tr("แกว่ง", "Jitter")} {nic.jitter_ms !== null ? `${nic.jitter_ms}ms` : "-"}</span>
              <span style="color:{nic.packet_loss_pct > 0 ? 'var(--rose)' : 'var(--text-2)'};">
                {tr("สูญหาย", "Loss")} {nic.packet_loss_pct.toFixed(0)}%
              </span>
            </div>
            <div class="row mono" style="justify-content:space-between; font-size:11px;">
              <span style="color:var(--cyan);">↓ {formatSpeed(nic.rx_rate_bps)}</span>
              <span style="color:var(--emerald);">↑ {formatSpeed(nic.tx_rate_bps)}</span>
            </div>
          </div>
        {/each}
      </div>
      {#if visibleInterfaces.length === 0}
        <div class="card muted" style="text-align:center; padding:24px;">
          {tr("ไม่พบการ์ดเครือข่ายที่ตรงกับตัวกรอง", "No network interfaces match the current filter")}
        </div>
      {/if}
    </div>
  {:else}
    <!-- Bind / Edit App Form -->
    <div class="card col" style="border-color:{editingBinding ? 'rgba(34, 211, 238, 0.55)' : 'var(--border)'};">
      <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
        <strong>
          {editingBinding
            ? tr(`✏ แก้ไขการผูกสายเน็ต: ${editingBinding.name}`, `✏ Edit Interface Binding: ${editingBinding.name}`)
            : tr(
                "บังคับโปรแกรมออกเน็ตเฉพาะช่องทาง (Multi-Interface Binding via IP_UNICAST_IF + WFP LUID)",
                "Bind Application to Specific Interface (IP_UNICAST_IF + WFP LUID)"
              )}
        </strong>
        {#if editingBinding}
          <button class="sm" onclick={cancelEditBinding}>{tr("ยกเลิกการแก้ไข", "Cancel Edit")}</button>
        {/if}
      </div>
      <div class="row" style="flex-wrap:wrap;">
        <input
          class="grow"
          placeholder={tr("Path โปรแกรม เช่น C:\\Program Files\\OBS Studio\\bin\\64bit\\obs64.exe", "App Path e.g. C:\\Program Files\\OBS Studio\\bin\\64bit\\obs64.exe")}
          bind:value={exePath}
          disabled={editingBinding !== null && editingBinding.app_selector.kind !== "exe_path"}
        />
        <select bind:value={selectedIfIdx} style="min-width:190px;">
          {#each interfaces as nic}
            <option value={nic.if_index}>
              {nic.friendly_name} ({nic.ipv4_addrs[0] ?? tr("ไม่มี IP", "No IP")})
            </option>
          {/each}
        </select>
        <select bind:value={failMode}>
          <option value="auto_failover">{tr("สายหลุด → Auto-Failover (สลับกลับเน็ตหลัก)", "On drop → Auto-Failover (default NIC)")}</option>
          <option value="strict_kill_switch">{tr("สายหลุด → Strict Kill-Switch (ตัดเน็ตห้ามรั่ว)", "On drop → Strict Kill-Switch (block)")}</option>
        </select>
        <button class="primary" disabled={!exePath.trim() && !editingBinding} onclick={bindApp}>
          {editingBinding
            ? tr("💾 บันทึกการแก้ไข", "💾 Save Changes")
            : tr("+ ผูกช่องทางเน็ต", "+ Bind Interface")}
        </button>
      </div>
    </div>

    <!-- Bindings Filter & Order Bar -->
    <div class="card filter-bar">
      <input
        style="min-width:190px; flex:1; max-width:290px;"
        placeholder={tr("ค้นหาชื่อแอป, Path หรือชื่อสายเน็ต...", "Search app, path, or pinned NIC...")}
        bind:value={bindSearch}
      />
      <select bind:value={bindModeFilter}>
        <option value="all">{tr("โหมดสายหลุด: ทั้งหมด", "Fail Mode: All")}</option>
        <option value="auto_failover">Auto-Failover</option>
        <option value="strict_kill_switch">Strict Kill-Switch</option>
        <option value="missing">
          ⚠ {tr(`เฉพาะแอปที่ไม่มีอยู่แล้ว (${staleBoundPolicies.length})`, `Missing Apps (${staleBoundPolicies.length})`)}
        </option>
      </select>
      <select bind:value={bindSortKey}>
        <option value="name">{tr("เรียง: ชื่อโปรแกรม (A–Z)", "Order: Application (A–Z)")}</option>
        <option value="interface">{tr("เรียง: ชื่อสายเน็ต", "Order: Interface")}</option>
        <option value="fail_mode">{tr("เรียง: โหมดเมื่อสายหลุด", "Order: Fail Mode")}</option>
      </select>
      <button
        class="sm"
        onclick={() => (bindSortDir = bindSortDir === "asc" ? "desc" : "asc")}
        title={tr("สลับทิศทางการเรียง", "Toggle sort direction")}
      >
        {bindSortDir === "desc" ? "▼" : "▲"}
      </button>
      <button class="sm {staleBoundPolicies.length > 0 ? 'danger' : ''}" onclick={openCleanStaleFlow}>
        🧹 {staleBoundPolicies.length > 0
          ? tr(`ล้างแอปที่ถูกลบ (${staleBoundPolicies.length})`, `Clean Missing (${staleBoundPolicies.length})`)
          : tr("เช็คแอปที่ถูกลบ", "Check Missing")}
      </button>
      <span class="muted mono" style="margin-left:auto; font-size:11px;">
        {visibleBindings.length} / {boundPolicies.length}
      </span>
    </div>

    {#if showCleanConfirm}
      {@const visibleStaleCount = visibleBindings.filter((p) => stalePolicyReasons.has(p.id)).length}
      <div
        class="card row"
        style="justify-content:space-between; flex-wrap:wrap; gap:8px; background:rgba(244, 63, 94, 0.12); border-color:rgba(244, 63, 94, 0.45);"
      >
        <strong style="color:var(--rose); font-size:12px;">
          ⚠ {tr(
            `พบการผูกสายเน็ตของแอปที่ไม่มีอยู่ในเครื่องแล้ว ${staleBoundPolicies.length} รายการ`,
            `Found ${staleBoundPolicies.length} interface bindings for missing/uninstalled apps`
          )}
        </strong>
        <div class="row" style="gap:6px;">
          <button
            class="sm danger"
            disabled={cleaningStale || staleBoundPolicies.length === 0}
            onclick={confirmCleanStaleBindings}
          >
            🗑 {cleaningStale
              ? tr("กำลังลบ...", "Cleaning...")
              : tr(
                  `ยืนยันลบ (${visibleStaleCount > 0 ? visibleStaleCount : staleBoundPolicies.length} รายการ)`,
                  `Confirm Delete (${visibleStaleCount > 0 ? visibleStaleCount : staleBoundPolicies.length})`
                )}
          </button>
          <button
            class="sm"
            onclick={() => {
              showCleanConfirm = false;
              if (bindModeFilter === "missing") bindModeFilter = "all";
            }}
          >
            {tr("ยกเลิก", "Cancel")}
          </button>
        </div>
      </div>
    {/if}

    <!-- Full-Height Scrollable Bound Apps Table -->
    <div class="table-card">
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th
                class="sortable {bindSortKey === 'name' ? 'sorted' : ''}"
                onclick={() => toggleBindSort("name")}
              >
                {tr("โปรแกรม", "Application")}{bindSortIndicator("name")}
              </th>
              <th
                class="sortable {bindSortKey === 'interface' ? 'sorted' : ''}"
                onclick={() => toggleBindSort("interface")}
              >
                {tr("ช่องทางเน็ต (Interface)", "Pinned Interface")}{bindSortIndicator("interface")}
              </th>
              <th
                class="sortable {bindSortKey === 'fail_mode' ? 'sorted' : ''}"
                onclick={() => toggleBindSort("fail_mode")}
              >
                {tr("นโยบายเมื่อสายหลุด", "Disconnect Policy")}{bindSortIndicator("fail_mode")}
              </th>
              <th style="text-align:right;">{tr("จัดการ", "Actions")}</th>
            </tr>
          </thead>
          <tbody>
            {#each visibleBindings as p (p.id)}
              {@const staleReason = stalePolicyReasons.get(p.id)}
              <tr>
                <td>
                  <div class="row" style="gap:6px; flex-wrap:wrap;">
                    <span style="font-weight:600;">{p.name}</span>
                    {#if staleReason}
                      <span class="badge rose" style="font-size:9.5px;">
                        ⚠ {staleReasonLabel(staleReason)}
                      </span>
                    {/if}
                  </div>
                  <div class="muted mono" style="font-size:10.5px;">
                    {selectorText(p.app_selector)}
                  </div>
                </td>
                <td>
                  <span class="badge cyan">
                    {p.interface_binding?.interface_name} (IfIdx #{p.interface_binding?.interface_index})
                  </span>
                </td>
                <td>
                  {#if p.interface_binding?.fail_mode === "strict_kill_switch"}
                    <span class="badge rose">Strict Kill-Switch</span>
                  {:else}
                    <span class="badge amber">Auto-Failover</span>
                  {/if}
                </td>
                <td style="text-align:right; white-space:nowrap;">
                  <button class="sm primary" onclick={() => startEditBinding(p)}>
                    ✏ {tr("แก้ไข", "Edit")}
                  </button>
                  <button class="sm" onclick={() => togglePolicyFailMode(p)}>
                    {tr("สลับโหมดสายหลุด", "Switch Fail Mode")}
                  </button>
                  <button class="sm danger" onclick={() => unbindPolicy(p)}>
                    {tr("ปลดการผูก", "Unbind")}
                  </button>
                </td>
              </tr>
            {/each}
            {#if visibleBindings.length === 0}
              <tr>
                <td colspan="4" class="muted" style="text-align:center; padding:24px;">
                  {boundPolicies.length === 0
                    ? tr(
                        "ยังไม่มีการผูกโปรแกรมแยกสายอินเทอร์เน็ต — เลือกโปรแกรมและ Adapter ด้านบน หรือตั้งจากหน้าไฟร์วอลล์/ป๊อปอัป",
                        "No apps bound to a specific interface yet — bind one above or from Firewall Rules / Prompt"
                      )
                    : tr("ไม่พบรายการที่ตรงกับตัวกรอง", "No pinned apps match the current filter")}
                </td>
              </tr>
            {/if}
          </tbody>
        </table>
      </div>
    </div>
  {/if}
</div>

<style>
  .nic-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
    gap: 10px;
  }
</style>
