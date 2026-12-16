<script lang="ts">
  import { onMount } from "svelte";
  import type {
    AppSelector,
    EngineSettings,
    QuotaPeriod,
    StaleReason,
    StaleScanReport,
    TrafficPolicy,
    TrafficPriority,
  } from "../lib/types";
  import { api } from "../lib/api";
  import { formatBytes, formatSpeed, newUuid } from "../lib/format";
  import { priorityLabel, staleReasonLabel, tr } from "../lib/i18n.svelte";

  type ShaperSubTab = "policies" | "create";
  type PolicySortKey = "priority" | "down_cap" | "up_cap" | "quota" | "name";

  const PRIORITY_RANK: Record<TrafficPriority, number> = {
    realtime: 0,
    high: 1,
    normal: 2,
    low: 3,
    background: 4,
  };

  let activeSubTab = $state<ShaperSubTab>("policies");
  let policies = $state.raw<TrafficPolicy[]>([]);
  let staleScan = $state.raw<StaleScanReport | null>(null);
  let settings = $state<EngineSettings | null>(null);
  let globalDownKb = $state("");
  let globalUpKb = $state("");

  // Filters & Order
  let search = $state("");
  let priorityFilter = $state<"all" | TrafficPriority>("all");
  let featureFilter = $state<"all" | "has_cap" | "has_quota" | "dscp" | "missing">("all");
  let sortKey = $state<PolicySortKey>("priority");
  let sortDir = $state<"asc" | "desc">("asc");
  let showCleanConfirm = $state(false);
  let cleaningStale = $state(false);

  // Per-app policy form / editor
  let editingPolicy = $state<TrafficPolicy | null>(null);
  let exePath = $state("");
  let priority = $state<TrafficPriority>("normal");
  let dscp = $state(true);
  let downKb = $state("");
  let upKb = $state("");
  let quotaGb = $state("");
  let quotaPeriod = $state<QuotaPeriod>("daily");
  let quotaAction = $state<"alert_only" | "throttle" | "block">("alert_only");
  let matchChild = $state(false);
  let msg = $state<string | null>(null);

  async function refresh() {
    const [pols, st, scan] = await Promise.all([
      api.listPolicies(),
      api.getSettings(),
      api.scanStaleTargets(),
    ]);
    policies = pols;
    settings = st;
    staleScan = scan;
    globalDownKb = st.global_max_download_bps
      ? String(Math.round(st.global_max_download_bps / 1024))
      : "";
    globalUpKb = st.global_max_upload_bps
      ? String(Math.round(st.global_max_upload_bps / 1024))
      : "";
  }

  let stalePolicyReasons = $derived.by(() => {
    const map = new Map<string, StaleReason>();
    for (const item of staleScan?.items ?? []) {
      if (item.kind === "traffic_policy") {
        map.set(item.id, item.reason);
      }
    }
    return map;
  });

  let stalePolicyCount = $derived(stalePolicyReasons.size);

  async function openCleanStaleFlow() {
    const scan = await api.scanStaleTargets();
    staleScan = scan;
    if (scan.stale_policy_ids.length === 0) {
      showCleanConfirm = false;
      msg = tr(
        "ตรวจสอบแล้ว — นโยบายจำกัดสปีด/QoS ทั้งหมดชี้ไปยังโปรแกรมที่ยังติดตั้งอยู่ครบถ้วน",
        "Verified — all Speed/QoS policies point to installed apps"
      );
      return;
    }
    featureFilter = "missing";
    showCleanConfirm = true;
  }

  async function confirmCleanStalePolicies() {
    if (!staleScan) return;
    cleaningStale = true;
    try {
      const visibleIds = visiblePolicies
        .filter((p) => stalePolicyReasons.has(p.id))
        .map((p) => p.id);
      const ids = visibleIds.length > 0 ? visibleIds : staleScan.stale_policy_ids;
      const res = await api.cleanStaleTargets({ policy_ids: ids });
      showCleanConfirm = false;
      if (featureFilter === "missing") featureFilter = "all";
      msg = tr(
        `ลบนโยบายของแอป/บริการที่ไม่มีอยู่แล้ว ${res.deleted_policies} รายการแล้ว`,
        `Removed ${res.deleted_policies} stale policies for uninstalled apps/services`
      );
      await refresh();
    } finally {
      cleaningStale = false;
    }
  }

  onMount(refresh);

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

  function resetForm() {
    editingPolicy = null;
    exePath = "";
    priority = "normal";
    dscp = true;
    downKb = "";
    upKb = "";
    quotaGb = "";
    quotaPeriod = "daily";
    quotaAction = "alert_only";
    matchChild = false;
  }

  function startNewPolicy() {
    resetForm();
    activeSubTab = "create";
  }

  function startEditPolicy(p: TrafficPolicy) {
    editingPolicy = p;
    exePath = p.app_selector.kind === "exe_path" ? p.app_selector.path : selectorText(p.app_selector);
    priority = p.priority;
    dscp = p.dscp_marking;
    downKb = p.max_download_bps ? String(Math.round(p.max_download_bps / 1024)) : "";
    upKb = p.max_upload_bps ? String(Math.round(p.max_upload_bps / 1024)) : "";
    if (p.quota) {
      quotaGb = String(Number((p.quota.limit_bytes / (1024 * 1024 * 1024)).toFixed(2)));
      quotaPeriod = p.quota.period;
      quotaAction =
        p.quota.on_exceed.kind === "block"
          ? "block"
          : p.quota.on_exceed.kind === "throttle_to"
            ? "throttle"
            : "alert_only";
    } else {
      quotaGb = "";
      quotaPeriod = "daily";
      quotaAction = "alert_only";
    }
    matchChild = p.match_child_processes;
    activeSubTab = "create";
  }

  function toggleSort(key: PolicySortKey) {
    if (sortKey === key) {
      sortDir = sortDir === "asc" ? "desc" : "asc";
    } else {
      sortKey = key;
      sortDir = key === "priority" || key === "name" ? "asc" : "desc";
    }
  }

  function sortIndicator(key: PolicySortKey): string {
    if (sortKey !== key) return "";
    return sortDir === "desc" ? " ▼" : " ▲";
  }

  let visiblePolicies = $derived.by(() => {
    const q = search.trim().toLowerCase();
    const filtered = policies.filter((p) => {
      if (priorityFilter !== "all" && p.priority !== priorityFilter) return false;
      if (featureFilter === "has_cap" && !p.max_download_bps && !p.max_upload_bps) return false;
      if (featureFilter === "has_quota" && !p.quota) return false;
      if (featureFilter === "dscp" && !p.dscp_marking) return false;
      if (featureFilter === "missing" && !stalePolicyReasons.has(p.id)) return false;
      if (q) {
        const target = selectorText(p.app_selector);
        if (!p.name.toLowerCase().includes(q) && !target.toLowerCase().includes(q)) {
          return false;
        }
      }
      return true;
    });

    const mul = sortDir === "asc" ? 1 : -1;
    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortKey === "priority") {
        cmp = PRIORITY_RANK[a.priority] - PRIORITY_RANK[b.priority];
      } else if (sortKey === "down_cap") {
        cmp = (a.max_download_bps ?? -1) - (b.max_download_bps ?? -1);
      } else if (sortKey === "up_cap") {
        cmp = (a.max_upload_bps ?? -1) - (b.max_upload_bps ?? -1);
      } else if (sortKey === "quota") {
        cmp = (a.quota?.limit_bytes ?? -1) - (b.quota?.limit_bytes ?? -1);
      } else {
        cmp = a.name.localeCompare(b.name);
      }
      if (cmp !== 0) return cmp * mul;
      return a.name.localeCompare(b.name);
    });
  });

  async function saveGlobalLimits() {
    if (!settings) return;
    const d = parseInt(globalDownKb, 10);
    const u = parseInt(globalUpKb, 10);
    const next: EngineSettings = {
      ...settings,
      global_max_download_bps: !Number.isNaN(d) && d > 0 ? d * 1024 : null,
      global_max_upload_bps: !Number.isNaN(u) && u > 0 ? u * 1024 : null,
    };
    await api.updateSettings(next);
    settings = next;
    msg = tr("อัปเดตเพดานความเร็วระดับ Global แล้ว", "Updated global speed limits");
  }

  async function toggleGamingMode() {
    if (!settings) return;
    await api.setGamingMode(!settings.gaming_mode);
    await refresh();
  }

  async function toggleLanBypass() {
    if (!settings) return;
    const next: EngineSettings = {
      ...settings,
      bypass_lan_shaping: !(settings.bypass_lan_shaping ?? true),
    };
    await api.updateSettings(next);
    settings = next;
    msg = next.bypass_lan_shaping
      ? tr(
          "เปิดยกเว้นวง LAN / NAS / SMB แล้ว — โอนไฟล์ในวงแลนวิ่งเต็มสปีดผ่าน Kernel Fast-Path",
          "Enabled Local LAN / NAS / SMB exemption — LAN transfers run at full wire speed via Kernel Fast-Path"
        )
      : tr(
          "ปิดการยกเว้นวง LAN แล้ว — ทราฟฟิก LAN จะถูกจำกัดความเร็วตามนโยบายด้วย",
          "Disabled Local LAN exemption — LAN traffic will also be subject to speed caps & QoS"
        );
  }

  async function savePolicy() {
    if (!exePath.trim() && !editingPolicy) return;
    const d = parseInt(downKb, 10);
    const u = parseInt(upKb, 10);
    const q = parseFloat(quotaGb);

    const app_selector: AppSelector =
      editingPolicy && editingPolicy.app_selector.kind !== "exe_path"
        ? editingPolicy.app_selector
        : { kind: "exe_path", path: exePath.trim() };

    const existing =
      editingPolicy ?? policies.find((p) => selectorsEqual(p.app_selector, app_selector)) ?? null;

    const newLimitBytes = !Number.isNaN(q) && q > 0 ? Math.round(q * 1024 * 1024 * 1024) : 0;
    const quota =
      newLimitBytes > 0
        ? {
            limit_bytes: newLimitBytes,
            period: quotaPeriod,
            on_exceed:
              quotaAction === "block"
                ? ({ kind: "block" } as const)
                : quotaAction === "throttle"
                  ? ({ kind: "throttle_to", up_bps: 64 * 1024, down_bps: 128 * 1024 } as const)
                  : ({ kind: "alert_only" } as const),
            used_bytes:
              existing?.quota && existing.quota.period === quotaPeriod
                ? existing.quota.used_bytes
                : 0,
            exceeded:
              existing?.quota && existing.quota.period === quotaPeriod
                ? existing.quota.used_bytes >= newLimitBytes
                : false,
          }
        : null;

    const shortName =
      app_selector.kind === "exe_path"
        ? app_selector.path.split("\\").pop() || app_selector.path
        : selectorText(app_selector);
    const isEditing = editingPolicy !== null;

    await api.upsertPolicy({
      id: existing?.id ?? newUuid(),
      name: `${shortName} (${priority})`,
      enabled: existing?.enabled ?? true,
      app_selector,
      priority,
      dscp_marking: dscp,
      max_download_bps: !Number.isNaN(d) && d > 0 ? d * 1024 : null,
      max_upload_bps: !Number.isNaN(u) && u > 0 ? u * 1024 : null,
      quota,
      interface_binding: existing?.interface_binding ?? null,
      dns_policy: existing?.dns_policy ?? null,
      match_child_processes: matchChild,
    });
    resetForm();
    msg = isEditing
      ? tr(
          `บันทึกการแก้ไขนโยบาย Speed / QoS / Quota สำหรับ ${shortName} แล้ว`,
          `Updated Speed / QoS / Quota policy for ${shortName}`
        )
      : tr(
          `บันทึกนโยบาย Speed Limit / Priority / Quota สำหรับ ${shortName} แล้ว`,
          `Saved Speed Limit / Priority / Quota policy for ${shortName}`
        );
    await refresh();
    activeSubTab = "policies";
  }

  async function removePolicy(p: TrafficPolicy) {
    if (editingPolicy?.id === p.id) {
      resetForm();
    }
    if (p.interface_binding || p.dns_policy) {
      await api.upsertPolicy({
        ...p,
        priority: "normal",
        dscp_marking: false,
        max_download_bps: null,
        max_upload_bps: null,
        quota: null,
      });
      msg = tr(
        `ล้างค่าจำกัดสปีดและโควตาของ ${p.name} แล้ว (ยังคงการผูกสายเน็ต/DNS เดิมไว้)`,
        `Cleared Speed & Quota for ${p.name} (preserved existing NIC/DNS settings)`
      );
    } else {
      await api.deletePolicy(p.id);
    }
    await refresh();
  }
</script>

<div class="view-shell">
  <!-- Sub-Tabs -->
  <div class="subtabs">
    <button
      class="subtab-btn {activeSubTab === 'policies' ? 'active' : ''}"
      onclick={() => (activeSubTab = "policies")}
    >
      🎛 {tr("นโยบายความเร็ว & QoS ที่ใช้งาน", "Active Speed & QoS Policies")}
      <span class="badge muted">{policies.length}</span>
    </button>
    <button
      class="subtab-btn {activeSubTab === 'create' ? 'active' : ''}"
      onclick={() => (activeSubTab = "create")}
    >
      {#if editingPolicy}
        ✏ {tr("แก้ไขนโยบาย", "Edit Policy")}
      {:else}
        ➕ {tr("สร้างนโยบายรายโปรแกรม", "Create Per-App Policy")}
      {/if}
    </button>
    <div class="row" style="margin-left:auto; gap:6px;">
      <button
        class="sm {settings?.gaming_mode ? 'success' : 'primary'}"
        onclick={toggleGamingMode}
      >
        🎮 {tr("โหมดเกม QoS:", "Gaming QoS:")} {settings?.gaming_mode ? tr("เปิด", "ON") : tr("ปิด", "OFF")}
      </button>
      <button
        class="sm"
        onclick={async () => {
          await api.applyStarterPreset("gaming_qos_pack");
          msg = tr("ติดตั้งชุดตั้งค่า Gaming QoS Preset แล้ว", "Applied Gaming QoS Starter Preset");
          await refresh();
        }}
      >
        + {tr("ชุด Gaming QoS", "Gaming QoS Preset")}
      </button>
    </div>
  </div>

  {#if msg}
    <div class="badge green" style="padding:6px 10px; justify-content:space-between;">
      <span>✓ {msg}</span>
      <button class="sm" onclick={() => (msg = null)}>✕</button>
    </div>
  {/if}

  {#if activeSubTab === "policies"}
    <!-- Global Speed Limit Bar -->
    <div class="card col" style="gap:8px;">
      <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:8px;">
        <div class="row" style="gap:8px; flex-wrap:wrap;">
          <strong>{tr("จำกัดความเร็วทั้งเครื่อง (Global Cap):", "Global Speed Limit:")}</strong>
          <input
            type="number"
            placeholder={tr("ดาวน์โหลด KB/s (ว่าง=ไม่จำกัด)", "Download KB/s (blank=unlimited)")}
            bind:value={globalDownKb}
            style="width:190px;"
          />
          <input
            type="number"
            placeholder={tr("อัปโหลด KB/s (ว่าง=ไม่จำกัด)", "Upload KB/s (blank=unlimited)")}
            bind:value={globalUpKb}
            style="width:190px;"
          />
          <button class="sm primary" onclick={saveGlobalLimits}>{tr("บันทึก Global", "Save Global")}</button>
        </div>
        <span class="muted" style="font-size:11.5px;">
          {settings?.gaming_mode
            ? tr("Gaming QoS เปิดอยู่ — บีบงานเบื้องหลังลด Bufferbloat", "Gaming QoS ON — curbing background traffic to reduce bufferbloat")
            : tr("เปิดโหมดเกมด้านบนเพื่อลดอาการปิงพุ่งเวลาโหลดไฟล์", "Enable Gaming QoS above to prevent ping spikes during downloads")}
        </span>
      </div>
      {#if settings}
        <label class="row" style="cursor:pointer; font-size:12px; border-top:1px solid var(--border); padding-top:6px;">
          <input
            type="checkbox"
            checked={settings.bypass_lan_shaping ?? true}
            onchange={toggleLanBypass}
          />
          <span>
            <strong>⚡ {tr("ยกเว้นวง LAN / NAS / SMB", "Exempt Local LAN / NAS / SMB")}</strong>
            <span class="muted" style="font-size:11px;">
              {tr(" (วิ่งเต็มสปีดสายแลนผ่าน Kernel Fast-Path ไม่บีบความเร็วและไม่หักโควตา)", " (full wire speed via Kernel Fast-Path — bypasses caps, QoS & quotas)")}
            </span>
          </span>
        </label>
      {/if}
    </div>

    <!-- Search + Priority / Feature Filter + Order Filter -->
    <div class="card filter-bar">
      <input
        style="min-width:190px; flex:1; max-width:290px;"
        placeholder={tr("ค้นหาชื่อหรือ Path โปรแกรม...", "Search app name or path...")}
        bind:value={search}
      />
      <select bind:value={priorityFilter}>
        <option value="all">{tr("ความสำคัญ: ทั้งหมด", "Priority: All")}</option>
        <option value="realtime">{priorityLabel("realtime")}</option>
        <option value="high">{priorityLabel("high")}</option>
        <option value="normal">{priorityLabel("normal")}</option>
        <option value="low">{priorityLabel("low")}</option>
        <option value="background">{priorityLabel("background")}</option>
      </select>
      <select bind:value={featureFilter}>
        <option value="all">{tr("คุณสมบัติ: ทั้งหมด", "Feature: All")}</option>
        <option value="has_cap">{tr("มีการจำกัดความเร็ว", "Has Speed Cap")}</option>
        <option value="has_quota">{tr("มีการจำกัดโควตาข้อมูล", "Has Data Quota")}</option>
        <option value="dscp">{tr("ตีตรา DSCP QoS", "DSCP Marked")}</option>
        <option value="missing">
          ⚠ {tr(`เฉพาะแอปที่ไม่มีอยู่แล้ว (${stalePolicyCount})`, `Missing Apps (${stalePolicyCount})`)}
        </option>
      </select>
      <select bind:value={sortKey}>
        <option value="priority">{tr("เรียง: ลำดับความสำคัญ", "Order: Priority Band")}</option>
        <option value="down_cap">{tr("เรียง: เพดานดาวน์โหลด", "Order: Download Cap")}</option>
        <option value="up_cap">{tr("เรียง: เพดานอัปโหลด", "Order: Upload Cap")}</option>
        <option value="quota">{tr("เรียง: โควตาข้อมูล", "Order: Data Quota")}</option>
        <option value="name">{tr("เรียง: ชื่อโปรแกรม (A–Z)", "Order: App Name (A–Z)")}</option>
      </select>
      <button
        class="sm"
        onclick={() => (sortDir = sortDir === "asc" ? "desc" : "asc")}
        title={tr("สลับทิศทางการเรียง", "Toggle sort direction")}
      >
        {sortDir === "desc" ? "▼" : "▲"}
      </button>
      <button class="sm" onclick={refresh}>↻ {tr("รีเฟรช", "Refresh")}</button>
      <button class="sm {stalePolicyCount > 0 ? 'danger' : ''}" onclick={openCleanStaleFlow}>
        🧹 {stalePolicyCount > 0
          ? tr(`ล้างแอปที่ถูกลบ (${stalePolicyCount})`, `Clean Missing (${stalePolicyCount})`)
          : tr("เช็คแอปที่ถูกลบ", "Check Missing")}
      </button>
      <button class="sm primary" onclick={startNewPolicy}>+ {tr("สร้างนโยบายใหม่", "New Policy")}</button>
      <span class="muted mono" style="margin-left:auto; font-size:11px;">
        {visiblePolicies.length} / {policies.length}
      </span>
    </div>

    {#if showCleanConfirm}
      {@const visibleStaleCount = visiblePolicies.filter((p) => stalePolicyReasons.has(p.id)).length}
      <div
        class="card row"
        style="justify-content:space-between; flex-wrap:wrap; gap:8px; background:rgba(244, 63, 94, 0.12); border-color:rgba(244, 63, 94, 0.45);"
      >
        <strong style="color:var(--rose); font-size:12px;">
          ⚠ {tr(
            `พบนโยบายของแอป/บริการที่ไม่มีอยู่ในเครื่องแล้ว ${stalePolicyCount} รายการ (กำลังแสดง ${visibleStaleCount})`,
            `Found ${stalePolicyCount} policies for missing/uninstalled apps (${visibleStaleCount} shown)`
          )}
        </strong>
        <div class="row" style="gap:6px;">
          <button
            class="sm danger"
            disabled={cleaningStale || stalePolicyCount === 0}
            onclick={confirmCleanStalePolicies}
          >
            🗑 {cleaningStale
              ? tr("กำลังลบ...", "Cleaning...")
              : tr(
                  `ยืนยันลบ (${visibleStaleCount > 0 ? visibleStaleCount : stalePolicyCount} รายการ)`,
                  `Confirm Delete (${visibleStaleCount > 0 ? visibleStaleCount : stalePolicyCount})`
                )}
          </button>
          <button
            class="sm"
            onclick={() => {
              showCleanConfirm = false;
              if (featureFilter === "missing") featureFilter = "all";
            }}
          >
            {tr("ยกเลิก", "Cancel")}
          </button>
        </div>
      </div>
    {/if}

    <!-- Full-Height Scrollable Policies Table -->
    <div class="table-card">
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th
                class="sortable {sortKey === 'name' ? 'sorted' : ''}"
                onclick={() => toggleSort("name")}
              >
                {tr("โปรแกรม", "Application")}{sortIndicator("name")}
              </th>
              <th
                class="sortable {sortKey === 'priority' ? 'sorted' : ''}"
                onclick={() => toggleSort("priority")}
              >
                {tr("ลำดับความสำคัญ / DSCP", "Priority / DSCP")}{sortIndicator("priority")}
              </th>
              <th
                class="sortable {sortKey === 'down_cap' ? 'sorted' : ''}"
                onclick={() => toggleSort("down_cap")}
              >
                {tr("จำกัด Download", "Download Cap")}{sortIndicator("down_cap")}
              </th>
              <th
                class="sortable {sortKey === 'up_cap' ? 'sorted' : ''}"
                onclick={() => toggleSort("up_cap")}
              >
                {tr("จำกัด Upload", "Upload Cap")}{sortIndicator("up_cap")}
              </th>
              <th
                class="sortable {sortKey === 'quota' ? 'sorted' : ''}"
                onclick={() => toggleSort("quota")}
              >
                {tr("โควตาข้อมูล", "Data Quota")}{sortIndicator("quota")}
              </th>
              <th style="text-align:right;">{tr("จัดการ", "Actions")}</th>
            </tr>
          </thead>
          <tbody>
            {#each visiblePolicies as p (p.id)}
              {@const staleReason = stalePolicyReasons.get(p.id)}
              <tr>
                <td>
                  <div class="row" style="gap:6px; flex-wrap:wrap;">
                    <span style="font-weight:600;">{p.name}</span>
                    {#if p.match_child_processes}
                      <span class="badge muted">{tr("+ลูก", "+Child")}</span>
                    {/if}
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
                <td style="white-space:nowrap;">
                  <span class="badge {p.priority === 'realtime' ? 'cyan' : p.priority === 'high' ? 'green' : p.priority === 'background' ? 'amber' : 'muted'}">
                    {priorityLabel(p.priority)}
                  </span>
                  {#if p.dscp_marking}
                    <span class="badge violet">DSCP</span>
                  {/if}
                </td>
                <td class="mono" style="color:var(--cyan); white-space:nowrap;">
                  {p.max_download_bps ? formatSpeed(p.max_download_bps) : tr("ไม่จำกัด", "Unlimited")}
                </td>
                <td class="mono" style="color:var(--emerald); white-space:nowrap;">
                  {p.max_upload_bps ? formatSpeed(p.max_upload_bps) : tr("ไม่จำกัด", "Unlimited")}
                </td>
                <td class="mono" style="font-size:11px; white-space:nowrap;">
                  {#if p.quota}
                    <span class={p.quota.exceeded ? "badge rose" : ""}>
                      {formatBytes(p.quota.used_bytes)} / {formatBytes(p.quota.limit_bytes)} ({p.quota.period === "daily" ? tr("ต่อวัน", "daily") : tr("ต่อเดือน", "monthly")})
                    </span>
                  {:else}
                    <span class="muted">-</span>
                  {/if}
                </td>
                <td style="text-align:right; white-space:nowrap;">
                  <button class="sm primary" onclick={() => startEditPolicy(p)}>✏ {tr("แก้ไข", "Edit")}</button>
                  <button class="sm danger" onclick={() => removePolicy(p)}>{tr("ลบ", "Delete")}</button>
                </td>
              </tr>
            {/each}
            {#if visiblePolicies.length === 0}
              <tr>
                <td colspan="6" class="muted" style="text-align:center; padding:24px;">
                  {policies.length === 0
                    ? tr("ยังไม่มีนโยบาย Speed Limit หรือ QoS Priority รายโปรแกรม — กดแท็บ 'สร้างนโยบายรายโปรแกรม' เพื่อเพิ่ม", "No per-app Speed Limit or QoS policies yet — switch to 'Create Per-App Policy' to add one")
                    : tr("ไม่พบนโยบายที่ตรงกับตัวกรอง", "No policies match the current filters")}
                </td>
              </tr>
            {/if}
          </tbody>
        </table>
      </div>
    </div>
  {:else}
    <!-- Create / Edit Policy Sub-Tab -->
    <div class="view-scroll">
      {#if editingPolicy}
        <div class="card row" style="justify-content:space-between; flex-wrap:wrap; border-color:rgba(34, 211, 238, 0.55); background:rgba(34, 211, 238, 0.08);">
          <div class="row" style="gap:8px; flex-wrap:wrap;">
            <span class="badge cyan">✏ {tr("โหมดแก้ไขนโยบาย", "EDIT MODE")}</span>
            <strong>{editingPolicy.name}</strong>
          </div>
          <button class="sm" onclick={startNewPolicy}>+ {tr("สลับไปสร้างนโยบายใหม่", "Switch to Create New")}</button>
        </div>
      {/if}

      <div class="card col" style="gap:10px;">
        <strong>
          {editingPolicy
            ? tr(
                "แก้ไขนโยบายรายโปรแกรม (Speed Limit + Priority QoS 5 ระดับ + Data Quota)",
                "Edit Per-App Traffic Policy (Speed Limit + 5-Band QoS + Data Quota)"
              )
            : tr(
                "ตั้งค่านโยบายรายโปรแกรม (Token Bucket + TCP rwnd Clamping + Priority QoS 5 ระดับ + Data Quota)",
                "Per-App Traffic Policy (Token Bucket + TCP rwnd Clamping + 5-Band QoS + Data Quota)"
              )}
        </strong>
        <div class="policy-grid">
          <input
            placeholder={tr("Path โปรแกรม เช่น C:\\Program Files\\qBittorrent\\qbittorrent.exe", "App Path e.g. C:\\Program Files\\qBittorrent\\qbittorrent.exe")}
            bind:value={exePath}
            disabled={editingPolicy !== null && editingPolicy.app_selector.kind !== "exe_path"}
          />
          <select bind:value={priority}>
            <option value="realtime">{tr("ความสำคัญ: เรียลไทม์ (เกม / โทร · DSCP EF 46)", "Priority: Realtime (Gaming / VoIP · DSCP EF 46)")}</option>
            <option value="high">{tr("ความสำคัญ: สูง (วิดีโอคอล · DSCP CS4 32)", "Priority: High (Video Call · DSCP CS4 32)")}</option>
            <option value="normal">{tr("ความสำคัญ: ปกติ (ค่าเริ่มต้น · DSCP CS0)", "Priority: Normal (Default · DSCP CS0)")}</option>
            <option value="low">{tr("ความสำคัญ: ต่ำ (ซิงก์ไฟล์ · DSCP AF11)", "Priority: Low (Sync · DSCP AF11)")}</option>
            <option value="background">{tr("ความสำคัญ: เบื้องหลัง (โหลดไฟล์ / Torrent · DSCP CS1)", "Priority: Background (Downloads / Torrent · DSCP CS1)")}</option>
          </select>
          <label class="row" style="cursor:pointer;">
            <input type="checkbox" bind:checked={dscp} />
            {tr("ตีตรา DSCP ส่งต่อ Router QoS", "Mark DSCP QoS bits for Router")}
          </label>

          <input type="number" placeholder={tr("จำกัด Download (KB/s)", "Download Limit (KB/s)")} bind:value={downKb} />
          <input type="number" placeholder={tr("จำกัด Upload (KB/s)", "Upload Limit (KB/s)")} bind:value={upKb} />
          <div class="row">
            <input type="number" step="0.5" placeholder={tr("โควตา (GB)", "Data Quota (GB)")} bind:value={quotaGb} style="width:120px;" />
            <select bind:value={quotaPeriod}>
              <option value="daily">{tr("ต่อวัน", "Daily")}</option>
              <option value="monthly">{tr("ต่อเดือน", "Monthly")}</option>
            </select>
            <select bind:value={quotaAction}>
              <option value="alert_only">{tr("แจ้งเตือน", "Alert Only")}</option>
              <option value="throttle">{tr("ลดสปีด 128K", "Throttle 128K")}</option>
              <option value="block">{tr("บล็อกเลย", "Block")}</option>
            </select>
          </div>
        </div>
        <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
          <label class="row" style="cursor:pointer; font-size:12px;">
            <input type="checkbox" bind:checked={matchChild} />
            {tr("รวมโปรเซสลูก (Parent → Child Policy Inheritance)", "Include spawned child processes (Parent → Child Inheritance)")}
          </label>
          <div class="row" style="gap:6px;">
            <button
              onclick={() => {
                resetForm();
                activeSubTab = "policies";
              }}
            >
              {tr("ยกเลิก", "Cancel")}
            </button>
            <button class="primary" disabled={!exePath.trim() && !editingPolicy} onclick={savePolicy}>
              {editingPolicy
                ? tr("💾 บันทึกการแก้ไขนโยบาย", "💾 Save Policy Changes")
                : tr("+ บันทึกนโยบายควบคุมความเร็ว / QoS", "+ Save Speed / QoS Policy")}
            </button>
          </div>
        </div>
      </div>

      <div class="card col" style="gap:4px; border-color:rgba(34, 211, 238, 0.25);">
        <strong>ℹ {tr("หลักการทำงานของระบบควบคุมความเร็วและจัดลำดับ QoS", "How PacketWeir Bandwidth Shaping & QoS Works")}</strong>
        <div class="muted" style="font-size:12px;">
          {tr(
            "• ขาอัปโหลด (Outbound) ใช้ Token Bucket Pacer แยกเธรด ไม่หน่วงแพ็กเก็ตของโปรแกรมอื่น\n• ขาดาวน์โหลด (Download) ควบคุมด้วย TCP Receive Window (RFC 7323 Scale-Aware rwnd Clamping) ลด Packet Loss\n• ตราประทับ DSCP (EF/CS4/AF11/CS1) จะถูกส่งต่อไปให้เราเตอร์ที่รองรับ QoS จัดคิวให้เกมและวิดีโอคอลก่อนเสมอ",
            "• Outbound shaping uses a dedicated non-blocking Token Bucket pacer thread so other apps never stall.\n• Download caps use RFC 7323 Scale-Aware TCP Receive Window clamping to throttle cleanly without packet drops.\n• DSCP markings (EF/CS4/AF11/CS1) signal upstream QoS routers to prioritize games and voice/video calls."
          )}
        </div>
      </div>
    </div>
  {/if}
</div>

<style>
  .policy-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }
</style>
