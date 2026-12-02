<script lang="ts">
  import { onMount } from "svelte";
  import type { EngineSettings, SecurityAlert } from "../lib/types";
  import { api } from "../lib/api";
  import { formatDateTime } from "../lib/format";
  import { countryFlagBadge } from "../lib/flags";
  import { alertKindLabel, alertSeverityLabel, tr } from "../lib/i18n.svelte";

  type AlertSubTab = "log" | "settings";
  type AlertSortKey = "time" | "severity" | "app" | "kind";

  const SEVERITY_RANK: Record<SecurityAlert["severity"], number> = {
    critical: 3,
    warning: 2,
    info: 1,
  };

  let { unreadCount = 0 }: { unreadCount?: number } = $props();

  let activeSubTab = $state<AlertSubTab>("log");
  let alerts = $state.raw<SecurityAlert[]>([]);
  let settings = $state<EngineSettings | null>(null);
  let search = $state("");
  let severityFilter = $state<"all" | SecurityAlert["severity"]>("all");
  let onlyUnread = $state(false);
  let sortKey = $state<AlertSortKey>("time");
  let sortDir = $state<"asc" | "desc">("desc");
  let loading = $state(false);
  let msg = $state<string | null>(null);
  let errorMsg = $state<string | null>(null);
  let lastSeenUnread = $state<number>(-1);

  let unresolvedCount = $derived(alerts.filter((a) => !a.resolved).length);

  let visibleAlerts = $derived.by(() => {
    const q = search.trim().toLowerCase();
    const filtered = alerts.filter((a) => {
      if (onlyUnread && a.resolved) return false;
      if (severityFilter !== "all" && a.severity !== severityFilter) return false;
      if (q) {
        const hay = `${a.app_name} ${a.exe_path} ${a.message} ${a.kind} ${a.remote_ip ?? ""} ${a.hostname ?? ""} ${a.country_code ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const mul = sortDir === "desc" ? -1 : 1;
    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortKey === "time") {
        cmp = a.timestamp - b.timestamp;
      } else if (sortKey === "severity") {
        cmp = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
      } else if (sortKey === "app") {
        cmp = a.app_name.localeCompare(b.app_name);
      } else {
        cmp = a.kind.localeCompare(b.kind);
      }
      if (cmp !== 0) return cmp * mul;
      return b.timestamp - a.timestamp;
    });
  });

  function toggleSort(key: AlertSortKey) {
    if (sortKey === key) {
      sortDir = sortDir === "desc" ? "asc" : "desc";
    } else {
      sortKey = key;
      sortDir = key === "app" || key === "kind" ? "asc" : "desc";
    }
  }

  function sortIndicator(key: AlertSortKey): string {
    if (sortKey !== key) return "";
    return sortDir === "desc" ? " ▼" : " ▲";
  }

  async function refresh() {
    loading = true;
    errorMsg = null;
    try {
      const [list, st] = await Promise.all([api.listAlerts(300), api.getSettings()]);
      alerts = list;
      settings = st;
    } catch (e) {
      errorMsg = tr(`โหลดประวัติการแจ้งเตือนไม่สำเร็จ: ${e}`, `Failed to load security alerts: ${e}`);
    } finally {
      loading = false;
    }
  }

  onMount(refresh);

  $effect(() => {
    if (lastSeenUnread !== -1 && unreadCount !== lastSeenUnread) {
      refresh();
    }
    lastSeenUnread = unreadCount;
  });

  async function toggleSetting(
    key:
      | "ask_mode_unknown_apps"
      | "alert_on_new_country"
      | "alert_on_binary_tamper"
      | "detect_port_scans"
      | "auto_block_port_scanners"
  ) {
    if (!settings) return;
    const next = { ...settings, [key]: !settings[key] };
    await api.updateSettings(next);
    settings = next;
    msg = tr("บันทึกการตั้งค่าระบบตรวจจับความปลอดภัยแล้ว", "Saved security detection setting");
  }

  async function resolveAlert(id: string) {
    await api.markAlertResolved(id);
    await refresh();
  }

  async function markAllRead() {
    await api.markAllAlertsResolved();
    msg = tr("ทำเครื่องหมายรับทราบการแจ้งเตือนทั้งหมดแล้ว", "Marked all alerts as acknowledged");
    await refresh();
  }

  async function clearAll() {
    await api.clearAlerts();
    msg = tr("ล้างประวัติการแจ้งเตือนทั้งหมดแล้ว", "Cleared all alert history");
    await refresh();
  }

  async function trustHash(alert: SecurityAlert) {
    await api.approveAppHash(alert.app_id);
    await api.markAlertResolved(alert.id);
    msg = tr(
      `ยืนยัน SHA-256 ใหม่สำหรับ ${alert.app_name} เป็นไฟล์ที่เชื่อถือได้แล้ว`,
      `Approved new SHA-256 hash for ${alert.app_name} as trusted`
    );
    await refresh();
  }
</script>

<div class="view-shell">
  <!-- Sub-Tabs -->
  <div class="subtabs">
    <button
      class="subtab-btn {activeSubTab === 'log' ? 'active' : ''}"
      onclick={() => (activeSubTab = "log")}
    >
      🚨 {tr("ประวัติการแจ้งเตือน", "Alert Log")}
      {#if unresolvedCount > 0}
        <span class="badge rose">{unresolvedCount}</span>
      {:else}
        <span class="badge muted">{alerts.length}</span>
      {/if}
    </button>
    <button
      class="subtab-btn {activeSubTab === 'settings' ? 'active' : ''}"
      onclick={() => (activeSubTab = "settings")}
    >
      🛡 {tr("ตั้งค่าระบบตรวจจับ & IDS", "Detection & IDS Settings")}
    </button>
  </div>

  {#if errorMsg}
    <div class="badge rose" style="padding:6px 10px;">✕ {errorMsg}</div>
  {/if}
  {#if msg}
    <div class="badge green" style="padding:6px 10px;">✓ {msg}</div>
  {/if}

  {#if activeSubTab === "log"}
    <!-- Filter, Order & Actions Bar -->
    <div class="card filter-bar">
      <input
        style="min-width:190px; flex:1; max-width:270px;"
        placeholder={tr("ค้นหาแอป, รายละเอียด, IP หรือประเทศ...", "Search app, details, IP, or country...")}
        bind:value={search}
      />
      <select bind:value={severityFilter}>
        <option value="all">{tr("ระดับ: ทั้งหมด", "Severity: All")}</option>
        <option value="critical">{alertSeverityLabel("critical")}</option>
        <option value="warning">{alertSeverityLabel("warning")}</option>
        <option value="info">{alertSeverityLabel("info")}</option>
      </select>
      <select bind:value={sortKey}>
        <option value="time">{tr("เรียง: เวลาเกิดเหตุ", "Order: Timestamp")}</option>
        <option value="severity">{tr("เรียง: ระดับความรุนแรง", "Order: Severity")}</option>
        <option value="app">{tr("เรียง: ชื่อโปรแกรม (A–Z)", "Order: Application (A–Z)")}</option>
        <option value="kind">{tr("เรียง: ประเภทเหตุการณ์", "Order: Alert Type")}</option>
      </select>
      <button
        class="sm"
        onclick={() => (sortDir = sortDir === "desc" ? "asc" : "desc")}
        title={tr("สลับทิศทางการเรียง", "Toggle sort direction")}
      >
        {sortDir === "desc" ? "▼" : "▲"}
      </button>
      <label class="row" style="cursor:pointer; font-size:12px;">
        <input type="checkbox" bind:checked={onlyUnread} />
        {tr(`เฉพาะยังไม่อ่าน (${unresolvedCount})`, `Unread only (${unresolvedCount})`)}
      </label>
      <div class="row" style="margin-left:auto; gap:6px;">
        <button class="sm" disabled={loading} onclick={refresh}>
          {loading ? tr("กำลังโหลด...", "Loading...") : tr("↻ รีเฟรช", "↻ Refresh")}
        </button>
        <button class="sm primary" onclick={markAllRead}>✓ {tr("รับทราบทั้งหมด", "Ack All")}</button>
        <button class="sm danger" onclick={clearAll}>🗑 {tr("ล้างทั้งหมด", "Clear All")}</button>
      </div>
    </div>

    <!-- Full-Height Scrollable Alerts Table -->
    <div class="table-card">
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th
                class="sortable {sortKey === 'time' ? 'sorted' : ''}"
                onclick={() => toggleSort("time")}
              >
                {tr("เวลา", "Time")}{sortIndicator("time")}
              </th>
              <th
                class="sortable {sortKey === 'severity' ? 'sorted' : ''}"
                onclick={() => toggleSort("severity")}
              >
                {tr("ระดับ / ประเภท", "Severity / Type")}{sortIndicator("severity")}
              </th>
              <th
                class="sortable {sortKey === 'app' ? 'sorted' : ''}"
                onclick={() => toggleSort("app")}
              >
                {tr("โปรแกรม", "Application")}{sortIndicator("app")}
              </th>
              <th>{tr("รายละเอียด", "Details")}</th>
              <th style="text-align:right;">{tr("ดำเนินการ", "Actions")}</th>
            </tr>
          </thead>
          <tbody>
            {#each visibleAlerts as a (a.id)}
              {@const flag = a.country_code ? countryFlagBadge(a.country_code) : null}
              <tr style="opacity:{a.resolved ? 0.55 : 1};">
                <td class="mono muted" style="font-size:11px; white-space:nowrap;">
                  {formatDateTime(a.timestamp)}
                </td>
                <td style="white-space:nowrap;">
                  <span
                    class="badge {a.severity === 'critical' ? 'rose' : a.severity === 'warning' ? 'amber' : 'cyan'}"
                  >
                    {alertSeverityLabel(a.severity)}
                  </span>
                  <span class="badge muted">{alertKindLabel(a.kind)}</span>
                </td>
                <td style="font-weight:600; white-space:nowrap;">
                  {a.app_name}
                  {#if flag}<span> {flag.emoji}</span>{/if}
                </td>
                <td style="font-size:12px;">{a.message}</td>
                <td style="text-align:right; white-space:nowrap;">
                  {#if a.kind === "binary_hash_changed" && !a.resolved}
                    <button class="sm success" onclick={() => trustHash(a)}>
                      {tr("เชื่อถือ Hash ใหม่", "Trust New Hash")}
                    </button>
                  {/if}
                  {#if !a.resolved}
                    <button class="sm" onclick={() => resolveAlert(a.id)}>
                      {tr("รับทราบ", "Acknowledge")}
                    </button>
                  {:else}
                    <span class="muted" style="font-size:11px;">✓ {tr("จัดการแล้ว", "Resolved")}</span>
                  {/if}
                </td>
              </tr>
            {/each}
            {#if visibleAlerts.length === 0}
              <tr>
                <td colspan="5" class="muted" style="text-align:center; padding:26px;">
                  {loading
                    ? tr("กำลังโหลดข้อมูลแจ้งเตือน...", "Loading alerts...")
                    : alerts.length === 0
                      ? tr("ยังไม่มีการแจ้งเตือนผิดปกติ", "No security anomalies detected")
                      : tr("ไม่พบการแจ้งเตือนที่ตรงกับตัวกรอง", "No alerts match the current filter")}
                </td>
              </tr>
            {/if}
          </tbody>
        </table>
      </div>
    </div>
  {:else}
    <!-- Detection Settings Sub-Tab -->
    <div class="view-scroll">
      {#if settings}
        <div class="card col" style="gap:12px;">
          <strong>🛡 {tr("ตั้งค่าระบบเฝ้าระวังความผิดปกติ & IDS (Intrusion Detection)", "Anomaly Detection & Intrusion Detection (IDS) Settings")}</strong>

          <label class="toggle-card">
            <input
              type="checkbox"
              checked={settings.ask_mode_unknown_apps}
              onchange={() => toggleSetting("ask_mode_unknown_apps")}
            />
            <div class="col" style="gap:2px;">
              <strong>{tr("Interactive Ask Mode (เด้งถามเมื่อแอปไม่รู้จักต่อเน็ต)", "Interactive Ask Mode (Prompt on Unknown Apps)")}</strong>
              <span class="muted" style="font-size:11.5px;">
                {tr(
                  "พักการเชื่อมต่อชั่วคราวแล้วเด้งหน้าต่างให้ผู้ใช้ตัดสินใจเมื่อโปรแกรมใหม่พยายามเชื่อมต่ออินเทอร์เน็ตเป็นครั้งแรก",
                  "Hold the first outbound connection from an unseen application and prompt you to Allow or Block."
                )}
              </span>
            </div>
          </label>

          <label class="toggle-card">
            <input
              type="checkbox"
              checked={settings.alert_on_new_country}
              onchange={() => toggleSetting("alert_on_new_country")}
            />
            <div class="col" style="gap:2px;">
              <strong>{tr("แจ้งเตือนเมื่อเชื่อมต่อประเทศใหม่ (New Country Anomaly)", "Alert on Connection to a New Country")}</strong>
              <span class="muted" style="font-size:11.5px;">
                {tr(
                  "บันทึกการแจ้งเตือนเมื่อโปรแกรมส่งข้อมูลไปยังประเทศที่ไม่เคยเชื่อมต่อมาก่อน",
                  "Raise a warning when a known application connects to a destination country never seen before."
                )}
              </span>
            </div>
          </label>

          <label class="toggle-card">
            <input
              type="checkbox"
              checked={settings.alert_on_binary_tamper}
              onchange={() => toggleSetting("alert_on_binary_tamper")}
            />
            <div class="col" style="gap:2px;">
              <strong>{tr("ตรวจจับไฟล์ .exe ถูกแก้ไข (SHA-256 Binary Tamper Detection)", "Detect Modified .exe Binaries (SHA-256 Tamper)")}</strong>
              <span class="muted" style="font-size:11.5px;">
                {tr(
                  "ตรวจสอบแฮช SHA-256 ของไฟล์ปฏิบัติการที่อนุญาตไว้แล้ว หากมีการเปลี่ยนไฟล์ (เช่น มัลแวร์สวมรอยหรืออัปเดต) จะแจ้งเตือนทันที",
                  "Verify SHA-256 hashes of previously trusted executables and alert immediately if a binary changes on disk."
                )}
              </span>
            </div>
          </label>

          <label class="toggle-card">
            <input
              type="checkbox"
              checked={settings.detect_port_scans}
              onchange={() => toggleSetting("detect_port_scans")}
            />
            <div class="col" style="gap:2px;">
              <strong>{tr("ตรวจจับ Port Scan / Connection Flood ขาเข้า (Inbound IDS)", "Detect Inbound Port Scans & Connection Floods")}</strong>
              <span class="muted" style="font-size:11.5px;">
                {tr(
                  "วิเคราะห์แพ็กเก็ตขาเข้าแบบเรียลไทม์เพื่อตรวจจับ IP ภายนอกที่สุ่มสแกนหลายพอร์ตหรือยิง Connection Flood",
                  "Monitor inbound traffic in real time to flag external IPs probing multiple ports or flooding connections."
                )}
              </span>
            </div>
          </label>

          <label class="toggle-card">
            <input
              type="checkbox"
              checked={settings.auto_block_port_scanners}
              onchange={() => toggleSetting("auto_block_port_scanners")}
            />
            <div class="col" style="gap:2px;">
              <strong>{tr("บล็อก IP ผู้สแกนอัตโนมัติ (30 นาที)", "Auto-Block Scanning IPs (30 Minutes)")}</strong>
              <span class="muted" style="font-size:11.5px;">
                {tr(
                  "เพิ่มกฎ WFP บล็อก IP ที่ตรวจพบว่าทำการสแกนพอร์ตโดยอัตโนมัติเป็นเวลา 30 นาที และยกเลิกอัตโนมัติเมื่อครบกำหนด",
                  "Automatically insert a temporary 30-minute WFP block filter against detected port scanners."
                )}
              </span>
            </div>
          </label>
        </div>
      {/if}
    </div>
  {/if}
</div>

<style>
  .toggle-card {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 12px;
    border-radius: 6px;
    background: var(--bg-0);
    border: 1px solid var(--border);
    cursor: pointer;
  }
  .toggle-card:hover {
    border-color: var(--border-hi);
  }
  .toggle-card input[type="checkbox"] {
    margin-top: 3px;
  }
</style>
