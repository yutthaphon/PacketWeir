<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import type {
    HistoryBreakdownItem,
    HistoryRange,
    HistorySummary,
  } from "../lib/types";
  import { api } from "../lib/api";
  import { formatBytes } from "../lib/format";
  import { countryFlagBadge } from "../lib/flags";
  import { i18n, tr } from "../lib/i18n.svelte";

  type HistSubTab = "app" | "country" | "domain" | "interface";
  type HistSortKey = "total" | "down" | "up" | "connections" | "name";

  interface FilterOption {
    id: number;
    label: string;
  }

  let activeSubTab = $state<HistSubTab>("app");
  let range = $state<HistoryRange>("last24_hours");
  let selectedAppId = $state<number | null>(null);
  let selectedIfIdx = $state<number | null>(null);
  let search = $state("");
  let sortKey = $state<HistSortKey>("total");
  let sortDir = $state<"asc" | "desc">("desc");

  let appOptions = $state<FilterOption[]>([]);
  let ifOptions = $state<FilterOption[]>([]);

  let summary = $state.raw<HistorySummary | null>(null);
  let loading = $state(false);
  let exporting = $state(false);
  let exportMsg = $state<string | null>(null);
  let errorMsg = $state<string | null>(null);
  let canvas: HTMLCanvasElement | undefined = $state();
  let timer: ReturnType<typeof setInterval> | null = null;

  function mergeOptions(prev: FilterOption[], items: HistoryBreakdownItem[]): FilterOption[] {
    const map = new Map<number, string>();
    for (const o of prev) map.set(o.id, o.label);
    for (const item of items) {
      const id = Number(item.key);
      if (Number.isFinite(id) && id > 0) {
        map.set(id, item.label);
      }
    }
    return [...map.entries()]
      .map(([id, label]) => ({ id, label }))
      .sort((a, b) => a.label.localeCompare(b.label));
  }

  async function exportCsv() {
    exporting = true;
    errorMsg = null;
    exportMsg = null;
    try {
      const savedPath = await api.saveHistoryCsv(range);
      exportMsg = tr(`ส่งออก CSV เรียบร้อยแล้ว: ${savedPath}`, `Exported CSV successfully: ${savedPath}`);
    } catch (e) {
      errorMsg = tr(`ส่งออก CSV ไม่สำเร็จ: ${e}`, `CSV export failed: ${e}`);
    } finally {
      exporting = false;
    }
  }

  async function loadHistory(
    r: HistoryRange = range,
    appId: number | null = selectedAppId,
    ifIdx: number | null = selectedIfIdx
  ) {
    range = r;
    selectedAppId = appId;
    selectedIfIdx = ifIdx;
    loading = true;
    errorMsg = null;
    try {
      const data = await api.queryHistory(r, appId, ifIdx);
      summary = data;
      if (data.by_app.length > 0) {
        appOptions = mergeOptions(appOptions, data.by_app);
      }
      if (data.by_interface.length > 0) {
        ifOptions = mergeOptions(ifOptions, data.by_interface);
      }
    } catch (e) {
      errorMsg = tr(`โหลดประวัติการใช้งานไม่สำเร็จ: ${e}`, `Failed to load usage history: ${e}`);
    } finally {
      loading = false;
    }
  }

  function clearFilters() {
    search = "";
    if (selectedAppId !== null || selectedIfIdx !== null) {
      loadHistory(range, null, null);
    }
  }

  function toggleSort(key: HistSortKey) {
    if (sortKey === key) {
      sortDir = sortDir === "desc" ? "asc" : "desc";
    } else {
      sortKey = key;
      sortDir = key === "name" ? "asc" : "desc";
    }
  }

  function sortIndicator(key: HistSortKey): string {
    if (sortKey !== key) return "";
    return sortDir === "desc" ? " ▼" : " ▲";
  }

  function drillDownItem(item: HistoryBreakdownItem) {
    const id = Number(item.key);
    if (!Number.isFinite(id) || id <= 0) return;
    if (activeSubTab === "app") {
      loadHistory(range, id, selectedIfIdx);
      activeSubTab = "domain";
    } else if (activeSubTab === "interface") {
      loadHistory(range, selectedAppId, id);
      activeSubTab = "app";
    }
  }

  onMount(() => {
    loadHistory("last24_hours", null, null);
    timer = setInterval(() => {
      if (loading || document.visibilityState === "hidden") return;
      loadHistory(range, selectedAppId, selectedIfIdx);
    }, 5000);
  });

  onDestroy(() => {
    if (timer) clearInterval(timer);
  });

  $effect(() => {
    void i18n.lang;
    if (!canvas || !summary) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    const cssW = canvas.clientWidth || 600;
    const cssH = 108;
    const targetW = Math.round(cssW * dpr);
    const targetH = Math.round(cssH * dpr);
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    const pts = summary.timeline;
    if (pts.length === 0) {
      ctx.fillStyle = "#6c83a3";
      ctx.font = "12px Segoe UI, sans-serif";
      ctx.fillText(
        tr(
          "กำลังสะสมสถิติลง SQLite 4-Tier Rollup (อัปเดตอัตโนมัติทุก 5 วินาที)",
          "Collecting usage metrics into SQLite 4-Tier Rollup (auto-refreshes every 5s)"
        ),
        14,
        58
      );
      return;
    }

    let maxBytes = 1024;
    for (const p of pts) {
      const tot = p.bytes_up + p.bytes_down;
      if (tot > maxBytes) maxBytes = tot;
    }

    const barW = Math.max(4, Math.min(28, (cssW - 20) / pts.length - 2));
    pts.forEach((p, idx) => {
      const x = 10 + idx * ((cssW - 20) / pts.length);
      const downH = (p.bytes_down / maxBytes) * (cssH - 18);
      const upH = (p.bytes_up / maxBytes) * (cssH - 18);
      ctx.fillStyle = "#22d3ee";
      ctx.fillRect(x, cssH - downH - 6, barW, downH);
      ctx.fillStyle = "#10b981";
      ctx.fillRect(x, cssH - downH - upH - 6, barW, upH);
    });
  });

  let ranges = $derived<{ id: HistoryRange; label: string }[]>([
    { id: "last_hour", label: tr("1 ชม.", "1h") },
    { id: "last24_hours", label: tr("24 ชม.", "24h") },
    { id: "last7_days", label: tr("7 วัน", "7d") },
    { id: "last30_days", label: tr("30 วัน", "30d") },
    { id: "all_time", label: tr("ทั้งหมด", "All Time") },
  ]);

  let activeRawRows = $derived<HistoryBreakdownItem[]>(
    activeSubTab === "app"
      ? (summary?.by_app ?? [])
      : activeSubTab === "country"
        ? (summary?.by_country ?? [])
        : activeSubTab === "domain"
          ? (summary?.by_domain ?? [])
          : (summary?.by_interface ?? [])
  );

  let activeTabTotalBytes = $derived(
    Math.max(
      1,
      activeRawRows.reduce((acc, r) => acc + r.bytes_down + r.bytes_up, 0)
    )
  );

  let visibleRows = $derived.by(() => {
    const q = search.trim().toLowerCase();
    const filtered = activeRawRows.filter((item) => {
      if (!q) return true;
      if (item.label.toLowerCase().includes(q)) return true;
      if (item.sublabel && item.sublabel.toLowerCase().includes(q)) return true;
      if (item.key.toLowerCase().includes(q)) return true;
      if (activeSubTab === "country") {
        const flag = countryFlagBadge(item.key);
        if (
          flag.label.toLowerCase().includes(q) ||
          flag.code.toLowerCase().includes(q)
        ) {
          return true;
        }
      }
      return false;
    });

    const mul = sortDir === "desc" ? -1 : 1;
    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortKey === "total") {
        cmp = (a.bytes_down + a.bytes_up) - (b.bytes_down + b.bytes_up);
      } else if (sortKey === "down") {
        cmp = a.bytes_down - b.bytes_down;
      } else if (sortKey === "up") {
        cmp = a.bytes_up - b.bytes_up;
      } else if (sortKey === "connections") {
        cmp = a.connections - b.connections;
      } else {
        const na = activeSubTab === "country" ? countryFlagBadge(a.key).label : a.label;
        const nb = activeSubTab === "country" ? countryFlagBadge(b.key).label : b.label;
        cmp = na.localeCompare(nb);
      }
      if (cmp !== 0) return cmp * mul;
      return (b.bytes_down + b.bytes_up) - (a.bytes_down + a.bytes_up);
    });
  });

  let hasActiveFilters = $derived(
    selectedAppId !== null || selectedIfIdx !== null || search.trim() !== ""
  );
</script>

<div class="view-shell">
  <!-- Header + Time Range + Server & Client Filters -->
  <div class="card col" style="gap:8px;">
    <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:8px;">
      <div class="row" style="flex-wrap:wrap; gap:6px;">
        <strong>{tr("ประวัติการใช้เครือข่าย (SQLite 4-Tier Rollup)", "Network Usage History (SQLite 4-Tier Rollup)")}</strong>
        <div class="row" style="gap:4px;">
          {#each ranges as r}
            <button
              class="sm {range === r.id ? 'primary' : ''}"
              onclick={() => loadHistory(r.id, selectedAppId, selectedIfIdx)}
            >
              {r.label}
            </button>
          {/each}
        </div>
      </div>

      <div class="row mono" style="gap:10px; flex-wrap:wrap;">
        <span style="color:var(--cyan);">↓ {formatBytes(summary?.total_down ?? 0)}</span>
        <span style="color:var(--emerald);">↑ {formatBytes(summary?.total_up ?? 0)}</span>
        <span class="badge muted">
          Σ {formatBytes((summary?.total_down ?? 0) + (summary?.total_up ?? 0))}
        </span>
        <button class="sm primary" disabled={exporting} onclick={exportCsv}>
          {exporting ? tr("กำลังส่งออก...", "Exporting...") : tr("📥 ส่งออก CSV", "📥 Export CSV")}
        </button>
        <button class="sm" disabled={loading} onclick={() => loadHistory(range, selectedAppId, selectedIfIdx)}>
          ↻ {tr("รีเฟรช", "Refresh")}
        </button>
      </div>
    </div>

    <div class="filter-bar">
      <input
        style="min-width:190px; flex:1; max-width:280px;"
        placeholder={tr("ค้นหาชื่อแอป / ประเทศ / โดเมน / สายเน็ต...", "Search app / country / domain / interface...")}
        bind:value={search}
      />

      <select
        value={selectedAppId === null ? "" : String(selectedAppId)}
        onchange={(e) => {
          const val = e.currentTarget.value;
          loadHistory(range, val ? Number(val) : null, selectedIfIdx);
        }}
        style="max-width:210px;"
        title={tr("กรองข้อมูลเฉพาะโปรแกรม", "Filter history by application")}
      >
        <option value="">{tr("โปรแกรม: ทั้งหมด", "App: All")}</option>
        {#each appOptions as opt (opt.id)}
          <option value={String(opt.id)}>{opt.label}</option>
        {/each}
      </select>

      <select
        value={selectedIfIdx === null ? "" : String(selectedIfIdx)}
        onchange={(e) => {
          const val = e.currentTarget.value;
          loadHistory(range, selectedAppId, val ? Number(val) : null);
        }}
        style="max-width:200px;"
        title={tr("กรองข้อมูลเฉพาะสายเน็ต", "Filter history by interface")}
      >
        <option value="">{tr("สายเน็ต: ทั้งหมด", "Interface: All")}</option>
        {#each ifOptions as opt (opt.id)}
          <option value={String(opt.id)}>{opt.label}</option>
        {/each}
      </select>

      <select bind:value={sortKey} title={tr("เรียงลำดับข้อมูล", "Sort order")}>
        <option value="total">{tr("เรียง: ปริมาณข้อมูลรวม", "Order: Total Data")}</option>
        <option value="down">{tr("เรียง: ดาวน์โหลด (↓)", "Order: Download (↓)")}</option>
        <option value="up">{tr("เรียง: อัปโหลด (↑)", "Order: Upload (↑)")}</option>
        <option value="connections">{tr("เรียง: จำนวนการเชื่อมต่อ", "Order: Connections")}</option>
        <option value="name">{tr("เรียง: ชื่อ (A–Z)", "Order: Name (A–Z)")}</option>
      </select>

      <button
        class="sm"
        onclick={() => (sortDir = sortDir === "desc" ? "asc" : "desc")}
        title={tr("สลับทิศทางการเรียง", "Toggle sort direction")}
      >
        {sortDir === "desc" ? "▼" : "▲"}
      </button>

      {#if hasActiveFilters}
        <button class="sm danger" onclick={clearFilters}>
          ✕ {tr("ล้างตัวกรอง", "Clear Filters")}
        </button>
      {/if}
    </div>
  </div>

  {#if exportMsg}
    <div class="badge green" style="padding:6px 10px;">✓ {exportMsg}</div>
  {/if}
  {#if errorMsg}
    <div class="badge rose" style="padding:6px 10px;">✕ {errorMsg}</div>
  {/if}

  <!-- Compact Timeline Chart -->
  <div class="card" style="padding:8px 10px;">
    <canvas bind:this={canvas} style="width:100%; height:108px; display:block;"></canvas>
  </div>

  <!-- Breakdown Sub-Tabs -->
  <div class="subtabs">
    <button
      class="subtab-btn {activeSubTab === 'app' ? 'active' : ''}"
      onclick={() => (activeSubTab = "app")}
    >
      💻 {tr("ตามโปรแกรม", "By Application")}
      <span class="badge muted">{summary?.by_app.length ?? 0}</span>
    </button>
    <button
      class="subtab-btn {activeSubTab === 'country' ? 'active' : ''}"
      onclick={() => (activeSubTab = "country")}
    >
      🌍 {tr("ตามประเทศ", "By Country")}
      <span class="badge muted">{summary?.by_country.length ?? 0}</span>
    </button>
    <button
      class="subtab-btn {activeSubTab === 'domain' ? 'active' : ''}"
      onclick={() => (activeSubTab = "domain")}
    >
      🌐 {tr("ตามโดเมน", "By Domain")}
      <span class="badge muted">{summary?.by_domain.length ?? 0}</span>
    </button>
    <button
      class="subtab-btn {activeSubTab === 'interface' ? 'active' : ''}"
      onclick={() => (activeSubTab = "interface")}
    >
      📡 {tr("ตามสายเน็ต", "By Interface")}
      <span class="badge muted">{summary?.by_interface.length ?? 0}</span>
    </button>
    <span class="muted mono" style="margin-left:auto; font-size:11px;">
      {tr(`แสดง ${visibleRows.length} จาก ${activeRawRows.length} รายการ`, `Showing ${visibleRows.length} of ${activeRawRows.length}`)}
    </span>
  </div>

  <!-- Full-Height Scrollable Breakdown Table -->
  <div class="table-card">
    <div class="table-scroll">
      <table class="data-table">
        <thead>
          <tr>
            <th
              class="sortable {sortKey === 'name' ? 'sorted' : ''}"
              onclick={() => toggleSort("name")}
            >
              {activeSubTab === "app"
                ? tr("โปรแกรม", "Application")
                : activeSubTab === "country"
                  ? tr("ประเทศ", "Country")
                  : activeSubTab === "domain"
                    ? tr("โดเมน / โฮสต์", "Domain / Host")
                    : tr("ช่องทางอินเทอร์เน็ต", "Network Interface")}{sortIndicator("name")}
            </th>
            <th
              class="sortable {sortKey === 'down' ? 'sorted' : ''}"
              style="text-align:right;"
              onclick={() => toggleSort("down")}
            >
              ↓ {tr("ดาวน์โหลด", "Download")}{sortIndicator("down")}
            </th>
            <th
              class="sortable {sortKey === 'up' ? 'sorted' : ''}"
              style="text-align:right;"
              onclick={() => toggleSort("up")}
            >
              ↑ {tr("อัปโหลด", "Upload")}{sortIndicator("up")}
            </th>
            <th
              class="sortable {sortKey === 'total' ? 'sorted' : ''}"
              style="text-align:right;"
              onclick={() => toggleSort("total")}
            >
              {tr("ปริมาณรวม", "Total Data")}{sortIndicator("total")}
            </th>
            <th style="width:130px;">{tr("สัดส่วน", "Share")}</th>
            <th
              class="sortable {sortKey === 'connections' ? 'sorted' : ''}"
              style="text-align:right;"
              onclick={() => toggleSort("connections")}
            >
              {tr("การเชื่อมต่อ", "Connections")}{sortIndicator("connections")}
            </th>
            {#if activeSubTab === "app" || activeSubTab === "interface"}
              <th style="text-align:right;">{tr("เจาะดู", "Drill Down")}</th>
            {/if}
          </tr>
        </thead>
        <tbody>
          {#each visibleRows as item (item.key + "|" + item.label)}
            {@const total = item.bytes_down + item.bytes_up}
            {@const sharePct = Math.min(100, (total / activeTabTotalBytes) * 100)}
            <tr>
              <td>
                {#if activeSubTab === "country"}
                  {@const f = countryFlagBadge(item.key)}
                  <span style="font-weight:600;">{f.emoji} {f.label}</span>
                  <span class="muted mono" style="font-size:11px; margin-left:4px;">({f.code})</span>
                {:else if activeSubTab === "domain"}
                  <span class="mono" style="font-weight:500;">{item.label}</span>
                {:else}
                  <div style="font-weight:600;">{item.label}</div>
                  {#if item.sublabel}
                    <div class="muted mono truncate" style="font-size:10.5px; max-width:380px;">
                      {item.sublabel}
                    </div>
                  {/if}
                {/if}
              </td>
              <td class="mono" style="text-align:right; color:var(--cyan); white-space:nowrap;">
                ↓ {formatBytes(item.bytes_down)}
              </td>
              <td class="mono" style="text-align:right; color:var(--emerald); white-space:nowrap;">
                ↑ {formatBytes(item.bytes_up)}
              </td>
              <td class="mono" style="text-align:right; font-weight:600; white-space:nowrap;">
                {formatBytes(total)}
              </td>
              <td>
                <div class="row" style="gap:6px;">
                  <div class="share-track">
                    <div class="share-fill" style="width:{sharePct.toFixed(1)}%;"></div>
                  </div>
                  <span class="mono muted" style="font-size:10.5px; min-width:36px; text-align:right;">
                    {sharePct.toFixed(1)}%
                  </span>
                </div>
              </td>
              <td class="mono muted" style="text-align:right; white-space:nowrap;">
                {item.connections.toLocaleString()}
              </td>
              {#if activeSubTab === "app" || activeSubTab === "interface"}
                <td style="text-align:right; white-space:nowrap;">
                  <button class="sm" onclick={() => drillDownItem(item)}>
                    🔍 {tr("กรองดู", "Filter")}
                  </button>
                </td>
              {/if}
            </tr>
          {/each}
          {#if visibleRows.length === 0}
            <tr>
              <td
                colspan={activeSubTab === "app" || activeSubTab === "interface" ? 7 : 6}
                class="muted"
                style="text-align:center; padding:26px;"
              >
                {activeRawRows.length === 0
                  ? tr("ยังไม่มีข้อมูลในช่วงเวลาหรือตัวกรองนี้ (อัปเดตอัตโนมัติทุก 5 วินาที)", "No usage data for this period or filter yet (auto-refreshes every 5s)")
                  : tr("ไม่พบรายการที่ตรงกับคำค้นหา", "No rows match your search filter")}
              </td>
            </tr>
          {/if}
        </tbody>
      </table>
    </div>
  </div>
</div>

<style>
  .share-track {
    flex: 1;
    height: 6px;
    border-radius: 3px;
    background: var(--bg-2);
    overflow: hidden;
  }
  .share-fill {
    height: 100%;
    border-radius: 3px;
    background: linear-gradient(90deg, var(--cyan), var(--emerald));
  }
</style>
