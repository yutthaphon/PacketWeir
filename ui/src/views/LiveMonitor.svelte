<script lang="ts">
  import { onMount } from "svelte";
  import type {
    AppLiveStats,
    AppSelector,
    FirewallRule,
    LiveFlow,
    RuleAction,
    RuleDirection,
    TelemetrySnapshot,
  } from "../lib/types";
  import { formatBytes, formatSpeed, newUuid } from "../lib/format";
  import { countryFlagBadge } from "../lib/flags";
  import { api } from "../lib/api";
  import { tr } from "../lib/i18n.svelte";
  import SpeedCanvas from "../lib/components/SpeedCanvas.svelte";

  type AppSortKey = "speed" | "total" | "flows" | "name" | "status" | "vip";
  type AppStatusFilter = "all" | "active" | "blocked" | "allowed" | "vip" | "limited" | "risky";
  type FlowSortKey = "status" | "host" | "country" | "port" | "proto";
  type FlowVerdictFilter = "all" | "allowed" | "blocked" | "held";

  let {
    snapshot,
    onNavigate,
  }: {
    snapshot: TelemetrySnapshot | null;
    onNavigate: (tab: string) => void;
  } = $props();

  let rules = $state.raw<FirewallRule[]>([]);
  let search = $state("");
  let statusFilter = $state<AppStatusFilter>("all");
  let sortBy = $state<AppSortKey>("speed");
  let sortAsc = $state(false);
  let treeView = $state(false);

  // Bounded client-side icon cache (fetched once per unseen app_id via api.getAppIcons)
  let iconMap = $state.raw<Record<number, string>>({});
  const attemptedIconIds = new Set<number>();
  let iconFetchInFlight = false;

  // Per-process flows sub-page controls (fetched on-demand via api.getAppFlows)
  let activeProcessId = $state<number | null>(null);
  let rawAppFlows = $state.raw<LiveFlow[]>([]);
  let flowsFetchInFlight = false;
  let flowSearch = $state("");
  let showOnlyRemote = $state(true);
  let flowFilter = $state<FlowVerdictFilter>("all");
  let flowSortBy = $state<FlowSortKey>("status");
  let flowSortAsc = $state(false);
  let toast = $state<string | null>(null);

  $effect(() => {
    const apps = snapshot?.apps;
    if (!apps || apps.length === 0 || iconFetchInFlight) return;
    const missing: number[] = [];
    for (const a of apps) {
      const aid = a.app.app_id;
      if (!a.app.icon_png_base64 && !attemptedIconIds.has(aid)) {
        missing.push(aid);
        if (missing.length >= 48) break;
      }
    }
    if (missing.length === 0) return;
    if (attemptedIconIds.size > 600) {
      attemptedIconIds.clear();
      iconMap = {};
    }
    for (const id of missing) attemptedIconIds.add(id);
    iconFetchInFlight = true;
    api
      .getAppIcons(missing)
      .then((fetched) => {
        if (fetched && Object.keys(fetched).length > 0) {
          iconMap = { ...iconMap, ...fetched };
        }
      })
      .catch(() => {})
      .finally(() => {
        iconFetchInFlight = false;
      });
  });

  $effect(() => {
    const pid = activeProcessId;
    const _ts = snapshot?.timestamp ?? 0;
    if (pid === null) {
      rawAppFlows = [];
      return;
    }
    if (flowsFetchInFlight) return;
    flowsFetchInFlight = true;
    api
      .getAppFlows(pid)
      .then((list) => {
        if (activeProcessId === pid) {
          rawAppFlows = list;
        }
      })
      .catch(() => {
        if (activeProcessId === pid) {
          rawAppFlows = (snapshot?.flows ?? []).filter((f) => f.app_id === pid);
        }
      })
      .finally(() => {
        flowsFetchInFlight = false;
      });
  });

  async function refreshRules() {
    try {
      rules = await api.listRules();
    } catch {
      // ignore transient errors
    }
  }

  onMount(refreshRules);

  function showToast(msg: string) {
    toast = msg;
    setTimeout(() => {
      if (toast === msg) toast = null;
    }, 2800);
  }

  function toggleSort(key: AppSortKey) {
    if (sortBy === key) {
      sortAsc = !sortAsc;
    } else {
      sortBy = key;
      sortAsc = key === "name";
    }
  }

  function sortArrow(key: AppSortKey): string {
    if (sortBy !== key) return "";
    return sortAsc ? " ▲" : " ▼";
  }

  function toggleFlowSort(key: FlowSortKey) {
    if (flowSortBy === key) {
      flowSortAsc = !flowSortAsc;
    } else {
      flowSortBy = key;
      flowSortAsc = key === "host" || key === "country" || key === "proto";
    }
  }

  function flowSortArrow(key: FlowSortKey): string {
    if (flowSortBy !== key) return "";
    return flowSortAsc ? " ▲" : " ▼";
  }

  function selectorForApp(app: AppLiveStats["app"]): AppSelector {
    if (app.service_name) {
      return {
        kind: "service",
        exe_path: app.exe_path,
        service_name: app.service_name.split(",")[0].trim(),
      };
    }
    return { kind: "exe_path", path: app.exe_path };
  }

  function selectorMatchesApp(sel: AppSelector, app: AppLiveStats["app"]): boolean {
    if (sel.kind === "exe_path") {
      return sel.path.toLowerCase() === app.exe_path.toLowerCase();
    }
    if (sel.kind === "service") {
      const firstSvc = (app.service_name ?? "").split(",")[0].trim().toLowerCase();
      return (
        sel.service_name.toLowerCase() === firstSvc &&
        (sel.exe_path === "" || sel.exe_path.toLowerCase() === app.exe_path.toLowerCase())
      );
    }
    if (sel.kind === "package") {
      return (app.package_family_name ?? "").toLowerCase() === sel.family_name.toLowerCase();
    }
    return false;
  }

  function getDirectionAction(
    app: AppLiveStats["app"],
    dir: "inbound" | "outbound"
  ): RuleAction | null {
    for (const r of rules) {
      if (!r.enabled) continue;
      if (r.remote_ips.length > 0 || r.remote_ports.length > 0) continue;
      if (r.direction !== dir && r.direction !== "both") continue;
      if (selectorMatchesApp(r.app_selector, app)) {
        return r.action;
      }
    }
    return null;
  }

  function getIpAction(app: AppLiveStats["app"], remoteIp: string): RuleAction | null {
    for (const r of rules) {
      if (!r.enabled || r.remote_ips.length === 0) continue;
      if (!selectorMatchesApp(r.app_selector, app)) continue;
      const ipHit = r.remote_ips.some(
        (m) => m.kind === "cidr" && (m.cidr === remoteIp || m.cidr === `${remoteIp}/32`)
      );
      if (ipHit) return r.action;
    }
    return null;
  }

  function appVerdictRank(item: AppLiveStats): number {
    const outAct = getDirectionAction(item.app, "outbound");
    const inAct = getDirectionAction(item.app, "inbound");
    if (outAct === "block" || inAct === "block") return 3;
    if (outAct === "ask" || inAct === "ask") return 2;
    if (outAct === "allow" || inAct === "allow") return 1;
    return 0;
  }

  function appVipLimitRank(item: AppLiveStats): number {
    let score = 0;
    if (item.app.is_vip) score += 4;
    if (item.active_policy?.max_download_bps || item.active_policy?.max_upload_bps) score += 2;
    if (item.active_policy?.interface_binding) score += 1;
    return score;
  }

  async function setAppDirectionRule(
    appStats: AppLiveStats,
    dir: "inbound" | "outbound",
    action: "allow" | "block"
  ) {
    const app = appStats.app;
    const selector = selectorForApp(app);

    for (const existing of rules) {
      if (
        existing.remote_ips.length === 0 &&
        existing.remote_ports.length === 0 &&
        existing.direction === dir &&
        selectorMatchesApp(existing.app_selector, app)
      ) {
        await api.deleteRule(existing.id);
      }
    }

    const dirLabel = dir === "outbound" ? "Outbound" : "Inbound";
    const dirTh = dir === "outbound" ? "ขาออก" : "ขาเข้า";
    await api.upsertRule({
      id: newUuid(),
      name: `${action === "block" ? "Block" : "Allow"} ${dirLabel}: ${app.display_name}`,
      enabled: true,
      profile_scope: ["all"],
      app_selector: selector,
      direction: dir as RuleDirection,
      action,
      protocol: { kind: "any" },
      remote_ips: [],
      remote_countries: [],
      remote_ports: [],
      local_ports: [],
      match_child_processes: false,
      schedule: null,
      priority_order: 8,
      created_at: Math.floor(Date.now() / 1000),
    });
    await refreshRules();
    showToast(
      tr(
        `${action === "block" ? "บล็อก" : "อนุญาต"}${dirTh}สำหรับ ${app.display_name} แล้ว`,
        `Set ${action.toUpperCase()} ${dirLabel} for ${app.display_name}`
      )
    );
  }

  async function setPerIpRule(flow: LiveFlow, action: "allow" | "block") {
    const appObj = activeProcess?.app;
    const selector: AppSelector = flow.service_name
      ? {
          kind: "service",
          exe_path: flow.exe_path,
          service_name: flow.service_name.split(",")[0].trim(),
        }
      : { kind: "exe_path", path: flow.exe_path };

    if (appObj) {
      for (const existing of rules) {
        if (
          existing.remote_ips.some((m) => m.kind === "cidr" && m.cidr === flow.remote_addr) &&
          selectorMatchesApp(existing.app_selector, appObj)
        ) {
          await api.deleteRule(existing.id);
        }
      }
    }

    await api.upsertRule({
      id: newUuid(),
      name: `${action === "block" ? "Block" : "Allow"} IP ${flow.remote_addr} (${flow.app_name})`,
      enabled: true,
      profile_scope: ["all"],
      app_selector: selector,
      direction: "both",
      action,
      protocol: { kind: "any" },
      remote_ips: [{ kind: "cidr", cidr: flow.remote_addr }],
      remote_countries: [],
      remote_ports: [],
      local_ports: [],
      match_child_processes: false,
      schedule: null,
      priority_order: 12,
      created_at: Math.floor(Date.now() / 1000),
    });
    await refreshRules();
    showToast(
      tr(
        `${action === "block" ? "บล็อก" : "อนุญาต"} IP ${flow.remote_addr} สำหรับ ${flow.app_name} แล้ว`,
        `${action === "block" ? "Blocked" : "Allowed"} IP ${flow.remote_addr} for ${flow.app_name}`
      )
    );
  }

  async function quickThrottle(app: AppLiveStats, downKb: number | null) {
    if (downKb === null && app.active_policy) {
      await api.upsertPolicy({
        ...app.active_policy,
        max_download_bps: null,
        max_upload_bps: null,
      });
      showToast(
        tr(`ปลดล็อกสปีด ${app.app.display_name} แล้ว`, `Removed speed cap for ${app.app.display_name}`)
      );
      return;
    }
    if (downKb === null) return;
    await api.upsertPolicy({
      id: app.active_policy?.id ?? newUuid(),
      name: `${app.app.display_name} Limit ${downKb} KB/s`,
      enabled: true,
      app_selector: selectorForApp(app.app),
      priority: app.active_policy?.priority ?? "normal",
      dscp_marking: app.active_policy?.dscp_marking ?? true,
      max_upload_bps: app.active_policy?.max_upload_bps ?? Math.round((downKb * 1024) / 2),
      max_download_bps: downKb * 1024,
      quota: app.active_policy?.quota ?? null,
      interface_binding: app.active_policy?.interface_binding ?? null,
      dns_policy: app.active_policy?.dns_policy ?? null,
      match_child_processes: app.active_policy?.match_child_processes ?? false,
    });
    showToast(
      tr(
        `จำกัดสปีด ${app.app.display_name} ไว้ที่ ${downKb} KB/s`,
        `Limited ${app.app.display_name} to ${downKb} KB/s`
      )
    );
  }

  async function toggleVip(appStats: AppLiveStats) {
    const next = !appStats.app.is_vip;
    await api.toggleVipApp(appStats.app.exe_path, next);
    showToast(
      next
        ? tr(
            `ตั้ง ${appStats.app.display_name} เป็น ⭐ VIP (ผ่านโหมด Lockdown)`,
            `Marked ${appStats.app.display_name} as ⭐ VIP (passes Lockdown)`
          )
        : tr(
            `ปลด ${appStats.app.display_name} ออกจากรายการ VIP`,
            `Removed ${appStats.app.display_name} from VIP list`
          )
    );
  }

  interface DisplayAppRow {
    item: AppLiveStats;
    depth: number;
    groupHeader: string | null;
  }

  let filteredApps = $derived.by(() => {
    let apps = [...(snapshot?.apps ?? [])];
    const q = search.trim().toLowerCase();
    if (q) {
      apps = apps.filter(
        (a) =>
          a.app.display_name.toLowerCase().includes(q) ||
          a.app.exe_path.toLowerCase().includes(q) ||
          (a.app.service_name ?? "").toLowerCase().includes(q) ||
          (a.app.signer_name ?? "").toLowerCase().includes(q)
      );
    }

    if (statusFilter === "active") {
      apps = apps.filter((a) => a.rate_down_bps + a.rate_up_bps > 0);
    } else if (statusFilter === "blocked") {
      apps = apps.filter(
        (a) =>
          getDirectionAction(a.app, "outbound") === "block" ||
          getDirectionAction(a.app, "inbound") === "block" ||
          a.blocked_count > 0
      );
    } else if (statusFilter === "allowed") {
      apps = apps.filter(
        (a) =>
          getDirectionAction(a.app, "outbound") === "allow" ||
          getDirectionAction(a.app, "inbound") === "allow"
      );
    } else if (statusFilter === "vip") {
      apps = apps.filter((a) => a.app.is_vip);
    } else if (statusFilter === "limited") {
      apps = apps.filter(
        (a) =>
          Boolean(a.active_policy?.max_download_bps) ||
          Boolean(a.active_policy?.max_upload_bps) ||
          Boolean(a.active_policy?.interface_binding)
      );
    } else if (statusFilter === "risky") {
      apps = apps.filter(
        (a) =>
          a.app.is_signed === false ||
          a.app.is_risky_path ||
          a.app.tamper_status.kind === "modified"
      );
    }

    const dir = sortAsc ? 1 : -1;
    apps.sort((a, b) => {
      let cmp = 0;
      switch (sortBy) {
        case "name":
          cmp = a.app.display_name.localeCompare(b.app.display_name);
          break;
        case "flows":
          cmp = a.active_flows - b.active_flows;
          break;
        case "speed":
          cmp = a.rate_down_bps + a.rate_up_bps - (b.rate_down_bps + b.rate_up_bps);
          break;
        case "total":
          cmp =
            a.total_bytes_down + a.total_bytes_up - (b.total_bytes_down + b.total_bytes_up);
          break;
        case "status":
          cmp = appVerdictRank(a) - appVerdictRank(b);
          break;
        case "vip":
          cmp = appVipLimitRank(a) - appVipLimitRank(b);
          break;
      }
      if (cmp !== 0) return cmp * dir;
      return a.app.display_name.localeCompare(b.app.display_name);
    });
    return apps;
  });

  let displayRows = $derived.by((): DisplayAppRow[] => {
    if (!treeView) {
      return filteredApps.map((item) => ({ item, depth: 0, groupHeader: null }));
    }
    const byPid = new Map<number, AppLiveStats>();
    for (const a of filteredApps) {
      if (a.app.pid) byPid.set(a.app.pid, a);
    }
    const childrenOf = new Map<number, AppLiveStats[]>();
    const roots: AppLiveStats[] = [];
    for (const a of filteredApps) {
      if (a.app.parent_pid && byPid.has(a.app.parent_pid) && a.app.parent_pid !== a.app.pid) {
        const list = childrenOf.get(a.app.parent_pid) ?? [];
        list.push(a);
        childrenOf.set(a.app.parent_pid, list);
      } else {
        roots.push(a);
      }
    }
    const out: DisplayAppRow[] = [];
    const seen = new Set<number>();
    function visit(node: AppLiveStats, depth: number) {
      if (seen.has(node.app.app_id)) return;
      seen.add(node.app.app_id);
      out.push({
        item: node,
        depth,
        groupHeader: depth === 0 && node.app.parent_name ? node.app.parent_name : null,
      });
      if (node.app.pid) {
        for (const child of childrenOf.get(node.app.pid) ?? []) {
          visit(child, Math.min(depth + 1, 3));
        }
      }
    }
    for (const r of roots) visit(r, 0);
    for (const a of filteredApps) visit(a, 0);
    return out;
  });

  let activeProcess = $derived.by(() => {
    if (activeProcessId === null) return null;
    return (snapshot?.apps ?? []).find((a) => a.app.app_id === activeProcessId) ?? null;
  });

  function flowStatusRank(f: LiveFlow): number {
    if (f.verdict.kind === "blocked_by_rule" || f.verdict.kind === "blocked_by_filter_list") return 3;
    if (f.verdict.kind === "pending_prompt") return 2;
    return 1;
  }

  let processFlows = $derived.by(() => {
    if (activeProcessId === null) return [];
    let flows = rawAppFlows.length > 0
      ? [...rawAppFlows]
      : (snapshot?.flows ?? []).filter((f) => f.app_id === activeProcessId);
    if (showOnlyRemote) {
      flows = flows.filter(
        (f) => f.remote_addr !== "0.0.0.0" && f.remote_addr !== "::" && f.remote_addr !== "127.0.0.1"
      );
    }
    if (flowFilter === "allowed") {
      flows = flows.filter((f) => f.verdict.kind === "allowed");
    } else if (flowFilter === "blocked") {
      flows = flows.filter(
        (f) => f.verdict.kind === "blocked_by_rule" || f.verdict.kind === "blocked_by_filter_list"
      );
    } else if (flowFilter === "held") {
      flows = flows.filter((f) => f.verdict.kind === "pending_prompt");
    }
    const q = flowSearch.trim().toLowerCase();
    if (q) {
      flows = flows.filter(
        (f) =>
          f.remote_addr.toLowerCase().includes(q) ||
          (f.hostname ?? "").toLowerCase().includes(q) ||
          (f.country_code ?? "").toLowerCase().includes(q) ||
          (f.asn_org ?? "").toLowerCase().includes(q) ||
          String(f.remote_port).includes(q)
      );
    }

    const dir = flowSortAsc ? 1 : -1;
    flows.sort((a, b) => {
      let cmp = 0;
      switch (flowSortBy) {
        case "status":
          cmp = flowStatusRank(a) - flowStatusRank(b);
          break;
        case "host":
          cmp = (a.hostname || a.remote_addr).localeCompare(b.hostname || b.remote_addr);
          break;
        case "country":
          cmp = (a.country_code || "ZZ").localeCompare(b.country_code || "ZZ");
          break;
        case "port":
          cmp = a.remote_port - b.remote_port;
          break;
        case "proto":
          cmp = protoLabel(a.protocol).localeCompare(protoLabel(b.protocol));
          break;
      }
      return cmp * dir;
    });
    return flows;
  });

  function protoLabel(p: LiveFlow["protocol"]): string {
    if (typeof p === "string") return p.toUpperCase();
    return `P${p.other}`;
  }

  function isControllableIp(ip: string): boolean {
    return ip !== "0.0.0.0" && ip !== "::" && ip !== "127.0.0.1" && ip !== "::1";
  }
</script>

<div class="view-shell">
  {#if activeProcessId === null}
    <!-- TOP GLOBAL SPEED CARD -->
    <div class="card" style="padding:10px 12px;">
      <div class="row" style="justify-content:space-between; margin-bottom:6px; flex-wrap:wrap;">
        <div class="row" style="gap:16px;">
          <div>
            <div class="muted" style="font-size:11px;">{tr("ดาวน์โหลด (ขาเข้า)", "Download (Inbound)")}</div>
            <div class="mono" style="font-size:18px; font-weight:700; color:var(--cyan);">
              ↓ {formatSpeed(snapshot?.global_down_bps ?? 0)}
            </div>
          </div>
          <div>
            <div class="muted" style="font-size:11px;">{tr("อัปโหลด (ขาออก)", "Upload (Outbound)")}</div>
            <div class="mono" style="font-size:18px; font-weight:700; color:var(--emerald);">
              ↑ {formatSpeed(snapshot?.global_up_bps ?? 0)}
            </div>
          </div>
          <div>
            <div class="muted" style="font-size:11px;">{tr("แอป / การเชื่อมต่อสด", "Active Apps / Flows")}</div>
            <div class="mono" style="font-size:15px; font-weight:600;">
              {displayRows.length}/{snapshot?.apps.length ?? 0} {tr("แอป", "apps")} · {snapshot?.total_flow_count ?? snapshot?.flows.length ?? 0} {tr("รายการ", "flows")}
            </div>
          </div>
        </div>

        <div class="filter-bar">
          <input
            type="text"
            placeholder={tr("ค้นหาโปรแกรม / Service / Path...", "Search app / service / path...")}
            bind:value={search}
            style="width:190px;"
          />
          <select bind:value={statusFilter} title={tr("กรองตามสถานะ", "Filter by status")}>
            <option value="all">{tr("กรอง: ทั้งหมด", "Filter: All Apps")}</option>
            <option value="active">{tr("กำลังรับ-ส่งข้อมูล (> 0 B/s)", "Active Speed (> 0 B/s)")}</option>
            <option value="blocked">{tr("มีกฎบล็อก / ถูกบล็อก", "Blocked")}</option>
            <option value="allowed">{tr("อนุญาตไว้ชัดเจน", "Explicitly Allowed")}</option>
            <option value="vip">{tr("เฉพาะ ⭐ VIP", "⭐ VIP Only")}</option>
            <option value="limited">{tr("จำกัดสปีด / ผูกสายเน็ต", "Speed Cap / Pinned NIC")}</option>
            <option value="risky">{tr("ไม่ลงนาม / พาธเสี่ยง", "Unsigned / Risky Path")}</option>
          </select>
          <select bind:value={sortBy} title={tr("เรียงลำดับรายการ", "Sort order")}>
            <option value="speed">{tr("เรียง: ความเร็วปัจจุบัน", "Sort: Current Speed")}</option>
            <option value="total">{tr("เรียง: ยอดใช้งานรวม", "Sort: Total Traffic")}</option>
            <option value="flows">{tr("เรียง: จำนวนการเชื่อมต่อ", "Sort: Connections")}</option>
            <option value="name">{tr("เรียง: ชื่อ A → Z", "Sort: Name A → Z")}</option>
            <option value="status">{tr("เรียง: อนุญาต / บล็อก", "Sort: Allow / Block")}</option>
            <option value="vip">{tr("เรียง: VIP / จำกัดสปีด", "Sort: VIP / Limit")}</option>
          </select>
          <button
            class="sm"
            title={tr("สลับเรียง น้อย→มาก / มาก→น้อย", "Toggle Ascending / Descending")}
            onclick={() => (sortAsc = !sortAsc)}
          >
            {sortAsc ? "▲" : "▼"}
          </button>
          <button
            class="sm {treeView ? 'primary' : ''}"
            title={tr("จัดกลุ่มแบบต้นไม้ Parent → Child Process", "Group by Parent → Child Process Tree")}
            onclick={() => (treeView = !treeView)}
          >
            🌳 {treeView ? tr("ต้นไม้: เปิด", "Tree: ON") : tr("ต้นไม้", "Tree")}
          </button>
          <button class="sm" onclick={() => onNavigate("rules")}>+ {tr("สร้างกฎ", "New Rule")}</button>
        </div>
      </div>
      <SpeedCanvas samples={snapshot?.speed_history_60s ?? []} height={74} />
    </div>

    {#if toast}
      <div class="badge green" style="padding:6px 10px;">✓ {toast}</div>
    {/if}

    <!-- FULL-HEIGHT SCROLLABLE PER-APP / SERVICES LIVE TABLE -->
    <div class="table-card">
      <div class="table-hdr row" style="justify-content:space-between;">
        <strong>{tr("โปรแกรมและ Service ที่ใช้งานเครือข่าย (Per-App Live)", "Active Applications & Services (Per-App Live)")}</strong>
        <span class="muted" style="font-size:11px;">
          {tr(
            "คลิกหัวตารางเพื่อเรียงลำดับ หรือคลิกที่แถวโปรแกรมเพื่อดูการเชื่อมต่อราย IP",
            "Click column headers to sort, or click any app row to inspect per-IP connections"
          )}
        </span>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th class="sortable {sortBy === 'name' ? 'sorted' : ''}" onclick={() => toggleSort("name")}>
                {tr("โปรแกรม / Service", "Application / Service")}{sortArrow("name")}
              </th>
              <th class="sortable {sortBy === 'flows' ? 'sorted' : ''}" style="text-align:center;" onclick={() => toggleSort("flows")}>
                {tr("การเชื่อมต่อ", "Connections")}{sortArrow("flows")}
              </th>
              <th class="sortable {sortBy === 'speed' ? 'sorted' : ''}" style="text-align:right;" onclick={() => toggleSort("speed")}>
                {tr("ความเร็วสด", "Live Speed")}{sortArrow("speed")}
              </th>
              <th class="sortable {sortBy === 'total' ? 'sorted' : ''}" style="text-align:right;" onclick={() => toggleSort("total")}>
                {tr("ยอดสะสมรวม", "Total Data")}{sortArrow("total")}
              </th>
              <th class="sortable {sortBy === 'status' ? 'sorted' : ''}" style="text-align:center;" onclick={() => toggleSort("status")}>
                {tr("ขาออก (Outbound)", "Outbound")}{sortArrow("status")}
              </th>
              <th style="text-align:center;">{tr("ขาเข้า (Inbound)", "Inbound")}</th>
              <th class="sortable {sortBy === 'vip' ? 'sorted' : ''}" style="text-align:right;" onclick={() => toggleSort("vip")}>
                {tr("VIP / สปีด", "VIP / Limit")}{sortArrow("vip")}
              </th>
            </tr>
          </thead>
          <tbody>
            {#each displayRows as row (row.item.app.app_id)}
              {@const item = row.item}
              {@const outAction = getDirectionAction(item.app, "outbound")}
              {@const inAction = getDirectionAction(item.app, "inbound")}
              {@const iconB64 = iconMap[item.app.app_id] ?? item.app.icon_png_base64}
              <tr
                onclick={() => {
                  activeProcessId = item.app.app_id;
                  flowSearch = "";
                }}
                style="cursor:pointer;"
              >
                <td>
                  <div class="row" style="gap:8px; padding-left:{row.depth * 18}px;">
                    {#if row.depth > 0}
                      <span class="muted mono" style="font-size:11px;">↳</span>
                    {/if}
                    {#if iconB64}
                      <img
                        src={`data:image/png;base64,${iconB64}`}
                        alt=""
                        width="18"
                        height="18"
                        style="flex-shrink:0;"
                      />
                    {:else}
                      <span style="width:18px; text-align:center;">⚙</span>
                    {/if}
                    <div class="col" style="gap:1px; min-width:0;">
                      <div class="row" style="gap:4px; flex-wrap:wrap;">
                        <span class="truncate" style="font-weight:600; max-width:190px;">
                          {item.app.display_name}
                        </span>
                        {#if item.app.is_signed === true}
                          <span
                            class="badge green"
                            style="font-size:9.5px;"
                            title={item.app.signer_name ?? tr("ลงนามดิจิทัล Authenticode", "Authenticode Signed")}
                          >
                            ✓ {item.app.signer_name ? item.app.signer_name.slice(0, 18) : tr("ลงนามแล้ว", "Signed")}
                          </span>
                        {:else if item.app.is_signed === false}
                          <span
                            class="badge amber"
                            style="font-size:9.5px;"
                            title={tr("ไฟล์ไม่มีลายเซ็นดิจิทัล", "Unsigned executable")}
                          >
                            ⚠ {tr("ไม่ลงนาม", "Unsigned")}
                          </span>
                        {/if}
                        {#if item.app.is_risky_path}
                          <span
                            class="badge rose"
                            style="font-size:9.5px;"
                            title={tr("รันจากโฟลเดอร์เสี่ยง Temp / Downloads / AppData", "Executed from Temp / Downloads / AppData")}
                          >
                            🚨 {tr("พาธเสี่ยง", "Risky")}
                          </span>
                        {/if}
                        {#if item.app.service_name}
                          <span class="badge violet" style="font-size:10px;">
                            SVC: {item.app.service_name.split(",")[0]}
                          </span>
                        {/if}
                        {#if item.app.tamper_status.kind === "modified"}
                          <span class="badge rose" title={tr("ค่า SHA-256 ของไฟล์เปลี่ยนไป!", "Binary SHA-256 Changed!")}>
                            {tr("ถูกแก้ไข", "TAMPER")}
                          </span>
                        {/if}
                        {#if item.active_policy?.max_download_bps}
                          <span class="badge amber">
                            {tr("จำกัด", "Cap")} {formatSpeed(item.active_policy.max_download_bps)}
                          </span>
                        {/if}
                        {#if item.active_policy?.interface_binding}
                          <span class="badge cyan">
                            🔀 {item.active_policy.interface_binding.interface_name}
                          </span>
                        {/if}
                      </div>
                      <div class="row muted mono truncate" style="font-size:10px; max-width:330px; gap:6px;">
                        <span class="truncate">{item.app.exe_path}</span>
                        {#if item.app.parent_name}
                          <span style="color:var(--text-1); flex-shrink:0;">↳ {item.app.parent_name}</span>
                        {/if}
                      </div>
                    </div>
                  </div>
                </td>
                <td style="text-align:center;">
                  <button
                    class="sm"
                    title={tr("ดูรายการเชื่อมต่อ IP / Host ทั้งหมดของโปรแกรมนี้", "Inspect all IP / Host connections for this app")}
                    onclick={(e) => {
                      e.stopPropagation();
                      activeProcessId = item.app.app_id;
                      flowSearch = "";
                    }}
                  >
                    {item.active_flows} {tr("รายการ →", "flows →")}
                  </button>
                </td>
                <td class="mono" style="text-align:right; white-space:nowrap;">
                  <div style="color:var(--cyan);">↓ {formatSpeed(item.rate_down_bps)}</div>
                  <div style="color:var(--emerald); font-size:11px;">
                    ↑ {formatSpeed(item.rate_up_bps)}
                  </div>
                </td>
                <td class="mono muted" style="text-align:right; font-size:11px; white-space:nowrap;">
                  <div>↓ {formatBytes(item.total_bytes_down)}</div>
                  <div>↑ {formatBytes(item.total_bytes_up)}</div>
                </td>
                <td style="text-align:center; white-space:nowrap;" onclick={(e) => e.stopPropagation()}>
                  <div class="dir-group">
                    <button
                      class="sm {outAction === 'allow' ? 'success' : ''}"
                      title={tr("อนุญาตขาออก (Allow Outbound)", "Allow Outbound")}
                      onclick={() => setAppDirectionRule(item, "outbound", "allow")}
                    >
                      ↑ {tr("อนุญาต", "Allow")}
                    </button>
                    <button
                      class="sm {outAction === 'block' ? 'danger' : ''}"
                      title={tr("บล็อกขาออก (Block Outbound)", "Block Outbound")}
                      onclick={() => setAppDirectionRule(item, "outbound", "block")}
                    >
                      ↑ {tr("บล็อก", "Block")}
                    </button>
                  </div>
                </td>
                <td style="text-align:center; white-space:nowrap;" onclick={(e) => e.stopPropagation()}>
                  <div class="dir-group">
                    <button
                      class="sm {inAction === 'allow' ? 'success' : ''}"
                      title={tr("อนุญาตขาเข้า (Allow Inbound)", "Allow Inbound")}
                      onclick={() => setAppDirectionRule(item, "inbound", "allow")}
                    >
                      ↓ {tr("อนุญาต", "Allow")}
                    </button>
                    <button
                      class="sm {inAction === 'block' ? 'danger' : ''}"
                      title={tr("บล็อกขาเข้า (Block Inbound)", "Block Inbound")}
                      onclick={() => setAppDirectionRule(item, "inbound", "block")}
                    >
                      ↓ {tr("บล็อก", "Block")}
                    </button>
                  </div>
                </td>
                <td style="text-align:right; white-space:nowrap;" onclick={(e) => e.stopPropagation()}>
                  <div class="dir-group" style="justify-content:flex-end;">
                    <button
                      class="sm {item.app.is_vip ? 'primary' : ''}"
                      title={tr("สลับสถานะ VIP (ผ่านโหมด Emergency Lockdown)", "Toggle VIP (allowed during Emergency Lockdown)")}
                      onclick={() => toggleVip(item)}
                    >
                      {item.app.is_vip ? "⭐ VIP" : "☆"}
                    </button>
                    {#if item.active_policy?.max_download_bps}
                      <button class="sm" title={tr("ปลดจำกัดสปีด", "Remove speed limit")} onclick={() => quickThrottle(item, null)}>
                        {tr("ปลดสปีด", "Uncap")}
                      </button>
                    {:else}
                      <button class="sm" title={tr("จำกัดความเร็ว 512 KB/s", "Throttle to 512 KB/s")} onclick={() => quickThrottle(item, 512)}>
                        512K
                      </button>
                    {/if}
                  </div>
                </td>
              </tr>
            {/each}
            {#if displayRows.length === 0}
              <tr>
                <td colspan="7" class="muted" style="text-align:center; padding:24px;">
                  {tr("ไม่พบโปรแกรมที่ตรงกับตัวกรองที่เลือก", "No applications match the active filter")}
                </td>
              </tr>
            {/if}
          </tbody>
        </table>
      </div>
    </div>
  {:else}
    <!-- DEDICATED PROCESS CONNECTIONS SUB-PAGE -->
    <div class="card col" style="gap:8px; padding:10px 12px;">
      <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
        <div class="row" style="gap:10px;">
          <button class="primary sm" onclick={() => (activeProcessId = null)}>
            ← {tr("กลับหน้ารวมแอป", "Back to Live Apps")}
          </button>
          {#if activeProcess}
            {@const activeIcon = iconMap[activeProcess.app.app_id] ?? activeProcess.app.icon_png_base64}
            {#if activeIcon}
              <img
                src={`data:image/png;base64,${activeIcon}`}
                alt=""
                width="22"
                height="22"
              />
            {/if}
            <div class="col" style="gap:1px;">
              <div class="row" style="gap:6px;">
                <strong style="font-size:15px;">{activeProcess.app.display_name}</strong>
                {#if activeProcess.app.service_name}
                  <span class="badge violet">{tr("เซอร์วิส", "Service")}: {activeProcess.app.service_name}</span>
                {/if}
                <span class="mono" style="color:var(--cyan); font-size:12px;">
                  ↓ {formatSpeed(activeProcess.rate_down_bps)}
                </span>
                <span class="mono" style="color:var(--emerald); font-size:12px;">
                  ↑ {formatSpeed(activeProcess.rate_up_bps)}
                </span>
              </div>
              <span class="muted mono" style="font-size:11px;">{activeProcess.app.exe_path}</span>
            </div>
          {:else}
            <strong>{tr(`โปรเซส #${activeProcessId} (ไม่มีการเชื่อมต่อสดแล้ว)`, `Process #${activeProcessId} (no active flows)`)}</strong>
          {/if}
        </div>

        {#if activeProcess}
          {@const outAction = getDirectionAction(activeProcess.app, "outbound")}
          {@const inAction = getDirectionAction(activeProcess.app, "inbound")}
          <div class="row" style="gap:6px; flex-wrap:wrap;">
            <span class="muted" style="font-size:11px;">{tr("ทั้งโปรแกรม:", "App-wide:")}</span>
            <button
              class="sm {outAction === 'allow' ? 'success' : ''}"
              onclick={() => setAppDirectionRule(activeProcess!, "outbound", "allow")}
            >
              ↑ {tr("อนุญาตขาออก", "Out Allow")}
            </button>
            <button
              class="sm {outAction === 'block' ? 'danger' : ''}"
              onclick={() => setAppDirectionRule(activeProcess!, "outbound", "block")}
            >
              ↑ {tr("บล็อกขาออก", "Out Block")}
            </button>
            <button
              class="sm {inAction === 'allow' ? 'success' : ''}"
              onclick={() => setAppDirectionRule(activeProcess!, "inbound", "allow")}
            >
              ↓ {tr("อนุญาตขาเข้า", "In Allow")}
            </button>
            <button
              class="sm {inAction === 'block' ? 'danger' : ''}"
              onclick={() => setAppDirectionRule(activeProcess!, "inbound", "block")}
            >
              ↓ {tr("บล็อกขาเข้า", "In Block")}
            </button>
          </div>
        {/if}
      </div>

      <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
        <div class="filter-bar">
          <input
            type="text"
            placeholder={tr("กรอง IP / Hostname / พอร์ต / ประเทศ / ASN...", "Filter IP / Hostname / Port / Country / ASN...")}
            bind:value={flowSearch}
            style="width:230px;"
          />
          <select bind:value={flowFilter}>
            <option value="all">{tr("สถานะ: ทั้งหมด", "Status: All")}</option>
            <option value="allowed">{tr("อนุญาต", "Allowed")}</option>
            <option value="blocked">{tr("ถูกบล็อก", "Blocked")}</option>
            <option value="held">{tr("กักรอยืนยัน", "Held")}</option>
          </select>
          <select bind:value={flowSortBy}>
            <option value="status">{tr("เรียง: สถานะ", "Sort: Status")}</option>
            <option value="host">{tr("เรียง: Host / IP", "Sort: Host / IP")}</option>
            <option value="country">{tr("เรียง: ประเทศ", "Sort: Country")}</option>
            <option value="port">{tr("เรียง: พอร์ตปลายทาง", "Sort: Remote Port")}</option>
            <option value="proto">{tr("เรียง: โปรโตคอล", "Sort: Protocol")}</option>
          </select>
          <button class="sm" onclick={() => (flowSortAsc = !flowSortAsc)}>
            {flowSortAsc ? "▲" : "▼"}
          </button>
          <label class="row" style="font-size:11.5px; color:var(--text-1); cursor:pointer;">
            <input type="checkbox" bind:checked={showOnlyRemote} />
            {tr("ซ่อนพอร์ต Listen / Localhost", "Hide Listen / Localhost ports")}
          </label>
        </div>
        <span class="muted mono" style="font-size:11px;">
          {tr(`แสดง ${processFlows.length} การเชื่อมต่อสด`, `Showing ${processFlows.length} live flows`)}
        </span>
      </div>
    </div>

    {#if toast}
      <div class="badge green" style="padding:6px 10px;">✓ {toast}</div>
    {/if}

    <div class="table-card">
      <div class="table-hdr row" style="justify-content:space-between;">
        <strong>{tr("รายการเชื่อมต่อราย IP / Host ของโปรแกรมนี้ (Per-IP Allow / Block)", "Per-IP / Host Connections for This App")}</strong>
        <span class="muted" style="font-size:11px;">
          {tr("คลิก อนุญาต IP หรือ บล็อก IP เพื่อสร้างกฎเฉพาะ IP ปลายทางทันที", "Click Allow IP or Block IP to create a per-destination rule immediately")}
        </span>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th class="sortable {flowSortBy === 'country' ? 'sorted' : ''}" onclick={() => toggleFlowSort("country")}>
                {tr("ประเทศ / ASN", "Country / ASN")}{flowSortArrow("country")}
              </th>
              <th class="sortable {flowSortBy === 'host' ? 'sorted' : ''}" onclick={() => toggleFlowSort("host")}>
                {tr("Host / ปลายทาง IP : พอร์ต", "Host / Remote IP : Port")}{flowSortArrow("host")}
              </th>
              <th class="sortable {flowSortBy === 'proto' ? 'sorted' : ''}" onclick={() => toggleFlowSort("proto")}>
                {tr("ฝั่ง / โปรโตคอล", "Dir / Protocol")}{flowSortArrow("proto")}
              </th>
              <th class="sortable {flowSortBy === 'port' ? 'sorted' : ''}" onclick={() => toggleFlowSort("port")}>
                {tr("พอร์ตในเครื่อง", "Local Port")}{flowSortArrow("port")}
              </th>
              <th class="sortable {flowSortBy === 'status' ? 'sorted' : ''}" onclick={() => toggleFlowSort("status")}>
                {tr("สถานะ", "Status")}{flowSortArrow("status")}
              </th>
              <th style="text-align:right;">{tr("ควบคุมราย IP", "Per-IP Control")}</th>
            </tr>
          </thead>
          <tbody>
            {#each processFlows as flow (flow.flow_id)}
              {@const flag = countryFlagBadge(flow.country_code)}
              {@const ipRuleAction = activeProcess ? getIpAction(activeProcess.app, flow.remote_addr) : null}
              <tr>
                <td style="white-space:nowrap;">
                  <div>
                    <span>{flag.emoji}</span>
                    <span style="font-weight:600;">{flag.label}</span>
                    <span class="muted mono" style="font-size:10px;">({flag.code})</span>
                  </div>
                  {#if flow.asn_org}
                    <div class="muted truncate" style="font-size:10px; max-width:200px;">
                      {flow.asn_org}
                    </div>
                  {/if}
                </td>
                <td>
                  <div class="mono" style="font-size:12px;">
                    {#if flow.hostname}
                      <span style="color:var(--cyan); font-weight:600;">{flow.hostname}</span>
                      <span class="muted"> ({flow.remote_addr}:{flow.remote_port})</span>
                    {:else}
                      <span>{flow.remote_addr}:{flow.remote_port}</span>
                    {/if}
                  </div>
                  {#if flow.hostname_source}
                    <div class="muted" style="font-size:10px;">{tr("แหล่งข้อมูล", "source")}: {flow.hostname_source}</div>
                  {/if}
                </td>
                <td style="white-space:nowrap;">
                  <span class="badge {flow.direction === 'outbound' ? 'cyan' : 'violet'}">
                    {flow.direction === "outbound" ? tr("↑ ขาออก", "↑ OUT") : tr("↓ ขาเข้า", "↓ IN")}
                  </span>
                  <span class="badge muted mono">{protoLabel(flow.protocol)}</span>
                </td>
                <td class="mono muted">:{flow.local_port}</td>
                <td>
                  {#if flow.verdict.kind === "allowed"}
                    <span class="badge green mono">{flow.state}</span>
                  {:else if flow.verdict.kind === "pending_prompt"}
                    <span class="badge amber">⏸ {tr("รอยืนยัน", "HELD")}</span>
                  {:else if flow.verdict.kind === "blocked_by_filter_list"}
                    <span class="badge rose">{tr("ตัวกรอง", "ADBLOCK")}: {flow.verdict.list_name}</span>
                  {:else}
                    <span class="badge rose">{tr("ถูกบล็อก", "BLOCKED")}</span>
                  {/if}
                </td>
                <td style="text-align:right; white-space:nowrap;">
                  {#if isControllableIp(flow.remote_addr)}
                    <div class="dir-group" style="justify-content:flex-end;">
                      <button
                        class="sm {ipRuleAction === 'allow' ? 'success' : ''}"
                        onclick={() => setPerIpRule(flow, "allow")}
                      >
                        ✓ {tr("อนุญาต IP", "Allow IP")}
                      </button>
                      <button
                        class="sm {ipRuleAction === 'block' ? 'danger' : ''}"
                        onclick={() => setPerIpRule(flow, "block")}
                      >
                        ✕ {tr("บล็อก IP", "Block IP")}
                      </button>
                    </div>
                  {:else}
                    <span class="muted" style="font-size:11px;">{tr("ในเครื่อง", "Local")}</span>
                  {/if}
                </td>
              </tr>
            {/each}
            {#if processFlows.length === 0}
              <tr>
                <td colspan="6" class="muted" style="text-align:center; padding:24px;">
                  {tr(
                    'ไม่พบการเชื่อมต่อสดของโปรแกรมนี้ตามเงื่อนไขที่กรอง (ลองปิด "ซ่อนพอร์ต Listen / Localhost")',
                    'No live connections match your filter (try unchecking "Hide Listen / Localhost ports")'
                  )}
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
  .dir-group {
    display: inline-flex;
    gap: 4px;
    align-items: center;
  }
</style>
