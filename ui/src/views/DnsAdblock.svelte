<script lang="ts">
  import { onMount } from "svelte";
  import type {
    BlockedEvent,
    DnsQueryLogEntry,
    DnsUpstream,
    DnsUpstreamKind,
    EngineSettings,
    FilterListCategory,
    FilterListFormat,
    FilterListSubscription,
    StaleReason,
    StaleScanReport,
    TrafficPolicy,
    WhitelistEntry,
  } from "../lib/types";
  import { api } from "../lib/api";
  import { formatDateTime, formatTime, newUuid } from "../lib/format";
  import { staleReasonLabel, tr } from "../lib/i18n.svelte";

  type DnsSubTab = "catalog" | "split_dns" | "filter_lists" | "inspector" | "blocked_wl";
  type DnsCatalogCategory = "all" | "fast" | "security" | "adblock" | "family";
  type DnsCatalogSort = "recommended" | "name" | "protocol";
  type ListSortKey = "enabled" | "entries" | "name" | "updated";
  type ListStatusFilter = "all" | "enabled" | "disabled" | "error";
  type InspectorSortKey = "time" | "domain" | "app" | "status" | "latency";
  type BlockedSortKey = "time" | "app" | "target" | "source";

  interface DnsCatalogItem {
    category: Exclude<DnsCatalogCategory, "all">;
    name: string;
    provider: string;
    kind: DnsUpstreamKind;
    endpoint: string;
    bootstrap_ip: string | null;
    descTh: string;
    descEn: string;
  }

  const DNS_CATALOG: DnsCatalogItem[] = [
    {
      category: "fast",
      name: "Cloudflare 1.1.1.1 (DoH)",
      provider: "Cloudflare",
      kind: "do_h",
      endpoint: "https://cloudflare-dns.com/dns-query",
      bootstrap_ip: "1.1.1.1",
      descTh: "ความเร็วสูงมาก ไม่เก็บประวัติค้นหา",
      descEn: "Ultra-fast public resolver with no query logging",
    },
    {
      category: "fast",
      name: "Google Public DNS (DoH)",
      provider: "Google",
      kind: "do_h",
      endpoint: "https://dns.google/dns-query",
      bootstrap_ip: "8.8.8.8",
      descTh: "เสถียรสูงครอบคลุมทั่วโลก",
      descEn: "High global reliability and low lookup latency",
    },
    {
      category: "fast",
      name: "Cloudflare UDP (1.1.1.1:53)",
      provider: "Cloudflare",
      kind: "udp",
      endpoint: "1.1.1.1:53",
      bootstrap_ip: "1.1.1.1",
      descTh: "Latency ต่ำสุดสำหรับเล่นเกม",
      descEn: "Lowest UDP latency for competitive gaming",
    },
    {
      category: "security",
      name: "Quad9 Security (DoH)",
      provider: "Quad9",
      kind: "do_h",
      endpoint: "https://dns.quad9.net/dns-query",
      bootstrap_ip: "9.9.9.9",
      descTh: "บล็อกมัลแวร์ ฟิชชิง และ Botnet อัตโนมัติ",
      descEn: "Automatically blocks malware, phishing, and botnets",
    },
    {
      category: "security",
      name: "Cloudflare Malware Block (1.1.1.2)",
      provider: "Cloudflare",
      kind: "do_h",
      endpoint: "https://security.cloudflare-dns.com/dns-query",
      bootstrap_ip: "1.1.1.2",
      descTh: "เร็วระดับ Cloudflare พร้อมสกัดเว็บอันตราย",
      descEn: "Cloudflare speed with built-in malware blocking",
    },
    {
      category: "security",
      name: "OpenDNS Home Security (DoH)",
      provider: "Cisco OpenDNS",
      kind: "do_h",
      endpoint: "https://doh.opendns.com/dns-query",
      bootstrap_ip: "208.67.222.222",
      descTh: "ระบบป้องกันฟิชชิงจาก Cisco Talos",
      descEn: "Phishing and threat intelligence powered by Cisco Talos",
    },
    {
      category: "adblock",
      name: "AdGuard DNS Adblock (DoH)",
      provider: "AdGuard",
      kind: "do_h",
      endpoint: "https://dns.adguard-dns.com/dns-query",
      bootstrap_ip: "94.140.14.14",
      descTh: "บล็อกโฆษณาและตัวติดตามจากฝั่งเซิร์ฟเวอร์ DNS",
      descEn: "Server-side blocking of ads and telemetry trackers",
    },
    {
      category: "adblock",
      name: "Mullvad Adblock DNS (DoH)",
      provider: "Mullvad",
      kind: "do_h",
      endpoint: "https://adblock.dns.mullvad.net/dns-query",
      bootstrap_ip: "194.242.2.3",
      descTh: "เน้นความเป็นส่วนตัวสูงสุด No-Logs + บล็อกโฆษณา",
      descEn: "Privacy-first no-logs DNS with ad & tracker filtering",
    },
    {
      category: "adblock",
      name: "Control D Ads & Trackers (DoH)",
      provider: "Control D",
      kind: "do_h",
      endpoint: "https://freedns.controld.com/p2",
      bootstrap_ip: "76.76.2.2",
      descTh: "บล็อกมัลแวร์ + โฆษณา + Tracker ครบชุด",
      descEn: "All-in-one malware, ad, and tracker DNS blocking",
    },
    {
      category: "family",
      name: "Cloudflare for Families (1.1.1.3)",
      provider: "Cloudflare",
      kind: "do_h",
      endpoint: "https://family.cloudflare-dns.com/dns-query",
      bootstrap_ip: "1.1.1.3",
      descTh: "บล็อกมัลแวร์และเนื้อหาสำหรับผู้ใหญ่",
      descEn: "Blocks malware and adult content automatically",
    },
    {
      category: "family",
      name: "AdGuard Family Protection (DoH)",
      provider: "AdGuard",
      kind: "do_h",
      endpoint: "https://family.adguard-dns.com/dns-query",
      bootstrap_ip: "94.140.14.15",
      descTh: "บล็อกโฆษณา เนื้อหาผู้ใหญ่ + เปิด SafeSearch",
      descEn: "Blocks ads & adult content plus enforces SafeSearch",
    },
    {
      category: "family",
      name: "CleanBrowsing Family Filter (DoH)",
      provider: "CleanBrowsing",
      kind: "do_h",
      endpoint: "https://doh.cleanbrowsing.org/doh/family-filter/",
      bootstrap_ip: "185.228.168.168",
      descTh: "กรองเนื้อหาเหมาะสำหรับเด็กและครอบครัว",
      descEn: "Strict child-safe & family-friendly DNS filtering",
    },
  ];

  let subTab = $state<DnsSubTab>("catalog");
  let settings = $state<EngineSettings | null>(null);
  let lists = $state.raw<FilterListSubscription[]>([]);
  let blocked = $state.raw<BlockedEvent[]>([]);
  let dnsQueries = $state.raw<DnsQueryLogEntry[]>([]);
  let whitelists = $state.raw<WhitelistEntry[]>([]);
  let policies = $state.raw<TrafficPolicy[]>([]);
  let staleScan = $state.raw<StaleScanReport | null>(null);
  let msg = $state<string | null>(null);
  let errorMsg = $state<string | null>(null);
  let refreshingId = $state<string | null>(null);
  let appDnsOnlyMissing = $state(false);
  let showCleanDnsConfirm = $state(false);
  let cleaningStale = $state(false);

  // Tab 1: DNS Catalog filter/sort
  let dnsCat = $state<DnsCatalogCategory>("all");
  let dnsCatalogSearch = $state("");
  let dnsCatalogSort = $state<DnsCatalogSort>("recommended");

  // Tab 2: Per-App Split DNS form & sort
  let editingDnsPol = $state<TrafficPolicy | null>(null);
  let dnsExe = $state("");
  let dnsKind = $state<DnsUpstreamKind>("do_h");
  let dnsEndpoint = $state("https://dns.quad9.net/dns-query");
  let dnsBootstrap = $state("9.9.9.9");
  let splitSuffix = $state("");
  let splitServer = $state("10.0.0.1:53");
  let bypassAdblock = $state(false);
  let appDnsSearch = $state("");

  // Tab 3: Filter Lists filter/sort & custom list form
  let filterCat = $state<"all" | FilterListCategory>("all");
  let listSearch = $state("");
  let listStatusFilter = $state<ListStatusFilter>("all");
  let listSortBy = $state<ListSortKey>("enabled");
  let listSortAsc = $state(false);
  let editingList = $state<FilterListSubscription | null>(null);
  let listName = $state("");
  let listUrl = $state("");
  let listFmt = $state<FilterListFormat>("adblock");
  let listCat = $state<FilterListCategory>("custom");

  // Tab 4: Live Inspector filter/sort
  let dnsQueryFilter = $state("");
  let inspectorStatus = $state<"all" | "allowed" | "blocked">("all");
  let inspectorSortBy = $state<InspectorSortKey>("time");
  let inspectorSortAsc = $state(false);

  // Tab 5: Blocked Log & Whitelist filter/sort
  let blockedSearch = $state("");
  let blockedSortBy = $state<BlockedSortKey>("time");
  let blockedSortAsc = $state(false);
  let wlPattern = $state("");
  let wlSearch = $state("");

  let stalePolicyReasons = $derived.by(() => {
    const map = new Map<string, StaleReason>();
    for (const item of staleScan?.items ?? []) {
      if (item.kind === "traffic_policy") {
        map.set(item.id, item.reason);
      }
    }
    return map;
  });

  let staleWhitelistReasons = $derived.by(() => {
    const map = new Map<string, StaleReason>();
    for (const item of staleScan?.items ?? []) {
      if (item.kind === "whitelist_entry") {
        map.set(item.id, item.reason);
      }
    }
    return map;
  });

  let staleDnsPolicies = $derived(
    policies.filter((p) => p.dns_policy !== null && stalePolicyReasons.has(p.id))
  );

  let appDnsPolicies = $derived.by(() => {
    let items = policies.filter((p) => p.dns_policy !== null);
    if (appDnsOnlyMissing) {
      items = items.filter((p) => stalePolicyReasons.has(p.id));
    }
    const q = appDnsSearch.trim().toLowerCase();
    if (q) {
      items = items.filter(
        (p) =>
          p.name.toLowerCase().includes(q) ||
          (p.dns_policy?.upstreams.some((u) => u.endpoint.toLowerCase().includes(q)) ?? false) ||
          (p.dns_policy?.split_domains.some((s) => s.domain_suffix.toLowerCase().includes(q)) ?? false)
      );
    }
    return items.sort((a, b) => a.name.localeCompare(b.name));
  });

  let filteredDnsCatalog = $derived.by(() => {
    let items = dnsCat === "all" ? [...DNS_CATALOG] : DNS_CATALOG.filter((d) => d.category === dnsCat);
    const q = dnsCatalogSearch.trim().toLowerCase();
    if (q) {
      items = items.filter(
        (d) =>
          d.name.toLowerCase().includes(q) ||
          d.endpoint.toLowerCase().includes(q) ||
          d.descTh.toLowerCase().includes(q) ||
          d.descEn.toLowerCase().includes(q)
      );
    }
    if (dnsCatalogSort === "name") {
      items.sort((a, b) => a.name.localeCompare(b.name));
    } else if (dnsCatalogSort === "protocol") {
      items.sort((a, b) => a.kind.localeCompare(b.kind) || a.name.localeCompare(b.name));
    }
    return items;
  });

  let filteredLists = $derived.by(() => {
    let items = filterCat === "all" ? [...lists] : lists.filter((l) => l.category === filterCat);
    const q = listSearch.trim().toLowerCase();
    if (q) {
      items = items.filter(
        (l) => l.name.toLowerCase().includes(q) || l.url_or_path.toLowerCase().includes(q)
      );
    }
    if (listStatusFilter === "enabled") items = items.filter((l) => l.enabled);
    else if (listStatusFilter === "disabled") items = items.filter((l) => !l.enabled);
    else if (listStatusFilter === "error") items = items.filter((l) => Boolean(l.last_error));

    const dir = listSortAsc ? 1 : -1;
    items.sort((a, b) => {
      let cmp = 0;
      switch (listSortBy) {
        case "enabled":
          cmp = Number(a.enabled) - Number(b.enabled) || a.entry_count - b.entry_count;
          break;
        case "entries":
          cmp = a.entry_count - b.entry_count;
          break;
        case "name":
          cmp = a.name.localeCompare(b.name);
          break;
        case "updated":
          cmp = (a.last_updated ?? 0) - (b.last_updated ?? 0);
          break;
      }
      if (cmp !== 0) return cmp * dir;
      return a.name.localeCompare(b.name);
    });
    return items;
  });

  let filteredDnsQueries = $derived.by(() => {
    let items = [...dnsQueries];
    if (inspectorStatus !== "all") {
      items = items.filter((e) => e.status === inspectorStatus);
    }
    const q = dnsQueryFilter.trim().toLowerCase();
    if (q) {
      items = items.filter(
        (e) =>
          e.domain.toLowerCase().includes(q) ||
          e.app_name.toLowerCase().includes(q) ||
          e.status.toLowerCase().includes(q) ||
          e.upstream.toLowerCase().includes(q)
      );
    }
    const dir = inspectorSortAsc ? 1 : -1;
    items.sort((a, b) => {
      let cmp = 0;
      switch (inspectorSortBy) {
        case "time":
          cmp = a.timestamp - b.timestamp || a.id - b.id;
          break;
        case "domain":
          cmp = a.domain.localeCompare(b.domain);
          break;
        case "app":
          cmp = a.app_name.localeCompare(b.app_name);
          break;
        case "status":
          cmp = a.status.localeCompare(b.status);
          break;
        case "latency":
          cmp = a.latency_ms - b.latency_ms;
          break;
      }
      return cmp * dir;
    });
    return items;
  });

  let filteredBlocked = $derived.by(() => {
    let items = [...blocked];
    const q = blockedSearch.trim().toLowerCase();
    if (q) {
      items = items.filter(
        (b) =>
          b.target.toLowerCase().includes(q) ||
          b.app_name.toLowerCase().includes(q) ||
          b.source_name.toLowerCase().includes(q)
      );
    }
    const dir = blockedSortAsc ? 1 : -1;
    items.sort((a, b) => {
      let cmp = 0;
      switch (blockedSortBy) {
        case "time":
          cmp = a.timestamp - b.timestamp || a.id - b.id;
          break;
        case "app":
          cmp = a.app_name.localeCompare(b.app_name);
          break;
        case "target":
          cmp = a.target.localeCompare(b.target);
          break;
        case "source":
          cmp = a.source_name.localeCompare(b.source_name);
          break;
      }
      return cmp * dir;
    });
    return items;
  });

  let filteredWhitelists = $derived.by(() => {
    const q = wlSearch.trim().toLowerCase();
    if (!q) return whitelists;
    return whitelists.filter(
      (w) => w.pattern.toLowerCase().includes(q) || (w.note ?? "").toLowerCase().includes(q)
    );
  });

  function countListCat(cat: FilterListCategory): number {
    return lists.filter((l) => l.category === cat).length;
  }

  function dnsStatusLabel(status: string): string {
    if (status === "blocked") return tr("ถูกบล็อก", "BLOCKED");
    if (status === "allowed") return tr("อนุญาต", "ALLOWED");
    if (status === "nxdomain") return "NXDOMAIN";
    return status.toUpperCase();
  }

  async function refresh() {
    errorMsg = null;
    try {
      const [s, fl, bl, dq, wl, pol, scan] = await Promise.all([
        api.getSettings(),
        api.listFilterLists(),
        api.listBlockedEvents(250),
        api.listDnsQueries(200),
        api.listWhitelists(),
        api.listPolicies(),
        api.scanStaleTargets(),
      ]);
      settings = s;
      lists = fl;
      blocked = bl;
      dnsQueries = dq;
      whitelists = wl;
      policies = pol;
      staleScan = scan;
    } catch (e) {
      errorMsg = tr(`โหลดข้อมูล DNS & Adblock ไม่สำเร็จ: ${e}`, `Failed to load DNS & Adblock data: ${e}`);
    }
  }

  async function cleanStaleDnsPolicies() {
    cleaningStale = true;
    try {
      const ids = staleDnsPolicies.map((p) => p.id);
      const res = await api.cleanStaleTargets({ policy_ids: ids });
      showCleanDnsConfirm = false;
      appDnsOnlyMissing = false;
      msg = tr(
        `ลบนโยบาย Per-App DNS ของแอปที่ไม่มีอยู่แล้ว ${res.deleted_policies} รายการแล้ว`,
        `Removed ${res.deleted_policies} stale Per-App DNS policies`
      );
      await refresh();
    } finally {
      cleaningStale = false;
    }
  }

  async function cleanStaleWhitelists() {
    const ids = staleScan?.stale_whitelist_ids ?? [];
    if (ids.length === 0) return;
    cleaningStale = true;
    try {
      const res = await api.cleanStaleTargets({ whitelist_ids: ids });
      msg = tr(
        `ลบ Whitelist รายแอปที่ไม่มีอยู่แล้ว ${res.deleted_whitelists} รายการแล้ว`,
        `Removed ${res.deleted_whitelists} stale per-app whitelist entries`
      );
      await refresh();
    } finally {
      cleaningStale = false;
    }
  }

  async function clearDnsLog() {
    await api.clearDnsQueries();
    dnsQueries = [];
    msg = tr("ล้างประวัติ Live DNS Inspector แล้ว", "Cleared Live DNS Inspector log");
  }

  function prefillSplitDnsFromQuery(q: DnsQueryLogEntry) {
    splitSuffix = q.domain;
    if (q.exe_path) dnsExe = q.exe_path;
    subTab = "split_dns";
    msg = tr(
      `ใส่ '${q.domain}' ลงฟอร์ม Split DNS แล้ว — กดปุ่ม "+ เพิ่ม Per-App Split DNS" ได้เลย`,
      `Prefilled '${q.domain}' into Split DNS form — click "+ Add Per-App Split DNS"`
    );
  }

  async function whitelistFromQuery(q: DnsQueryLogEntry) {
    await api.addWhitelist({
      id: newUuid(),
      pattern: q.domain,
      app_selector: q.exe_path ? { kind: "exe_path", path: q.exe_path } : { kind: "any" },
      created_at: Math.floor(Date.now() / 1000),
      note: "1-Click Whitelist from Live DNS Inspector",
    });
    msg = tr(`เพิ่ม '${q.domain}' เข้า Whitelist แล้ว`, `Whitelisted '${q.domain}'`);
    await refresh();
  }

  onMount(refresh);

  async function toggleAntiDoh() {
    if (!settings) return;
    const next = { ...settings, anti_doh_bypass: !settings.anti_doh_bypass };
    await api.updateSettings(next);
    settings = next;
    msg = next.anti_doh_bypass
      ? tr("เปิด Anti-DoH Bypass แล้ว (สกัดเบราว์เซอร์แอบข้าม DNS)", "Enabled Anti-DoH Bypass (blocks public DoH bypass)")
      : tr("ปิดใช้งาน Anti-DoH Bypass แล้ว", "Disabled Anti-DoH Bypass");
  }

  async function applyGlobalDnsPreset(preset: DnsCatalogItem) {
    if (!settings) return;
    const primary: DnsUpstream = {
      name: preset.name,
      kind: preset.kind,
      endpoint: preset.endpoint,
      bootstrap_ip: preset.bootstrap_ip,
    };
    const fallback: DnsUpstream = {
      name: "Cloudflare UDP Fallback",
      kind: "udp",
      endpoint: "1.1.1.1:53",
      bootstrap_ip: "1.1.1.1",
    };
    const next: EngineSettings = {
      ...settings,
      global_dns: {
        ...settings.global_dns,
        mode: "custom",
        upstreams: preset.endpoint === "1.1.1.1:53" ? [primary] : [primary, fallback],
      },
    };
    await api.updateSettings(next);
    settings = next;
    msg = tr(
      `ตั้ง Global DNS เป็น '${preset.name}' (${preset.endpoint}) แล้ว`,
      `Set Global DNS to '${preset.name}' (${preset.endpoint})`
    );
  }

  function fillPerAppDnsPreset(preset: DnsCatalogItem) {
    dnsKind = preset.kind;
    dnsEndpoint = preset.endpoint;
    dnsBootstrap = preset.bootstrap_ip ?? "";
    subTab = "split_dns";
    msg = tr(
      `นำ '${preset.name}' ใส่ลงฟอร์ม Per-App DNS แล้ว — ระบุ Path โปรแกรมแล้วกดเพิ่มได้เลย`,
      `Filled '${preset.name}' into Per-App DNS form — enter the app path and click Add`
    );
  }

  function startEditDnsPol(p: TrafficPolicy) {
    editingDnsPol = p;
    dnsExe = p.app_selector.kind === "exe_path" ? p.app_selector.path : p.name;
    const primary = p.dns_policy?.upstreams[0];
    dnsKind = primary?.kind ?? "do_h";
    dnsEndpoint = primary?.endpoint ?? "https://dns.quad9.net/dns-query";
    dnsBootstrap = primary?.bootstrap_ip ?? "";
    const split = p.dns_policy?.split_domains[0];
    splitSuffix = split?.domain_suffix ?? "";
    splitServer = split?.upstream.endpoint ?? "10.0.0.1:53";
    bypassAdblock = p.dns_policy?.bypass_adblock ?? false;
    subTab = "split_dns";
  }

  function cancelEditDnsPol() {
    editingDnsPol = null;
    dnsExe = "";
    splitSuffix = "";
    bypassAdblock = false;
  }

  async function addPerAppDns() {
    if ((!dnsExe.trim() && !editingDnsPol) || !dnsEndpoint.trim()) return;
    const app_selector =
      editingDnsPol && editingDnsPol.app_selector.kind !== "exe_path"
        ? editingDnsPol.app_selector
        : ({ kind: "exe_path", path: dnsExe.trim() } as const);

    const existing =
      editingDnsPol ??
      policies.find(
        (p) =>
          p.app_selector.kind === "exe_path" &&
          app_selector.kind === "exe_path" &&
          p.app_selector.path.toLowerCase() === app_selector.path.toLowerCase()
      ) ??
      null;

    const shortName =
      app_selector.kind === "exe_path"
        ? app_selector.path.split("\\").pop() || app_selector.path
        : existing?.name || dnsExe;
    const isEditing = editingDnsPol !== null;

    const split_domains = splitSuffix.trim()
      ? [
          {
            domain_suffix: splitSuffix.trim(),
            upstream: {
              name: `Split ${splitSuffix.trim()}`,
              kind: "udp" as const,
              endpoint: splitServer.trim() || "1.1.1.1:53",
              bootstrap_ip: null,
            },
          },
        ]
      : [];

    await api.upsertPolicy({
      id: existing?.id ?? newUuid(),
      name: existing?.name ?? `DNS: ${shortName}`,
      enabled: existing?.enabled ?? true,
      app_selector,
      priority: existing?.priority ?? "normal",
      dscp_marking: existing?.dscp_marking ?? false,
      max_upload_bps: existing?.max_upload_bps ?? null,
      max_download_bps: existing?.max_download_bps ?? null,
      quota: existing?.quota ?? null,
      interface_binding: existing?.interface_binding ?? null,
      dns_policy: {
        mode: "custom",
        upstreams: [
          {
            name: `${dnsKind.toUpperCase()} Custom`,
            kind: dnsKind,
            endpoint: dnsEndpoint.trim(),
            bootstrap_ip: dnsBootstrap.trim() || null,
          },
        ],
        split_domains,
        bypass_adblock: bypassAdblock,
      },
      match_child_processes: existing?.match_child_processes ?? false,
    });
    cancelEditDnsPol();
    msg = isEditing
      ? tr(
          `บันทึกการแก้ไข Per-App / Split DNS สำหรับ ${shortName} แล้ว`,
          `Updated Per-App / Split DNS for ${shortName}`
        )
      : tr(
          `ตั้งค่า Per-App / Split DNS สำหรับ ${shortName} แล้ว`,
          `Configured Per-App / Split DNS for ${shortName}`
        );
    await refresh();
  }

  async function removePerAppDns(p: TrafficPolicy) {
    if (editingDnsPol?.id === p.id) {
      cancelEditDnsPol();
    }
    const hasOther =
      p.max_download_bps !== null ||
      p.max_upload_bps !== null ||
      p.priority !== "normal" ||
      p.quota !== null ||
      p.interface_binding !== null;
    if (hasOther) {
      await api.upsertPolicy({ ...p, dns_policy: null });
    } else {
      await api.deletePolicy(p.id);
    }
    await refresh();
  }

  async function toggleList(sub: FilterListSubscription) {
    await api.upsertFilterList({ ...sub, enabled: !sub.enabled });
    await refresh();
  }

  async function enableAndDownloadList(sub: FilterListSubscription) {
    refreshingId = sub.id;
    errorMsg = null;
    try {
      if (!sub.enabled) {
        await api.upsertFilterList({ ...sub, enabled: true });
      }
      await api.refreshFilterList(sub.id);
      msg = tr(
        `เปิดใช้งานและดาวน์โหลด '${sub.name}' สำเร็จ`,
        `Enabled and downloaded '${sub.name}'`
      );
    } catch (e) {
      errorMsg = tr(`อัปเดต '${sub.name}' ไม่สำเร็จ: ${e}`, `Failed to refresh '${sub.name}': ${e}`);
    } finally {
      refreshingId = null;
      await refresh();
    }
  }

  function startEditList(l: FilterListSubscription) {
    editingList = l;
    listName = l.name;
    listUrl = l.url_or_path;
    listFmt = l.format;
    listCat = l.category;
  }

  function cancelEditList() {
    editingList = null;
    listName = "";
    listUrl = "";
    listFmt = "adblock";
    listCat = "custom";
  }

  async function addCustomList() {
    if (!listName.trim() || !listUrl.trim()) return;
    const isEditing = editingList !== null;
    const prev = editingList;
    await api.upsertFilterList({
      id: prev?.id ?? newUuid(),
      name: listName.trim(),
      url_or_path: listUrl.trim(),
      format: listFmt,
      category: listCat,
      enabled: prev?.enabled ?? true,
      entry_count: prev && prev.url_or_path === listUrl.trim() ? prev.entry_count : 0,
      last_updated: prev && prev.url_or_path === listUrl.trim() ? prev.last_updated : null,
      last_error: null,
    });
    cancelEditList();
    msg = isEditing
      ? tr("บันทึกการแก้ไข Filter List แล้ว (กดอัปเดตเพื่อโหลดข้อมูลใหม่)", "Updated filter list (click Update to fetch)")
      : tr("เพิ่มรายการ Filter List ใหม่แล้ว", "Added custom filter list");
    await refresh();
  }

  async function whitelistFromBlocked(ev: BlockedEvent) {
    await api.addWhitelist({
      id: newUuid(),
      pattern: ev.target,
      app_selector: ev.exe_path ? { kind: "exe_path", path: ev.exe_path } : { kind: "any" },
      created_at: Math.floor(Date.now() / 1000),
      note: `1-Click Unblock from ${ev.source_name}`,
    });
    msg = tr(
      `ปลดบล็อก '${ev.target}' สำหรับ ${ev.app_name} แล้ว (1-Click Whitelist)`,
      `Unblocked '${ev.target}' for ${ev.app_name} (1-Click Whitelist)`
    );
    await refresh();
  }

  async function addManualWhitelist() {
    if (!wlPattern.trim()) return;
    await api.addWhitelist({
      id: newUuid(),
      pattern: wlPattern.trim(),
      app_selector: { kind: "any" },
      created_at: Math.floor(Date.now() / 1000),
      note: "Manual Global Whitelist",
    });
    wlPattern = "";
    await refresh();
  }
</script>

<div class="view-shell">
  <!-- Clean 5-Tab Sub-Navigation -->
  <div class="subtabs">
    <button class="subtab-btn {subTab === 'catalog' ? 'active' : ''}" onclick={() => (subTab = "catalog")}>
      🌐 {tr("คลัง DNS & Anti-DoH", "DNS Catalog & Anti-DoH")}
    </button>
    <button class="subtab-btn {subTab === 'split_dns' ? 'active' : ''}" onclick={() => (subTab = "split_dns")}>
      🔀 {tr("แยก DNS รายแอป", "Per-App Split DNS")} ({policies.filter((p) => p.dns_policy !== null).length})
    </button>
    <button class="subtab-btn {subTab === 'filter_lists' ? 'active' : ''}" onclick={() => (subTab = "filter_lists")}>
      🛡 {tr("คลัง Filter Lists", "Filter Lists")} ({lists.length})
    </button>
    <button class="subtab-btn {subTab === 'inspector' ? 'active' : ''}" onclick={() => (subTab = "inspector")}>
      🔎 {tr("ตรวจสอบ DNS สด", "Live DNS Inspector")} ({dnsQueries.length})
    </button>
    <button class="subtab-btn {subTab === 'blocked_wl' ? 'active' : ''}" onclick={() => (subTab = "blocked_wl")}>
      🚫 {tr("บล็อก & Whitelist", "Blocked & Whitelist")} ({blocked.length}/{whitelists.length})
    </button>
    <div class="grow"></div>
    <button class="sm" onclick={refresh}>↻ {tr("รีเฟรช", "Refresh")}</button>
  </div>

  {#if errorMsg}
    <div class="badge rose" style="padding:6px 10px; justify-content:space-between;">
      <span>✕ {errorMsg}</span>
      <button class="sm" onclick={() => (errorMsg = null)}>✕</button>
    </div>
  {/if}
  {#if msg}
    <div class="badge green" style="padding:6px 10px; justify-content:space-between;">
      <span>✓ {msg}</span>
      <button class="sm" onclick={() => (msg = null)}>✕</button>
    </div>
  {/if}

  {#if subTab === "catalog"}
    <!-- TAB 1: Global DNS, Anti-DoH & Public DNS Catalog -->
    <div class="card col" style="gap:8px; padding:10px 12px;">
      <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
        <div class="row" style="gap:10px; flex-wrap:wrap;">
          <strong>{tr("สถานะ Global DNS & Anti-DoH", "Global DNS & Anti-DoH Protection")}</strong>
          {#if settings?.global_dns.upstreams[0]}
            <span class="badge cyan mono">
              Global DNS: {settings.global_dns.upstreams[0].name} ({settings.global_dns.upstreams[0].endpoint})
            </span>
          {/if}
        </div>
        {#if settings}
          <label class="row" style="cursor:pointer; font-size:12px;">
            <input type="checkbox" checked={settings.anti_doh_bypass} onchange={toggleAntiDoh} />
            {tr(
              "ป้องกัน Browser แอบทะลวง DNS (Anti-DoH Bypass: 1.1.1.1 / 8.8.8.8:443)",
              "Anti-DoH Bypass (block public DoH 1.1.1.1 / 8.8.8.8:443)"
            )}
          </label>
        {/if}
      </div>

      <div class="row" style="justify-content:space-between; flex-wrap:wrap; border-top:1px solid var(--border); padding-top:8px;">
        <div class="row" style="gap:4px; flex-wrap:wrap;">
          <button class="sm {dnsCat === 'all' ? 'primary' : ''}" onclick={() => (dnsCat = "all")}>
            {tr("ทั้งหมด", "All")}
          </button>
          <button class="sm {dnsCat === 'fast' ? 'primary' : ''}" onclick={() => (dnsCat = "fast")}>
            ⚡ {tr("เร็ว & ทั่วไป", "Fast & General")}
          </button>
          <button class="sm {dnsCat === 'security' ? 'primary' : ''}" onclick={() => (dnsCat = "security")}>
            🛡 {tr("ความปลอดภัย", "Security")}
          </button>
          <button class="sm {dnsCat === 'adblock' ? 'primary' : ''}" onclick={() => (dnsCat = "adblock")}>
            🚫 {tr("บล็อกโฆษณา", "Adblock")}
          </button>
          <button class="sm {dnsCat === 'family' ? 'primary' : ''}" onclick={() => (dnsCat = "family")}>
            👨‍👩‍👧 {tr("ครอบครัว", "Family")}
          </button>
        </div>
        <div class="filter-bar">
          <input
            placeholder={tr("ค้นหาเซิร์ฟเวอร์ DNS...", "Search DNS server...")}
            bind:value={dnsCatalogSearch}
            style="width:180px;"
          />
          <select bind:value={dnsCatalogSort}>
            <option value="recommended">{tr("เรียง: แนะนำ", "Sort: Recommended")}</option>
            <option value="name">{tr("เรียง: ชื่อ A → Z", "Sort: Name A → Z")}</option>
            <option value="protocol">{tr("เรียง: โปรโตคอล", "Sort: Protocol")}</option>
          </select>
        </div>
      </div>
    </div>

    <div class="view-scroll">
      <div class="dns-catalog-grid">
        {#each filteredDnsCatalog as item (item.endpoint)}
          <div class="dns-card col">
            <div class="row" style="justify-content:space-between;">
              <strong style="font-size:12px;">{item.name}</strong>
              <span class="badge muted">{item.kind.toUpperCase()}</span>
            </div>
            <div class="muted mono truncate" style="font-size:10.5px;" title={item.endpoint}>
              {item.endpoint}
            </div>
            <div class="muted" style="font-size:11px;">{tr(item.descTh, item.descEn)}</div>
            <div class="row" style="justify-content:flex-end; gap:4px; margin-top:auto;">
              <button class="sm" onclick={() => fillPerAppDnsPreset(item)}>
                {tr("ใส่ฟอร์ม Per-App", "Fill Per-App")}
              </button>
              <button class="sm primary" onclick={() => applyGlobalDnsPreset(item)}>
                {tr("ตั้งเป็น Global DNS", "Set Global DNS")}
              </button>
            </div>
          </div>
        {/each}
      </div>
    </div>
  {:else if subTab === "split_dns"}
    <!-- TAB 2: Per-App DNS & Split Domain DNS -->
    <div class="card col" style="border-color:{editingDnsPol ? 'rgba(34, 211, 238, 0.55)' : 'var(--border)'};">
      <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
        <strong>
          {editingDnsPol
            ? tr(`✏ แก้ไข Per-App Split DNS: ${editingDnsPol.name}`, `✏ Edit Per-App Split DNS: ${editingDnsPol.name}`)
            : tr("ตั้งค่า DNS รายโปรแกรม / Split DNS (UDP / TCP / DoT / DoH)", "Per-App DNS & Split Domain DNS (UDP / TCP / DoT / DoH)")}
        </strong>
        {#if editingDnsPol}
          <button class="sm" onclick={cancelEditDnsPol}>{tr("ยกเลิกการแก้ไข", "Cancel Edit")}</button>
        {/if}
      </div>
      <div class="dns-grid">
        <input
          placeholder={tr("Path โปรแกรม เช่น C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "App Path e.g. C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe")}
          bind:value={dnsExe}
          disabled={editingDnsPol !== null && editingDnsPol.app_selector.kind !== "exe_path"}
        />
        <select bind:value={dnsKind}>
          <option value="do_h">DoH (DNS-over-HTTPS)</option>
          <option value="do_t">DoT (DNS-over-TLS)</option>
          <option value="udp">UDP (Port 53)</option>
          <option value="tcp">TCP (Port 53)</option>
        </select>
        <input
          placeholder={tr("Upstream Endpoint เช่น https://cloudflare-dns.com/dns-query", "Upstream Endpoint e.g. https://cloudflare-dns.com/dns-query")}
          bind:value={dnsEndpoint}
        />
        <input
          placeholder={tr("Bootstrap IP (สำหรับ DoH/DoT เช่น 1.1.1.1)", "Bootstrap IP (for DoH/DoT e.g. 1.1.1.1)")}
          bind:value={dnsBootstrap}
        />
        <input
          placeholder={tr("Split Domain Suffix (เสริม เช่น corp.internal)", "Split Domain Suffix (optional e.g. corp.internal)")}
          bind:value={splitSuffix}
        />
        <input
          placeholder={tr("Split Domain DNS เช่น 10.0.0.1:53", "Split Domain DNS e.g. 10.0.0.1:53")}
          bind:value={splitServer}
        />
      </div>
      <div class="row" style="justify-content:space-between;">
        <label class="row" style="cursor:pointer;">
          <input type="checkbox" bind:checked={bypassAdblock} />
          {tr("ยกเว้น Adblock สำหรับโปรแกรมนี้", "Bypass Adblock for this app")}
        </label>
        <button class="primary" onclick={addPerAppDns}>
          {editingDnsPol
            ? tr("💾 บันทึกการแก้ไข DNS", "💾 Save DNS Changes")
            : tr("+ เพิ่ม Per-App Split DNS", "+ Add Per-App Split DNS")}
        </button>
      </div>
    </div>

    <div class="table-card">
      <div class="table-hdr col" style="gap:6px;">
        <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:6px;">
          <strong>{tr("นโยบาย Per-App DNS ที่ใช้งานอยู่", "Active Per-App DNS Policies")} ({appDnsPolicies.length})</strong>
          <div class="row" style="gap:6px; flex-wrap:wrap;">
            <label class="row" style="font-size:11.5px; cursor:pointer;">
              <input type="checkbox" bind:checked={appDnsOnlyMissing} />
              ⚠ {tr(`เฉพาะแอปที่ถูกลบ (${staleDnsPolicies.length})`, `Missing Only (${staleDnsPolicies.length})`)}
            </label>
            {#if staleDnsPolicies.length > 0}
              <button
                class="sm danger"
                onclick={() => {
                  appDnsOnlyMissing = true;
                  showCleanDnsConfirm = true;
                }}
              >
                🧹 {tr(`ล้างแอปที่ถูกลบ (${staleDnsPolicies.length})`, `Clean Missing (${staleDnsPolicies.length})`)}
              </button>
            {/if}
            <input
              placeholder={tr("ค้นหาแอป / Upstream / โดเมน...", "Search app / upstream / domain...")}
              bind:value={appDnsSearch}
              style="width:200px; padding:3px 6px;"
            />
          </div>
        </div>
        {#if showCleanDnsConfirm && staleDnsPolicies.length > 0}
          <div
            class="row"
            style="justify-content:space-between; flex-wrap:wrap; gap:6px; padding:6px 8px; border-radius:6px; background:rgba(244, 63, 94, 0.12); border:1px solid rgba(244, 63, 94, 0.45);"
          >
            <span style="color:var(--rose); font-size:11.5px; font-weight:600;">
              ⚠ {tr(
                `ยืนยันลบนโยบาย Per-App DNS ของแอปที่ถูกลบแล้ว ${staleDnsPolicies.length} รายการ?`,
                `Confirm deleting ${staleDnsPolicies.length} Per-App DNS policies for uninstalled apps?`
              )}
            </span>
            <div class="row" style="gap:6px;">
              <button class="sm danger" disabled={cleaningStale} onclick={cleanStaleDnsPolicies}>
                🗑 {tr("ยืนยันลบ", "Confirm Delete")}
              </button>
              <button
                class="sm"
                onclick={() => {
                  showCleanDnsConfirm = false;
                  appDnsOnlyMissing = false;
                }}
              >
                {tr("ยกเลิก", "Cancel")}
              </button>
            </div>
          </div>
        {/if}
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>{tr("โปรแกรม", "Application")}</th>
              <th>{tr("เซิร์ฟเวอร์หลัก", "Primary Upstream")}</th>
              <th>{tr("โดเมนแยก (Split Domains)", "Split Domains")}</th>
              <th>Adblock</th>
              <th style="text-align:right;">{tr("จัดการ", "Actions")}</th>
            </tr>
          </thead>
          <tbody>
            {#each appDnsPolicies as p (p.id)}
              {@const staleReason = stalePolicyReasons.get(p.id)}
              <tr>
                <td class="mono">
                  <div>{p.name}</div>
                  {#if staleReason}
                    <span class="badge rose" style="font-size:9.5px; margin-top:2px;">
                      ⚠ {staleReasonLabel(staleReason)}
                    </span>
                  {/if}
                </td>
                <td class="mono">
                  {p.dns_policy?.upstreams.map((u) => `[${u.kind}] ${u.endpoint}`).join(", ")}
                </td>
                <td class="mono muted">
                  {p.dns_policy?.split_domains.map((s) => `*.${s.domain_suffix} → ${s.upstream.endpoint}`).join(", ") || "-"}
                </td>
                <td>
                  <span class="badge {p.dns_policy?.bypass_adblock ? 'amber' : 'green'}">
                    {p.dns_policy?.bypass_adblock ? tr("ยกเว้น", "BYPASS") : tr("กรองอยู่", "FILTERED")}
                  </span>
                </td>
                <td style="text-align:right; white-space:nowrap;">
                  <button class="sm primary" onclick={() => startEditDnsPol(p)}>
                    ✏ {tr("แก้ไข", "Edit")}
                  </button>
                  <button class="sm danger" onclick={() => removePerAppDns(p)}>
                    {tr("ลบ", "Delete")}
                  </button>
                </td>
              </tr>
            {/each}
            {#if appDnsPolicies.length === 0}
              <tr>
                <td colspan="5" class="muted" style="text-align:center; padding:24px;">
                  {tr("ยังไม่มีการตั้งค่า Per-App DNS หรือ Split DNS", "No Per-App or Split DNS policies configured yet")}
                </td>
              </tr>
            {/if}
          </tbody>
        </table>
      </div>
    </div>
  {:else if subTab === "filter_lists"}
    <!-- TAB 3: Categorized Filter Lists Catalog -->
    <div class="card col" style="gap:8px; padding:10px 12px;">
      <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
        <div class="row" style="gap:4px; flex-wrap:wrap;">
          <button class="sm {filterCat === 'all' ? 'primary' : ''}" onclick={() => (filterCat = "all")}>
            {tr("ทั้งหมด", "All")} ({lists.length})
          </button>
          <button class="sm {filterCat === 'ads' ? 'primary' : ''}" onclick={() => (filterCat = "ads")}>
            🚫 {tr("โฆษณา", "Ads")} ({countListCat("ads")})
          </button>
          <button class="sm {filterCat === 'trackers' ? 'primary' : ''}" onclick={() => (filterCat = "trackers")}>
            👁 {tr("ตัวติดตาม", "Trackers")} ({countListCat("trackers")})
          </button>
          <button class="sm {filterCat === 'malware' ? 'primary' : ''}" onclick={() => (filterCat = "malware")}>
            ☣ {tr("มัลแวร์", "Malware")} ({countListCat("malware")})
          </button>
          <button class="sm {filterCat === 'telemetry' ? 'primary' : ''}" onclick={() => (filterCat = "telemetry")}>
            📡 {tr("เทเลเมทรี", "Telemetry")} ({countListCat("telemetry")})
          </button>
          <button class="sm {filterCat === 'family' ? 'primary' : ''}" onclick={() => (filterCat = "family")}>
            👨‍👩‍👧 {tr("ครอบครัว", "Family")} ({countListCat("family")})
          </button>
          <button class="sm {filterCat === 'custom' ? 'primary' : ''}" onclick={() => (filterCat = "custom")}>
            {tr("กำหนดเอง", "Custom")} ({countListCat("custom")})
          </button>
        </div>

        <div class="filter-bar">
          <input placeholder={tr("ค้นหาลิสต์ / URL...", "Search list / URL...")} bind:value={listSearch} style="width:170px;" />
          <select bind:value={listStatusFilter}>
            <option value="all">{tr("สถานะ: ทั้งหมด", "Status: All")}</option>
            <option value="enabled">{tr("เปิดใช้งานอยู่", "Enabled")}</option>
            <option value="disabled">{tr("ยังไม่เปิด", "Disabled")}</option>
            <option value="error">{tr("มีข้อผิดพลาด", "Has Error")}</option>
          </select>
          <select bind:value={listSortBy}>
            <option value="enabled">{tr("เรียง: เปิดใช้งานก่อน", "Sort: Enabled First")}</option>
            <option value="entries">{tr("เรียง: จำนวนกฎ", "Sort: Rule Count")}</option>
            <option value="name">{tr("เรียง: ชื่อ A → Z", "Sort: Name A → Z")}</option>
            <option value="updated">{tr("เรียง: อัปเดตล่าสุด", "Sort: Last Updated")}</option>
          </select>
          <button class="sm" onclick={() => (listSortAsc = !listSortAsc)}>
            {listSortAsc ? "▲" : "▼"}
          </button>
        </div>
      </div>

      <div class="row" style="flex-wrap:wrap; border-top:1px solid var(--border); padding-top:8px;">
        <input placeholder={tr("ชื่อลิสต์ที่เพิ่มเอง", "Custom list name")} bind:value={listName} style="width:170px;" />
        <input class="grow" placeholder={tr("URL (https://...) หรือ Path ไฟล์ในเครื่อง", "URL (https://...) or local file path")} bind:value={listUrl} />
        <select bind:value={listFmt}>
          <option value="adblock">Adblock / AdGuard</option>
          <option value="hosts">Hosts File</option>
          <option value="domain_list">Domain List</option>
          <option value="ip_cidr_list">IP / CIDR List</option>
        </select>
        <select bind:value={listCat}>
          <option value="ads">{tr("โฆษณา (Ads)", "Ads")}</option>
          <option value="trackers">{tr("ตัวติดตาม (Trackers)", "Trackers")}</option>
          <option value="malware">{tr("มัลแวร์ (Malware)", "Malware")}</option>
          <option value="telemetry">{tr("เทเลเมทรี (Telemetry)", "Telemetry")}</option>
          <option value="family">{tr("ครอบครัว (Family)", "Family")}</option>
          <option value="custom">{tr("กำหนดเอง (Custom)", "Custom")}</option>
        </select>
        {#if editingList}
          <button class="sm" onclick={cancelEditList}>{tr("ยกเลิก", "Cancel")}</button>
        {/if}
        <button class="primary" onclick={addCustomList}>
          {editingList ? tr("💾 บันทึกการแก้ไข", "💾 Save Changes") : tr("+ เพิ่มลิสต์เอง", "+ Add Custom List")}
        </button>
      </div>
    </div>

    <div class="table-card">
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>{tr("เปิด", "On")}</th>
              <th>{tr("ชื่อรายการ & ลิงก์ดาวน์โหลด", "List Name & Source URL")}</th>
              <th>{tr("รูปแบบ / หมวด", "Format / Category")}</th>
              <th style="text-align:right;">{tr("จำนวนกฎ", "Entries")}</th>
              <th>{tr("อัปเดตล่าสุด", "Last Updated")}</th>
              <th style="text-align:right;">{tr("จัดการ", "Actions")}</th>
            </tr>
          </thead>
          <tbody>
            {#each filteredLists as l (l.id)}
              <tr>
                <td><input type="checkbox" checked={l.enabled} onchange={() => toggleList(l)} /></td>
                <td>
                  <div style="font-weight:600;">{l.name}</div>
                  <div class="muted mono" style="font-size:10px; word-break:break-all; max-width:420px;">
                    {l.url_or_path}
                  </div>
                  {#if l.last_error}<div style="color:var(--rose); font-size:10px;">{l.last_error}</div>{/if}
                </td>
                <td style="white-space:nowrap;">
                  <span class="badge cyan">{l.format}</span>
                  <span class="badge muted">{l.category}</span>
                </td>
                <td class="mono" style="text-align:right;">{l.entry_count.toLocaleString()}</td>
                <td class="muted mono" style="font-size:11px; white-space:nowrap;">
                  {l.last_updated ? formatDateTime(l.last_updated) : tr("ยังไม่เคยโหลด", "Never downloaded")}
                </td>
                <td style="text-align:right; white-space:nowrap;">
                  <button
                    class="sm {l.enabled ? '' : 'primary'}"
                    disabled={refreshingId === l.id}
                    onclick={() => enableAndDownloadList(l)}
                  >
                    {refreshingId === l.id
                      ? tr("กำลังโหลด...", "Downloading...")
                      : l.enabled
                        ? tr("↻ อัปเดต", "↻ Update")
                        : tr("⬇ เปิด & โหลด", "⬇ Enable & Fetch")}
                  </button>
                  {#if !l.url_or_path.startsWith("builtin://")}
                    <button class="sm" onclick={() => startEditList(l)}>
                      ✏ {tr("แก้ไข", "Edit")}
                    </button>
                  {/if}
                  <button
                    class="sm danger"
                    onclick={async () => {
                      if (editingList?.id === l.id) cancelEditList();
                      await api.deleteFilterList(l.id);
                      await refresh();
                    }}
                  >
                    {tr("ลบ", "Delete")}
                  </button>
                </td>
              </tr>
            {/each}
            {#if filteredLists.length === 0}
              <tr>
                <td colspan="6" class="muted" style="text-align:center; padding:24px;">
                  {tr("ไม่พบ Filter List ที่ตรงกับเงื่อนไข", "No filter lists match the active filter")}
                </td>
              </tr>
            {/if}
          </tbody>
        </table>
      </div>
    </div>
  {:else if subTab === "inspector"}
    <!-- TAB 4: Live DNS & Domain Query Inspector (Full Height) -->
    <div class="table-card">
      <div class="table-hdr row" style="justify-content:space-between; flex-wrap:wrap; gap:6px;">
        <strong>🔎 {tr("ตรวจสอบ DNS & โดเมนสด (Live DNS Inspector)", "Live DNS & Domain Inspector")} ({filteredDnsQueries.length})</strong>
        <div class="filter-bar">
          <input
            placeholder={tr("กรองโดเมน / แอป / Upstream...", "Filter domain / app / upstream...")}
            bind:value={dnsQueryFilter}
            style="width:200px; padding:3px 6px;"
          />
          <select bind:value={inspectorStatus}>
            <option value="all">{tr("สถานะ: ทั้งหมด", "Status: All")}</option>
            <option value="allowed">{tr("อนุญาต", "Allowed")}</option>
            <option value="blocked">{tr("ถูกบล็อก", "Blocked")}</option>
          </select>
          <select bind:value={inspectorSortBy}>
            <option value="time">{tr("เรียง: เวลาล่าสุด", "Sort: Latest")}</option>
            <option value="domain">{tr("เรียง: โดเมน A → Z", "Sort: Domain A → Z")}</option>
            <option value="app">{tr("เรียง: แอป A → Z", "Sort: App A → Z")}</option>
            <option value="status">{tr("เรียง: สถานะ", "Sort: Status")}</option>
            <option value="latency">{tr("เรียง: ความหน่วง (ms)", "Sort: Latency")}</option>
          </select>
          <button class="sm" onclick={() => (inspectorSortAsc = !inspectorSortAsc)}>
            {inspectorSortAsc ? "▲" : "▼"}
          </button>
          <button class="sm danger" onclick={clearDnsLog}>🗑 {tr("ล้าง", "Clear")}</button>
        </div>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>{tr("เวลา", "Time")}</th>
              <th>{tr("แอป", "App")}</th>
              <th>{tr("โดเมน", "Domain")}</th>
              <th>{tr("ประเภท", "Type")}</th>
              <th>{tr("สถานะ", "Status")}</th>
              <th>{tr("คำตอบ / Upstream", "Answers / Upstream")}</th>
              <th style="text-align:right;">{tr("จัดการด่วน", "Quick Action")}</th>
            </tr>
          </thead>
          <tbody>
            {#each filteredDnsQueries as q (q.id)}
              <tr>
                <td class="mono muted" style="font-size:11px; white-space:nowrap;">{formatTime(q.timestamp)}</td>
                <td class="truncate" style="max-width:130px;">{q.app_name}</td>
                <td class="mono truncate" style="max-width:230px; color:{q.status === 'blocked' ? 'var(--rose)' : 'var(--cyan)'};" title={q.domain}>
                  {q.domain}
                </td>
                <td class="mono muted" style="font-size:10.5px;">{q.qtype}</td>
                <td>
                  <span class="badge {q.status === 'blocked' ? 'rose' : q.status === 'allowed' ? 'green' : 'amber'}" style="font-size:10px;">
                    {dnsStatusLabel(q.status)}
                  </span>
                  {#if q.latency_ms > 0}
                    <span class="muted mono" style="font-size:10px;">{q.latency_ms}ms</span>
                  {/if}
                </td>
                <td class="mono muted truncate" style="max-width:220px; font-size:10.5px;" title={`${q.answers.join(", ")} · ${q.upstream}`}>
                  {q.answers.length ? q.answers.slice(0, 2).join(", ") : "-"} · {q.upstream}
                </td>
                <td style="text-align:right; white-space:nowrap;">
                  {#if q.status === "blocked"}
                    <button class="sm success" onclick={() => whitelistFromQuery(q)}>{tr("ปลดบล็อก", "Whitelist")}</button>
                  {/if}
                  <button class="sm" onclick={() => prefillSplitDnsFromQuery(q)}>{tr("แยก DNS", "Split DNS")}</button>
                </td>
              </tr>
            {/each}
            {#if filteredDnsQueries.length === 0}
              <tr>
                <td colspan="7" class="muted" style="text-align:center; padding:24px;">
                  {tr("ยังไม่มีบันทึก DNS Query หรือ Passive SNI — เมื่อแอปเปิดเว็บหรือส่งคำถาม DNS ผ่าน Proxy จะแสดงที่นี่ทันที", "No DNS queries or passive SNI lookups captured yet")}
                </td>
              </tr>
            {/if}
          </tbody>
        </table>
      </div>
    </div>
  {:else}
    <!-- TAB 5: Full-Height Blocked Log + Whitelist Manager -->
    <div class="two-col grow">
      <div class="table-card">
        <div class="table-hdr row" style="justify-content:space-between; flex-wrap:wrap; gap:6px;">
          <strong>{tr("ประวัติการบล็อกล่าสุด (Blocked Log)", "Recent Blocked Log")} ({filteredBlocked.length})</strong>
          <div class="filter-bar">
            <input placeholder={tr("ค้นหาโดเมน / แอป...", "Search domain / app...")} bind:value={blockedSearch} style="width:150px; padding:3px 6px;" />
            <select bind:value={blockedSortBy}>
              <option value="time">{tr("ล่าสุด", "Latest")}</option>
              <option value="target">{tr("โดเมน A→Z", "Target A→Z")}</option>
              <option value="app">{tr("แอป A→Z", "App A→Z")}</option>
              <option value="source">{tr("สาเหตุ", "Reason")}</option>
            </select>
            <button class="sm" onclick={() => (blockedSortAsc = !blockedSortAsc)}>{blockedSortAsc ? "▲" : "▼"}</button>
          </div>
        </div>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th>{tr("เวลา", "Time")}</th>
                <th>{tr("แอป", "App")}</th>
                <th>{tr("โดเมน / IP", "Domain / IP")}</th>
                <th>{tr("สาเหตุ", "Reason")}</th>
                <th style="text-align:right;">{tr("ปลดบล็อก", "Unblock")}</th>
              </tr>
            </thead>
            <tbody>
              {#each filteredBlocked as b (b.id)}
                <tr>
                  <td class="mono muted" style="font-size:11px;">{formatTime(b.timestamp)}</td>
                  <td class="truncate" style="max-width:110px;">{b.app_name}</td>
                  <td class="mono truncate" style="max-width:180px; color:var(--rose);">{b.target}</td>
                  <td class="muted truncate" style="max-width:140px; font-size:11px;">{b.source_name}</td>
                  <td style="text-align:right;">
                    <button class="sm success" onclick={() => whitelistFromBlocked(b)}>
                      {tr("ปลดบล็อก", "Whitelist")}
                    </button>
                  </td>
                </tr>
              {/each}
              {#if filteredBlocked.length === 0}
                <tr>
                  <td colspan="5" class="muted" style="text-align:center; padding:24px;">
                    {tr("ยังไม่มีรายการที่ถูกบล็อก", "No blocked entries yet")}
                  </td>
                </tr>
              {/if}
            </tbody>
          </table>
        </div>
      </div>

      <div class="table-card">
        <div class="table-hdr col" style="gap:6px;">
          <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:6px;">
            <strong>{tr("รายการ Whitelist", "Whitelist Entries")} ({filteredWhitelists.length})</strong>
            <div class="row" style="gap:6px;">
              {#if staleWhitelistReasons.size > 0}
                <button class="sm danger" disabled={cleaningStale} onclick={cleanStaleWhitelists}>
                  🧹 {tr(`ล้างแอปที่ถูกลบ (${staleWhitelistReasons.size})`, `Clean Missing (${staleWhitelistReasons.size})`)}
                </button>
              {/if}
              <input placeholder={tr("ค้นหา Whitelist...", "Search whitelist...")} bind:value={wlSearch} style="width:140px; padding:3px 6px;" />
            </div>
          </div>
          <div class="row" style="gap:4px;">
            <input class="grow" placeholder={tr("เพิ่มโดเมนหรือ IP/CIDR ที่อนุญาต", "Add allowed domain or IP/CIDR")} bind:value={wlPattern} style="padding:3px 6px;" />
            <button class="sm primary" onclick={addManualWhitelist}>+ {tr("เพิ่ม", "Add")}</button>
          </div>
        </div>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th>{tr("รูปแบบ (Pattern)", "Pattern")}</th>
                <th>{tr("หมายเหตุ", "Note")}</th>
                <th style="text-align:right;">{tr("ลบ", "Delete")}</th>
              </tr>
            </thead>
            <tbody>
              {#each filteredWhitelists as w (w.id)}
                {@const staleReason = staleWhitelistReasons.get(w.id)}
                <tr>
                  <td class="mono" style="color:var(--emerald);">
                    <div>{w.pattern}</div>
                    {#if staleReason}
                      <span class="badge rose" style="font-size:9.5px; margin-top:2px;">
                        ⚠ {staleReasonLabel(staleReason)}
                      </span>
                    {/if}
                  </td>
                  <td class="muted" style="font-size:11px;">{w.note ?? "-"}</td>
                  <td style="text-align:right;">
                    <button class="sm danger" onclick={async () => { await api.deleteWhitelist(w.id); await refresh(); }}>
                      {tr("ลบ", "Delete")}
                    </button>
                  </td>
                </tr>
              {/each}
              {#if filteredWhitelists.length === 0}
                <tr>
                  <td colspan="3" class="muted" style="text-align:center; padding:24px;">
                    {tr("ยังไม่มี Whitelist", "No whitelist entries yet")}
                  </td>
                </tr>
              {/if}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  {/if}
</div>

<style>
  .dns-catalog-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(265px, 1fr));
    gap: 8px;
  }
  .dns-card {
    background: var(--bg-1);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 10px 11px;
    gap: 5px;
  }
  .dns-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }
  .two-col {
    display: grid;
    grid-template-columns: 1.4fr 1fr;
    gap: 10px;
    min-height: 0;
  }
</style>
