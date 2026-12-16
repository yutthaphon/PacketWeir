<script lang="ts">
  import { onMount } from "svelte";
  import type {
    AppSelector,
    EngineSettings,
    FirewallRule,
    FlowDirection,
    FlowProtocol,
    InterfaceBinding,
    InterfaceFailMode,
    IpMatch,
    NetworkProfileKind,
    PortRange,
    ProtocolFilter,
    RuleAction,
    RuleDirection,
    SimulationReport,
    StaleReason,
    StaleScanReport,
    StarterPresetKind,
    TelemetrySnapshot,
    TrafficPolicy,
    TrafficPriority,
  } from "../lib/types";
  import { api } from "../lib/api";
  import { formatSpeed, newUuid } from "../lib/format";
  import { countryFlagBadge } from "../lib/flags";
  import {
    actionLabel,
    directionLabel,
    priorityLabel,
    profileLabel,
    simStatusLabel,
    staleReasonLabel,
    tr,
  } from "../lib/i18n.svelte";

  type SubTab = "list" | "create" | "simulator";
  type RuleFilterKind =
    | "all"
    | "allow"
    | "block"
    | "ask"
    | "enabled"
    | "disabled"
    | "with_policy"
    | "missing"
    | "installed";
  type RuleSortKey = "priority" | "name" | "target" | "action" | "direction" | "policy" | "created";

  let { snapshot = null }: { snapshot?: TelemetrySnapshot | null } = $props();

  let subTab = $state<SubTab>("list");
  let rules = $state.raw<FirewallRule[]>([]);
  let policies = $state.raw<TrafficPolicy[]>([]);
  let staleScan = $state.raw<StaleScanReport | null>(null);
  let settings = $state<EngineSettings | null>(null);
  let msg = $state<string | null>(null);
  let errorMsg = $state<string | null>(null);
  let showCleanConfirm = $state(false);
  let includeStalePolicies = $state(true);
  let cleaningStale = $state(false);

  // List filter & order controls
  let ruleSearch = $state("");
  let ruleFilter = $state<RuleFilterKind>("all");
  let ruleSortBy = $state<RuleSortKey>("priority");
  let ruleSortAsc = $state(false);

  // Rule builder / editor form state (null = creating new rule, non-null = editing existing rule)
  let editingTargetRule = $state<FirewallRule | null>(null);
  let name = $state("");
  let selectorKind = $state<"any" | "exe_path" | "service" | "package">("exe_path");
  let exePath = $state("");
  let serviceName = $state("");
  let packageName = $state("");
  let direction = $state<RuleDirection>("outbound");
  let action = $state<RuleAction>("block");
  let protoKind = $state<"any" | "tcp" | "udp" | "icmp" | "custom">("any");
  let customProtoNum = $state("6");
  let remoteCidr = $state("");
  let remoteCountries = $state("");
  let matchChildProcesses = $state(false);
  let remotePortsInput = $state("");
  let localPortsInput = $state("");
  let profileScope = $state<NetworkProfileKind>("all");
  let priorityOrder = $state("5");
  let useSchedule = $state(false);
  let schedStart = $state("09:00");
  let schedEnd = $state("18:00");
  let tempMinutes = $state("");

  // Rule Simulator / "Why Is This Blocked?" Troubleshooter
  let simExe = $state("C:\\Windows\\System32\\curl.exe");
  let simParentExe = $state("");
  let simTarget = $state("ads.doubleclick.net");
  let simPort = $state(443);
  let simProto = $state<"tcp" | "udp">("tcp");
  let simDir = $state<FlowDirection>("outbound");
  let simBusy = $state(false);
  let simReport = $state.raw<SimulationReport | null>(null);

  // Integrated Speed Limit, QoS & Multi-Interface fields inside Rule Builder / Editor
  let formDownKb = $state("");
  let formUpKb = $state("");
  let formPriority = $state<TrafficPriority>("normal");
  let formIfIdx = $state<number>(0);
  let formFailMode = $state<InterfaceFailMode>("auto_failover");

  // Inline quick editor for Speed / QoS / Multi-Interface on an existing rule row
  let inlinePolicyRuleId = $state<string | null>(null);
  let editDownKb = $state("");
  let editUpKb = $state("");
  let editPriority = $state<TrafficPriority>("normal");
  let editDscp = $state(true);
  let editIfIdx = $state<number>(0);
  let editFailMode = $state<InterfaceFailMode>("auto_failover");

  let activeNics = $derived(
    (snapshot?.interfaces ?? []).filter((i) => i.if_type !== "loopback")
  );

  function toggleSort(key: RuleSortKey) {
    if (ruleSortBy === key) {
      ruleSortAsc = !ruleSortAsc;
    } else {
      ruleSortBy = key;
      ruleSortAsc = key === "name" || key === "target";
    }
  }

  function sortArrow(key: RuleSortKey): string {
    if (ruleSortBy !== key) return "";
    return ruleSortAsc ? " ▲" : " ▼";
  }

  async function refresh() {
    errorMsg = null;
    try {
      const [r, p, s, scan] = await Promise.all([
        api.listRules(),
        api.listPolicies(),
        api.getSettings(),
        api.scanStaleTargets(),
      ]);
      rules = r;
      policies = p;
      settings = s;
      staleScan = scan;
      if (!editingTargetRule) {
        formFailMode = s.default_interface_fail_mode ?? "auto_failover";
      }
    } catch (e) {
      errorMsg = tr(`โหลดข้อมูลกฎไฟร์วอลล์ไม่สำเร็จ: ${e}`, `Failed to load firewall rules: ${e}`);
    }
  }

  let staleRuleReasons = $derived.by(() => {
    const map = new Map<string, StaleReason>();
    for (const item of staleScan?.items ?? []) {
      if (item.kind === "firewall_rule") {
        map.set(item.id, item.reason);
      }
    }
    return map;
  });

  let staleRuleCount = $derived(staleRuleReasons.size);
  let stalePolicyCount = $derived(staleScan?.stale_policy_ids.length ?? 0);

  async function openCleanStaleFlow() {
    errorMsg = null;
    try {
      const scan = await api.scanStaleTargets();
      staleScan = scan;
      if (scan.stale_rule_ids.length === 0 && scan.stale_policy_ids.length === 0) {
        showCleanConfirm = false;
        msg = tr(
          "ตรวจสอบแล้ว — กฎและนโยบายทั้งหมดชี้ไปยังโปรแกรมและบริการที่ยังติดตั้งอยู่ในเครื่องครบถ้วน",
          "Verified — all rules and policies point to installed apps and services"
        );
        return;
      }
      if (scan.stale_rule_ids.length > 0) {
        ruleFilter = "missing";
      }
      includeStalePolicies = scan.stale_policy_ids.length > 0;
      showCleanConfirm = true;
    } catch (e) {
      errorMsg = tr(`ตรวจสอบแอปที่ถูกลบไม่สำเร็จ: ${e}`, `Failed to scan uninstalled targets: ${e}`);
    }
  }

  async function confirmCleanStaleRules() {
    if (!staleScan) return;
    cleaningStale = true;
    errorMsg = null;
    try {
      const visibleStaleIds = visibleRules
        .filter((r) => staleRuleReasons.has(r.id))
        .map((r) => r.id);
      const targetRuleIds =
        visibleStaleIds.length > 0 ? visibleStaleIds : staleScan.stale_rule_ids;
      const targetPolicyIds = includeStalePolicies ? staleScan.stale_policy_ids : [];
      const res = await api.cleanStaleTargets({
        rule_ids: targetRuleIds,
        policy_ids: targetPolicyIds,
      });
      showCleanConfirm = false;
      if (ruleFilter === "missing") {
        ruleFilter = "all";
      }
      msg = tr(
        `เคลียร์กฎของแอป/บริการที่ไม่มีอยู่แล้วสำเร็จ (ลบ ${res.deleted_rules} กฎไฟร์วอลล์, ${res.deleted_policies} นโยบายสปีด/สายเน็ต/DNS)`,
        `Cleaned uninstalled app/service entries (removed ${res.deleted_rules} firewall rules, ${res.deleted_policies} policies)`
      );
      await refresh();
    } catch (e) {
      errorMsg = tr(`ลบกฎค้างไม่สำเร็จ: ${e}`, `Failed to clean stale rules: ${e}`);
    } finally {
      cleaningStale = false;
    }
  }

  onMount(refresh);

  function parseHm(hm: string): number {
    const [h, m] = hm.split(":").map((x) => parseInt(x, 10) || 0);
    return Math.min(1439, Math.max(0, h * 60 + m));
  }

  function formatHm(mins: number): string {
    const clamped = Math.max(0, Math.min(1439, mins));
    const h = Math.floor(clamped / 60);
    const m = clamped % 60;
    return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}`;
  }

  function formatIpMatches(ips: IpMatch[]): string {
    return ips
      .map((i) => {
        if (i.kind === "cidr") return i.cidr;
        if (i.kind === "range") return `${i.start}-${i.end}`;
        return "";
      })
      .filter(Boolean)
      .join(", ");
  }

  function parseIpMatches(raw: string): IpMatch[] {
    if (!raw.trim()) return [];
    return raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((token) => {
        const dash = token.indexOf("-");
        if (dash > 0 && dash < token.length - 1) {
          const start = token.slice(0, dash).trim();
          const end = token.slice(dash + 1).trim();
          return { kind: "range" as const, start, end };
        }
        return { kind: "cidr" as const, cidr: token };
      });
  }

  function formatPortRanges(ranges: PortRange[]): string {
    return ranges
      .map((p) => (p.start === p.end ? String(p.start) : `${p.start}-${p.end}`))
      .join(", ");
  }

  function parsePortRanges(raw: string): PortRange[] {
    if (!raw.trim()) return [];
    const out: PortRange[] = [];
    for (const part of raw.split(",")) {
      const token = part.trim();
      if (!token) continue;
      const dash = token.indexOf("-");
      if (dash > 0) {
        const s = parseInt(token.slice(0, dash).trim(), 10);
        const e = parseInt(token.slice(dash + 1).trim(), 10);
        if (Number.isNaN(s) || Number.isNaN(e) || s < 1 || s > 65535 || e < 1 || e > 65535) {
          throw new Error(
            tr(`ช่วงพอร์ตไม่ถูกต้อง: '${token}' (ต้องอยู่ระหว่าง 1–65535)`, `Invalid port range: '${token}' (must be 1–65535)`)
          );
        }
        out.push({ start: Math.min(s, e), end: Math.max(s, e) });
      } else {
        const p = parseInt(token, 10);
        if (Number.isNaN(p) || p < 1 || p > 65535) {
          throw new Error(
            tr(`หมายเลขพอร์ตไม่ถูกต้อง: '${token}' (ต้องอยู่ระหว่าง 1–65535)`, `Invalid port number: '${token}' (must be 1–65535)`)
          );
        }
        out.push({ start: p, end: p });
      }
    }
    return out;
  }

  function formatProtocol(proto: ProtocolFilter): string {
    if (proto.kind === "custom") return `PROTO ${proto.proto}`;
    return proto.kind.toUpperCase();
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

  function findPolicyForRule(rule: FirewallRule): TrafficPolicy | null {
    if (rule.app_selector.kind === "any") return null;
    return policies.find((p) => selectorsEqual(p.app_selector, rule.app_selector)) ?? null;
  }

  function formatSelector(sel: AppSelector): string {
    if (sel.kind === "any") return tr("ทุกโปรแกรม (*)", "All Apps (*)");
    if (sel.kind === "exe_path") return sel.path;
    if (sel.kind === "service") return `svchost [${sel.service_name}]`;
    return `UWP: ${sel.family_name}`;
  }

  function actionRank(a: RuleAction): number {
    return a === "block" ? 3 : a === "ask" ? 2 : 1;
  }

  function policyRank(r: FirewallRule): number {
    const p = findPolicyForRule(r);
    if (!p) return 0;
    let s = 0;
    if (p.max_download_bps || p.max_upload_bps) s += 2;
    if (p.interface_binding) s += 2;
    if (p.priority !== "normal") s += 1;
    return s;
  }

  let visibleRules = $derived.by(() => {
    let list = [...rules];
    const q = ruleSearch.trim().toLowerCase();
    if (q) {
      list = list.filter(
        (r) =>
          r.name.toLowerCase().includes(q) ||
          formatSelector(r.app_selector).toLowerCase().includes(q) ||
          r.remote_countries.some((c) => c.toLowerCase().includes(q)) ||
          formatIpMatches(r.remote_ips).toLowerCase().includes(q) ||
          formatPortRanges(r.remote_ports).toLowerCase().includes(q)
      );
    }
    if (ruleFilter === "allow") list = list.filter((r) => r.action === "allow");
    else if (ruleFilter === "block") list = list.filter((r) => r.action === "block");
    else if (ruleFilter === "ask") list = list.filter((r) => r.action === "ask");
    else if (ruleFilter === "enabled") list = list.filter((r) => r.enabled);
    else if (ruleFilter === "disabled") list = list.filter((r) => !r.enabled);
    else if (ruleFilter === "with_policy") list = list.filter((r) => policyRank(r) > 0);
    else if (ruleFilter === "missing") list = list.filter((r) => staleRuleReasons.has(r.id));
    else if (ruleFilter === "installed") list = list.filter((r) => !staleRuleReasons.has(r.id));

    const dir = ruleSortAsc ? 1 : -1;
    list.sort((a, b) => {
      let cmp = 0;
      switch (ruleSortBy) {
        case "priority":
          cmp = a.priority_order - b.priority_order;
          break;
        case "name":
          cmp = a.name.localeCompare(b.name);
          break;
        case "target":
          cmp = formatSelector(a.app_selector).localeCompare(formatSelector(b.app_selector));
          break;
        case "action":
          cmp = actionRank(a.action) - actionRank(b.action);
          break;
        case "direction":
          cmp = a.direction.localeCompare(b.direction);
          break;
        case "policy":
          cmp = policyRank(a) - policyRank(b);
          break;
        case "created":
          cmp = a.created_at - b.created_at;
          break;
      }
      if (cmp !== 0) return cmp * dir;
      return a.name.localeCompare(b.name);
    });
    return list;
  });

  function buildInterfaceBinding(ifIdx: number, failMode: InterfaceFailMode): InterfaceBinding | null {
    if (!ifIdx || ifIdx <= 0) return null;
    const nic = activeNics.find((n) => n.if_index === Number(ifIdx));
    if (!nic) return null;
    return {
      interface_luid: nic.luid,
      interface_index: nic.if_index,
      interface_name: nic.friendly_name,
      fail_mode: failMode,
      currently_failed_over: false,
    };
  }

  function resetRuleForm() {
    editingTargetRule = null;
    name = "";
    selectorKind = "exe_path";
    exePath = "";
    serviceName = "";
    packageName = "";
    direction = "outbound";
    action = "block";
    protoKind = "any";
    customProtoNum = "6";
    remoteCidr = "";
    remoteCountries = "";
    matchChildProcesses = false;
    remotePortsInput = "";
    localPortsInput = "";
    profileScope = "all";
    priorityOrder = "5";
    useSchedule = false;
    schedStart = "09:00";
    schedEnd = "18:00";
    tempMinutes = "";
    formDownKb = "";
    formUpKb = "";
    formPriority = "normal";
    formIfIdx = 0;
    formFailMode = settings?.default_interface_fail_mode ?? "auto_failover";
  }

  function startNewRule() {
    resetRuleForm();
    errorMsg = null;
    subTab = "create";
  }

  function startEditRule(rule: FirewallRule) {
    errorMsg = null;
    inlinePolicyRuleId = null;
    editingTargetRule = rule;

    name = rule.name;
    selectorKind = rule.app_selector.kind;
    if (rule.app_selector.kind === "exe_path") {
      exePath = rule.app_selector.path;
      serviceName = "";
      packageName = "";
    } else if (rule.app_selector.kind === "service") {
      exePath = rule.app_selector.exe_path;
      serviceName = rule.app_selector.service_name;
      packageName = "";
    } else if (rule.app_selector.kind === "package") {
      exePath = "";
      serviceName = "";
      packageName = rule.app_selector.family_name;
    } else {
      exePath = "";
      serviceName = "";
      packageName = "";
    }

    action = rule.action;
    direction = rule.direction;
    if (rule.protocol.kind === "custom") {
      protoKind = "custom";
      customProtoNum = String(rule.protocol.proto);
    } else {
      protoKind = rule.protocol.kind;
      customProtoNum = "6";
    }

    remoteCidr = formatIpMatches(rule.remote_ips);
    remoteCountries = rule.remote_countries.join(", ");
    matchChildProcesses = rule.match_child_processes;
    remotePortsInput = formatPortRanges(rule.remote_ports);
    localPortsInput = formatPortRanges(rule.local_ports);
    profileScope = rule.profile_scope[0] ?? "all";
    priorityOrder = String(rule.priority_order ?? 5);

    const nowSec = Math.floor(Date.now() / 1000);
    if (rule.schedule) {
      const hasTimeWindow =
        rule.schedule.start_minute !== 0 ||
        (rule.schedule.end_minute !== 1440 && rule.schedule.end_minute !== 1439);
      useSchedule = hasTimeWindow;
      schedStart = hasTimeWindow ? formatHm(rule.schedule.start_minute) : "09:00";
      schedEnd = hasTimeWindow ? formatHm(rule.schedule.end_minute) : "18:00";
      if (rule.schedule.expires_at && rule.schedule.expires_at > nowSec) {
        tempMinutes = String(Math.max(1, Math.ceil((rule.schedule.expires_at - nowSec) / 60)));
      } else {
        tempMinutes = "";
      }
    } else {
      useSchedule = false;
      schedStart = "09:00";
      schedEnd = "18:00";
      tempMinutes = "";
    }

    const pol = findPolicyForRule(rule);
    formDownKb = pol?.max_download_bps ? String(Math.round(pol.max_download_bps / 1024)) : "";
    formUpKb = pol?.max_upload_bps ? String(Math.round(pol.max_upload_bps / 1024)) : "";
    formPriority = pol?.priority ?? "normal";
    formIfIdx = pol?.interface_binding?.interface_index ?? 0;
    formFailMode =
      pol?.interface_binding?.fail_mode ??
      settings?.default_interface_fail_mode ??
      "auto_failover";

    subTab = "create";
  }

  async function saveRule() {
    errorMsg = null;
    try {
      if (selectorKind === "exe_path" && !exePath.trim()) {
        errorMsg = tr("กรุณาระบุ Path ของโปรแกรม (.exe)", "Please enter the application .exe path");
        return;
      }
      if (selectorKind === "service" && !serviceName.trim()) {
        errorMsg = tr("กรุณาระบุชื่อ Windows Service (เช่น wuauserv, DiagTrack)", "Please enter the Windows Service name (e.g. wuauserv, DiagTrack)");
        return;
      }
      if (selectorKind === "package" && !packageName.trim()) {
        errorMsg = tr("กรุณาระบุ Package Family Name", "Please enter the Package Family Name");
        return;
      }

      const app_selector: AppSelector =
        selectorKind === "any"
          ? { kind: "any" }
          : selectorKind === "service"
            ? {
                kind: "service",
                exe_path: exePath.trim() || "C:\\Windows\\System32\\svchost.exe",
                service_name: serviceName.trim(),
              }
            : selectorKind === "package"
              ? { kind: "package", family_name: packageName.trim() }
              : { kind: "exe_path", path: exePath.trim() };

      const parsedCustomProto = Math.max(0, Math.min(255, parseInt(customProtoNum, 10) || 6));
      const protocol: ProtocolFilter =
        protoKind === "custom"
          ? { kind: "custom", proto: parsedCustomProto }
          : { kind: protoKind };

      const remote_ips = parseIpMatches(remoteCidr);
      const remote_ports = parsePortRanges(remotePortsInput);
      const local_ports = parsePortRanges(localPortsInput);

      const remote_countries = remoteCountries.trim()
        ? remoteCountries
            .split(",")
            .map((s) => s.trim().toUpperCase())
            .filter((s) => s.length === 2)
        : [];

      const nowSec = Math.floor(Date.now() / 1000);
      const expMins = parseInt(tempMinutes, 10);
      const schedule =
        useSchedule || (!Number.isNaN(expMins) && expMins > 0)
          ? {
              days_mask: editingTargetRule?.schedule?.days_mask ?? 0x7f,
              start_minute: useSchedule ? parseHm(schedStart) : 0,
              end_minute: useSchedule ? parseHm(schedEnd) : 1440,
              expires_at: !Number.isNaN(expMins) && expMins > 0 ? nowSec + expMins * 60 : null,
            }
          : null;

      const parsedPrio = parseInt(priorityOrder, 10);
      const finalPriorityOrder = !Number.isNaN(parsedPrio)
        ? Math.max(1, Math.min(100, parsedPrio))
        : (editingTargetRule?.priority_order ?? 5);

      const isEditing = editingTargetRule !== null;
      const prevRule = editingTargetRule;
      const ruleName =
        name.trim() || `${action.toUpperCase()} ${exePath.trim() || serviceName.trim() || packageName.trim() || "Traffic"}`;

      await api.upsertRule({
        id: prevRule?.id ?? newUuid(),
        name: ruleName,
        enabled: prevRule?.enabled ?? true,
        profile_scope: [profileScope],
        app_selector,
        direction,
        action,
        protocol,
        remote_ips,
        remote_countries,
        remote_ports,
        local_ports,
        match_child_processes: matchChildProcesses,
        schedule,
        priority_order: finalPriorityOrder,
        created_at: prevRule?.created_at ?? nowSec,
      });

      const downKbVal = parseFloat(formDownKb);
      const upKbVal = parseFloat(formUpKb);
      const newDownBps = !Number.isNaN(downKbVal) && downKbVal > 0 ? Math.round(downKbVal * 1024) : null;
      const newUpBps = !Number.isNaN(upKbVal) && upKbVal > 0 ? Math.round(upKbVal * 1024) : null;
      const binding = buildInterfaceBinding(formIfIdx, formFailMode);
      const hasTrafficPolicy =
        app_selector.kind !== "any" &&
        (newDownBps !== null || newUpBps !== null || formPriority !== "normal" || binding !== null);

      const prevPol = prevRule ? findPolicyForRule(prevRule) : null;
      const targetPol =
        app_selector.kind !== "any"
          ? (policies.find((p) => selectorsEqual(p.app_selector, app_selector)) ?? prevPol)
          : null;

      if (hasTrafficPolicy) {
        await api.upsertPolicy({
          id: targetPol?.id ?? newUuid(),
          name: targetPol?.name ?? `Policy: ${ruleName}`,
          enabled: true,
          app_selector,
          priority: formPriority,
          dscp_marking: targetPol ? targetPol.dscp_marking : formPriority !== "normal",
          max_download_bps: newDownBps,
          max_upload_bps: newUpBps,
          quota: targetPol?.quota ?? null,
          interface_binding: binding,
          dns_policy: targetPol?.dns_policy ?? null,
          match_child_processes: matchChildProcesses,
        });
      } else if (isEditing && targetPol) {
        if (targetPol.quota === null && targetPol.dns_policy === null) {
          await api.deletePolicy(targetPol.id);
        } else {
          await api.upsertPolicy({
            ...targetPol,
            app_selector,
            priority: "normal",
            max_download_bps: null,
            max_upload_bps: null,
            interface_binding: null,
            match_child_processes: matchChildProcesses,
          });
        }
      }

      resetRuleForm();
      msg = isEditing
        ? tr(
            `บันทึกการแก้ไขกฎ '${ruleName}' และซิงก์เข้า WFP เรียบร้อยแล้ว`,
            `Updated firewall rule '${ruleName}' and synced with Kernel WFP`
          )
        : hasTrafficPolicy
          ? tr(
              "บันทึกกฎไฟร์วอลล์ + ตั้งค่า Speed Limit / QoS / Multi-Interface เรียบร้อย",
              "Saved firewall rule along with Speed Limit / QoS / Multi-Interface policy"
            )
          : tr(
              "บันทึกกฎไฟร์วอลล์และซิงก์เข้า WFP แล้ว",
              "Saved firewall rule and synced with Kernel WFP"
            );
      subTab = "list";
      await refresh();
    } catch (e) {
      errorMsg = tr(`บันทึกกฎไฟร์วอลล์ไม่สำเร็จ: ${e}`, `Failed to save firewall rule: ${e}`);
    }
  }

  function addCountryPreset(code: string) {
    const existing = remoteCountries
      .split(",")
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean);
    if (!existing.includes(code)) {
      existing.push(code);
      remoteCountries = existing.join(", ");
    }
  }

  async function runSimulation() {
    if (!simTarget.trim()) return;
    simBusy = true;
    errorMsg = null;
    try {
      simReport = await api.simulateConnection({
        exe_path: simExe.trim(),
        service_name: null,
        parent_exe_path: simParentExe.trim() || null,
        target_host_or_ip: simTarget.trim(),
        port: Number(simPort) || 443,
        protocol: simProto as FlowProtocol,
        direction: simDir,
      });
    } catch (e) {
      errorMsg = tr(`จำลองการเชื่อมต่อไม่สำเร็จ: ${e}`, `Connection simulation failed: ${e}`);
    } finally {
      simBusy = false;
    }
  }

  function openPolicyEditor(rule: FirewallRule) {
    if (inlinePolicyRuleId === rule.id) {
      inlinePolicyRuleId = null;
      return;
    }
    inlinePolicyRuleId = rule.id;
    const pol = findPolicyForRule(rule);
    editDownKb = pol?.max_download_bps ? String(Math.round(pol.max_download_bps / 1024)) : "";
    editUpKb = pol?.max_upload_bps ? String(Math.round(pol.max_upload_bps / 1024)) : "";
    editPriority = pol?.priority ?? "normal";
    editDscp = pol?.dscp_marking ?? true;
    editIfIdx = pol?.interface_binding?.interface_index ?? 0;
    editFailMode =
      pol?.interface_binding?.fail_mode ??
      settings?.default_interface_fail_mode ??
      "auto_failover";
  }

  async function saveInlinePolicy(rule: FirewallRule) {
    const existing = findPolicyForRule(rule);
    const downKbVal = parseFloat(editDownKb);
    const upKbVal = parseFloat(editUpKb);
    const binding = buildInterfaceBinding(editIfIdx, editFailMode);

    await api.upsertPolicy({
      id: existing?.id ?? newUuid(),
      name: existing?.name ?? `Policy: ${rule.name}`,
      enabled: true,
      app_selector: rule.app_selector,
      priority: editPriority,
      dscp_marking: editDscp,
      max_download_bps: !Number.isNaN(downKbVal) && downKbVal > 0 ? Math.round(downKbVal * 1024) : null,
      max_upload_bps: !Number.isNaN(upKbVal) && upKbVal > 0 ? Math.round(upKbVal * 1024) : null,
      quota: existing?.quota ?? null,
      interface_binding: binding,
      dns_policy: existing?.dns_policy ?? null,
      match_child_processes: existing?.match_child_processes ?? rule.match_child_processes ?? false,
    });
    inlinePolicyRuleId = null;
    msg = tr(
      `บันทึกสปีด / QoS / สายเน็ตสำหรับ '${rule.name}' แล้ว`,
      `Saved Speed / QoS / NIC policy for '${rule.name}'`
    );
    await refresh();
  }

  async function clearInlinePolicy(rule: FirewallRule) {
    const existing = findPolicyForRule(rule);
    if (existing) {
      if (existing.quota === null && existing.dns_policy === null) {
        await api.deletePolicy(existing.id);
      } else {
        await api.upsertPolicy({
          ...existing,
          priority: "normal",
          max_download_bps: null,
          max_upload_bps: null,
          interface_binding: null,
        });
      }
    }
    inlinePolicyRuleId = null;
    msg = tr(
      `ล้างนโยบายสปีดและสายเน็ตของ '${rule.name}' แล้ว`,
      `Cleared Speed & NIC policy for '${rule.name}'`
    );
    await refresh();
  }

  async function toggleRule(rule: FirewallRule) {
    await api.upsertRule({ ...rule, enabled: !rule.enabled });
    await refresh();
  }

  async function removeRule(id: string) {
    if (editingTargetRule?.id === id) {
      resetRuleForm();
    }
    if (inlinePolicyRuleId === id) {
      inlinePolicyRuleId = null;
    }
    await api.deleteRule(id);
    await refresh();
  }

  async function applyPreset(preset: StarterPresetKind) {
    await api.applyStarterPreset(preset);
    msg = tr(`ติดตั้ง Preset '${preset}' เรียบร้อย`, `Applied starter preset '${preset}'`);
    await refresh();
  }

  async function importWinFw() {
    const count = await api.importWindowsFirewallRules();
    msg = tr(
      `นำเข้ากฎจาก Windows Firewall เดิมเข้ามา ${count} รายการแล้ว`,
      `Imported ${count} rules from Windows Firewall`
    );
    await refresh();
  }

  async function toggleLanSafe(field: "allow_loopback" | "allow_lan_discovery" | "bypass_lan_shaping") {
    if (!settings) return;
    const updated = { ...settings, [field]: !(settings[field] ?? true) };
    await api.updateSettings(updated);
    settings = updated;
  }
</script>

<div class="view-shell">
  <!-- Clean Sub-Tab Navigation -->
  <div class="subtabs">
    <button class="subtab-btn {subTab === 'list' ? 'active' : ''}" onclick={() => (subTab = "list")}>
      📋 {tr("รายการกฎไฟร์วอลล์", "Active Rules")} ({rules.length})
    </button>
    <button class="subtab-btn {subTab === 'create' ? 'active' : ''}" onclick={() => (subTab = "create")}>
      {#if editingTargetRule}
        ✏ {tr("แก้ไขกฎ", "Edit Rule")}
      {:else}
        ➕ {tr("สร้างกฎใหม่", "Create Rule")}
      {/if}
    </button>
    <button class="subtab-btn {subTab === 'simulator' ? 'active' : ''}" onclick={() => (subTab = "simulator")}>
      🔍 {tr("จำลองกฎ 10 ด่าน", "10-Stage Simulator")}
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

  {#if subTab === "list"}
    <!-- Top Safety Toggles & Presets -->
    <div class="card col" style="gap:8px; padding:10px 12px;">
      <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
        <div class="row" style="gap:12px; flex-wrap:wrap;">
          <strong>{tr("กฎคุ้มครองพื้นฐาน:", "Core Protections:")}</strong>
          {#if settings}
            <label class="row" style="cursor:pointer;">
              <input
                type="checkbox"
                checked={settings.allow_loopback}
                onchange={() => toggleLanSafe("allow_loopback")}
              />
              {tr("คุ้มครอง Loopback (127.0.0.1 / ::1)", "Protect Loopback (127.0.0.1 / ::1)")}
            </label>
            <label class="row" style="cursor:pointer;">
              <input
                type="checkbox"
                checked={settings.allow_lan_discovery}
                onchange={() => toggleLanSafe("allow_lan_discovery")}
              />
              {tr("อนุญาต LAN / ปริ้นเตอร์ / SMB / mDNS", "Allow LAN / Printer / SMB / mDNS")}
            </label>
            <label class="row" style="cursor:pointer;">
              <input
                type="checkbox"
                checked={settings.bypass_lan_shaping ?? true}
                onchange={() => toggleLanSafe("bypass_lan_shaping")}
              />
              ⚡ {tr("เว้นจำกัดสปีดวง LAN (Kernel Fast-Path)", "LAN Speed Bypass (Kernel Fast-Path)")}
            </label>
          {/if}
        </div>
        <div class="row" style="flex-wrap:wrap;">
          <button class="sm primary" onclick={importWinFw}>
            📥 {tr("ดึงกฎ Windows Firewall", "Import Windows Firewall")}
          </button>
          <button class="sm" onclick={() => applyPreset("windows_telemetry_blocker")}>
            + {tr("บล็อก Telemetry", "Telemetry Blocker")}
          </button>
          <button class="sm" onclick={() => applyPreset("metered_hotspot_saver")}>
            + {tr("ประหยัดเน็ต Hotspot", "Hotspot Saver")}
          </button>
          <button class="sm" onclick={() => applyPreset("strict_public_wifi")}>
            + {tr("Public Wi-Fi เข้มงวด", "Strict Public Wi-Fi")}
          </button>
        </div>
      </div>

      <!-- Search, Status Filter & Order Controls -->
      <div class="row" style="justify-content:space-between; flex-wrap:wrap; border-top:1px solid var(--border); padding-top:8px;">
        <div class="filter-bar">
          <input
            type="text"
            placeholder={tr("ค้นหาชื่อกฎ / โปรแกรม / IP / พอร์ต / ประเทศ...", "Search rule / app / IP / port / country...")}
            bind:value={ruleSearch}
            style="width:240px;"
          />
          <select bind:value={ruleFilter}>
            <option value="all">{tr("กรอง: ทั้งหมด", "Filter: All Rules")}</option>
            <option value="block">{tr("เฉพาะบล็อก (BLOCK)", "BLOCK Only")}</option>
            <option value="allow">{tr("เฉพาะอนุญาต (ALLOW)", "ALLOW Only")}</option>
            <option value="ask">{tr("เฉพาะถามก่อน (ASK)", "ASK Only")}</option>
            <option value="enabled">{tr("ที่เปิดใช้งานอยู่", "Enabled Only")}</option>
            <option value="disabled">{tr("ที่ปิดไว้", "Disabled Only")}</option>
            <option value="with_policy">{tr("มีจำกัดสปีด / แยกสายเน็ต", "With Speed / NIC Policy")}</option>
            <option value="missing">
              ⚠ {tr(`เฉพาะแอป/บริการที่ไม่มีอยู่แล้ว (${staleRuleCount})`, `Missing / Uninstalled (${staleRuleCount})`)}
            </option>
            <option value="installed">{tr("✓ เฉพาะแอปที่ยังมีอยู่ในเครื่อง", "✓ Installed / Valid Only")}</option>
          </select>
          <select bind:value={ruleSortBy}>
            <option value="priority">{tr("เรียง: ลำดับความสำคัญ", "Sort: Priority")}</option>
            <option value="name">{tr("เรียง: ชื่อกฎ A → Z", "Sort: Name A → Z")}</option>
            <option value="target">{tr("เรียง: เป้าหมาย A → Z", "Sort: Target A → Z")}</option>
            <option value="action">{tr("เรียง: บล็อก / อนุญาต", "Sort: Action")}</option>
            <option value="direction">{tr("เรียง: ทิศทาง", "Sort: Direction")}</option>
            <option value="policy">{tr("เรียง: สปีด / สายเน็ต", "Sort: Speed / NIC")}</option>
            <option value="created">{tr("เรียง: สร้างล่าสุด", "Sort: Newest")}</option>
          </select>
          <button class="sm" onclick={() => (ruleSortAsc = !ruleSortAsc)} title={tr("สลับทิศทางการเรียง", "Toggle sort direction")}>
            {ruleSortAsc ? "▲" : "▼"}
          </button>
        </div>
        <div class="row" style="gap:8px; flex-wrap:wrap;">
          <span class="muted mono" style="font-size:11px;">
            {visibleRules.length}/{rules.length} {tr("กฎ", "rules")}
          </span>
          <button
            class="sm {staleRuleCount > 0 ? 'danger' : ''}"
            onclick={openCleanStaleFlow}
            title={tr(
              "ตรวจสอบและล้างกฎของโปรแกรมหรือบริการที่ถูกลบ/ถอนการติดตั้งไปแล้ว",
              "Scan and clean rules pointing to uninstalled or deleted apps/services"
            )}
          >
            🧹 {staleRuleCount > 0
              ? tr(`ล้างแอปที่ถูกลบ (${staleRuleCount})`, `Clean Missing (${staleRuleCount})`)
              : tr("เช็คแอปที่ถูกลบ", "Check Missing")}
          </button>
          <button class="sm primary" onclick={startNewRule}>
            + {tr("สร้างกฎใหม่", "Create Rule")}
          </button>
        </div>
      </div>

      {#if showCleanConfirm}
        {@const visibleStaleCount = visibleRules.filter((r) => staleRuleReasons.has(r.id)).length}
        <div
          class="row"
          style="justify-content:space-between; flex-wrap:wrap; gap:8px; margin-top:8px; padding:8px 10px; border-radius:6px; background:rgba(244, 63, 94, 0.12); border:1px solid rgba(244, 63, 94, 0.45);"
        >
          <div class="col" style="gap:4px;">
            <strong style="color:var(--rose); font-size:12px;">
              ⚠ {tr(
                `พบกฎของแอปหรือบริการที่ไม่มีอยู่ในเครื่องแล้ว ${staleRuleCount} กฎ (กำลังแสดง ${visibleStaleCount} กฎ)`,
                `Found ${staleRuleCount} firewall rules for missing/uninstalled apps or services (${visibleStaleCount} shown)`
              )}
            </strong>
            {#if stalePolicyCount > 0}
              <label class="row" style="font-size:11.5px; cursor:pointer;">
                <input type="checkbox" bind:checked={includeStalePolicies} />
                {tr(
                  `ลบนโยบายจำกัดสปีด / สายเน็ต / Split DNS ของแอปที่ถูกลบไปด้วย (${stalePolicyCount} รายการ)`,
                  `Also delete Speed / Multi-WAN / Split DNS policies for missing apps (${stalePolicyCount})`
                )}
              </label>
            {/if}
          </div>
          <div class="row" style="gap:6px;">
            <button
              class="sm danger"
              disabled={cleaningStale || (visibleStaleCount === 0 && (!includeStalePolicies || stalePolicyCount === 0))}
              onclick={confirmCleanStaleRules}
            >
              🗑 {cleaningStale
                ? tr("กำลังลบ...", "Cleaning...")
                : tr(
                    `ยืนยันลบ (${visibleStaleCount > 0 ? visibleStaleCount : staleRuleCount} กฎ${includeStalePolicies && stalePolicyCount > 0 ? ` + ${stalePolicyCount} นโยบาย` : ""})`,
                    `Confirm Delete (${visibleStaleCount > 0 ? visibleStaleCount : staleRuleCount} rules${includeStalePolicies && stalePolicyCount > 0 ? ` + ${stalePolicyCount} policies` : ""})`
                  )}
            </button>
            <button
              class="sm"
              onclick={() => {
                showCleanConfirm = false;
                if (ruleFilter === "missing") ruleFilter = "all";
              }}
            >
              {tr("ยกเลิก", "Cancel")}
            </button>
          </div>
        </div>
      {/if}
    </div>

    <!-- Full-Height Scrollable Active Rules Table -->
    <div class="table-card">
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>{tr("เปิด", "On")}</th>
              <th class="sortable {ruleSortBy === 'name' ? 'sorted' : ''}" onclick={() => toggleSort("name")}>
                {tr("ชื่อกฎ", "Rule Name")}{sortArrow("name")}
              </th>
              <th class="sortable {ruleSortBy === 'target' ? 'sorted' : ''}" onclick={() => toggleSort("target")}>
                {tr("เป้าหมาย", "Target")}{sortArrow("target")}
              </th>
              <th class="sortable {ruleSortBy === 'action' ? 'sorted' : ''}" onclick={() => toggleSort("action")}>
                {tr("คำสั่ง / ฝั่ง / โปรโตคอล", "Action / Dir / Proto")}{sortArrow("action")}
              </th>
              <th class="sortable {ruleSortBy === 'policy' ? 'sorted' : ''}" onclick={() => toggleSort("policy")}>
                {tr("สปีด / QoS / สายเน็ต", "Speed / QoS / NIC")}{sortArrow("policy")}
              </th>
              <th>{tr("ตั้งเวลา", "Schedule")}</th>
              <th style="text-align:right;">{tr("จัดการ", "Actions")}</th>
            </tr>
          </thead>
          <tbody>
            {#each visibleRules as r (r.id)}
              {@const pol = findPolicyForRule(r)}
              {@const ipsText = formatIpMatches(r.remote_ips)}
              {@const rPortsText = formatPortRanges(r.remote_ports)}
              {@const lPortsText = formatPortRanges(r.local_ports)}
              {@const staleReason = staleRuleReasons.get(r.id)}
              <tr>
                <td>
                  <input type="checkbox" checked={r.enabled} onchange={() => toggleRule(r)} />
                </td>
                <td>
                  <div class="row" style="gap:5px; flex-wrap:wrap;">
                    <span style="font-weight:600;">{r.name}</span>
                    <span class="badge muted mono" style="font-size:10px;" title={tr("ลำดับความสำคัญ (เลขยิ่งสูงยิ่งตรวจก่อน)", "Priority Order (higher evaluates first)")}>
                      P{r.priority_order}
                    </span>
                    {#if r.remote_countries?.length}
                      <span class="badge cyan" style="font-size:10px;">🌍 {r.remote_countries.join(",")}</span>
                    {/if}
                    {#if r.match_child_processes}
                      <span class="badge violet" style="font-size:10px;">🌳 {tr("+โปรเซสลูก", "+Children")}</span>
                    {/if}
                  </div>
                  <div class="mono muted" style="font-size:10px;">
                    {ipsText || tr("ทุก IP", "Any IP")}
                    ·
                    {rPortsText || tr("ทุกพอร์ต", "Any Port")}
                    {#if lPortsText}· Local:{lPortsText}{/if}
                    · [{r.profile_scope.map((p) => profileLabel(p)).join(", ")}]
                  </div>
                </td>
                <td style="max-width:240px;" title={formatSelector(r.app_selector)}>
                  <div class="mono truncate">{formatSelector(r.app_selector)}</div>
                  {#if staleReason}
                    <span class="badge rose" style="font-size:9.5px; margin-top:2px;">
                      ⚠ {staleReasonLabel(staleReason)}
                    </span>
                  {/if}
                </td>
                <td style="white-space:nowrap;">
                  <span class="badge {r.action === 'block' ? 'rose' : r.action === 'allow' ? 'green' : 'amber'}">
                    {actionLabel(r.action)}
                  </span>
                  <span class="badge muted">{directionLabel(r.direction)}</span>
                  <span class="badge muted">{formatProtocol(r.protocol)}</span>
                </td>
                <td>
                  {#if pol}
                    <div class="row" style="gap:4px; flex-wrap:wrap;">
                      {#if pol.max_download_bps}
                        <span class="badge amber mono">↓{formatSpeed(pol.max_download_bps)}</span>
                      {/if}
                      {#if pol.max_upload_bps}
                        <span class="badge amber mono">↑{formatSpeed(pol.max_upload_bps)}</span>
                      {/if}
                      {#if pol.priority !== "normal"}
                        <span class="badge violet">{priorityLabel(pol.priority)}</span>
                      {/if}
                      {#if pol.interface_binding}
                        <span class="badge cyan">
                          🔀 {pol.interface_binding.interface_name}
                        </span>
                      {/if}
                      {#if !pol.max_download_bps && !pol.max_upload_bps && pol.priority === "normal" && !pol.interface_binding}
                        <span class="muted" style="font-size:11px;">{tr("ปกติ", "Normal")}</span>
                      {/if}
                    </div>
                  {:else}
                    <span class="muted" style="font-size:11px;">{tr("ปกติ / เน็ตหลัก", "Normal / Default NIC")}</span>
                  {/if}
                </td>
                <td class="mono" style="font-size:11px; white-space:nowrap;">
                  {#if r.schedule}
                    {formatHm(r.schedule.start_minute)} - {r.schedule.end_minute >= 1440 ? "24:00" : formatHm(r.schedule.end_minute)}
                    {#if r.schedule.expires_at}<span class="badge amber">{tr("ชั่วคราว", "Temp")}</span>{/if}
                  {:else}
                    <span class="muted">{tr("ตลอดเวลา", "Always")}</span>
                  {/if}
                </td>
                <td style="text-align:right; white-space:nowrap;">
                  <button class="sm primary" onclick={() => startEditRule(r)}>
                    ✏ {tr("แก้ไข", "Edit")}
                  </button>
                  {#if r.app_selector.kind !== "any"}
                    <button
                      class="sm {inlinePolicyRuleId === r.id ? 'primary' : ''}"
                      onclick={() => openPolicyEditor(r)}
                    >
                      🎛 {tr("สปีด / สายเน็ต", "Speed / NIC")}
                    </button>
                  {/if}
                  <button class="sm danger" onclick={() => removeRule(r.id)}>{tr("ลบ", "Delete")}</button>
                </td>
              </tr>

              {#if inlinePolicyRuleId === r.id}
                <tr>
                  <td colspan="7" style="background:var(--bg-0); padding:10px 12px;">
                    <div class="col" style="gap:8px;">
                      <div class="row" style="justify-content:space-between;">
                        <strong style="color:var(--cyan); font-size:12px;">
                          🎛 {tr("ตั้งค่าความเร็ว (Speed Limit), QoS และช่องทางอินเทอร์เน็ตสำหรับ:", "Configure Speed Limit, QoS & Interface Binding for:")} {formatSelector(r.app_selector)}
                        </strong>
                        <button class="sm" onclick={() => (inlinePolicyRuleId = null)}>{tr("ปิด", "Close")}</button>
                      </div>
                      <div class="row" style="flex-wrap:wrap; gap:8px;">
                        <input type="number" placeholder={tr("จำกัด Download (KB/s)", "Download Cap (KB/s)")} bind:value={editDownKb} style="width:155px;" />
                        <input type="number" placeholder={tr("จำกัด Upload (KB/s)", "Upload Cap (KB/s)")} bind:value={editUpKb} style="width:155px;" />
                        <select bind:value={editPriority}>
                          <option value="realtime">{tr("เรียลไทม์ (EF / สูงสุด)", "Realtime (EF / Top)")}</option>
                          <option value="high">{tr("สูง (CS4 / เกม)", "High (CS4 / Games)")}</option>
                          <option value="normal">{tr("ปกติ", "Normal")}</option>
                          <option value="low">{tr("ต่ำ (AF11)", "Low (AF11)")}</option>
                          <option value="background">{tr("เบื้องหลัง (CS1)", "Background (CS1)")}</option>
                        </select>
                        <label class="row" style="cursor:pointer; font-size:11.5px;">
                          <input type="checkbox" bind:checked={editDscp} />
                          DSCP QoS
                        </label>
                        <select bind:value={editIfIdx} style="min-width:190px;">
                          <option value={0}>🔀 {tr("สายเน็ต: อัตโนมัติ (เน็ตหลัก)", "Interface: Default NIC")}</option>
                          {#each activeNics as nic}
                            <option value={nic.if_index}>
                              🔀 {nic.friendly_name} ({nic.ipv4_addrs[0] ?? tr("ไม่มี IP", "No IP")})
                            </option>
                          {/each}
                        </select>
                        {#if editIfIdx > 0}
                          <select bind:value={editFailMode}>
                            <option value="auto_failover">{tr("สายหลุด → Auto-Failover (สลับกลับเน็ตหลัก)", "On drop → Auto-Failover (default NIC)")}</option>
                            <option value="strict_kill_switch">{tr("สายหลุด → Strict Kill-Switch (ตัดเน็ต)", "On drop → Strict Kill-Switch (block)")}</option>
                          </select>
                        {/if}
                        <button class="sm primary" onclick={() => saveInlinePolicy(r)}>✓ {tr("บันทึกนโยบาย", "Save Policy")}</button>
                        {#if pol}
                          <button class="sm danger" onclick={() => clearInlinePolicy(r)}>{tr("ล้างนโยบาย", "Clear Policy")}</button>
                        {/if}
                      </div>
                    </div>
                  </td>
                </tr>
              {/if}
            {/each}
            {#if visibleRules.length === 0}
              <tr>
                <td colspan="7" class="muted" style="text-align:center; padding:24px;">
                  {rules.length === 0
                    ? tr(
                        "ยังไม่มีกฎไฟร์วอลล์ — ลองสร้างกฎใหม่, ดึงจาก Windows Firewall หรือกดปุ่ม Starter Preset ด้านบน",
                        "No firewall rules yet — create one, import from Windows Firewall, or apply a Starter Preset"
                      )
                    : tr("ไม่พบกฎไฟร์วอลล์ที่ตรงกับเงื่อนไขการค้นหา", "No firewall rules match the active filter")}
                </td>
              </tr>
            {/if}
          </tbody>
        </table>
      </div>
    </div>
  {:else if subTab === "create"}
    <!-- Spacious Scrollable Rule Builder / Editor Sub-Tab -->
    <div class="view-scroll">
      {#if editingTargetRule}
        <div class="card row" style="justify-content:space-between; flex-wrap:wrap; border-color:rgba(34, 211, 238, 0.55); background:rgba(34, 211, 238, 0.08);">
          <div class="row" style="gap:8px; flex-wrap:wrap;">
            <span class="badge cyan">✏ {tr("โหมดแก้ไขกฎ", "EDIT MODE")}</span>
            <strong>{editingTargetRule.name}</strong>
            <span class="muted mono" style="font-size:11px;">
              ({formatSelector(editingTargetRule.app_selector)})
            </span>
          </div>
          <button class="sm" onclick={startNewRule}>
            + {tr("สลับไปสร้างกฎใหม่แทน", "Switch to Create New")}
          </button>
        </div>
      {/if}

      <div class="card col">
        <strong>
          {editingTargetRule
            ? tr(
                "แก้ไขกฎไฟร์วอลล์ (App / svchost / IP / Port / ลำดับความสำคัญ / ตั้งเวลา + สปีด, QoS & แยกสายเน็ต)",
                "Edit Firewall Rule (App / svchost / IP / Port / Priority / Schedule + Speed, QoS & Multi-Interface)"
              )
            : tr(
                "สร้างกฎไฟร์วอลล์ใหม่ (App / svchost / IP / Port / ตั้งเวลา + สปีด, QoS & แยกสายเน็ต)",
                "Create Firewall Rule (App / svchost / IP / Port / Schedule + Speed, QoS & Multi-Interface)"
              )}
        </strong>
        <div class="form-grid">
          <input
            placeholder={tr("ชื่อกฎ (เช่น คุมสปีด & สายเน็ต Chrome)", "Rule Name (e.g. Limit & Pin Chrome)")}
            bind:value={name}
          />
          <select bind:value={selectorKind}>
            <option value="exe_path">{tr("รายโปรแกรม (.exe Path)", "Application (.exe Path)")}</option>
            <option value="service">{tr("แยก Service ใน svchost.exe", "svchost.exe Service")}</option>
            <option value="package">Microsoft Store (UWP)</option>
            <option value="any">{tr("ทุกโปรแกรม (Global)", "All Apps (Global)")}</option>
          </select>
          {#if selectorKind === "exe_path"}
            <input placeholder={tr("เช่น C:\\Program Files\\App\\app.exe", "e.g. C:\\Program Files\\App\\app.exe")} bind:value={exePath} />
          {:else if selectorKind === "service"}
            <div class="row" style="gap:6px;">
              <input class="grow" placeholder={tr("ชื่อ Service เช่น wuauserv, DiagTrack", "Service e.g. wuauserv, DiagTrack")} bind:value={serviceName} />
              <input style="width:130px;" placeholder="svchost.exe" bind:value={exePath} title={tr("Path ของ host process (เว้นว่าง = svchost.exe)", "Host .exe path (blank = svchost.exe)")} />
            </div>
          {:else if selectorKind === "package"}
            <input placeholder={tr("ชื่อ Package Family Name", "Package Family Name")} bind:value={packageName} />
          {:else}
            <input disabled value={tr("ทุกโปรแกรมในระบบ", "All applications on system")} />
          {/if}

          <select bind:value={action}>
            <option value="block">{tr("บล็อก (BLOCK)", "BLOCK")}</option>
            <option value="allow">{tr("อนุญาต (ALLOW)", "ALLOW")}</option>
            <option value="ask">{tr("เด้งถามก่อน (ASK)", "ASK (Hold & Prompt)")}</option>
          </select>
          <select bind:value={direction}>
            <option value="outbound">{tr("ขาออก (Outbound)", "Outbound")}</option>
            <option value="inbound">{tr("ขาเข้า (Inbound)", "Inbound")}</option>
            <option value="both">{tr("ทั้งสองฝั่ง (Both)", "Both Directions")}</option>
          </select>
          <div class="row" style="gap:6px;">
            <select class="grow" bind:value={protoKind}>
              <option value="any">{tr("โปรโตคอล: ทุกชนิด", "Protocol: Any")}</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="icmp">ICMP</option>
              <option value="custom">{tr("กำหนดเลขโปรโตคอลเอง", "Custom IP Proto")}</option>
            </select>
            {#if protoKind === "custom"}
              <input type="number" min="0" max="255" placeholder="0-255" bind:value={customProtoNum} style="width:74px;" />
            {/if}
          </div>

          <input
            placeholder={tr("Remote IP/CIDR หรือช่วง (เช่น 1.1.1.1, 20.0.0.0/8, 10.0.0.1-10.0.0.50)", "Remote IP/CIDR or range (e.g. 1.1.1.1, 20.0.0.0/8, 10.0.0.1-10.0.0.50)")}
            bind:value={remoteCidr}
          />
          <input
            placeholder={tr("Remote Port (เช่น 443 หรือ 80, 443, 8000-8080)", "Remote Ports (e.g. 443 or 80, 443, 8000-8080)")}
            bind:value={remotePortsInput}
          />
          <input
            placeholder={tr("Local Port (เสริม เช่น 8080, เว้นว่าง=ทุกพอร์ต)", "Local Ports (optional e.g. 8080, blank=any)")}
            bind:value={localPortsInput}
          />

          <select bind:value={profileScope}>
            <option value="all">{tr("ทุก Network Profile", "All Network Profiles")}</option>
            <option value="home">{tr("เฉพาะ Home LAN", "Home LAN Only")}</option>
            <option value="metered">{tr("เฉพาะ Metered / Hotspot", "Metered / Hotspot Only")}</option>
            <option value="public">{tr("เฉพาะ Public Wi-Fi", "Public Wi-Fi Only")}</option>
            <option value="gaming">{tr("เฉพาะ Gaming Mode", "Gaming Mode Only")}</option>
          </select>
          <div class="row" style="gap:6px;">
            <span class="muted" style="font-size:11.5px; white-space:nowrap;">
              {tr("ลำดับความสำคัญ:", "Priority:")}
            </span>
            <input
              type="number"
              min="1"
              max="100"
              bind:value={priorityOrder}
              style="width:76px;"
              title={tr("เลขยิ่งสูงยิ่งมีผลก่อน (ค่าเริ่มต้น 5)", "Higher number evaluates first (default 5)")}
            />
            <span class="muted" style="font-size:10.5px;">
              {tr("(สูงกว่า = ตรวจก่อน)", "(higher wins)")}
            </span>
          </div>
          <div class="row" style="gap:6px; flex-wrap:wrap;">
            <input
              class="grow"
              placeholder={tr("🌍 ประเทศ GeoIP (เช่น CN, RU, US)", "🌍 GeoIP Countries (e.g. CN, RU, US)")}
              bind:value={remoteCountries}
            />
          </div>
        </div>

        <!-- GeoIP Quick Chips & Parent -> Child Process Inheritance Row -->
        <div class="row" style="justify-content:space-between; flex-wrap:wrap; gap:8px;">
          <div class="row" style="gap:4px; flex-wrap:wrap;">
            <span class="muted" style="font-size:11px;">{tr("เพิ่มประเทศด่วน:", "Quick GeoIP:")}</span>
            {#each ["CN", "RU", "US", "KP", "IR"] as cc}
              <button type="button" class="sm" onclick={() => addCountryPreset(cc)}>+{cc}</button>
            {/each}
          </div>
          <label class="row" style="cursor:pointer; font-size:12px;">
            <input type="checkbox" bind:checked={matchChildProcesses} />
            🌳 {tr("รวมโปรเซสลูกที่ถูกเปิดจากโปรแกรมนี้ (Parent → Child Inheritance)", "Include spawned child processes (Parent → Child Inheritance)")}
          </label>
        </div>

        <!-- Optional Integrated Speed Limit + QoS + Multi-Interface Row -->
        {#if selectorKind !== "any"}
          <div class="sub-box col" style="gap:6px;">
            <span class="muted" style="font-size:11px; font-weight:600;">
              🎛 {tr(
                "เสริม (ไม่บังคับ): จำกัดความเร็ว (Speed Limit), ปรับ QoS และผูกช่องทางเน็ต (Multi-Interface) สำหรับโปรแกรมนี้",
                "Optional: Set Speed Limit, QoS Priority, and Multi-Interface Binding for this app"
              )}
            </span>
            <div class="row" style="flex-wrap:wrap; gap:8px;">
              <input type="number" placeholder={tr("จำกัด Download (KB/s)", "Download Cap (KB/s)")} bind:value={formDownKb} style="width:155px;" />
              <input type="number" placeholder={tr("จำกัด Upload (KB/s)", "Upload Cap (KB/s)")} bind:value={formUpKb} style="width:155px;" />
              <select bind:value={formPriority} style="width:170px;">
                <option value="realtime">{tr("QoS: เรียลไทม์ (สูงสุด)", "QoS: Realtime (Top)")}</option>
                <option value="high">{tr("QoS: สูง (เกม/โทร)", "QoS: High (Games/Calls)")}</option>
                <option value="normal">{tr("QoS: ปกติ", "QoS: Normal")}</option>
                <option value="low">{tr("QoS: ต่ำ", "QoS: Low")}</option>
                <option value="background">{tr("QoS: เบื้องหลัง", "QoS: Background")}</option>
              </select>
              <select bind:value={formIfIdx} class="grow" style="min-width:190px;">
                <option value={0}>🔀 {tr("สายเน็ต: อัตโนมัติ (เน็ตหลัก)", "Interface: Default (Auto)")}</option>
                {#each activeNics as nic}
                  <option value={nic.if_index}>
                    🔀 {nic.friendly_name} ({nic.ipv4_addrs[0] ?? tr("ไม่มี IP", "No IP")})
                  </option>
                {/each}
              </select>
              {#if formIfIdx > 0}
                <select bind:value={formFailMode}>
                  <option value="auto_failover">{tr("สายหลุด → Auto-Failover", "On drop → Auto-Failover")}</option>
                  <option value="strict_kill_switch">{tr("สายหลุด → Strict Kill-Switch", "On drop → Strict Kill-Switch")}</option>
                </select>
              {/if}
            </div>
          </div>
        {/if}

        <div class="row" style="justify-content:space-between; flex-wrap:wrap; margin-top:4px;">
          <div class="row" style="gap:10px; flex-wrap:wrap;">
            <label class="row" style="cursor:pointer;">
              <input type="checkbox" bind:checked={useSchedule} />
              {tr("ตั้งช่วงเวลาทำงาน (Schedule)", "Active Time Schedule")}
            </label>
            {#if useSchedule}
              <input type="time" bind:value={schedStart} />
              <span>{tr("ถึง", "to")}</span>
              <input type="time" bind:value={schedEnd} />
            {/if}
            <input
              type="number"
              placeholder={tr("หมดอายุใน (นาที) เว้นว่าง=ถาวร", "Expires in (mins), blank=permanent")}
              bind:value={tempMinutes}
              style="width:220px;"
            />
          </div>
          <div class="row" style="gap:6px;">
            <button
              onclick={() => {
                resetRuleForm();
                subTab = "list";
              }}
            >
              {tr("ยกเลิก", "Cancel")}
            </button>
            <button class="primary" onclick={saveRule}>
              {editingTargetRule
                ? tr("💾 บันทึกการแก้ไขกฎ", "💾 Save Rule Changes")
                : tr("+ เพิ่มกฎไฟร์วอลล์", "+ Add Firewall Rule")}
            </button>
          </div>
        </div>
      </div>
    </div>
  {:else}
    <!-- Dedicated 10-Stage Rule Simulator Sub-Tab -->
    <div class="view-scroll">
      <div class="card col" style="border-color:rgba(34, 211, 238, 0.45);">
        <strong>🔍 {tr('เครื่องมือจำลองกฎ & วิเคราะห์สาเหตุ ("Why Is This Blocked?")', 'Rule Simulator & "Why Is This Blocked?" Troubleshooter')}</strong>
        <div class="form-grid">
          <input
            placeholder={tr("Path โปรแกรม .exe (เช่น C:\\Windows\\System32\\curl.exe)", "App .exe Path (e.g. C:\\Windows\\System32\\curl.exe)")}
            bind:value={simExe}
          />
          <input
            placeholder={tr("โดเมนหรือ IP ปลายทาง (เช่น ads.doubleclick.net, 8.8.8.8)", "Target Domain or IP (e.g. ads.doubleclick.net, 8.8.8.8)")}
            bind:value={simTarget}
          />
          <div class="row">
            <input type="number" placeholder={tr("พอร์ต", "Port")} bind:value={simPort} style="width:80px;" />
            <select bind:value={simProto}>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
            <select bind:value={simDir}>
              <option value="outbound">{tr("ขาออก (Outbound)", "Outbound")}</option>
              <option value="inbound">{tr("ขาเข้า (Inbound)", "Inbound")}</option>
            </select>
          </div>
        </div>
        <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
          <input
            placeholder={tr("Parent .exe Path (ไม่บังคับ — ทดสอบสืบทอดกฎโปรเซสลูก)", "Parent .exe Path (optional — test child inheritance)")}
            bind:value={simParentExe}
            class="grow"
            style="min-width:260px;"
          />
          <button class="primary" disabled={simBusy} onclick={runSimulation}>
            {simBusy ? tr("กำลังวิเคราะห์...", "Simulating...") : tr("▶ จำลองการเชื่อมต่อ (10 ด่าน)", "▶ Simulate Connection (10 Stages)")}
          </button>
        </div>

        {#if simReport}
          {@const simFlag = simReport.country_code ? countryFlagBadge(simReport.country_code) : null}
          <div class="sub-box col" style="gap:6px; margin-top:4px;">
            <div class="row" style="justify-content:space-between; flex-wrap:wrap;">
              <div class="row" style="gap:8px;">
                <span
                  class="badge {simReport.final_verdict === 'block' ? 'rose' : simReport.final_verdict === 'ask' ? 'amber' : 'green'}"
                  style="font-size:12px; padding:3px 8px;"
                >
                  {simStatusLabel(simReport.final_verdict)}
                </span>
                <strong>{simReport.summary}</strong>
              </div>
              <div class="row mono muted" style="gap:8px; font-size:11px;">
                {#if simReport.resolved_ip}<span>IP: {simReport.resolved_ip}</span>{/if}
                {#if simFlag}<span>{simFlag.emoji} {simFlag.label} ({simFlag.code})</span>{/if}
              </div>
            </div>
            <table class="data-table">
              <tbody>
                {#each simReport.steps as st}
                  <tr>
                    <td style="width:210px; font-weight:600; font-size:11.5px;">{st.stage}</td>
                    <td style="width:82px;">
                      <span
                        class="badge {st.status === 'block' ? 'rose' : st.status === 'allow' ? 'green' : st.status === 'ask' ? 'amber' : st.status === 'pass' ? 'cyan' : 'muted'}"
                        style="font-size:10px;"
                      >
                        {simStatusLabel(st.status)}
                      </span>
                    </td>
                    <td style="font-size:11.5px;">{st.detail}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>
    </div>
  {/if}
</div>

<style>
  .form-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }
  .sub-box {
    background: var(--bg-0);
    border: 1px dashed var(--border-hi);
    border-radius: 6px;
    padding: 8px 10px;
  }
</style>
