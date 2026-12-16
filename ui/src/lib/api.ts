import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AppAboutInfo,
  BlockedEvent,
  CleanStaleRequest,
  CleanStaleResult,
  DnsQueryLogEntry,
  EngineMode,
  EngineSettings,
  FilterListSubscription,
  FirewallRule,
  HistoryRange,
  HistorySummary,
  InteractiveVerdictChoice,
  InterfaceBinding,
  LiveFlow,
  NetworkProfileKind,
  PromptScope,
  SecurityAlert,
  SimulationReport,
  SimulationRequest,
  StaleScanReport,
  StarterPresetKind,
  SystemConfigBackup,
  TelemetrySnapshot,
  TrafficPolicy,
  UpdateCheckResult,
  WhitelistEntry,
} from "./types";

export const api = {
  getSnapshot: () => invoke<TelemetrySnapshot>("get_snapshot"),
  getWidgetSnapshot: () => invoke<TelemetrySnapshot>("get_widget_snapshot"),
  getAppIcons: (appIds: number[]) => invoke<Record<number, string>>("get_app_icons", { appIds }),
  getAppFlows: (appId: number) => invoke<LiveFlow[]>("get_app_flows", { appId }),
  getSettings: () => invoke<EngineSettings>("get_settings"),
  updateSettings: (settings: EngineSettings) => invoke<void>("update_settings", { settings }),
  setEngineMode: (mode: EngineMode) => invoke<void>("set_engine_mode", { mode }),
  setGamingMode: (enabled: boolean) => invoke<void>("set_gaming_mode", { enabled }),
  setActiveProfile: (profile: NetworkProfileKind) => invoke<void>("set_active_profile", { profile }),
  setLockdownMode: (enabled: boolean) => invoke<void>("set_lockdown_mode", { enabled }),
  toggleVipApp: (exePath: string, vip: boolean) =>
    invoke<void>("toggle_vip_app", { exePath, vip }),

  listRules: () => invoke<FirewallRule[]>("list_rules"),
  upsertRule: (rule: FirewallRule) => invoke<void>("upsert_rule", { rule }),
  deleteRule: (id: string) => invoke<void>("delete_rule", { id }),
  applyStarterPreset: (preset: StarterPresetKind) => invoke<void>("apply_starter_preset", { preset }),
  importWindowsFirewallRules: () => invoke<number>("import_windows_firewall_rules"),
  simulateConnection: (req: SimulationRequest) =>
    invoke<SimulationReport>("simulate_connection", { req }),

  listPolicies: () => invoke<TrafficPolicy[]>("list_policies"),
  upsertPolicy: (policy: TrafficPolicy) => invoke<void>("upsert_policy", { policy }),
  deletePolicy: (id: string) => invoke<void>("delete_policy", { id }),

  listFilterLists: () => invoke<FilterListSubscription[]>("list_filter_lists"),
  upsertFilterList: (list: FilterListSubscription) => invoke<void>("upsert_filter_list", { list }),
  deleteFilterList: (id: string) => invoke<void>("delete_filter_list", { id }),
  refreshFilterList: (id: string) => invoke<void>("refresh_filter_list", { id }),

  listBlockedEvents: (limit = 300) => invoke<BlockedEvent[]>("list_blocked_events", { limit }),
  listDnsQueries: (limit = 200) => invoke<DnsQueryLogEntry[]>("list_dns_queries", { limit }),
  clearDnsQueries: () => invoke<void>("clear_dns_queries"),
  listWhitelists: () => invoke<WhitelistEntry[]>("list_whitelists"),
  addWhitelist: (entry: WhitelistEntry) => invoke<void>("add_whitelist", { entry }),
  deleteWhitelist: (id: string) => invoke<void>("delete_whitelist", { id }),

  listAlerts: (limit = 200) => invoke<SecurityAlert[]>("list_alerts", { limit }),
  markAlertResolved: (id: string) => invoke<void>("mark_alert_resolved", { id }),
  markAllAlertsResolved: () => invoke<void>("mark_all_alerts_resolved"),
  clearAlerts: () => invoke<void>("clear_alerts"),
  approveAppHash: (appId: number) => invoke<void>("approve_app_hash", { appId }),
  answerPrompt: (
    promptId: string,
    choice: InteractiveVerdictChoice,
    options?: {
      scope?: PromptScope;
      bothDirections?: boolean;
      interfaceBinding?: InterfaceBinding | null;
    }
  ) =>
    invoke<void>("answer_prompt", {
      promptId,
      choice,
      scope: options?.scope ?? "app",
      bothDirections: options?.bothDirections ?? false,
      interfaceBinding: options?.interfaceBinding ?? null,
    }),

  queryHistory: (range: HistoryRange, appId: number | null = null, interfaceIdx: number | null = null) =>
    invoke<HistorySummary>("query_history", { query: { range, app_id: appId, interface_idx: interfaceIdx } }),
  saveHistoryCsv: (range: HistoryRange) => invoke<string>("save_history_csv", { range }),

  exportBackup: () => invoke<SystemConfigBackup>("export_backup"),
  importBackup: (backup: SystemConfigBackup) => invoke<void>("import_backup", { backup }),
  scanStaleTargets: () => invoke<StaleScanReport>("scan_stale_targets"),
  cleanStaleTargets: (req: CleanStaleRequest) =>
    invoke<CleanStaleResult>("clean_stale_targets", { req }),
  panicReset: () => invoke<void>("panic_reset"),
  installAndStartService: () => invoke<void>("install_and_start_service"),
  setAutostart: (enabled: boolean) => invoke<void>("set_autostart", { enabled }),
  getAutostart: () => invoke<boolean>("get_autostart"),
  openMainWindow: () => invoke<void>("open_main_window"),
  closePromptWindow: () => invoke<void>("close_prompt_window"),
  toggleMiniWidget: () => invoke<void>("toggle_mini_widget"),
  reportWindowReady: (label: string) => invoke<void>("report_window_ready", { label }),
  getAppAboutInfo: () => invoke<AppAboutInfo>("get_app_about_info"),
  getUpdateStatus: () => invoke<UpdateCheckResult | null>("get_update_status"),
  checkForUpdates: () => invoke<UpdateCheckResult>("check_for_updates"),
  openExternalUrl: (url: string) => invoke<void>("open_external_url", { url }),

  onTelemetry: (cb: (snap: TelemetrySnapshot) => void): Promise<UnlistenFn> =>
    listen<TelemetrySnapshot>("telemetry-snapshot", (e) => cb(e.payload)),
  onPromptsChanged: (cb: () => void): Promise<UnlistenFn> =>
    listen<void>("prompts-changed", () => cb()),
  onLangChanged: (cb: (lang: string) => void): Promise<UnlistenFn> =>
    listen<string>("lang-changed", (e) => cb(e.payload)),
  onUpdateStatus: (cb: (status: UpdateCheckResult) => void): Promise<UnlistenFn> =>
    listen<UpdateCheckResult>("update-status", (e) => cb(e.payload)),
};
