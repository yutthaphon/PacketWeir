export type TamperStatus =
  | { kind: "trusted" }
  | { kind: "modified"; old_hash: string; new_hash: string }
  | { kind: "unverified" };

export interface AppIdentity {
  app_id: number;
  exe_path: string;
  display_name: string;
  service_name: string | null;
  package_family_name: string | null;
  sha256: string | null;
  is_signed: boolean | null;
  signer_name: string | null;
  is_risky_path: boolean;
  pid: number | null;
  parent_pid: number | null;
  parent_name: string | null;
  parent_exe_path: string | null;
  is_vip: boolean;
  icon_png_base64: string | null;
  first_seen: number;
  last_seen: number;
  tamper_status: TamperStatus;
}

export type FlowProtocol = "tcp" | "udp" | "icmp" | { other: number };
export type FlowDirection = "inbound" | "outbound";
export type HostSource = "passive_dns" | "tls_sni" | "http_host" | "reverse_ptr" | "local";

export type FlowVerdict =
  | { kind: "allowed" }
  | { kind: "blocked_by_rule"; rule_id: string }
  | { kind: "blocked_by_filter_list"; list_name: string }
  | { kind: "throttled" }
  | { kind: "pending_prompt"; prompt_id: string };

export interface LiveFlow {
  flow_id: number;
  pid: number;
  app_id: number;
  app_name: string;
  exe_path: string;
  service_name: string | null;
  protocol: FlowProtocol;
  direction: FlowDirection;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  hostname: string | null;
  hostname_source: HostSource | null;
  country_code: string | null;
  country_name: string | null;
  asn_org: string | null;
  interface_idx: number;
  bytes_up: number;
  bytes_down: number;
  rate_up_bps: number;
  rate_down_bps: number;
  state: string;
  verdict: FlowVerdict;
  started_at: number;
}

export interface AppLiveStats {
  app: AppIdentity;
  active_flows: number;
  rate_up_bps: number;
  rate_down_bps: number;
  session_bytes_up: number;
  session_bytes_down: number;
  total_bytes_up: number;
  total_bytes_down: number;
  blocked_count: number;
  active_policy: TrafficPolicy | null;
}

export type InterfaceKind = "ethernet" | "wifi" | "cellular" | "vpn_tunnel" | "loopback" | "other";

export interface NetworkInterfaceInfo {
  if_index: number;
  luid: number;
  friendly_name: string;
  description: string;
  if_type: InterfaceKind;
  oper_up: boolean;
  is_metered: boolean;
  is_default_route: boolean;
  ipv4_addrs: string[];
  ipv6_addrs: string[];
  gateways: string[];
  link_speed_bps: number;
  rx_bytes: number;
  tx_bytes: number;
  rx_rate_bps: number;
  tx_rate_bps: number;
  latency_ms: number | null;
  jitter_ms: number | null;
  packet_loss_pct: number;
}

export type NetworkProfileKind = "all" | "home" | "metered" | "public" | "gaming";

export type AppSelector =
  | { kind: "any" }
  | { kind: "exe_path"; path: string }
  | { kind: "service"; exe_path: string; service_name: string }
  | { kind: "package"; family_name: string };

export type RuleDirection = "inbound" | "outbound" | "both";
export type RuleAction = "allow" | "block" | "ask";
export type ProtocolFilter =
  | { kind: "any" }
  | { kind: "tcp" }
  | { kind: "udp" }
  | { kind: "icmp" }
  | { kind: "custom"; proto: number };

export type IpMatch =
  | { kind: "any" }
  | { kind: "cidr"; cidr: string }
  | { kind: "range"; start: string; end: string };

export interface PortRange {
  start: number;
  end: number;
}

export interface RuleSchedule {
  days_mask: number;
  start_minute: number;
  end_minute: number;
  expires_at: number | null;
}

export interface FirewallRule {
  id: string;
  name: string;
  enabled: boolean;
  profile_scope: NetworkProfileKind[];
  app_selector: AppSelector;
  direction: RuleDirection;
  action: RuleAction;
  protocol: ProtocolFilter;
  remote_ips: IpMatch[];
  remote_countries: string[];
  remote_ports: PortRange[];
  local_ports: PortRange[];
  match_child_processes: boolean;
  schedule: RuleSchedule | null;
  priority_order: number;
  created_at: number;
}

export type TrafficPriority = "realtime" | "high" | "normal" | "low" | "background";
export type QuotaPeriod = "daily" | "monthly";
export type QuotaExceedAction =
  | { kind: "alert_only" }
  | { kind: "throttle_to"; up_bps: number; down_bps: number }
  | { kind: "block" };

export interface DataQuota {
  limit_bytes: number;
  period: QuotaPeriod;
  on_exceed: QuotaExceedAction;
  used_bytes: number;
  exceeded: boolean;
}

export type InterfaceFailMode = "strict_kill_switch" | "auto_failover";

export interface InterfaceBinding {
  interface_luid: number;
  interface_index: number;
  interface_name: string;
  fail_mode: InterfaceFailMode;
  currently_failed_over: boolean;
}

export type DnsUpstreamKind = "udp" | "tcp" | "do_t" | "do_h";

export interface DnsUpstream {
  name: string;
  kind: DnsUpstreamKind;
  endpoint: string;
  bootstrap_ip: string | null;
}

export interface SplitDomainRule {
  domain_suffix: string;
  upstream: DnsUpstream;
}

export interface AppDnsPolicy {
  mode: "system_default" | "custom";
  upstreams: DnsUpstream[];
  split_domains: SplitDomainRule[];
  bypass_adblock: boolean;
}

export interface TrafficPolicy {
  id: string;
  name: string;
  enabled: boolean;
  app_selector: AppSelector;
  priority: TrafficPriority;
  dscp_marking: boolean;
  max_upload_bps: number | null;
  max_download_bps: number | null;
  quota: DataQuota | null;
  interface_binding: InterfaceBinding | null;
  dns_policy: AppDnsPolicy | null;
  match_child_processes: boolean;
}

export type FilterListFormat = "hosts" | "adblock" | "domain_list" | "ip_cidr_list";
export type FilterListCategory = "ads" | "trackers" | "malware" | "telemetry" | "family" | "custom";

export interface FilterListSubscription {
  id: string;
  name: string;
  url_or_path: string;
  format: FilterListFormat;
  category: FilterListCategory;
  enabled: boolean;
  entry_count: number;
  last_updated: number | null;
  last_error: string | null;
}

export interface BlockedEvent {
  id: number;
  timestamp: number;
  app_id: number;
  app_name: string;
  exe_path: string;
  target: string;
  remote_ip: string | null;
  port: number;
  protocol: FlowProtocol;
  reason_kind: string;
  source_name: string;
  source_id: string | null;
}

export interface WhitelistEntry {
  id: string;
  pattern: string;
  app_selector: AppSelector;
  created_at: number;
  note: string | null;
}

export interface SecurityAlert {
  id: string;
  timestamp: number;
  severity: "info" | "warning" | "critical";
  kind: string;
  app_id: number;
  app_name: string;
  exe_path: string;
  remote_ip: string | null;
  remote_port: number | null;
  hostname: string | null;
  country_code: string | null;
  message: string;
  resolved: boolean;
}

export interface PendingPrompt {
  prompt_id: string;
  created_at: number;
  expires_at: number;
  app: AppIdentity;
  direction: FlowDirection;
  protocol: FlowProtocol;
  remote_ip: string;
  remote_port: number;
  hostname: string | null;
  country_code: string | null;
  asn_org: string | null;
}

export type PromptScope = "app" | "exact_ip";

export type InteractiveVerdictChoice =
  | { kind: "allow_once" }
  | { kind: "allow_until_exit" }
  | { kind: "allow_minutes"; minutes: number }
  | { kind: "allow_always" }
  | { kind: "block_once" }
  | { kind: "block_always" };

export type HistoryRange = "last_hour" | "last24_hours" | "last7_days" | "last30_days" | "all_time";

export interface HistoryPoint {
  bucket_ts: number;
  bytes_up: number;
  bytes_down: number;
}

export interface HistoryBreakdownItem {
  key: string;
  label: string;
  sublabel: string | null;
  bytes_up: number;
  bytes_down: number;
  connections: number;
}

export interface HistorySummary {
  range: HistoryRange;
  total_up: number;
  total_down: number;
  timeline: HistoryPoint[];
  by_app: HistoryBreakdownItem[];
  by_country: HistoryBreakdownItem[];
  by_domain: HistoryBreakdownItem[];
  by_interface: HistoryBreakdownItem[];
}

export type EngineMode = "standard_full" | "game_safe_wfp_only" | "paused";

export interface EngineSettings {
  mode: EngineMode;
  active_profile: NetworkProfileKind;
  auto_profile_switch: boolean;
  gaming_mode: boolean;
  ask_mode_unknown_apps: boolean;
  alert_on_new_country: boolean;
  alert_on_binary_tamper: boolean;
  allow_loopback: boolean;
  allow_lan_discovery: boolean;
  bypass_lan_shaping: boolean;
  anti_doh_bypass: boolean;
  global_dns: AppDnsPolicy;
  global_max_upload_bps: number | null;
  global_max_download_bps: number | null;
  dns_proxy_port: number;
  onboarding_completed: boolean;
  start_with_windows: boolean;
  default_interface_fail_mode: InterfaceFailMode;
  lockdown_mode: boolean;
  lockdown_vip_apps: string[];
  detect_port_scans: boolean;
  auto_block_port_scanners: boolean;
  smart_quality_failover: boolean;
  failover_max_latency_ms: number;
  failover_max_loss_pct: number;
  language: string;
  auto_check_updates?: boolean;
  skipped_update_version?: string | null;
}

export interface AppAboutInfo {
  product_name: string;
  version: string;
  author: string;
  copyright: string;
  license: string;
  license_text: string;
  repository_url: string;
  website_url: string;
  releases_url: string;
  issues_url: string;
  author_url: string;
  rust_edition: string;
  tauri_version: string;
  arch: string;
}

export interface UpdateCheckResult {
  current_version: string;
  latest_version: string | null;
  release_name: string | null;
  update_available: boolean;
  release_url: string;
  download_url: string | null;
  asset_name: string | null;
  asset_size_bytes: number | null;
  portable_download_url: string | null;
  portable_asset_name: string | null;
  release_notes: string | null;
  published_at: string | null;
  checked_at_unix: number;
  error: string | null;
}

export interface EngineStatus {
  version: string;
  privilege: "administrator" | "standard_user";
  connected_via_service_ipc: boolean;
  wfp_active: boolean;
  windivert_active: boolean;
  windivert_available: boolean;
  lan_bypass_active?: boolean;
  dns_proxy_active: boolean;
  dns_proxy_addr: string | null;
  geoip_loaded: boolean;
  asn_loaded: boolean;
  engine_mode: EngineMode;
  active_profile: NetworkProfileKind;
  gaming_mode: boolean;
  lockdown_mode: boolean;
  crash_loop_safe_mode: boolean;
  uptime_secs: number;
  active_rule_count: number;
  filter_entry_count: number;
  process_ram_kb: number;
}

export interface DnsQueryLogEntry {
  id: number;
  timestamp: number;
  app_id: number;
  app_name: string;
  exe_path: string;
  domain: string;
  qtype: string;
  status: string;
  answers: string[];
  latency_ms: number;
  upstream: string;
}

export interface SimulationRequest {
  exe_path: string;
  service_name: string | null;
  parent_exe_path: string | null;
  target_host_or_ip: string;
  port: number;
  protocol: FlowProtocol;
  direction: FlowDirection;
}

export interface SimulationStep {
  stage: string;
  status: string;
  detail: string;
}

export interface SimulationReport {
  final_verdict: string;
  summary: string;
  resolved_ip: string | null;
  country_code: string | null;
  matched_rule_id: string | null;
  steps: SimulationStep[];
}

export interface SpeedSample {
  timestamp: number;
  up_bps: number;
  down_bps: number;
}

export interface TelemetrySnapshot {
  timestamp: number;
  status: EngineStatus;
  global_up_bps: number;
  global_down_bps: number;
  speed_history_60s: SpeedSample[];
  apps: AppLiveStats[];
  flows: LiveFlow[];
  total_flow_count?: number;
  interfaces: NetworkInterfaceInfo[];
  pending_prompts: PendingPrompt[];
  unread_alert_count: number;
}

export type StarterPresetKind =
  | "windows_telemetry_blocker"
  | "metered_hotspot_saver"
  | "gaming_qos_pack"
  | "strict_public_wifi";

export interface SystemConfigBackup {
  schema_version: number;
  exported_at: number;
  settings: EngineSettings;
  rules: FirewallRule[];
  policies: TrafficPolicy[];
  filter_lists: FilterListSubscription[];
  whitelists: WhitelistEntry[];
}

export type StaleReason =
  | "executable_not_found"
  | "service_not_found"
  | "package_not_found";

export type StaleEntryKind =
  | "firewall_rule"
  | "traffic_policy"
  | "whitelist_entry"
  | "vip_app";

export interface StaleTargetItem {
  id: string;
  kind: StaleEntryKind;
  name: string;
  app_selector: AppSelector;
  reason: StaleReason;
}

export interface StaleScanReport {
  stale_rule_ids: string[];
  stale_policy_ids: string[];
  stale_whitelist_ids: string[];
  stale_vip_paths: string[];
  items: StaleTargetItem[];
}

export interface CleanStaleRequest {
  rule_ids?: string[];
  policy_ids?: string[];
  whitelist_ids?: string[];
  vip_paths?: string[];
}

export interface CleanStaleResult {
  deleted_rules: number;
  deleted_policies: number;
  deleted_whitelists: number;
  deleted_vip_apps: number;
}
