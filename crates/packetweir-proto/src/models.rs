use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::str::FromStr;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TamperStatus {
    Trusted,
    Modified { old_hash: String, new_hash: String },
    Unverified,
}

impl Default for TamperStatus {
    fn default() -> Self {
        Self::Unverified
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppIdentity {
    pub app_id: u64,
    pub exe_path: String,
    pub display_name: String,
    pub service_name: Option<String>,
    pub package_family_name: Option<String>,
    pub sha256: Option<String>,
    pub is_signed: Option<bool>,
    #[serde(default)]
    pub signer_name: Option<String>,
    #[serde(default)]
    pub is_risky_path: bool,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub parent_pid: Option<u32>,
    #[serde(default)]
    pub parent_name: Option<String>,
    #[serde(default)]
    pub parent_exe_path: Option<String>,
    #[serde(default)]
    pub is_vip: bool,
    pub icon_png_base64: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub tamper_status: TamperStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowProtocol {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

impl FlowProtocol {
    pub fn ip_proto_num(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Icmp => 1,
            Self::Other(p) => p,
        }
    }

    pub fn from_ip_proto(p: u8) -> Self {
        match p {
            6 => Self::Tcp,
            17 => Self::Udp,
            1 | 58 => Self::Icmp,
            other => Self::Other(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSource {
    PassiveDns,
    TlsSni,
    HttpHost,
    ReversePtr,
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlowVerdict {
    Allowed,
    BlockedByRule { rule_id: Uuid },
    BlockedByFilterList { list_name: String },
    Throttled,
    PendingPrompt { prompt_id: Uuid },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveFlow {
    pub flow_id: u64,
    pub pid: u32,
    pub app_id: u64,
    pub app_name: String,
    pub exe_path: String,
    pub service_name: Option<String>,
    pub protocol: FlowProtocol,
    pub direction: FlowDirection,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub hostname: Option<String>,
    pub hostname_source: Option<HostSource>,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub asn_org: Option<String>,
    pub interface_idx: u32,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub rate_up_bps: u64,
    pub rate_down_bps: u64,
    pub state: String,
    pub verdict: FlowVerdict,
    pub started_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppLiveStats {
    pub app: AppIdentity,
    pub active_flows: usize,
    pub rate_up_bps: u64,
    pub rate_down_bps: u64,
    pub session_bytes_up: u64,
    pub session_bytes_down: u64,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
    pub blocked_count: u64,
    pub active_policy: Option<TrafficPolicy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    Ethernet,
    Wifi,
    Cellular,
    VpnTunnel,
    Loopback,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterfaceInfo {
    pub if_index: u32,
    pub luid: u64,
    pub friendly_name: String,
    pub description: String,
    pub if_type: InterfaceKind,
    pub oper_up: bool,
    pub is_metered: bool,
    pub is_default_route: bool,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
    pub gateways: Vec<String>,
    pub link_speed_bps: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_rate_bps: u64,
    pub tx_rate_bps: u64,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub jitter_ms: Option<u32>,
    #[serde(default)]
    pub packet_loss_pct: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfileKind {
    All,
    Home,
    Metered,
    Public,
    Gaming,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppSelector {
    Any,
    ExePath { path: String },
    Service { exe_path: String, service_name: String },
    Package { family_name: String },
}

impl AppSelector {
    pub fn matches(&self, exe_path: &str, service_name: Option<&str>, package_family: Option<&str>) -> bool {
        match self {
            Self::Any => true,
            Self::ExePath { path } => exe_path.eq_ignore_ascii_case(path.trim()),
            Self::Service {
                exe_path: target_exe,
                service_name: target_svc,
            } => {
                let exe_ok = target_exe.is_empty() || exe_path.eq_ignore_ascii_case(target_exe.trim());
                let svc_ok = service_name
                    .map(|s| s.eq_ignore_ascii_case(target_svc.trim()))
                    .unwrap_or(false);
                exe_ok && svc_ok
            }
            Self::Package { family_name } => package_family
                .map(|p| p.eq_ignore_ascii_case(family_name.trim()))
                .unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDirection {
    Inbound,
    Outbound,
    Both,
}

impl RuleDirection {
    pub fn matches(self, dir: FlowDirection) -> bool {
        match (self, dir) {
            (Self::Both, _) => true,
            (Self::Inbound, FlowDirection::Inbound) => true,
            (Self::Outbound, FlowDirection::Outbound) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Block,
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProtocolFilter {
    Any,
    Tcp,
    Udp,
    Icmp,
    Custom { proto: u8 },
}

impl ProtocolFilter {
    pub fn matches(self, proto: FlowProtocol) -> bool {
        match (self, proto) {
            (Self::Any, _) => true,
            (Self::Tcp, FlowProtocol::Tcp) => true,
            (Self::Udp, FlowProtocol::Udp) => true,
            (Self::Icmp, FlowProtocol::Icmp) => true,
            (Self::Custom { proto: p }, other) => other.ip_proto_num() == p,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IpMatch {
    Any,
    Cidr { cidr: String },
    Range { start: IpAddr, end: IpAddr },
}

impl IpMatch {
    pub fn matches(&self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Cidr { cidr } => {
                if let Ok(net) = IpNet::from_str(cidr.trim()) {
                    net.contains(&ip)
                } else if let Ok(single) = IpAddr::from_str(cidr.trim()) {
                    single == ip
                } else {
                    false
                }
            }
            Self::Range { start, end } => match (ip, *start, *end) {
                (IpAddr::V4(v), IpAddr::V4(s), IpAddr::V4(e)) => {
                    let v = u32::from(v);
                    v >= u32::from(s) && v <= u32::from(e)
                }
                (IpAddr::V6(v), IpAddr::V6(s), IpAddr::V6(e)) => {
                    let v = u128::from(v);
                    v >= u128::from(s) && v <= u128::from(e)
                }
                _ => false,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub fn matches(self, port: u16) -> bool {
        let (lo, hi) = if self.start <= self.end {
            (self.start, self.end)
        } else {
            (self.end, self.start)
        };
        port >= lo && port <= hi
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSchedule {
    /// Bitmask: bit 0 = Mon, bit 1 = Tue, ..., bit 6 = Sun (`0x7F` = every day).
    pub days_mask: u8,
    /// Minutes since midnight (0..=1439) in local time.
    pub start_minute: u16,
    /// Minutes since midnight (0..=1440) in local time. Supports overnight wrap when `start > end`.
    pub end_minute: u16,
    /// Optional one-shot expiration unix timestamp (e.g., "Allow for 15 minutes").
    pub expires_at: Option<i64>,
}

impl RuleSchedule {
    pub fn is_active_at(&self, weekday_zero_mon: u32, minute_of_day: u16, unix_ts: i64) -> bool {
        if let Some(exp) = self.expires_at {
            if unix_ts > exp {
                return false;
            }
        }
        let day_bit = 1u8 << (weekday_zero_mon.min(6) as u8);
        if self.days_mask != 0 && (self.days_mask & day_bit) == 0 {
            return false;
        }
        if self.start_minute <= self.end_minute {
            minute_of_day >= self.start_minute && minute_of_day < self.end_minute
        } else {
            // Overnight schedule, e.g. 22:00..06:00
            minute_of_day >= self.start_minute || minute_of_day < self.end_minute
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub profile_scope: Vec<NetworkProfileKind>,
    pub app_selector: AppSelector,
    pub direction: RuleDirection,
    pub action: RuleAction,
    pub protocol: ProtocolFilter,
    pub remote_ips: Vec<IpMatch>,
    #[serde(default)]
    pub remote_countries: Vec<String>,
    pub remote_ports: Vec<PortRange>,
    pub local_ports: Vec<PortRange>,
    pub schedule: Option<RuleSchedule>,
    pub priority_order: i32,
    #[serde(default)]
    pub match_child_processes: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficPriority {
    Realtime,
    High,
    Normal,
    Low,
    Background,
}

impl Default for TrafficPriority {
    fn default() -> Self {
        Self::Normal
    }
}

impl TrafficPriority {
    /// Returns DSCP 6-bit value for IPv4 TOS (`dscp << 2`) / IPv6 Traffic Class.
    pub fn dscp_value(self) -> u8 {
        match self {
            Self::Realtime => 46,   // EF (Expedited Forwarding)
            Self::High => 32,       // CS4 (Interactive / Gaming)
            Self::Normal => 0,      // CS0 (Best Effort)
            Self::Low => 10,        // AF11
            Self::Background => 8,  // CS1 (Scavenger / Bulk)
        }
    }

    pub fn band_index(self) -> usize {
        match self {
            Self::Realtime => 0,
            Self::High => 1,
            Self::Normal => 2,
            Self::Low => 3,
            Self::Background => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaPeriod {
    Daily,
    Monthly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QuotaExceedAction {
    AlertOnly,
    ThrottleTo { up_bps: u64, down_bps: u64 },
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataQuota {
    pub limit_bytes: u64,
    pub period: QuotaPeriod,
    pub on_exceed: QuotaExceedAction,
    pub used_bytes: u64,
    pub exceeded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceFailMode {
    StrictKillSwitch,
    AutoFailover,
}

impl Default for InterfaceFailMode {
    fn default() -> Self {
        Self::AutoFailover
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceBinding {
    pub interface_luid: u64,
    pub interface_index: u32,
    pub interface_name: String,
    pub fail_mode: InterfaceFailMode,
    pub currently_failed_over: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsUpstreamKind {
    Udp,
    Tcp,
    DoT,
    DoH,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsUpstream {
    pub name: String,
    pub kind: DnsUpstreamKind,
    pub endpoint: String,
    pub bootstrap_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitDomainRule {
    pub domain_suffix: String,
    pub upstream: DnsUpstream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsPolicyMode {
    SystemDefault,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppDnsPolicy {
    pub mode: DnsPolicyMode,
    pub upstreams: Vec<DnsUpstream>,
    pub split_domains: Vec<SplitDomainRule>,
    pub bypass_adblock: bool,
}

impl Default for AppDnsPolicy {
    fn default() -> Self {
        Self {
            mode: DnsPolicyMode::Custom,
            upstreams: vec![
                DnsUpstream {
                    name: "Cloudflare DoH".to_string(),
                    kind: DnsUpstreamKind::DoH,
                    endpoint: "https://cloudflare-dns.com/dns-query".to_string(),
                    bootstrap_ip: Some(IpAddr::from([1, 1, 1, 1])),
                },
                DnsUpstream {
                    name: "Quad9 UDP Fallback".to_string(),
                    kind: DnsUpstreamKind::Udp,
                    endpoint: "9.9.9.9:53".to_string(),
                    bootstrap_ip: Some(IpAddr::from([9, 9, 9, 9])),
                },
            ],
            split_domains: Vec::new(),
            bypass_adblock: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficPolicy {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub app_selector: AppSelector,
    pub priority: TrafficPriority,
    pub dscp_marking: bool,
    pub max_upload_bps: Option<u64>,
    pub max_download_bps: Option<u64>,
    pub quota: Option<DataQuota>,
    pub interface_binding: Option<InterfaceBinding>,
    pub dns_policy: Option<AppDnsPolicy>,
    #[serde(default)]
    pub match_child_processes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterListFormat {
    Hosts,
    Adblock,
    DomainList,
    IpCidrList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterListCategory {
    Ads,
    Trackers,
    Malware,
    Telemetry,
    Family,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterListSubscription {
    pub id: Uuid,
    pub name: String,
    pub url_or_path: String,
    pub format: FilterListFormat,
    pub category: FilterListCategory,
    pub enabled: bool,
    pub entry_count: usize,
    pub last_updated: Option<i64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockReasonKind {
    FirewallRule,
    FilterList,
    AntiDoh,
    KillSwitch,
    QuotaCap,
    AskTimeout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedEvent {
    pub id: u64,
    pub timestamp: i64,
    pub app_id: u64,
    pub app_name: String,
    pub exe_path: String,
    pub target: String,
    pub remote_ip: Option<IpAddr>,
    pub port: u16,
    pub protocol: FlowProtocol,
    pub reason_kind: BlockReasonKind,
    pub source_name: String,
    pub source_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhitelistEntry {
    pub id: Uuid,
    pub pattern: String,
    pub app_selector: AppSelector,
    pub created_at: i64,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    UnknownIpConnect,
    NewAppFirstConnect,
    NewCountryConnect,
    ThreatIntelHit,
    BinaryHashChanged,
    QuotaExceeded,
    InterfaceFailover,
    InteractivePrompt,
    SafeModeFallback,
    PortScanDetected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub id: Uuid,
    pub timestamp: i64,
    pub severity: AlertSeverity,
    pub kind: AlertKind,
    pub app_id: u64,
    pub app_name: String,
    pub exe_path: String,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: Option<u16>,
    pub hostname: Option<String>,
    pub country_code: Option<String>,
    pub message: String,
    pub resolved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPrompt {
    pub prompt_id: Uuid,
    pub created_at: i64,
    pub expires_at: i64,
    pub app: AppIdentity,
    pub direction: FlowDirection,
    pub protocol: FlowProtocol,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub hostname: Option<String>,
    pub country_code: Option<String>,
    pub asn_org: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptScope {
    App,
    ExactIp,
}

impl Default for PromptScope {
    fn default() -> Self {
        Self::App
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InteractiveVerdictChoice {
    AllowOnce,
    AllowUntilExit,
    AllowMinutes { minutes: u32 },
    AllowAlways,
    BlockOnce,
    BlockAlways,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryRange {
    LastHour,
    Last24Hours,
    Last7Days,
    Last30Days,
    AllTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryQuery {
    pub range: HistoryRange,
    pub app_id: Option<u64>,
    pub interface_idx: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryPoint {
    pub bucket_ts: i64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryBreakdownItem {
    pub key: String,
    pub label: String,
    pub sublabel: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub connections: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistorySummary {
    pub range: HistoryRange,
    pub total_up: u64,
    pub total_down: u64,
    pub timeline: Vec<HistoryPoint>,
    pub by_app: Vec<HistoryBreakdownItem>,
    pub by_country: Vec<HistoryBreakdownItem>,
    pub by_domain: Vec<HistoryBreakdownItem>,
    pub by_interface: Vec<HistoryBreakdownItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineMode {
    StandardFull,
    GameSafeWfpOnly,
    Paused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeLevel {
    Administrator,
    StandardUser,
}

fn default_true() -> bool {
    true
}

fn default_max_latency_ms() -> u32 {
    350
}

fn default_max_loss_pct() -> f32 {
    25.0
}

fn default_language() -> String {
    "th".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineSettings {
    pub mode: EngineMode,
    pub active_profile: NetworkProfileKind,
    pub auto_profile_switch: bool,
    pub gaming_mode: bool,
    pub ask_mode_unknown_apps: bool,
    pub alert_on_new_country: bool,
    pub alert_on_binary_tamper: bool,
    pub allow_loopback: bool,
    pub allow_lan_discovery: bool,
    #[serde(default = "default_true")]
    pub bypass_lan_shaping: bool,
    pub anti_doh_bypass: bool,
    pub global_dns: AppDnsPolicy,
    pub global_max_upload_bps: Option<u64>,
    pub global_max_download_bps: Option<u64>,
    pub dns_proxy_port: u16,
    #[serde(default)]
    pub onboarding_completed: bool,
    #[serde(default)]
    pub start_with_windows: bool,
    #[serde(default)]
    pub default_interface_fail_mode: InterfaceFailMode,
    #[serde(default)]
    pub lockdown_mode: bool,
    #[serde(default)]
    pub lockdown_vip_apps: Vec<String>,
    #[serde(default = "default_true")]
    pub detect_port_scans: bool,
    #[serde(default)]
    pub auto_block_port_scanners: bool,
    #[serde(default)]
    pub smart_quality_failover: bool,
    #[serde(default = "default_max_latency_ms")]
    pub failover_max_latency_ms: u32,
    #[serde(default = "default_max_loss_pct")]
    pub failover_max_loss_pct: f32,
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub skipped_update_version: Option<String>,
}

impl Default for EngineSettings {
    fn default() -> Self {
        Self {
            mode: EngineMode::StandardFull,
            active_profile: NetworkProfileKind::Home,
            auto_profile_switch: true,
            gaming_mode: false,
            ask_mode_unknown_apps: false,
            alert_on_new_country: true,
            alert_on_binary_tamper: true,
            allow_loopback: true,
            allow_lan_discovery: true,
            bypass_lan_shaping: true,
            anti_doh_bypass: true,
            global_dns: AppDnsPolicy::default(),
            global_max_upload_bps: None,
            global_max_download_bps: None,
            dns_proxy_port: 15353,
            onboarding_completed: false,
            start_with_windows: false,
            default_interface_fail_mode: InterfaceFailMode::AutoFailover,
            lockdown_mode: false,
            lockdown_vip_apps: Vec::new(),
            detect_port_scans: true,
            auto_block_port_scanners: false,
            smart_quality_failover: false,
            failover_max_latency_ms: 350,
            failover_max_loss_pct: 25.0,
            language: "th".to_string(),
            auto_check_updates: true,
            skipped_update_version: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatus {
    pub version: String,
    pub privilege: PrivilegeLevel,
    pub connected_via_service_ipc: bool,
    pub wfp_active: bool,
    pub windivert_active: bool,
    pub windivert_available: bool,
    #[serde(default = "default_true")]
    pub lan_bypass_active: bool,
    pub dns_proxy_active: bool,
    pub dns_proxy_addr: Option<String>,
    pub geoip_loaded: bool,
    pub asn_loaded: bool,
    pub engine_mode: EngineMode,
    pub active_profile: NetworkProfileKind,
    pub gaming_mode: bool,
    #[serde(default)]
    pub lockdown_mode: bool,
    pub crash_loop_safe_mode: bool,
    pub uptime_secs: u64,
    pub active_rule_count: usize,
    pub filter_entry_count: usize,
    pub process_ram_kb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsQueryLogEntry {
    pub id: u64,
    pub timestamp: i64,
    pub app_id: u64,
    pub app_name: String,
    pub exe_path: String,
    pub domain: String,
    pub qtype: String,
    pub status: String,
    pub answers: Vec<String>,
    pub latency_ms: u32,
    pub upstream: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationRequest {
    pub exe_path: String,
    pub service_name: Option<String>,
    pub parent_exe_path: Option<String>,
    pub target_host_or_ip: String,
    pub port: u16,
    pub protocol: FlowProtocol,
    pub direction: FlowDirection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationStep {
    pub stage: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationReport {
    pub final_verdict: String,
    pub summary: String,
    pub resolved_ip: Option<IpAddr>,
    pub country_code: Option<String>,
    pub matched_rule_id: Option<Uuid>,
    pub steps: Vec<SimulationStep>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SpeedSample {
    pub timestamp: i64,
    pub up_bps: u64,
    pub down_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub timestamp: i64,
    pub status: EngineStatus,
    pub global_up_bps: u64,
    pub global_down_bps: u64,
    pub speed_history_60s: Vec<SpeedSample>,
    pub apps: Vec<AppLiveStats>,
    pub flows: Vec<LiveFlow>,
    #[serde(default)]
    pub total_flow_count: usize,
    pub interfaces: Vec<NetworkInterfaceInfo>,
    pub pending_prompts: Vec<PendingPrompt>,
    pub unread_alert_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StarterPresetKind {
    WindowsTelemetryBlocker,
    MeteredHotspotSaver,
    GamingQosPack,
    StrictPublicWifi,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemConfigBackup {
    pub schema_version: u32,
    pub exported_at: i64,
    pub settings: EngineSettings,
    pub rules: Vec<FirewallRule>,
    pub policies: Vec<TrafficPolicy>,
    pub filter_lists: Vec<FilterListSubscription>,
    pub whitelists: Vec<WhitelistEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StaleReason {
    ExecutableNotFound,
    ServiceNotFound,
    PackageNotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StaleEntryKind {
    FirewallRule,
    TrafficPolicy,
    WhitelistEntry,
    VipApp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaleTargetItem {
    /// UUID string for FirewallRule / TrafficPolicy / WhitelistEntry, or executable path for VipApp.
    pub id: String,
    pub kind: StaleEntryKind,
    pub name: String,
    pub app_selector: AppSelector,
    pub reason: StaleReason,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StaleScanReport {
    pub stale_rule_ids: Vec<Uuid>,
    pub stale_policy_ids: Vec<Uuid>,
    pub stale_whitelist_ids: Vec<Uuid>,
    pub stale_vip_paths: Vec<String>,
    pub items: Vec<StaleTargetItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CleanStaleRequest {
    #[serde(default)]
    pub rule_ids: Vec<Uuid>,
    #[serde(default)]
    pub policy_ids: Vec<Uuid>,
    #[serde(default)]
    pub whitelist_ids: Vec<Uuid>,
    #[serde(default)]
    pub vip_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CleanStaleResult {
    pub deleted_rules: usize,
    pub deleted_policies: usize,
    pub deleted_whitelists: usize,
    pub deleted_vip_apps: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_match_cidr_and_range() {
        let cidr = IpMatch::Cidr {
            cidr: "192.168.1.0/24".into(),
        };
        assert!(cidr.matches("192.168.1.42".parse().unwrap()));
        assert!(!cidr.matches("192.168.2.1".parse().unwrap()));

        let range = IpMatch::Range {
            start: "10.0.0.10".parse().unwrap(),
            end: "10.0.0.20".parse().unwrap(),
        };
        assert!(range.matches("10.0.0.15".parse().unwrap()));
        assert!(!range.matches("10.0.0.25".parse().unwrap()));
    }

    #[test]
    fn schedule_handles_regular_and_overnight_windows() {
        let work = RuleSchedule {
            days_mask: 0b0011111, // Mon..Fri
            start_minute: 9 * 60,
            end_minute: 17 * 60,
            expires_at: None,
        };
        assert!(work.is_active_at(0, 10 * 60, 1000));
        assert!(!work.is_active_at(5, 10 * 60, 1000)); // Saturday

        let overnight = RuleSchedule {
            days_mask: 0x7f,
            start_minute: 22 * 60,
            end_minute: 6 * 60,
            expires_at: Some(2000),
        };
        assert!(overnight.is_active_at(2, 23 * 60, 1500));
        assert!(overnight.is_active_at(2, 2 * 60, 1500));
        assert!(!overnight.is_active_at(2, 12 * 60, 1500));
        assert!(!overnight.is_active_at(2, 23 * 60, 2500)); // expired
    }

    #[test]
    fn legacy_settings_json_defaults_bypass_lan_shaping_to_true() {
        let mut val = serde_json::to_value(EngineSettings::default()).unwrap();
        val.as_object_mut().unwrap().remove("bypass_lan_shaping");
        val.as_object_mut().unwrap().remove("auto_check_updates");
        val.as_object_mut().unwrap().remove("skipped_update_version");
        let parsed: EngineSettings = serde_json::from_value(val).unwrap();
        assert!(parsed.bypass_lan_shaping);
        assert!(parsed.auto_check_updates);
        assert!(parsed.skipped_update_version.is_none());
    }
}
