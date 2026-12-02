use chrono::{Datelike, Local, Timelike};
use packetweir_proto::{
    AppSelector, DataQuota, FirewallRule, FlowDirection, FlowProtocol, InterfaceKind,
    NetworkInterfaceInfo, NetworkProfileKind, ProtocolFilter, QuotaExceedAction, QuotaPeriod,
    RuleAction, RuleDirection, StarterPresetKind, TrafficPolicy, TrafficPriority,
};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct RuleEvalContext<'a> {
    pub exe_path: &'a str,
    pub service_name: Option<&'a str>,
    pub package_family: Option<&'a str>,
    pub parent_exe_path: Option<&'a str>,
    pub direction: FlowDirection,
    pub protocol: FlowProtocol,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub country_code: Option<&'a str>,
    pub active_profile: NetworkProfileKind,
    pub now_unix: i64,
    pub weekday_zero_mon: u32,
    pub minute_of_day: u16,
}

#[derive(Debug, Clone)]
pub struct RuleMatchResult {
    pub rule_id: Uuid,
    pub rule_name: String,
    pub action: RuleAction,
}

/// Evaluates sorted rules against a flow, honoring active Network Profiles, Time Schedules,
/// GeoIP Country filters, and Parent -> Child process inheritance.
pub fn evaluate_rules(rules: &[FirewallRule], ctx: &RuleEvalContext<'_>) -> Option<RuleMatchResult> {
    let mut indices: Vec<usize> = (0..rules.len()).collect();
    indices.sort_by(|&a, &b| rules[b].priority_order.cmp(&rules[a].priority_order));

    for idx in indices {
        let r = &rules[idx];
        if !is_rule_currently_active(r, ctx.active_profile, ctx.weekday_zero_mon, ctx.minute_of_day, ctx.now_unix) {
            continue;
        }
        if !r.direction.matches(ctx.direction) {
            continue;
        }
        if !r.protocol.matches(ctx.protocol) {
            continue;
        }
        let direct_match = r
            .app_selector
            .matches(ctx.exe_path, ctx.service_name, ctx.package_family);
        let inherited_match = r.match_child_processes
            && ctx
                .parent_exe_path
                .map(|p| r.app_selector.matches(p, None, None))
                .unwrap_or(false);
        if !direct_match && !inherited_match {
            continue;
        }
        if !r.remote_ips.is_empty() && !r.remote_ips.iter().any(|m| m.matches(ctx.remote_ip)) {
            continue;
        }
        if !r.remote_countries.is_empty() {
            let country_ok = ctx
                .country_code
                .map(|cc| r.remote_countries.iter().any(|c| c.eq_ignore_ascii_case(cc.trim())))
                .unwrap_or(false);
            if !country_ok {
                continue;
            }
        }
        if !r.remote_ports.is_empty() && !r.remote_ports.iter().any(|p| p.matches(ctx.remote_port)) {
            continue;
        }
        if !r.local_ports.is_empty() && !r.local_ports.iter().any(|p| p.matches(ctx.local_port)) {
            continue;
        }
        return Some(RuleMatchResult {
            rule_id: r.id,
            rule_name: r.name.clone(),
            action: r.action,
        });
    }
    None
}

pub fn is_rule_currently_active(
    rule: &FirewallRule,
    active_profile: NetworkProfileKind,
    weekday_zero_mon: u32,
    minute_of_day: u16,
    now_unix: i64,
) -> bool {
    if !rule.enabled {
        return false;
    }
    if !rule.profile_scope.is_empty()
        && !rule.profile_scope.contains(&NetworkProfileKind::All)
        && !rule.profile_scope.contains(&active_profile)
    {
        return false;
    }
    if let Some(sched) = &rule.schedule {
        if !sched.is_active_at(weekday_zero_mon, minute_of_day, now_unix) {
            return false;
        }
    }
    true
}

/// Returns the subset of rules that are active right now (used for WFP synchronization & scheduler ticks).
pub fn active_rules_now(
    rules: &[FirewallRule],
    active_profile: NetworkProfileKind,
) -> Vec<FirewallRule> {
    let local_now = Local::now();
    let weekday = local_now.weekday().num_days_from_monday();
    let minute = (local_now.hour() * 60 + local_now.minute()) as u16;
    let unix = chrono::Utc::now().timestamp();
    rules
        .iter()
        .filter(|r| is_rule_currently_active(r, active_profile, weekday, minute, unix))
        .cloned()
        .collect()
}

/// Automatically detects whether the host is currently on Home LAN, Metered/Hotspot, or Public Wi-Fi.
pub fn detect_network_profile(interfaces: &[NetworkInterfaceInfo]) -> NetworkProfileKind {
    let active_default = interfaces
        .iter()
        .find(|i| i.oper_up && i.is_default_route && i.if_type != InterfaceKind::Loopback);
    let Some(nic) = active_default else {
        return NetworkProfileKind::Home;
    };
    if nic.is_metered || nic.if_type == InterfaceKind::Cellular {
        return NetworkProfileKind::Metered;
    }
    if nic.if_type == InterfaceKind::Wifi {
        let lower = nic.friendly_name.to_ascii_lowercase();
        if lower.contains("guest") || lower.contains("public") || lower.contains("cafe") || lower.contains("airport") {
            return NetworkProfileKind::Public;
        }
    }
    NetworkProfileKind::Home
}

/// Generates curated Starter Presets so users get immediate real-world protection in 1 click.
pub fn build_starter_preset(kind: StarterPresetKind) -> (Vec<FirewallRule>, Vec<TrafficPolicy>) {
    let now = chrono::Utc::now().timestamp();
    match kind {
        StarterPresetKind::WindowsTelemetryBlocker => (
            vec![
                FirewallRule {
                    id: Uuid::new_v4(),
                    name: "Block Windows DiagTrack Telemetry Service".into(),
                    enabled: true,
                    profile_scope: vec![NetworkProfileKind::All],
                    app_selector: AppSelector::Service {
                        exe_path: r"C:\Windows\System32\svchost.exe".into(),
                        service_name: "DiagTrack".into(),
                    },
                    direction: RuleDirection::Outbound,
                    action: RuleAction::Block,
                    protocol: ProtocolFilter::Any,
                    remote_ips: vec![],
                    remote_countries: vec![],
                    remote_ports: vec![],
                    local_ports: vec![],
                    schedule: None,
                    priority_order: 2,
                    match_child_processes: false,
                    created_at: now,
                },
                FirewallRule {
                    id: Uuid::new_v4(),
                    name: "Block Windows CompatTelRunner".into(),
                    enabled: true,
                    profile_scope: vec![NetworkProfileKind::All],
                    app_selector: AppSelector::ExePath {
                        path: r"C:\Windows\System32\CompatTelRunner.exe".into(),
                    },
                    direction: RuleDirection::Outbound,
                    action: RuleAction::Block,
                    protocol: ProtocolFilter::Any,
                    remote_ips: vec![],
                    remote_countries: vec![],
                    remote_ports: vec![],
                    local_ports: vec![],
                    schedule: None,
                    priority_order: 2,
                    match_child_processes: false,
                    created_at: now,
                },
            ],
            vec![],
        ),
        StarterPresetKind::MeteredHotspotSaver => (
            vec![
                FirewallRule {
                    id: Uuid::new_v4(),
                    name: "Block Windows Update on Metered / Hotspot".into(),
                    enabled: true,
                    profile_scope: vec![NetworkProfileKind::Metered],
                    app_selector: AppSelector::Service {
                        exe_path: r"C:\Windows\System32\svchost.exe".into(),
                        service_name: "wuauserv".into(),
                    },
                    direction: RuleDirection::Outbound,
                    action: RuleAction::Block,
                    protocol: ProtocolFilter::Any,
                    remote_ips: vec![],
                    remote_countries: vec![],
                    remote_ports: vec![],
                    local_ports: vec![],
                    schedule: None,
                    priority_order: 3,
                    match_child_processes: false,
                    created_at: now,
                },
                FirewallRule {
                    id: Uuid::new_v4(),
                    name: "Block BITS Background Transfers on Metered".into(),
                    enabled: true,
                    profile_scope: vec![NetworkProfileKind::Metered],
                    app_selector: AppSelector::Service {
                        exe_path: r"C:\Windows\System32\svchost.exe".into(),
                        service_name: "BITS".into(),
                    },
                    direction: RuleDirection::Outbound,
                    action: RuleAction::Block,
                    protocol: ProtocolFilter::Any,
                    remote_ips: vec![],
                    remote_countries: vec![],
                    remote_ports: vec![],
                    local_ports: vec![],
                    schedule: None,
                    priority_order: 3,
                    match_child_processes: false,
                    created_at: now,
                },
            ],
            vec![TrafficPolicy {
                id: Uuid::new_v4(),
                name: "Steam Hotspot Data Cap (2 GB/day, 256 KB/s)".into(),
                enabled: true,
                app_selector: AppSelector::ExePath {
                    path: r"C:\Program Files (x86)\Steam\steam.exe".into(),
                },
                priority: TrafficPriority::Background,
                dscp_marking: true,
                max_upload_bps: Some(128 * 1024),
                max_download_bps: Some(256 * 1024),
                quota: Some(DataQuota {
                    limit_bytes: 2 * 1024 * 1024 * 1024,
                    period: QuotaPeriod::Daily,
                    on_exceed: QuotaExceedAction::Block,
                    used_bytes: 0,
                    exceeded: false,
                }),
                interface_binding: None,
                dns_policy: None,
                match_child_processes: true,
            }],
        ),
        StarterPresetKind::GamingQosPack => (
            vec![],
            vec![
                TrafficPolicy {
                    id: Uuid::new_v4(),
                    name: "Discord Voice Realtime Priority (DSCP EF)".into(),
                    enabled: true,
                    app_selector: AppSelector::ExePath {
                        path: r"C:\Users\Public\Discord\Discord.exe".into(),
                    },
                    priority: TrafficPriority::Realtime,
                    dscp_marking: true,
                    max_upload_bps: None,
                    max_download_bps: None,
                    quota: None,
                    interface_binding: None,
                    dns_policy: None,
                    match_child_processes: false,
                },
                TrafficPolicy {
                    id: Uuid::new_v4(),
                    name: "qBittorrent Background Throttling".into(),
                    enabled: true,
                    app_selector: AppSelector::ExePath {
                        path: r"C:\Program Files\qBittorrent\qbittorrent.exe".into(),
                    },
                    priority: TrafficPriority::Background,
                    dscp_marking: true,
                    max_upload_bps: Some(512 * 1024),
                    max_download_bps: Some(2 * 1024 * 1024),
                    quota: None,
                    interface_binding: None,
                    dns_policy: None,
                    match_child_processes: false,
                },
            ],
        ),
        StarterPresetKind::StrictPublicWifi => (
            vec![FirewallRule {
                id: Uuid::new_v4(),
                name: "Block All Unsolicited Inbound on Public Wi-Fi".into(),
                enabled: true,
                profile_scope: vec![NetworkProfileKind::Public],
                app_selector: AppSelector::Any,
                direction: RuleDirection::Inbound,
                action: RuleAction::Block,
                protocol: ProtocolFilter::Any,
                remote_ips: vec![],
                remote_countries: vec![],
                remote_ports: vec![],
                local_ports: vec![],
                schedule: None,
                priority_order: 1,
                match_child_processes: false,
                created_at: now,
            }],
            vec![],
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packetweir_proto::{IpMatch, PortRange, RuleSchedule};

    #[test]
    fn rule_evaluator_matches_svchost_service_cidr_port_and_schedule() {
        let rule = FirewallRule {
            id: Uuid::new_v4(),
            name: "Block wuauserv HTTPS during work hours".into(),
            enabled: true,
            profile_scope: vec![NetworkProfileKind::Metered],
            app_selector: AppSelector::Service {
                exe_path: r"C:\Windows\System32\svchost.exe".into(),
                service_name: "wuauserv".into(),
            },
            direction: RuleDirection::Outbound,
            action: RuleAction::Block,
            protocol: ProtocolFilter::Tcp,
            remote_ips: vec![IpMatch::Cidr {
                cidr: "20.0.0.0/8".into(),
            }],
            remote_countries: vec![],
            remote_ports: vec![PortRange::single(443)],
            local_ports: vec![],
            schedule: Some(RuleSchedule {
                days_mask: 0x7F,
                start_minute: 9 * 60,
                end_minute: 18 * 60,
                expires_at: None,
            }),
            priority_order: 5,
            match_child_processes: false,
            created_at: 0,
        };

        let ctx_hit = RuleEvalContext {
            exe_path: r"C:\Windows\System32\svchost.exe",
            service_name: Some("wuauserv"),
            package_family: None,
            parent_exe_path: None,
            direction: FlowDirection::Outbound,
            protocol: FlowProtocol::Tcp,
            local_port: 55000,
            remote_ip: "20.50.1.2".parse().unwrap(),
            remote_port: 443,
            country_code: Some("US"),
            active_profile: NetworkProfileKind::Metered,
            now_unix: 1000,
            weekday_zero_mon: 1,
            minute_of_day: 11 * 60,
        };
        assert_eq!(evaluate_rules(&[rule.clone()], &ctx_hit).unwrap().action, RuleAction::Block);

        // Different svchost service (Dnscache) must NOT be blocked!
        let mut ctx_dns = ctx_hit.clone();
        ctx_dns.service_name = Some("Dnscache");
        assert!(evaluate_rules(&[rule.clone()], &ctx_dns).is_none());

        // Outside schedule window (21:00) must NOT match!
        let mut ctx_night = ctx_hit;
        ctx_night.minute_of_day = 21 * 60;
        assert!(evaluate_rules(&[rule], &ctx_night).is_none());
    }

    #[test]
    fn rule_evaluator_matches_geoip_country_and_parent_inheritance() {
        let geo_child_rule = FirewallRule {
            id: Uuid::new_v4(),
            name: "Block VSCode children to RU/CN".into(),
            enabled: true,
            profile_scope: vec![NetworkProfileKind::All],
            app_selector: AppSelector::ExePath {
                path: r"C:\Program Files\VSCode\Code.exe".into(),
            },
            direction: RuleDirection::Outbound,
            action: RuleAction::Block,
            protocol: ProtocolFilter::Any,
            remote_ips: vec![],
            remote_countries: vec!["RU".into(), "CN".into()],
            remote_ports: vec![],
            local_ports: vec![],
            schedule: None,
            priority_order: 8,
            match_child_processes: true,
            created_at: 0,
        };

        let ctx_child_cn = RuleEvalContext {
            exe_path: r"C:\Program Files\Git\cmd\git.exe",
            service_name: None,
            package_family: None,
            parent_exe_path: Some(r"C:\Program Files\VSCode\Code.exe"),
            direction: FlowDirection::Outbound,
            protocol: FlowProtocol::Tcp,
            local_port: 51000,
            remote_ip: "114.114.114.114".parse().unwrap(),
            remote_port: 443,
            country_code: Some("CN"),
            active_profile: NetworkProfileKind::Home,
            now_unix: 1000,
            weekday_zero_mon: 1,
            minute_of_day: 600,
        };
        assert_eq!(
            evaluate_rules(&[geo_child_rule.clone()], &ctx_child_cn).unwrap().action,
            RuleAction::Block
        );

        let mut ctx_us = ctx_child_cn;
        ctx_us.country_code = Some("US");
        assert!(evaluate_rules(&[geo_child_rule], &ctx_us).is_none());
    }
}
