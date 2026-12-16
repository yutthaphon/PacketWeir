use adblock::request::Request;
use adblock::Engine as BraveAdblockEngine;
use ipnet::IpNet;
use packetweir_proto::{
    FilterListCategory, FilterListFormat, FilterListSubscription, WhitelistEntry,
};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::str::FromStr;
use tracing::{info, warn};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct FilterMatch {
    pub list_id: Uuid,
    pub list_name: String,
    pub category: FilterListCategory,
}

struct CompiledFilterState {
    /// Exact or suffix domain blocks mapped to `(list_id, list_name, category)`.
    blocked_domains: HashMap<String, (Uuid, String, FilterListCategory)>,
    /// Brave Adblock engine for EasyList / AdGuard / `||domain^` syntax.
    adblock_engines: Vec<(Uuid, String, FilterListCategory, BraveAdblockEngine)>,
    /// Blocked IP/CIDR threat intelligence ranges.
    blocked_cidrs: Vec<(IpNet, Uuid, String, FilterListCategory)>,
    /// Whitelist overrides (domain suffix or IP/CIDR, global or per-app).
    whitelists: Vec<WhitelistEntry>,
    /// Raw rules stored per list ID for fast recompilation when toggling lists.
    raw_lists: HashMap<Uuid, (FilterListSubscription, String)>,
}

/// High-speed Adblock, Hosts, Domain, and Threat-Intel IP/CIDR filter engine
/// combining Brave's `adblock` crate with a compact domain-suffix matcher and 1-click Whitelist.
pub struct FilterEngine {
    state: RwLock<CompiledFilterState>,
}

impl Default for FilterEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl FilterEngine {
    pub fn new() -> Self {
        let engine = Self {
            state: RwLock::new(CompiledFilterState {
                blocked_domains: HashMap::new(),
                adblock_engines: Vec::new(),
                blocked_cidrs: Vec::new(),
                whitelists: Vec::new(),
                raw_lists: HashMap::new(),
            }),
        };
        // Load built-in lightweight starter list immediately so Adblock & Telemetry blocking works offline on first launch
        let builtin_id = Uuid::parse_str("00000000-0000-4000-8000-00000000a001").unwrap();
        let builtin_sub = FilterListSubscription {
            id: builtin_id,
            name: "PacketWeir Built-in Ads & Telemetry Starter".to_string(),
            url_or_path: "builtin://starter-ads-telemetry".to_string(),
            format: FilterListFormat::Adblock,
            category: FilterListCategory::Ads,
            enabled: true,
            entry_count: 0,
            last_updated: Some(chrono::Utc::now().timestamp()),
            last_error: None,
        };
        engine.load_list_content(builtin_sub, BUILTIN_STARTER_FILTER_LIST);
        engine
    }

    /// Curated open-source filter list presets organized by category so users can enable & auto-update with 1 click.
    pub fn curated_presets() -> Vec<FilterListSubscription> {
        vec![
            // --- ADS ---
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a001").unwrap(),
                name: "PacketWeir Built-in Ads & Telemetry Starter".to_string(),
                url_or_path: "builtin://starter-ads-telemetry".to_string(),
                format: FilterListFormat::Adblock,
                category: FilterListCategory::Ads,
                enabled: true,
                entry_count: BUILTIN_STARTER_FILTER_LIST.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('!')).count(),
                last_updated: Some(chrono::Utc::now().timestamp()),
                last_error: None,
            },
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a006").unwrap(),
                name: "OISD Small (Balanced Ads & Popups)".to_string(),
                url_or_path: "https://small.oisd.nl/".to_string(),
                format: FilterListFormat::Adblock,
                category: FilterListCategory::Ads,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a007").unwrap(),
                name: "AdGuard DNS Filter (Web & Mobile Ads)".to_string(),
                url_or_path: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt".to_string(),
                format: FilterListFormat::Adblock,
                category: FilterListCategory::Ads,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a008").unwrap(),
                name: "Peter Lowe's Ad & Tracking Servers".to_string(),
                url_or_path: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext".to_string(),
                format: FilterListFormat::Hosts,
                category: FilterListCategory::Ads,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            // --- TRACKERS ---
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a002").unwrap(),
                name: "HaGeZi Multi LIGHT (Ads & Trackers)".to_string(),
                url_or_path: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt".to_string(),
                format: FilterListFormat::Adblock,
                category: FilterListCategory::Trackers,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a009").unwrap(),
                name: "HaGeZi Multi PRO (Comprehensive Trackers)".to_string(),
                url_or_path: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt".to_string(),
                format: FilterListFormat::Adblock,
                category: FilterListCategory::Trackers,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a010").unwrap(),
                name: "AdGuard CNAME Cloaking Trackers".to_string(),
                url_or_path: "https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_trackers_justdomains.txt".to_string(),
                format: FilterListFormat::DomainList,
                category: FilterListCategory::Trackers,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            // --- MALWARE & PHISHING ---
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a003").unwrap(),
                name: "StevenBlack Unified Hosts (Adware + Malware)".to_string(),
                url_or_path: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".to_string(),
                format: FilterListFormat::Hosts,
                category: FilterListCategory::Malware,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a011").unwrap(),
                name: "URLHaus Active Malware Domains".to_string(),
                url_or_path: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt".to_string(),
                format: FilterListFormat::Hosts,
                category: FilterListCategory::Malware,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a012").unwrap(),
                name: "Phishing Filter Active Domains (OpenPhish + PhishTank)".to_string(),
                url_or_path: "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt".to_string(),
                format: FilterListFormat::DomainList,
                category: FilterListCategory::Malware,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a005").unwrap(),
                name: "Feodo Tracker Botnet C2 IP Blocklist".to_string(),
                url_or_path: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt".to_string(),
                format: FilterListFormat::IpCidrList,
                category: FilterListCategory::Malware,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            // --- TELEMETRY ---
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a004").unwrap(),
                name: "HaGeZi Windows & Office Telemetry Blocker".to_string(),
                url_or_path: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.winoffice.txt".to_string(),
                format: FilterListFormat::Adblock,
                category: FilterListCategory::Telemetry,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a013").unwrap(),
                name: "HaGeZi TikTok Fingerprinting & Telemetry Blocker".to_string(),
                url_or_path: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.tiktok.txt".to_string(),
                format: FilterListFormat::Adblock,
                category: FilterListCategory::Telemetry,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            // --- FAMILY & CONTENT SAFETY ---
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a014").unwrap(),
                name: "HaGeZi Gambling Blocklist".to_string(),
                url_or_path: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/gambling.txt".to_string(),
                format: FilterListFormat::Adblock,
                category: FilterListCategory::Family,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
            FilterListSubscription {
                id: Uuid::parse_str("00000000-0000-4000-8000-00000000a015").unwrap(),
                name: "StevenBlack Family Safe (Gambling + Adult)".to_string(),
                url_or_path: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-porn/hosts".to_string(),
                format: FilterListFormat::Hosts,
                category: FilterListCategory::Family,
                enabled: false,
                entry_count: 0,
                last_updated: None,
                last_error: None,
            },
        ]
    }

    pub fn set_list_enabled(&self, id: Uuid, enabled: bool) {
        let mut guard = self.state.write();
        if let Some((sub, _)) = guard.raw_lists.get_mut(&id) {
            sub.enabled = enabled;
            rebuild_compiled(&mut guard);
        }
    }

    pub fn set_whitelists(&self, entries: Vec<WhitelistEntry>) {
        self.state.write().whitelists = entries;
    }

    pub fn add_whitelist(&self, entry: WhitelistEntry) {
        self.state.write().whitelists.push(entry);
    }

    pub fn remove_whitelist(&self, id: Uuid) {
        self.state.write().whitelists.retain(|w| w.id != id);
    }

    pub fn remove_list(&self, id: Uuid) {
        let mut guard = self.state.write();
        guard.raw_lists.remove(&id);
        rebuild_compiled(&mut guard);
    }

    /// Loads or updates raw text content for a filter subscription and recompiles lookup tables.
    pub fn load_list_content(&self, mut sub: FilterListSubscription, content: &str) -> usize {
        let count = count_entries(sub.format, content);
        sub.entry_count = count;
        sub.last_updated = Some(chrono::Utc::now().timestamp());
        sub.last_error = None;

        let mut guard = self.state.write();
        guard.raw_lists.insert(sub.id, (sub, content.to_string()));
        rebuild_compiled(&mut guard);
        count
    }

    /// Fetches a filter subscription from HTTP(S), `builtin://`, or local filesystem path.
    pub async fn refresh_subscription(&self, sub: FilterListSubscription) -> anyhow::Result<usize> {
        let text = if sub.url_or_path == "builtin://starter-ads-telemetry" {
            BUILTIN_STARTER_FILTER_LIST.to_string()
        } else if sub.url_or_path.starts_with("http://") || sub.url_or_path.starts_with("https://") {
            let client = reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(10))
                .timeout(std::time::Duration::from_secs(45))
                .user_agent(concat!("PacketWeir/", env!("CARGO_PKG_VERSION")))
                .build()?;
            let resp = client.get(&sub.url_or_path).send().await?.error_for_status()?;
            resp.text().await?
        } else {
            tokio::fs::read_to_string(&sub.url_or_path).await?
        };
        let n = self.load_list_content(sub.clone(), &text);
        info!("Refreshed filter list '{}' ({} entries)", sub.name, n);
        Ok(n)
    }

    pub fn total_entry_count(&self) -> usize {
        let guard = self.state.read();
        guard
            .raw_lists
            .values()
            .filter(|(s, _)| s.enabled)
            .map(|(s, _)| s.entry_count)
            .sum()
    }

    /// Checks whether a domain is blocked for the given application context (respecting Whitelists).
    pub fn check_domain(
        &self,
        domain: &str,
        exe_path: &str,
        service_name: Option<&str>,
        package_family: Option<&str>,
    ) -> Option<FilterMatch> {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }
        let guard = self.state.read();

        if is_domain_whitelisted(&guard.whitelists, &clean, exe_path, service_name, package_family) {
            return None;
        }

        // 1. Ultra-fast exact & parent domain suffix lookup (O(labels) ~ 50ns)
        let mut cur = clean.as_str();
        loop {
            if let Some((id, name, cat)) = guard.blocked_domains.get(cur) {
                return Some(FilterMatch {
                    list_id: *id,
                    list_name: name.clone(),
                    category: *cat,
                });
            }
            match cur.find('.') {
                Some(idx) => cur = &cur[idx + 1..],
                None => break,
            }
        }

        // 2. Brave Adblock engine evaluation for pattern rules
        if !guard.adblock_engines.is_empty() {
            let url = format!("https://{}/", clean);
            if let Ok(req) = Request::new(&url, &url, "other", "GET") {
                for (id, name, cat, eng) in &guard.adblock_engines {
                    let res = eng.check_network_request(&req);
                    if res.filter.is_some() && res.exception.is_none() {
                        return Some(FilterMatch {
                            list_id: *id,
                            list_name: name.clone(),
                            category: *cat,
                        });
                    }
                }
            }
        }
        None
    }

    /// Checks whether a remote IP hits any enabled IP/CIDR Threat Intelligence blocklist.
    pub fn check_ip(
        &self,
        ip: IpAddr,
        exe_path: &str,
        service_name: Option<&str>,
        package_family: Option<&str>,
    ) -> Option<FilterMatch> {
        let guard = self.state.read();
        if is_ip_whitelisted(&guard.whitelists, ip, exe_path, service_name, package_family) {
            return None;
        }
        for (net, id, name, cat) in &guard.blocked_cidrs {
            if net.contains(&ip) {
                return Some(FilterMatch {
                    list_id: *id,
                    list_name: name.clone(),
                    category: *cat,
                });
            }
        }
        None
    }
}

fn is_domain_whitelisted(
    whitelists: &[WhitelistEntry],
    domain: &str,
    exe_path: &str,
    service_name: Option<&str>,
    package_family: Option<&str>,
) -> bool {
    for w in whitelists {
        if !w.app_selector.matches(exe_path, service_name, package_family) {
            continue;
        }
        let pat = w.pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if domain == pat || domain.ends_with(&format!(".{}", pat)) {
            return true;
        }
    }
    false
}

fn is_ip_whitelisted(
    whitelists: &[WhitelistEntry],
    ip: IpAddr,
    exe_path: &str,
    service_name: Option<&str>,
    package_family: Option<&str>,
) -> bool {
    for w in whitelists {
        if !w.app_selector.matches(exe_path, service_name, package_family) {
            continue;
        }
        let pat = w.pattern.trim();
        if let Ok(net) = IpNet::from_str(pat) {
            if net.contains(&ip) {
                return true;
            }
        } else if let Ok(single) = IpAddr::from_str(pat) {
            if single == ip {
                return true;
            }
        }
    }
    false
}

fn rebuild_compiled(state: &mut CompiledFilterState) {
    state.blocked_domains.clear();
    state.adblock_engines.clear();
    state.blocked_cidrs.clear();

    for (sub, content) in state.raw_lists.values() {
        if !sub.enabled {
            continue;
        }
        match sub.format {
            FilterListFormat::Hosts => {
                for line in content.lines() {
                    if let Some(domain) = parse_hosts_line(line) {
                        state
                            .blocked_domains
                            .entry(domain)
                            .or_insert_with(|| (sub.id, sub.name.clone(), sub.category));
                    }
                }
            }
            FilterListFormat::DomainList => {
                for line in content.lines() {
                    let s = strip_comment(line);
                    if !s.is_empty() && s.contains('.') && !s.contains(' ') {
                        state
                            .blocked_domains
                            .entry(s.to_ascii_lowercase())
                            .or_insert_with(|| (sub.id, sub.name.clone(), sub.category));
                    }
                }
            }
            FilterListFormat::Adblock => {
                let mut complex_rules: Vec<String> = Vec::new();
                for line in content.lines() {
                    let s = line.trim();
                    if s.is_empty() || s.starts_with('!') || s.starts_with('[') {
                        continue;
                    }
                    // Fast-path pure domain rules `||example.com^` into the O(1) HashMap
                    if let Some(rest) = s.strip_prefix("||") {
                        if let Some(dom) = rest.strip_suffix('^') {
                            if !dom.contains('/') && !dom.contains('*') && !dom.contains('$') {
                                state
                                    .blocked_domains
                                    .entry(dom.to_ascii_lowercase())
                                    .or_insert_with(|| (sub.id, sub.name.clone(), sub.category));
                                continue;
                            }
                        }
                    }
                    complex_rules.push(s.to_string());
                }
                if !complex_rules.is_empty() {
                    let eng = BraveAdblockEngine::new_with_list_text(complex_rules.join("\n"));
                    state
                        .adblock_engines
                        .push((sub.id, sub.name.clone(), sub.category, eng));
                }
            }
            FilterListFormat::IpCidrList => {
                let mut seen = HashSet::new();
                for line in content.lines() {
                    let s = strip_comment(line);
                    if s.is_empty() {
                        continue;
                    }
                    let parsed = IpNet::from_str(s)
                        .ok()
                        .or_else(|| IpAddr::from_str(s).ok().map(IpNet::from));
                    if let Some(net) = parsed {
                        if seen.insert(net) {
                            state
                                .blocked_cidrs
                                .push((net, sub.id, sub.name.clone(), sub.category));
                        }
                    } else {
                        warn!("Ignoring unparseable IP entry '{}' in list '{}'", s, sub.name);
                    }
                }
            }
        }
    }
}

fn strip_comment(line: &str) -> &str {
    let s = line.split('#').next().unwrap_or("").trim();
    s.split('!').next().unwrap_or("").trim()
}

fn parse_hosts_line(line: &str) -> Option<String> {
    let clean = line.split('#').next()?.trim();
    if clean.is_empty() {
        return None;
    }
    let mut parts = clean.split_whitespace();
    let first = parts.next()?;
    let second = parts.next()?;
    if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1" {
        let dom = second.trim_end_matches('.').to_ascii_lowercase();
        if dom != "localhost" && dom != "localhost.localdomain" && dom.contains('.') {
            return Some(dom);
        }
    }
    None
}

fn count_entries(format: FilterListFormat, content: &str) -> usize {
    match format {
        FilterListFormat::Hosts => content.lines().filter(|l| parse_hosts_line(l).is_some()).count(),
        FilterListFormat::DomainList => content
            .lines()
            .filter(|l| {
                let s = strip_comment(l);
                !s.is_empty() && s.contains('.')
            })
            .count(),
        FilterListFormat::Adblock => content
            .lines()
            .filter(|l| {
                let s = l.trim();
                !s.is_empty() && !s.starts_with('!') && !s.starts_with('[')
            })
            .count(),
        FilterListFormat::IpCidrList => content
            .lines()
            .filter(|l| {
                let s = strip_comment(l);
                IpNet::from_str(s).is_ok() || IpAddr::from_str(s).is_ok()
            })
            .count(),
    }
}

const BUILTIN_STARTER_FILTER_LIST: &str = r#"! Title: PacketWeir Starter Ads & Telemetry List
! Built-in offline baseline so Adblock works immediately on first boot
||doubleclick.net^
||googlesyndication.com^
||googleadservices.com^
||adservice.google.com^
||pagead2.googlesyndication.com^
||ads.facebook.com^
||pixel.facebook.com^
||analytics.tiktok.com^
||ads.tiktok.com^
||ads.twitter.com^
||telemetry.microsoft.com^
||vortex.data.microsoft.com^
||settings-win.data.microsoft.com^
||watson.telemetry.microsoft.com^
||telemetry.nvidia.com^
||gfe.nvidia.com^
||metrics.icloud.com^
||taboola.com^
||outbrain.com^
||scorecardresearch.com^
||criteo.com^
||adnxs.com^
||pubmatic.com^
||rubiconproject.com^
||openx.net^
||moatads.com^
||adsrvr.org^
||branch.io^
||appsflyer.com^
||adjust.com^
||mixpanel.com^
||hotjar.com^
||clarity.ms^
||sentry-cdn.com^
||tracking.epicgames.com^
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use packetweir_proto::AppSelector;

    #[test]
    fn adblock_hosts_ip_and_whitelist_override_work() {
        let eng = FilterEngine::new();
        assert!(eng
            .check_domain("sub.doubleclick.net", r"C:\chrome.exe", None, None)
            .is_some());
        assert!(eng
            .check_domain("github.com", r"C:\chrome.exe", None, None)
            .is_none());

        // 1-click whitelist overrides blocklist for that domain
        let wl = WhitelistEntry {
            id: Uuid::new_v4(),
            pattern: "doubleclick.net".into(),
            app_selector: AppSelector::ExePath {
                path: r"C:\chrome.exe".into(),
            },
            created_at: 0,
            note: Some("user unblocked".into()),
        };
        eng.add_whitelist(wl);
        assert!(eng
            .check_domain("sub.doubleclick.net", r"C:\chrome.exe", None, None)
            .is_none());
        // Other apps still blocked
        assert!(eng
            .check_domain("sub.doubleclick.net", r"C:\edge.exe", None, None)
            .is_some());

        // Hosts & IP Threat list
        let ip_sub = FilterListSubscription {
            id: Uuid::new_v4(),
            name: "Threat IP".into(),
            url_or_path: "mem".into(),
            format: FilterListFormat::IpCidrList,
            category: FilterListCategory::Malware,
            enabled: true,
            entry_count: 0,
            last_updated: None,
            last_error: None,
        };
        eng.load_list_content(ip_sub, "185.220.101.0/24\n203.0.113.55\n");
        assert!(eng
            .check_ip("185.220.101.42".parse().unwrap(), r"C:\app.exe", None, None)
            .is_some());
        assert!(eng
            .check_ip("1.1.1.1".parse().unwrap(), r"C:\app.exe", None, None)
            .is_none());
    }
}
