use dashmap::DashMap;
use packetweir_proto::{
    AlertKind, AlertSeverity, AppIdentity, FlowDirection, FlowProtocol, InteractiveVerdictChoice,
    PendingPrompt, SecurityAlert, TamperStatus,
};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use tokio::sync::oneshot;
use uuid::Uuid;

struct PendingSlot {
    prompt: PendingPrompt,
    tx: oneshot::Sender<InteractiveVerdictChoice>,
}

/// Monitors network anomalies (new apps, binary SHA-256 tamper, new destination countries,
/// threat-intel hits) and manages Interactive "Ask to Connect" prompt queues.
pub struct AlertManager {
    known_hashes: DashMap<u64, String>,
    known_countries: Mutex<HashMap<u64, HashSet<String>>>,
    seen_apps: Mutex<HashSet<u64>>,
    pending_prompts: Mutex<HashMap<Uuid, PendingSlot>>,
    alerted_tamper: Mutex<HashSet<u64>>,
    inbound_scans: Mutex<HashMap<IpAddr, (i64, HashSet<u16>, usize)>>,
    alerted_scanners: Mutex<HashMap<IpAddr, i64>>,
}

impl Default for AlertManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AlertManager {
    pub fn new() -> Self {
        Self {
            known_hashes: DashMap::new(),
            known_countries: Mutex::new(HashMap::new()),
            seen_apps: Mutex::new(HashSet::new()),
            pending_prompts: Mutex::new(HashMap::new()),
            alerted_tamper: Mutex::new(HashSet::new()),
            inbound_scans: Mutex::new(HashMap::new()),
            alerted_scanners: Mutex::new(HashMap::new()),
        }
    }

    /// Seeds trusted app hashes loaded from SQLite at startup.
    pub fn seed_known_app(&self, app_id: u64, sha256: Option<String>) {
        self.seen_apps.lock().insert(app_id);
        if let Some(h) = sha256 {
            self.known_hashes.insert(app_id, h);
        }
    }

    /// Explicitly trusts a binary's latest hash after user reviews a Tamper alert.
    pub fn approve_hash(&self, app_id: u64, new_hash: String) {
        self.known_hashes.insert(app_id, new_hash);
        self.alerted_tamper.lock().remove(&app_id);
    }

    /// Evaluates an application's binary hash against its baseline and returns `TamperStatus`
    /// plus an optional `Critical` alert when an executable was silently replaced/modified.
    pub fn check_binary_integrity(
        &self,
        app: &mut AppIdentity,
        alert_enabled: bool,
        now_unix: i64,
    ) -> Option<SecurityAlert> {
        let Some(curr_hash) = app.sha256.clone() else {
            return None;
        };
        if let Some(prev) = self.known_hashes.get(&app.app_id) {
            if *prev != curr_hash {
                let old_hash = prev.clone();
                app.tamper_status = TamperStatus::Modified {
                    old_hash: old_hash.clone(),
                    new_hash: curr_hash.clone(),
                };
                if alert_enabled && self.alerted_tamper.lock().insert(app.app_id) {
                    return Some(SecurityAlert {
                        id: Uuid::new_v4(),
                        timestamp: now_unix,
                        severity: AlertSeverity::Critical,
                        kind: AlertKind::BinaryHashChanged,
                        app_id: app.app_id,
                        app_name: app.display_name.clone(),
                        exe_path: app.exe_path.clone(),
                        remote_ip: None,
                        remote_port: None,
                        hostname: None,
                        country_code: None,
                        message: format!(
                            "Binary SHA-256 changed for {} ({}.. -> {}..). Verify whether this was an intentional update or tampering.",
                            app.display_name,
                            old_hash.chars().take(12).collect::<String>(),
                            curr_hash.chars().take(12).collect::<String>()
                        ),
                        resolved: false,
                    });
                }
            } else {
                app.tamper_status = TamperStatus::Trusted;
            }
        } else {
            self.known_hashes.insert(app.app_id, curr_hash);
            app.tamper_status = TamperStatus::Trusted;
        }
        None
    }

    /// Checks whether an app is making its first-ever connection or reaching a newly observed country.
    pub fn observe_connection_anomalies(
        &self,
        app: &AppIdentity,
        remote_ip: IpAddr,
        remote_port: u16,
        hostname: Option<&str>,
        country_code: Option<&str>,
        alert_new_country: bool,
        now_unix: i64,
    ) -> Vec<SecurityAlert> {
        let mut alerts = Vec::new();
        if remote_ip.is_loopback() || remote_ip.is_unspecified() {
            return alerts;
        }

        let is_brand_new_app = self.seen_apps.lock().insert(app.app_id);
        if is_brand_new_app {
            alerts.push(SecurityAlert {
                id: Uuid::new_v4(),
                timestamp: now_unix,
                severity: AlertSeverity::Info,
                kind: AlertKind::NewAppFirstConnect,
                app_id: app.app_id,
                app_name: app.display_name.clone(),
                exe_path: app.exe_path.clone(),
                remote_ip: Some(remote_ip),
                remote_port: Some(remote_port),
                hostname: hostname.map(|s| s.to_string()),
                country_code: country_code.map(|s| s.to_string()),
                message: format!(
                    "First network connection detected from {} -> {}:{}",
                    app.display_name,
                    hostname.unwrap_or(&remote_ip.to_string()),
                    remote_port
                ),
                resolved: false,
            });
        }

        if alert_new_country {
            if let Some(cc) = country_code {
                if cc != "LO" && cc != "LN" && cc != "MC" && cc != "--" {
                    let mut map = self.known_countries.lock();
                    let set = map.entry(app.app_id).or_default();
                    let had_prior = !set.is_empty();
                    if set.insert(cc.to_string()) && had_prior {
                        alerts.push(SecurityAlert {
                            id: Uuid::new_v4(),
                            timestamp: now_unix,
                            severity: AlertSeverity::Warning,
                            kind: AlertKind::NewCountryConnect,
                            app_id: app.app_id,
                            app_name: app.display_name.clone(),
                            exe_path: app.exe_path.clone(),
                            remote_ip: Some(remote_ip),
                            remote_port: Some(remote_port),
                            hostname: hostname.map(|s| s.to_string()),
                            country_code: Some(cc.to_string()),
                            message: format!(
                                "{} connected to a new country [{}] ({}:{})",
                                app.display_name,
                                cc,
                                hostname.unwrap_or(&remote_ip.to_string()),
                                remote_port
                            ),
                            resolved: false,
                        });
                    }
                }
            }
        }

        alerts
    }

    /// Observes inbound connections / packets for horizontal port scanning (>=6 distinct local ports in 15s)
    /// or rapid inbound connection floods (>=45 hits in 15s) from a single remote IP.
    pub fn observe_inbound_activity(
        &self,
        remote_ip: IpAddr,
        local_port: u16,
        now_unix: i64,
    ) -> Option<SecurityAlert> {
        if remote_ip.is_loopback() || remote_ip.is_unspecified() || remote_ip.is_multicast() {
            return None;
        }
        let (distinct_ports, hit_count) = {
            let mut scans = self.inbound_scans.lock();
            if scans.len() > 2048 {
                scans.retain(|_, (ts, _, _)| now_unix - *ts <= 20);
            }
            let entry = scans
                .entry(remote_ip)
                .or_insert_with(|| (now_unix, HashSet::new(), 0));
            if now_unix - entry.0 > 15 {
                entry.0 = now_unix;
                entry.1.clear();
                entry.2 = 0;
            }
            if local_port > 0 {
                entry.1.insert(local_port);
            }
            entry.2 += 1;
            (entry.1.len(), entry.2)
        };

        if distinct_ports < 6 && hit_count < 45 {
            return None;
        }

        let mut alerted = self.alerted_scanners.lock();
        if let Some(&prev_ts) = alerted.get(&remote_ip) {
            if now_unix - prev_ts < 300 {
                return None;
            }
        }
        alerted.insert(remote_ip, now_unix);

        Some(SecurityAlert {
            id: Uuid::new_v4(),
            timestamp: now_unix,
            severity: AlertSeverity::Critical,
            kind: AlertKind::PortScanDetected,
            app_id: 0,
            app_name: "Inbound IDS".to_string(),
            exe_path: String::new(),
            remote_ip: Some(remote_ip),
            remote_port: Some(local_port),
            hostname: None,
            country_code: None,
            message: format!(
                "Inbound Port Scan / Flood detected from {} ({} distinct local ports, {} hits in 15s)",
                remote_ip, distinct_ports, hit_count
            ),
            resolved: false,
        })
    }

    /// Creates an interactive pending prompt and returns `(prompt_id, verdict_receiver)`.
    pub fn enqueue_interactive_prompt(
        &self,
        app: AppIdentity,
        direction: FlowDirection,
        protocol: FlowProtocol,
        remote_ip: IpAddr,
        remote_port: u16,
        hostname: Option<String>,
        country_code: Option<String>,
        asn_org: Option<String>,
        timeout_secs: i64,
    ) -> (Uuid, oneshot::Receiver<InteractiveVerdictChoice>) {
        let now = chrono::Utc::now().timestamp();
        let prompt_id = Uuid::new_v4();
        let (tx, rx) = oneshot::channel();
        let prompt = PendingPrompt {
            prompt_id,
            created_at: now,
            expires_at: now + timeout_secs.max(5),
            app,
            direction,
            protocol,
            remote_ip,
            remote_port,
            hostname,
            country_code,
            asn_org,
        };
        self.pending_prompts
            .lock()
            .insert(prompt_id, PendingSlot { prompt, tx });
        (prompt_id, rx)
    }

    /// Resolves a pending interactive prompt from UI user click.
    pub fn answer_prompt(
        &self,
        prompt_id: Uuid,
        choice: InteractiveVerdictChoice,
    ) -> Option<PendingPrompt> {
        let slot = self.pending_prompts.lock().remove(&prompt_id)?;
        let _ = slot.tx.send(choice);
        Some(slot.prompt)
    }

    /// Returns all unexpired pending prompts and cleans up expired entries.
    pub fn list_pending_prompts(&self) -> Vec<PendingPrompt> {
        let now = chrono::Utc::now().timestamp();
        let mut guard = self.pending_prompts.lock();
        guard.retain(|_, slot| slot.prompt.expires_at > now);
        guard.values().map(|s| s.prompt.clone()).collect()
    }

    /// Returns the `prompt_id` of an active unexpired prompt for `app_id`, if any.
    pub fn find_pending_prompt_for_app(&self, app_id: u64) -> Option<Uuid> {
        let now = chrono::Utc::now().timestamp();
        let mut guard = self.pending_prompts.lock();
        guard.retain(|_, slot| slot.prompt.expires_at > now);
        guard
            .values()
            .find(|s| s.prompt.app.app_id == app_id)
            .map(|s| s.prompt.prompt_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packetweir_proto::compute_app_id;

    #[test]
    fn detects_binary_sha256_tamper_and_clears_after_approval() {
        let mgr = AlertManager::new();
        let app_id = compute_app_id(r"C:\app.exe", None, None);
        mgr.seed_known_app(app_id, Some("aaaaaaaa11111111".into()));

        let mut app = AppIdentity {
            app_id,
            exe_path: r"C:\app.exe".into(),
            display_name: "app.exe".into(),
            service_name: None,
            package_family_name: None,
            sha256: Some("bbbbbbbb22222222".into()),
            is_signed: None,
            signer_name: None,
            is_risky_path: false,
            pid: None,
            parent_pid: None,
            parent_name: None,
            parent_exe_path: None,
            is_vip: false,
            icon_png_base64: None,
            first_seen: 0,
            last_seen: 100,
            tamper_status: TamperStatus::Unverified,
        };

        let alert = mgr.check_binary_integrity(&mut app, true, 100);
        assert!(alert.is_some());
        assert_eq!(alert.unwrap().kind, AlertKind::BinaryHashChanged);
        assert!(matches!(app.tamper_status, TamperStatus::Modified { .. }));

        mgr.approve_hash(app_id, "bbbbbbbb22222222".into());
        let alert2 = mgr.check_binary_integrity(&mut app, true, 101);
        assert!(alert2.is_none());
        assert_eq!(app.tamper_status, TamperStatus::Trusted);
    }

    #[tokio::test]
    async fn interactive_ask_mode_prompt_delivers_user_verdict() {
        let mgr = AlertManager::new();
        let app = AppIdentity {
            app_id: 77,
            exe_path: r"C:\unknown.exe".into(),
            display_name: "unknown.exe".into(),
            service_name: None,
            package_family_name: None,
            sha256: None,
            is_signed: None,
            signer_name: None,
            is_risky_path: false,
            pid: None,
            parent_pid: None,
            parent_name: None,
            parent_exe_path: None,
            is_vip: false,
            icon_png_base64: None,
            first_seen: 0,
            last_seen: 0,
            tamper_status: TamperStatus::Unverified,
        };
        let (pid, rx) = mgr.enqueue_interactive_prompt(
            app,
            FlowDirection::Outbound,
            FlowProtocol::Tcp,
            "185.199.108.153".parse().unwrap(),
            443,
            Some("unknown.example".into()),
            Some("US".into()),
            None,
            30,
        );
        assert_eq!(mgr.list_pending_prompts().len(), 1);
        mgr.answer_prompt(pid, InteractiveVerdictChoice::AllowMinutes { minutes: 15 });
        assert_eq!(rx.await.unwrap(), InteractiveVerdictChoice::AllowMinutes { minutes: 15 });
        assert!(mgr.list_pending_prompts().is_empty());
    }

    #[test]
    fn detects_inbound_port_scan_within_window() {
        let mgr = AlertManager::new();
        let scanner: IpAddr = "192.168.1.99".parse().unwrap();
        let mut alert = None;
        for port in [22, 80, 443, 445, 3389, 8080] {
            if let Some(a) = mgr.observe_inbound_activity(scanner, port, 1000) {
                alert = Some(a);
            }
        }
        let alert = alert.expect("should trigger port scan alert on 6th distinct port");
        assert_eq!(alert.kind, AlertKind::PortScanDetected);
        assert_eq!(alert.severity, AlertSeverity::Critical);
    }
}
