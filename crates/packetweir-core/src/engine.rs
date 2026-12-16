use crate::alerts::AlertManager;
use crate::dns_proxy::{HostResolverCache, PerAppDnsProxy};
use crate::filter_engine::FilterEngine;
use crate::geoip::GeoIpResolver;
use crate::hold_queue::{HeldPacket, PacketHoldManager};
use crate::multiwan::MultiWanRouter;
use crate::rules::{active_rules_now, build_starter_preset, detect_network_profile, evaluate_rules, RuleEvalContext};
use crate::shaper::{
    clamp_tcp_rwnd_in_packet, extract_tcp_window_scale, mark_dscp_in_packet, ShapingDecision,
    TrafficShaper,
};
use crate::sni::{extract_http_host, extract_tls_sni};
use crate::storage::{MinuteUsageDelta, Storage};
use crate::watchdog::{install_panic_failsafe, CrashWatchdog};
use chrono::{Datelike, Local, Timelike};
use dashmap::{DashMap, DashSet};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use packetweir_proto::{
    AlertKind, AlertSeverity, AppIdentity, AppLiveStats, AppSelector, BlockedEvent,
    CleanStaleRequest, CleanStaleResult, EngineMode, EngineSettings, EngineStatus,
    FilterListSubscription, FirewallRule, FlowDirection, FlowProtocol, FlowVerdict, HostSource,
    InteractiveVerdictChoice, IpMatch, IpcRequest, IpcResponse, LiveFlow, NetworkProfileKind,
    PromptScope, ProtocolFilter, QuotaExceedAction, RuleAction, RuleDirection, RuleSchedule,
    SecurityAlert, SimulationReport, SimulationRequest, SimulationStep, SpeedSample,
    StaleEntryKind, StaleScanReport, StaleTargetItem, TelemetrySnapshot, TrafficPolicy,
    TrafficPriority, WhitelistEntry,
};
use packetweir_sys::{
    build_selective_divert_filter_with_lan, current_privilege_level, current_process_ram_kb,
    panic_cleanup_wfp, stop_windivert_driver_service, StaleTargetScanner, SystemInspector,
    WfpFirewall, WinDivertHandle, WinDivertRuntime, WINDIVERT_LAYER_NETWORK,
};
use parking_lot::{Condvar, Mutex, RwLock};
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use tracing::{info, warn};
use uuid::Uuid;

/// Default persistent data directory (`%ProgramData%\PacketWeir` when elevated, else `%LOCALAPPDATA%\PacketWeir`).
pub fn default_data_dir() -> PathBuf {
    if packetweir_sys::is_current_process_elevated() {
        if let Ok(pd) = std::env::var("ProgramData") {
            return PathBuf::from(pd).join("PacketWeir");
        }
    }
    if let Ok(la) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(la).join("PacketWeir");
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("data")
}

struct ActiveWinDivertSession {
    filter_expr: String,
    runtime: Arc<WinDivertRuntime>,
    handle: Arc<WinDivertHandle>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

struct WinDivertWorkerCtx {
    runtime: Arc<WinDivertRuntime>,
    handle: Arc<WinDivertHandle>,
    stop: Arc<AtomicBool>,
    shaper: Arc<TrafficShaper>,
    host_cache: Arc<HostResolverCache>,
    dns_proxy: Arc<PerAppDnsProxy>,
    port_to_app: Arc<DashMap<(u8, u16), (u64, TrafficPriority, bool, Instant)>>,
    storage: Arc<Storage>,
    inspector: Arc<SystemInspector>,
    geoip: Arc<GeoIpResolver>,
    alerts: Arc<AlertManager>,
    hold_mgr: Arc<PacketHoldManager>,
    app_identities: Arc<DashMap<u64, AppIdentity>>,
    settings: Arc<RwLock<EngineSettings>>,
    rules: Arc<RwLock<Vec<FirewallRule>>>,
}

/// Central async orchestrator unifying every PacketWeir subsystem (WFP, WinDivert, DNS Proxy,
/// Adblock, GeoIP, Shaper/QoS, Multi-Interface Router, Rules/Scheduler, Alerts, SQLite Rollup).
pub struct PacketWeirEngine {
    started_at: Instant,
    data_dir: PathBuf,
    inspector: Arc<SystemInspector>,
    geoip: Arc<GeoIpResolver>,
    host_cache: Arc<HostResolverCache>,
    filter_engine: Arc<FilterEngine>,
    dns_proxy: Arc<PerAppDnsProxy>,
    shaper: Arc<TrafficShaper>,
    multiwan: Arc<MultiWanRouter>,
    alerts: Arc<AlertManager>,
    hold_mgr: Arc<PacketHoldManager>,
    storage: Arc<Storage>,
    watchdog: Arc<CrashWatchdog>,

    settings: Arc<RwLock<EngineSettings>>,
    rules: Arc<RwLock<Vec<FirewallRule>>>,
    policies: RwLock<Vec<TrafficPolicy>>,
    filter_lists: RwLock<Vec<FilterListSubscription>>,
    whitelists: RwLock<Vec<WhitelistEntry>>,

    // Live runtime state
    wfp: Mutex<Option<WfpFirewall>>,
    windivert_session: Mutex<Option<ActiveWinDivertSession>>,
    windivert_active: AtomicBool,
    port_to_app: Arc<DashMap<(u8, u16), (u64, TrafficPriority, bool, Instant)>>,
    dns_proxy_addr: RwLock<Option<SocketAddr>>,
    dns_stop_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    multiwan_stop_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,

    // Telemetry ring buffer & caches
    latest_snapshot: RwLock<Option<TelemetrySnapshot>>,
    latest_flows: RwLock<Vec<LiveFlow>>,
    speed_ring: Mutex<VecDeque<SpeedSample>>,
    pending_minute_deltas: Mutex<HashMap<(u64, u32, String, String), MinuteUsageDelta>>,
    app_totals: DashMap<u64, (u64, u64)>,
    app_session: DashMap<u64, (u64, u64)>,
    app_blocked_counts: DashMap<u64, u64>,
    app_identities: Arc<DashMap<u64, AppIdentity>>,
    prompted_apps: DashSet<u64>,
    telemetry_tx: broadcast::Sender<TelemetrySnapshot>,
    shutdown_flag: AtomicBool,
    active_subscribers: AtomicU64,
}

impl PacketWeirEngine {
    pub async fn start(data_dir: PathBuf, connected_via_service: bool) -> anyhow::Result<Arc<Self>> {
        install_panic_failsafe();
        std::fs::create_dir_all(&data_dir)?;
        let watchdog = Arc::new(CrashWatchdog::startup(&data_dir));
        let storage = Arc::new(Storage::open(&data_dir.join("packetweir.db"))?);

        let mut settings = storage.load_settings();
        if watchdog.crash_loop_detected() {
            settings.mode = EngineMode::GameSafeWfpOnly;
        }

        let rules = storage.list_rules();
        let policies = storage.list_policies();
        let mut filter_lists = storage.list_filter_lists();
        for preset in FilterEngine::curated_presets() {
            if let Some(existing) = filter_lists.iter_mut().find(|e| e.id == preset.id) {
                // Auto-migrate stale/404/410 built-in preset URLs & formats in existing SQLite DBs
                if existing.url_or_path != preset.url_or_path
                    || existing.format != preset.format
                    || existing.name != preset.name
                {
                    existing.name = preset.name;
                    existing.url_or_path = preset.url_or_path;
                    existing.format = preset.format;
                    existing.category = preset.category;
                    existing.last_error = None;
                    let _ = storage.upsert_filter_list(existing);
                }
            } else {
                let _ = storage.upsert_filter_list(&preset);
                filter_lists.push(preset);
            }
        }
        let whitelists = storage.list_whitelists();

        let inspector = Arc::new(SystemInspector::new());
        let geoip = Arc::new(GeoIpResolver::load_from_default_dirs());
        let host_cache = HostResolverCache::new();
        let filter_engine = Arc::new(FilterEngine::new());
        filter_engine.set_whitelists(whitelists.clone());

        let dns_proxy = PerAppDnsProxy::new(
            Arc::clone(&filter_engine),
            Arc::clone(&host_cache),
            Arc::clone(&inspector),
            settings.global_dns.clone(),
        );
        dns_proxy.update_policies(settings.global_dns.clone(), policies.clone());

        let shaper = Arc::new(TrafficShaper::new());
        shaper.set_global_limits(settings.global_max_upload_bps, settings.global_max_download_bps);
        shaper.set_gaming_mode(settings.gaming_mode);

        let multiwan = MultiWanRouter::new();
        let alerts = Arc::new(AlertManager::new());

        let app_totals = DashMap::new();
        for (aid, sha, tup, tdown) in storage.load_known_apps() {
            alerts.seed_known_app(aid, sha);
            app_totals.insert(aid, (tup, tdown));
        }

        let (telemetry_tx, _) = broadcast::channel(8);

        let engine = Arc::new(Self {
            started_at: Instant::now(),
            data_dir,
            inspector,
            geoip,
            host_cache,
            filter_engine,
            dns_proxy,
            shaper,
            multiwan,
            alerts,
            hold_mgr: Arc::new(PacketHoldManager::new()),
            storage,
            watchdog,
            settings: Arc::new(RwLock::new(settings)),
            rules: Arc::new(RwLock::new(rules)),
            policies: RwLock::new(policies),
            filter_lists: RwLock::new(filter_lists),
            whitelists: RwLock::new(whitelists),
            wfp: Mutex::new(None),
            windivert_session: Mutex::new(None),
            windivert_active: AtomicBool::new(false),
            port_to_app: Arc::new(DashMap::new()),
            dns_proxy_addr: RwLock::new(None),
            dns_stop_tx: Mutex::new(None),
            multiwan_stop_tx: Mutex::new(None),
            latest_snapshot: RwLock::new(None),
            latest_flows: RwLock::new(Vec::new()),
            speed_ring: Mutex::new(VecDeque::with_capacity(64)),
            pending_minute_deltas: Mutex::new(HashMap::new()),
            app_totals,
            app_session: DashMap::new(),
            app_blocked_counts: DashMap::new(),
            app_identities: Arc::new(DashMap::new()),
            prompted_apps: DashSet::new(),
            telemetry_tx,
            shutdown_flag: AtomicBool::new(false),
            active_subscribers: AtomicU64::new(0),
        });

        // Wire BlockedEvent callback from DNS proxy -> SQLite + per-app blocked counters
        {
            let weak_eng = Arc::downgrade(&engine);
            engine.dns_proxy.set_blocked_callback(Arc::new(move |ev| {
                if let Some(eng) = weak_eng.upgrade() {
                    eng.record_blocked_event(ev);
                }
            }));
        }

        // Start Local Per-App DNS Proxy (gracefully falls back to ephemeral port if configured port busy)
        let dns_port = engine.settings.read().dns_proxy_port;
        let dns_bind = SocketAddr::from(([127, 0, 0, 1], dns_port));
        match engine.dns_proxy.start_udp(dns_bind).await {
            Ok((addr, tx)) => {
                *engine.dns_proxy_addr.write() = Some(addr);
                *engine.dns_stop_tx.lock() = Some(tx);
            }
            Err(_) => {
                if let Ok((addr, tx)) = engine.dns_proxy.start_udp(SocketAddr::from(([127, 0, 0, 1], 0))).await {
                    *engine.dns_proxy_addr.write() = Some(addr);
                    *engine.dns_stop_tx.lock() = Some(tx);
                }
            }
        }

        // Start Multi-Interface Transparent TCP Relay on loopback ephemeral port
        if let Ok((_relay_addr, tx)) = engine
            .multiwan
            .start_tcp_relay(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
        {
            *engine.multiwan_stop_tx.lock() = Some(tx);
        }

        // Attempt Kernel WFP & Dynamic WinDivert activation (silently degrades to Unprivileged Monitor Mode if StandardUser)
        engine.apply_kernel_enforcement();

        if engine.watchdog.crash_loop_detected() {
            let _ = engine.storage.insert_alert(&SecurityAlert {
                id: Uuid::new_v4(),
                timestamp: chrono::Utc::now().timestamp(),
                severity: AlertSeverity::Warning,
                kind: AlertKind::SafeModeFallback,
                app_id: 0,
                app_name: "PacketWeir Watchdog".into(),
                exe_path: String::new(),
                remote_ip: None,
                remote_port: None,
                hostname: None,
                country_code: None,
                message: "Rapid restart loop detected — switched to Game Safe Mode (WFP Only) automatically to keep your network safe.".into(),
                resolved: false,
            });
        }

        // Do an immediate initial telemetry capture so first UI frame is instant
        engine.tick_telemetry(connected_via_service);

        // Spawn 1-second background telemetry & scheduler loop
        let loop_eng = Arc::clone(&engine);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            let mut ticks: u64 = 0;
            while !loop_eng.shutdown_flag.load(Ordering::Relaxed) {
                interval.tick().await;
                ticks += 1;
                let snap = loop_eng.tick_telemetry(connected_via_service);
                // Zero-idle IPC optimization: only broadcast if at least one UI/IPC subscriber is active!
                if loop_eng.telemetry_tx.receiver_count() > 0 {
                    let _ = loop_eng.telemetry_tx.send(snap);
                }
                // Revoke "Allow Until Process Exits" ephemeral verdicts when processes terminate (every 3s)
                if ticks % 3 == 0 {
                    let alive = loop_eng.inspector.running_app_ids();
                    loop_eng.hold_mgr.revoke_exited_apps(&alive);
                }
                // Re-evaluate time schedules & WFP filters every 10s
                if ticks % 10 == 0 {
                    loop_eng.sync_wfp_only();
                }
                // Flush minute buckets every 5s so Usage History updates almost immediately
                if ticks % 5 == 0 {
                    loop_eng.flush_minute_deltas_only();
                }
                // Probe live per-NIC latency/jitter/packet-loss immediately on tick 1 and every 5s
                if ticks == 1 || ticks % 5 == 0 {
                    let mw = Arc::clone(&loop_eng.multiwan);
                    let ifaces = loop_eng.inspector.enumerate_interfaces();
                    tokio::spawn(async move {
                        mw.probe_interfaces_once(&ifaces).await;
                    });
                }
                // Clear transient startup crash counter once engine has run healthily for 60s
                if ticks == 60 {
                    loop_eng.watchdog.mark_healthy_uptime();
                }
                // Run 4-tier SQLite rollup (minute -> hour -> day) & bounded cache pruning once per 60s
                if ticks % 60 == 0 {
                    loop_eng.run_tier_rollup();
                    loop_eng.prune_caches();
                }
            }
        });

        Ok(engine)
    }

    pub fn subscribe_telemetry(&self) -> broadcast::Receiver<TelemetrySnapshot> {
        self.active_subscribers.fetch_add(1, Ordering::Relaxed);
        self.telemetry_tx.subscribe()
    }

    pub fn record_blocked_event(&self, ev: BlockedEvent) {
        *self.app_blocked_counts.entry(ev.app_id).or_insert(0) += 1;
        let _ = self.storage.insert_blocked_event(&ev);
    }

    /// Synchronizes WFP kernel filters and dynamic WinDivert runtime according to `EngineMode`.
    fn apply_kernel_enforcement(&self) {
        let settings = self.settings.read().clone();
        let rules = self.rules.read().clone();
        let policies = self.policies.read().clone();

        // Update TrafficShaper & DNS Proxy policies immediately (works in all privilege modes)
        self.shaper
            .set_global_limits(settings.global_max_upload_bps, settings.global_max_download_bps);
        self.shaper.set_gaming_mode(settings.gaming_mode);
        self.sync_shaper_app_policies(&policies);
        self.dns_proxy
            .update_policies(settings.global_dns.clone(), policies.clone());

        if settings.mode == EngineMode::Paused {
            *self.wfp.lock() = None; // Dynamic WFP session closes -> kernel removes all filters!
            self.hold_mgr.clear_all();
            self.unload_windivert();
            return;
        }

        // Native WFP Enforcement (both StandardFull & GameSafeWfpOnly)
        if packetweir_sys::is_current_process_elevated() {
            let mut wfp_guard = self.wfp.lock();
            if wfp_guard.is_none() {
                match WfpFirewall::open_dynamic() {
                    Ok(fw) => *wfp_guard = Some(fw),
                    Err(e) => warn!("Unable to open WFP session: {}", e),
                }
            }
            if let Some(fw) = wfp_guard.as_mut() {
                let active = active_rules_now(&rules, settings.active_profile);
                if let Err(e) = fw.sync_filters(&settings, &active, &policies) {
                    warn!("WFP filter sync warning: {}", e);
                }
            }
        }

        // Dynamic WinDivert (active only in StandardFull + Elevated + non-Lockdown;
        // unloaded cleanly in GameSafeWfpOnly or during Emergency Lockdown so kernel WFP
        // enforces VIP-Only across all 4 ALE layers without WinDivert inbound re-injection collision!)
        if settings.mode == EngineMode::GameSafeWfpOnly || settings.lockdown_mode {
            self.hold_mgr.clear_all();
            self.unload_windivert();
        } else if settings.mode == EngineMode::StandardFull && packetweir_sys::is_current_process_elevated() {
            let needs_outbound_shaping = settings.global_max_upload_bps.is_some()
                || settings.global_max_download_bps.is_some()
                || policies.iter().any(|p| {
                    p.enabled
                        && (p.max_upload_bps.is_some()
                            || p.max_download_bps.is_some()
                            || p.interface_binding.is_some()
                            || p.quota.is_some()
                            || (p.dscp_marking && p.priority != TrafficPriority::Normal))
                });
            let needs_inbound_udp_shaping = settings.global_max_download_bps.is_some()
                || policies.iter().any(|p| {
                    p.enabled && (p.max_download_bps.is_some() || p.quota.is_some())
                });
            let has_geo_or_child_rules = rules
                .iter()
                .any(|r| r.enabled && (!r.remote_countries.is_empty() || r.match_child_processes));
            let needs_ask_hold = settings.ask_mode_unknown_apps
                || rules.iter().any(|r| r.enabled && r.action == RuleAction::Ask)
                || has_geo_or_child_rules;
            let exclude_lan_in_kernel = settings.bypass_lan_shaping
                && !(!settings.allow_lan_discovery && settings.ask_mode_unknown_apps);
            let desired_filter = build_selective_divert_filter_with_lan(
                false,
                needs_outbound_shaping,
                needs_inbound_udp_shaping,
                true,
                needs_ask_hold,
                exclude_lan_in_kernel,
            );

            // Reopen WinDivert only when the desired kernel filter expression actually changes
            let needs_reopen = {
                let wd_guard = self.windivert_session.lock();
                match (wd_guard.as_ref(), desired_filter.as_ref()) {
                    (Some(sess), Some(f)) => sess.filter_expr != *f,
                    (Some(_), None) => true,
                    _ => false,
                }
            };
            if needs_reopen {
                self.unload_windivert();
            }

            let mut wd_guard = self.windivert_session.lock();
            if wd_guard.is_none() {
                if let (Some(path), Some(filter_expr)) =
                    (WinDivertRuntime::discover_dll_path(), desired_filter)
                {
                    match WinDivertRuntime::load(&path) {
                        Ok(rt) => {
                            let rt = Arc::new(rt);
                            match rt.open_handle(&filter_expr, WINDIVERT_LAYER_NETWORK, 0, 0) {
                                Ok(handle) => {
                                    let handle = Arc::new(handle);
                                    let stop = Arc::new(AtomicBool::new(false));
                                    info!("Opening WinDivert filter: {}", filter_expr);
                                    let worker = spawn_windivert_worker(WinDivertWorkerCtx {
                                        runtime: Arc::clone(&rt),
                                        handle: Arc::clone(&handle),
                                        stop: Arc::clone(&stop),
                                        shaper: Arc::clone(&self.shaper),
                                        host_cache: Arc::clone(&self.host_cache),
                                        dns_proxy: Arc::clone(&self.dns_proxy),
                                        port_to_app: Arc::clone(&self.port_to_app),
                                        storage: Arc::clone(&self.storage),
                                        inspector: Arc::clone(&self.inspector),
                                        geoip: Arc::clone(&self.geoip),
                                        alerts: Arc::clone(&self.alerts),
                                        hold_mgr: Arc::clone(&self.hold_mgr),
                                        app_identities: Arc::clone(&self.app_identities),
                                        settings: Arc::clone(&self.settings),
                                        rules: Arc::clone(&self.rules),
                                    });
                                    *wd_guard = Some(ActiveWinDivertSession {
                                        filter_expr,
                                        runtime: rt,
                                        handle,
                                        stop,
                                        worker,
                                    });
                                    self.windivert_active.store(true, Ordering::Relaxed);
                                }
                                Err(e) => warn!("WinDivertOpen failed (falling back to WFP): {}", e),
                            }
                        }
                        Err(e) => warn!("WinDivert dynamic load skipped: {}", e),
                    }
                }
            }
        }
    }

    fn sync_shaper_app_policies(&self, policies: &[TrafficPolicy]) {
        for entry in self.app_identities.iter() {
            let app = entry.value();
            if let Some(pol) = policies.iter().find(|p| policy_matches_app(p, app)) {
                self.shaper
                    .set_app_limits(app.app_id, pol.max_upload_bps, pol.max_download_bps);
                self.shaper.sync_app_quota(app.app_id, pol);
            } else {
                self.shaper.set_app_limits(app.app_id, None, None);
            }
        }
    }

    fn sync_wfp_only(&self) {
        let settings = self.settings.read().clone();
        if settings.mode == EngineMode::Paused {
            return;
        }
        let mut wfp_guard = self.wfp.lock();
        if let Some(fw) = wfp_guard.as_mut() {
            let rules = self.rules.read().clone();
            let policies = self.policies.read().clone();
            let active = active_rules_now(&rules, settings.active_profile);
            let _ = fw.sync_filters(&settings, &active, &policies);
        }
    }

    fn prune_caches(&self) {
        self.inspector.prune_caches();
        self.host_cache.prune_expired();
        let now = Instant::now();
        self.port_to_app
            .retain(|_, (_, _, _, ts)| now.duration_since(*ts) < Duration::from_secs(120));
        if self.app_identities.len() > 1024 {
            let now_unix = chrono::Utc::now().timestamp();
            self.app_identities
                .retain(|_, app| now_unix - app.last_seen < 3600);
        }
    }

    fn unload_windivert(&self) {
        if let Some(mut sess) = self.windivert_session.lock().take() {
            sess.stop.store(true, Ordering::SeqCst);
            sess.runtime.shutdown_handle(&sess.handle);
            if let Some(w) = sess.worker.take() {
                let _ = w.join();
            }
            if let Ok(handle) = Arc::try_unwrap(sess.handle) {
                sess.runtime.shutdown_and_close(handle);
            }
            if let Ok(rt) = Arc::try_unwrap(sess.runtime) {
                rt.unload_for_game_safe_mode();
            }
        }
        self.windivert_active.store(false, Ordering::Relaxed);
    }

    /// Captures a complete 1-second live telemetry snapshot from Windows IP Helper + GeoIP + Host Cache.
    fn tick_telemetry(&self, connected_via_service: bool) -> TelemetrySnapshot {
        let now_unix = chrono::Utc::now().timestamp();
        let local_now = Local::now();
        let weekday = local_now.weekday().num_days_from_monday();
        let minute_of_day = (local_now.hour() * 60 + local_now.minute()) as u16;

        let mut interfaces = self.inspector.enumerate_interfaces();
        self.multiwan.enrich_interface_metrics(&mut interfaces);

        // Auto Network Profile detection
        {
            let mut s = self.settings.write();
            if s.auto_profile_switch {
                let detected = detect_network_profile(&interfaces);
                if detected != s.active_profile && !s.gaming_mode {
                    info!("Auto-switched Network Profile: {:?} -> {:?}", s.active_profile, detected);
                    s.active_profile = detected;
                }
            }
        }

        let settings = self.settings.read().clone();
        let rules = self.rules.read().clone();
        let policies = self.policies.read().clone();

        // Update Multi-Interface health & fire Kill-Switch / Auto-Failover alerts if NIC dropped or degraded
        let bound_apps: Vec<(u64, String, String, packetweir_proto::InterfaceBinding)> = policies
            .iter()
            .filter(|p| p.enabled)
            .filter_map(|p| {
                let b = p.interface_binding.clone()?;
                let name = p.name.clone();
                Some((p.id.as_u128() as u64, name.clone(), name, b))
            })
            .collect();
        for alert in self.multiwan.update_interface_health(
            &interfaces,
            &bound_apps,
            settings.smart_quality_failover,
            settings.failover_max_latency_ms,
            settings.failover_max_loss_pct,
        ) {
            let _ = self.storage.insert_alert(&alert);
        }

        // Compute aggregate live NIC throughput (exclude loopback from global internet speed)
        let mut global_down_bps = 0u64;
        let mut global_up_bps = 0u64;
        let default_if_idx = interfaces
            .iter()
            .find(|i| i.oper_up && i.is_default_route)
            .map(|i| i.if_index)
            .unwrap_or(0);
        let if_names: HashMap<u32, String> = interfaces
            .iter()
            .map(|i| (i.if_index, i.friendly_name.clone()))
            .collect();

        for nic in &interfaces {
            if nic.oper_up && nic.if_type != packetweir_proto::InterfaceKind::Loopback {
                global_down_bps = global_down_bps.saturating_add(nic.rx_rate_bps);
                global_up_bps = global_up_bps.saturating_add(nic.tx_rate_bps);
            }
        }

        // Push to 60s RAM ring buffer
        let speed_history_60s = {
            let mut ring = self.speed_ring.lock();
            ring.push_back(SpeedSample {
                timestamp: now_unix,
                up_bps: global_up_bps,
                down_bps: global_down_bps,
            });
            while ring.len() > 60 {
                ring.pop_front();
            }
            ring.iter().copied().collect::<Vec<_>>()
        };

        // Prune expired held packets (when user did not respond before prompt timeout)
        self.hold_mgr.prune_expired(Duration::from_secs(50));

        // Enumerate real live Windows sockets & attribute to Processes / svchost Services / UWP Apps
        let raw_sockets = self.inspector.enumerate_connections();
        let mut flows = Vec::with_capacity(raw_sockets.len());
        let mut app_flow_counts: HashMap<u64, usize> = HashMap::new();
        let mut active_established_apps: Vec<u64> = Vec::new();
        let mut app_remote_targets: HashMap<u64, Vec<(String, String)>> = HashMap::new();
        let mut app_bound_ifaces: HashMap<u64, u32> = HashMap::new();
        let mut scanner_ips_to_block: Vec<IpAddr> = Vec::new();
        let mut minute_guard = self.pending_minute_deltas.lock();

        for (idx, sock) in raw_sockets.into_iter().enumerate() {
            let mut app = self.inspector.resolve_process(sock.pid, now_unix);
            app.is_vip = settings
                .lockdown_vip_apps
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&app.exe_path));
            // Integrity check (SHA-256 tamper detection)
            if let Some(tamper_alert) =
                self.alerts
                    .check_binary_integrity(&mut app, settings.alert_on_binary_tamper, now_unix)
            {
                let _ = self.storage.insert_alert(&tamper_alert);
            }

            let app_id = app.app_id;
            self.app_identities.insert(app_id, app.clone());
            *app_flow_counts.entry(app_id).or_insert(0) += 1;

            let is_active_remote = !sock.remote_addr.is_unspecified() && !sock.remote_addr.is_loopback();
            if is_active_remote && sock.state == "ESTABLISHED" {
                active_established_apps.push(app_id);
            }

            // Inbound Port-Scan / Connection Flood detection
            if settings.detect_port_scans
                && sock.direction == FlowDirection::Inbound
                && is_active_remote
                && sock.local_port > 0
            {
                if let Some(scan_alert) = self.alerts.observe_inbound_activity(
                    sock.remote_addr,
                    sock.local_port,
                    now_unix,
                ) {
                    let _ = self.storage.insert_alert(&scan_alert);
                    if settings.auto_block_port_scanners && !scanner_ips_to_block.contains(&sock.remote_addr) {
                        scanner_ips_to_block.push(sock.remote_addr);
                    }
                }
            }

            let host_opt = self.host_cache.lookup_or_schedule_ptr(sock.remote_addr);
            let (hostname, hostname_source) = match host_opt {
                Some((h, src)) => (Some(h), Some(src)),
                None => (None, None),
            };
            let geo = self.geoip.lookup(sock.remote_addr);

            // Evaluate firewall rules & threat-intel IP list for live verdict visibility
            let eval_ctx = RuleEvalContext {
                exe_path: &app.exe_path,
                service_name: app.service_name.as_deref(),
                package_family: app.package_family_name.as_deref(),
                parent_exe_path: app.parent_exe_path.as_deref(),
                direction: sock.direction,
                protocol: sock.protocol,
                local_port: sock.local_port,
                remote_ip: sock.remote_addr,
                remote_port: sock.remote_port,
                country_code: geo.country_code.as_deref(),
                active_profile: settings.active_profile,
                now_unix,
                weekday_zero_mon: weekday,
                minute_of_day,
            };

            let matched_rule = evaluate_rules(&rules, &eval_ctx);
            let pending_pid = self.alerts.find_pending_prompt_for_app(app_id);
            let verdict = if let Some(prompt_id) = pending_pid {
                FlowVerdict::PendingPrompt { prompt_id }
            } else if let Some(hit) = self.filter_engine.check_ip(
                sock.remote_addr,
                &app.exe_path,
                app.service_name.as_deref(),
                app.package_family_name.as_deref(),
            ) {
                FlowVerdict::BlockedByFilterList {
                    list_name: hit.list_name,
                }
            } else if let Some(ref rm) = matched_rule {
                match rm.action {
                    RuleAction::Allow => FlowVerdict::Allowed,
                    RuleAction::Block => FlowVerdict::BlockedByRule { rule_id: rm.rule_id },
                    RuleAction::Ask => FlowVerdict::Allowed,
                }
            } else {
                FlowVerdict::Allowed
            };

            // Fallback Ask prompt enqueue when WinDivert packet-hold worker is inactive (e.g. GameSafeWfpOnly or non-admin)
            if !self.windivert_active.load(Ordering::Relaxed) {
                let should_prompt = is_active_remote
                    && !is_excluded_from_ask_hold(&app)
                    && !(settings.allow_lan_discovery && is_private_lan_ip(sock.remote_addr))
                    && ((settings.ask_mode_unknown_apps && matched_rule.is_none())
                        || matches!(matched_rule, Some(ref rm) if rm.action == RuleAction::Ask));
                if should_prompt
                    && pending_pid.is_none()
                    && self.alerts.list_pending_prompts().len() < 8
                    && self.prompted_apps.insert(app_id)
                {
                    let _ = self.alerts.enqueue_interactive_prompt(
                        app.clone(),
                        sock.direction,
                        sock.protocol,
                        sock.remote_addr,
                        sock.remote_port,
                        hostname.clone(),
                        geo.country_code.clone(),
                        geo.asn_org.clone(),
                        45,
                    );
                }
            }

            // Observe connection anomalies (first-time app / new country)
            if is_active_remote {
                for alert in self.alerts.observe_connection_anomalies(
                    &app,
                    sock.remote_addr,
                    sock.remote_port,
                    hostname.as_deref(),
                    geo.country_code.as_deref(),
                    settings.alert_on_new_country,
                    now_unix,
                ) {
                    let _ = self.storage.insert_alert(&alert);
                }
            }

            let matched_pol = policies.iter().find(|p| policy_matches_app(p, &app));
            let iface_idx = matched_pol
                .and_then(|p| p.interface_binding.as_ref())
                .and_then(|b| {
                    interfaces
                        .iter()
                        .find(|i| i.if_index == b.interface_index && i.oper_up)
                        .map(|i| i.if_index)
                })
                .unwrap_or(default_if_idx);
            app_bound_ifaces.insert(app_id, iface_idx);

            let country_str = geo.country_code.clone().unwrap_or_default();
            let domain_str = hostname.clone().unwrap_or_default();

            if is_active_remote {
                if sock.state == "ESTABLISHED"
                    || sock.protocol == packetweir_proto::FlowProtocol::Udp
                {
                    let targets = app_remote_targets.entry(app_id).or_default();
                    let pair = (country_str.clone(), domain_str.clone());
                    if targets.len() < 4 && !targets.contains(&pair) {
                        targets.push(pair);
                    }
                }
                let key = (app_id, iface_idx, country_str.clone(), domain_str.clone());
                let entry = minute_guard.entry(key).or_insert_with(|| MinuteUsageDelta {
                    bucket_ts: now_unix,
                    app_id,
                    app_name: app.display_name.clone(),
                    interface_idx: iface_idx,
                    interface_name: if_names
                        .get(&iface_idx)
                        .cloned()
                        .unwrap_or_else(|| "Default".into()),
                    country_code: country_str,
                    domain: domain_str,
                    bytes_up: 0,
                    bytes_down: 0,
                    connections: 0,
                });
                entry.connections = entry.connections.max(1);
            }

            if sock.local_port > 0 {
                let prio = matched_pol.map(|p| p.priority).unwrap_or(TrafficPriority::Normal);
                let dscp = matched_pol.map(|p| p.dscp_marking).unwrap_or(false);
                self.port_to_app.insert(
                    (sock.protocol.ip_proto_num(), sock.local_port),
                    (app_id, prio, dscp, Instant::now()),
                );
            }
            if let Some(pol) = matched_pol {
                self.shaper
                    .set_app_limits(app_id, pol.max_upload_bps, pol.max_download_bps);
                self.shaper.sync_app_quota(app_id, pol);
            }

            flows.push(LiveFlow {
                flow_id: ((app_id & 0xFFFFFFFF) << 16) ^ (idx as u64),
                pid: sock.pid,
                app_id,
                app_name: app.display_name,
                exe_path: app.exe_path,
                service_name: app.service_name,
                protocol: sock.protocol,
                direction: sock.direction,
                local_addr: sock.local_addr,
                local_port: sock.local_port,
                remote_addr: sock.remote_addr,
                remote_port: sock.remote_port,
                hostname,
                hostname_source,
                country_code: geo.country_code,
                country_name: geo.country_name,
                asn_org: geo.asn_org,
                interface_idx: iface_idx,
                bytes_up: 0,
                bytes_down: 0,
                rate_up_bps: 0,
                rate_down_bps: 0,
                state: sock.state,
                verdict,
                started_at: now_unix,
            });
        }

        // Attribute NIC throughput proportionally across active established apps when unprivileged
        // (and when WinDivert flow accounting isn't supplying per-packet counters)
        let active_total = active_established_apps.len().max(1) as u64;
        let mut app_est_counts: HashMap<u64, u64> = HashMap::new();
        for aid in &active_established_apps {
            *app_est_counts.entry(*aid).or_insert(0) += 1;
        }

        let mut apps_live: Vec<AppLiveStats> = Vec::with_capacity(app_flow_counts.len());
        for (app_id, flow_count) in app_flow_counts {
            let Some(app) = self.app_identities.get(&app_id).map(|a| a.clone()) else {
                continue;
            };
            let weight = *app_est_counts.get(&app_id).unwrap_or(&0);
            let rate_up = if weight > 0 {
                (global_up_bps * weight) / active_total
            } else {
                0
            };
            let rate_down = if weight > 0 {
                (global_down_bps * weight) / active_total
            } else {
                0
            };

            let (sess_up, sess_down) = {
                let mut s = self.app_session.entry(app_id).or_insert((0, 0));
                s.0 = s.0.saturating_add(rate_up);
                s.1 = s.1.saturating_add(rate_down);
                *s
            };
            let (tot_up, tot_down) = {
                let mut t = self.app_totals.entry(app_id).or_insert((0, 0));
                t.0 = t.0.saturating_add(rate_up);
                t.1 = t.1.saturating_add(rate_down);
                *t
            };

            if rate_up > 0 || rate_down > 0 {
                let app_iface_idx = *app_bound_ifaces.get(&app_id).unwrap_or(&default_if_idx);
                let app_iface_name = if_names
                    .get(&app_iface_idx)
                    .cloned()
                    .unwrap_or_else(|| "Default".into());
                let targets = app_remote_targets
                    .get(&app_id)
                    .filter(|v| !v.is_empty())
                    .cloned()
                    .unwrap_or_else(|| vec![(String::new(), String::new())]);
                let n = targets.len() as u64;
                let base_up = rate_up / n;
                let rem_up = rate_up % n;
                let base_down = rate_down / n;
                let rem_down = rate_down % n;
                for (t_idx, (cc, dom)) in targets.into_iter().enumerate() {
                    let add_up = base_up + if t_idx == 0 { rem_up } else { 0 };
                    let add_down = base_down + if t_idx == 0 { rem_down } else { 0 };
                    let key = (app_id, app_iface_idx, cc.clone(), dom.clone());
                    let entry = minute_guard.entry(key).or_insert_with(|| MinuteUsageDelta {
                        bucket_ts: now_unix,
                        app_id,
                        app_name: app.display_name.clone(),
                        interface_idx: app_iface_idx,
                        interface_name: app_iface_name.clone(),
                        country_code: cc,
                        domain: dom,
                        bytes_up: 0,
                        bytes_down: 0,
                        connections: 1,
                    });
                    entry.bytes_up = entry.bytes_up.saturating_add(add_up);
                    entry.bytes_down = entry.bytes_down.saturating_add(add_down);
                }
            }

            let active_policy = policies
                .iter()
                .find(|p| policy_matches_app(p, &app))
                .cloned();

            let blocked_count = self.app_blocked_counts.get(&app_id).map(|v| *v).unwrap_or(0);

            // Omit static PNG icon base64 from every 1.2s telemetry tick to keep WebView2 V8 heap lean;
            // UI fetches icons once per app_id via `IpcRequest::GetAppIcons` and caches them in RAM.
            let mut app_for_snap = app;
            app_for_snap.icon_png_base64 = None;

            apps_live.push(AppLiveStats {
                app: app_for_snap,
                active_flows: flow_count,
                rate_up_bps: rate_up,
                rate_down_bps: rate_down,
                session_bytes_up: sess_up,
                session_bytes_down: sess_down,
                total_bytes_up: tot_up,
                total_bytes_down: tot_down,
                blocked_count,
                active_policy,
            });
        }
        drop(minute_guard);

        for scanner_ip in scanner_ips_to_block {
            self.auto_block_scanner_ip(scanner_ip, now_unix);
        }

        apps_live.sort_by(|a, b| {
            (b.rate_down_bps + b.rate_up_bps)
                .cmp(&(a.rate_down_bps + a.rate_up_bps))
                .then(b.active_flows.cmp(&a.active_flows))
                .then(a.app.display_name.cmp(&b.app.display_name))
        });

        let total_flow_count = flows.len();

        // Prioritize blocked / held / active remote flows before capping cached & snapshot flow vectors
        flows.sort_by(|a, b| {
            let rank = |f: &LiveFlow| -> u8 {
                let verdict_score = match f.verdict {
                    FlowVerdict::PendingPrompt { .. } => 4,
                    FlowVerdict::BlockedByRule { .. } | FlowVerdict::BlockedByFilterList { .. } => 3,
                    _ => 0,
                };
                let remote_score = if !f.remote_addr.is_unspecified() && !f.remote_addr.is_loopback() {
                    if f.state == "ESTABLISHED" { 2 } else { 1 }
                } else {
                    0
                };
                verdict_score + remote_score
            };
            rank(b).cmp(&rank(a))
        });
        if flows.len() > 4096 {
            flows.truncate(4096);
        }
        let snapshot_flows: Vec<LiveFlow> = flows.iter().take(200).cloned().collect();
        *self.latest_flows.write() = flows;

        let status = self.build_status(connected_via_service);
        let snapshot = TelemetrySnapshot {
            timestamp: now_unix,
            status,
            global_up_bps,
            global_down_bps,
            speed_history_60s,
            apps: apps_live,
            flows: snapshot_flows,
            total_flow_count,
            interfaces,
            pending_prompts: self.alerts.list_pending_prompts(),
            unread_alert_count: self.storage.unread_alert_count(),
        };
        *self.latest_snapshot.write() = Some(snapshot.clone());
        snapshot
    }

    fn flush_minute_deltas_only(&self) {
        let deltas: Vec<MinuteUsageDelta> = {
            let mut guard = self.pending_minute_deltas.lock();
            guard.drain().map(|(_, v)| v).collect()
        };
        if deltas.is_empty() {
            return;
        }
        if let Err(e) = self.storage.flush_minute_deltas(&deltas) {
            warn!("Failed to flush SQLite minute buckets: {}", e);
        }
        for d in &deltas {
            if let Some(app) = self.app_identities.get(&d.app_id) {
                let _ = self.storage.upsert_app(&app, d.bytes_up, d.bytes_down);
            }
        }
        self.run_tier_rollup();
    }

    fn run_tier_rollup(&self) {
        let now_unix = chrono::Utc::now().timestamp();
        if let Err(e) = self.storage.run_rollup_and_prune(now_unix) {
            warn!("SQLite 4-tier rollup warning: {}", e);
        }
    }

    fn flush_telemetry_rollup(&self) {
        self.flush_minute_deltas_only();
        self.run_tier_rollup();
    }

    pub fn build_status(&self, connected_via_service: bool) -> EngineStatus {
        let settings = self.settings.read();
        let rules = self.rules.read();
        EngineStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            privilege: current_privilege_level(),
            connected_via_service_ipc: connected_via_service,
            wfp_active: self.wfp.lock().is_some(),
            windivert_active: self.windivert_active.load(Ordering::Relaxed),
            windivert_available: WinDivertRuntime::discover_dll_path().is_some(),
            lan_bypass_active: settings.bypass_lan_shaping,
            dns_proxy_active: self.dns_proxy_addr.read().is_some(),
            dns_proxy_addr: self.dns_proxy_addr.read().map(|a| a.to_string()),
            geoip_loaded: self.geoip.country_loaded(),
            asn_loaded: self.geoip.asn_loaded(),
            engine_mode: settings.mode,
            active_profile: settings.active_profile,
            gaming_mode: settings.gaming_mode,
            lockdown_mode: settings.lockdown_mode,
            crash_loop_safe_mode: self.watchdog.crash_loop_detected(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            active_rule_count: rules.iter().filter(|r| r.enabled).count(),
            filter_entry_count: self.filter_engine.total_entry_count(),
            process_ram_kb: current_process_ram_kb(),
        }
    }

    /// Unified command handler shared between Named Pipe IPC Server and In-Process Tauri UI.
    pub async fn handle_request(&self, req: IpcRequest, via_service: bool) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::Pong,
            IpcRequest::GetStatus => IpcResponse::Status {
                status: self.build_status(via_service),
            },
            IpcRequest::GetSnapshot => {
                let snap = self
                    .latest_snapshot
                    .read()
                    .clone()
                    .unwrap_or_else(|| self.tick_telemetry(via_service));
                IpcResponse::Snapshot { snapshot: snap }
            }
            IpcRequest::GetAppIcons { app_ids } => {
                let mut icons = HashMap::new();
                for id in app_ids.into_iter().take(256) {
                    if let Some(entry) = self.app_identities.get(&id) {
                        if let Some(ref b64) = entry.icon_png_base64 {
                            icons.insert(id, b64.clone());
                        }
                    }
                }
                IpcResponse::AppIcons { icons }
            }
            IpcRequest::GetAppFlows { app_id } => {
                let flows = self
                    .latest_flows
                    .read()
                    .iter()
                    .filter(|f| f.app_id == app_id)
                    .take(500)
                    .cloned()
                    .collect();
                IpcResponse::AppFlows { flows }
            }
            IpcRequest::GetSettings => IpcResponse::Settings {
                settings: self.settings.read().clone(),
            },
            IpcRequest::UpdateSettings { settings } => {
                if let Err(e) = self.storage.save_settings(&settings) {
                    return IpcResponse::Error {
                        message: e.to_string(),
                    };
                }
                let prev_ask = self.settings.read().ask_mode_unknown_apps;
                if !prev_ask && settings.ask_mode_unknown_apps {
                    self.prompted_apps.clear();
                    self.hold_mgr.clear_session_overrides();
                } else if prev_ask && !settings.ask_mode_unknown_apps {
                    self.hold_mgr.clear_all();
                }
                *self.settings.write() = settings;
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }
            IpcRequest::SetEngineMode { mode } => {
                {
                    let mut s = self.settings.write();
                    s.mode = mode;
                    let _ = self.storage.save_settings(&s);
                }
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }
            IpcRequest::SetGamingMode { enabled } => {
                {
                    let mut s = self.settings.write();
                    s.gaming_mode = enabled;
                    if enabled {
                        s.active_profile = NetworkProfileKind::Gaming;
                    }
                    let _ = self.storage.save_settings(&s);
                }
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }
            IpcRequest::SetActiveProfile { profile } => {
                {
                    let mut s = self.settings.write();
                    s.active_profile = profile;
                    s.auto_profile_switch = false;
                    let _ = self.storage.save_settings(&s);
                }
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }
            IpcRequest::SetLockdownMode { enabled } => {
                {
                    let mut s = self.settings.write();
                    s.lockdown_mode = enabled;
                    let _ = self.storage.save_settings(&s);
                }
                info!("Emergency Internet Lockdown mode set to {}", enabled);
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }
            IpcRequest::ToggleVipApp { exe_path, vip } => {
                let trimmed = exe_path.trim().to_string();
                {
                    let mut s = self.settings.write();
                    s.lockdown_vip_apps
                        .retain(|p| !p.eq_ignore_ascii_case(&trimmed));
                    if vip && !trimmed.is_empty() {
                        s.lockdown_vip_apps.push(trimmed);
                    }
                    let _ = self.storage.save_settings(&s);
                }
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }

            // Rules & Presets
            IpcRequest::ListRules => IpcResponse::Rules {
                rules: self.rules.read().clone(),
            },
            IpcRequest::UpsertRule { rule } => {
                if let Err(e) = self.storage.upsert_rule(&rule) {
                    return IpcResponse::Error {
                        message: e.to_string(),
                    };
                }
                *self.rules.write() = self.storage.list_rules();
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }
            IpcRequest::DeleteRule { id } => {
                let _ = self.storage.delete_rule(id);
                *self.rules.write() = self.storage.list_rules();
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }
            IpcRequest::ApplyStarterPreset { preset } => {
                let (new_rules, new_policies) = build_starter_preset(preset);
                for r in new_rules {
                    let _ = self.storage.upsert_rule(&r);
                }
                for p in new_policies {
                    let _ = self.storage.upsert_policy(&p);
                }
                *self.rules.write() = self.storage.list_rules();
                *self.policies.write() = self.storage.list_policies();
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }
            IpcRequest::ImportWindowsFirewallRules => {
                let imported = packetweir_sys::read_windows_firewall_app_rules();
                let existing = self.rules.read().clone();
                let mut count = 0usize;
                for rule in imported {
                    let dup = existing.iter().any(|r| {
                        r.app_selector == rule.app_selector
                            && r.direction == rule.direction
                            && r.action == rule.action
                            && r.protocol == rule.protocol
                    });
                    if !dup && self.storage.upsert_rule(&rule).is_ok() {
                        count += 1;
                    }
                }
                *self.rules.write() = self.storage.list_rules();
                self.apply_kernel_enforcement();
                IpcResponse::ImportedCount { count }
            }
            IpcRequest::SimulateConnection { req } => {
                let report = self.simulate_connection(req).await;
                IpcResponse::Simulation { report }
            }

            // Traffic Policies
            IpcRequest::ListPolicies => IpcResponse::Policies {
                policies: self.policies.read().clone(),
            },
            IpcRequest::UpsertPolicy { policy } => {
                if let Err(e) = self.storage.upsert_policy(&policy) {
                    return IpcResponse::Error {
                        message: e.to_string(),
                    };
                }
                *self.policies.write() = self.storage.list_policies();
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }
            IpcRequest::DeletePolicy { id } => {
                let _ = self.storage.delete_policy(id);
                *self.policies.write() = self.storage.list_policies();
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }

            // Filter Lists, Blocked Log & Whitelists
            IpcRequest::ListFilterLists => IpcResponse::FilterLists {
                lists: self.filter_lists.read().clone(),
            },
            IpcRequest::UpsertFilterList { list } => {
                let _ = self.storage.upsert_filter_list(&list);
                self.filter_engine.set_list_enabled(list.id, list.enabled);
                *self.filter_lists.write() = self.storage.list_filter_lists();
                IpcResponse::Ok
            }
            IpcRequest::DeleteFilterList { id } => {
                let _ = self.storage.delete_filter_list(id);
                self.filter_engine.remove_list(id);
                *self.filter_lists.write() = self.storage.list_filter_lists();
                IpcResponse::Ok
            }
            IpcRequest::RefreshFilterList { id } => {
                let sub = self
                    .filter_lists
                    .read()
                    .iter()
                    .find(|l| l.id == id)
                    .cloned();
                let Some(mut sub) = sub else {
                    return IpcResponse::Error {
                        message: "Filter list not found".into(),
                    };
                };
                match self.filter_engine.refresh_subscription(sub.clone()).await {
                    Ok(count) => {
                        sub.entry_count = count;
                        sub.last_updated = Some(chrono::Utc::now().timestamp());
                        sub.last_error = None;
                        let _ = self.storage.upsert_filter_list(&sub);
                        *self.filter_lists.write() = self.storage.list_filter_lists();
                        IpcResponse::Ok
                    }
                    Err(e) => {
                        sub.last_error = Some(e.to_string());
                        let _ = self.storage.upsert_filter_list(&sub);
                        *self.filter_lists.write() = self.storage.list_filter_lists();
                        IpcResponse::Error {
                            message: e.to_string(),
                        }
                    }
                }
            }
            IpcRequest::ListBlockedEvents { limit } => IpcResponse::BlockedEvents {
                events: self.storage.list_blocked_events(limit),
            },
            IpcRequest::ListDnsQueries { limit } => IpcResponse::DnsQueries {
                queries: self.dns_proxy.list_recent_queries(limit),
            },
            IpcRequest::ClearDnsQueries => {
                self.dns_proxy.clear_queries();
                IpcResponse::Ok
            }
            IpcRequest::ListWhitelists => IpcResponse::Whitelists {
                entries: self.whitelists.read().clone(),
            },
            IpcRequest::AddWhitelist { entry } => {
                let _ = self.storage.upsert_whitelist(&entry);
                self.filter_engine.add_whitelist(entry);
                *self.whitelists.write() = self.storage.list_whitelists();
                IpcResponse::Ok
            }
            IpcRequest::DeleteWhitelist { id } => {
                let _ = self.storage.delete_whitelist(id);
                self.filter_engine.remove_whitelist(id);
                *self.whitelists.write() = self.storage.list_whitelists();
                IpcResponse::Ok
            }

            // Alerts & Interactive Prompts
            IpcRequest::GetPendingPrompts => IpcResponse::PendingPrompts {
                prompts: self.alerts.list_pending_prompts(),
            },
            IpcRequest::ListAlerts { limit } => IpcResponse::Alerts {
                alerts: self.storage.list_alerts(limit),
            },
            IpcRequest::MarkAlertResolved { id } => {
                let _ = self.storage.mark_alert_resolved(id);
                IpcResponse::Ok
            }
            IpcRequest::MarkAllAlertsResolved => {
                let _ = self.storage.mark_all_alerts_resolved();
                IpcResponse::Ok
            }
            IpcRequest::ClearAlerts => {
                let _ = self.storage.clear_alerts();
                IpcResponse::Ok
            }
            IpcRequest::ApproveAppHash { app_id } => {
                if let Some(app) = self.app_identities.get(&app_id) {
                    if let Some(hash) = &app.sha256 {
                        self.alerts.approve_hash(app_id, hash.clone());
                        let _ = self.storage.update_trusted_hash(app_id, hash);
                    }
                }
                IpcResponse::Ok
            }
            IpcRequest::AnswerPrompt {
                prompt_id,
                choice,
                scope,
                both_directions,
                interface_binding,
            } => {
                if let Some(prompt) = self.alerts.answer_prompt(prompt_id, choice) {
                    let now = chrono::Utc::now().timestamp();
                    let app_id = prompt.app.app_id;

                    // Record immediate in-memory session verdict for AllowOnce / AllowUntilExit / BlockOnce
                    match choice {
                        InteractiveVerdictChoice::AllowOnce => {
                            self.hold_mgr.record_allow_once(app_id, scope, prompt.remote_ip);
                        }
                        InteractiveVerdictChoice::AllowUntilExit => {
                            self.hold_mgr
                                .record_allow_until_exit(app_id, scope, prompt.remote_ip);
                        }
                        InteractiveVerdictChoice::BlockOnce => {
                            self.hold_mgr.record_block_once(
                                app_id,
                                scope,
                                prompt.remote_ip,
                                Duration::from_secs(300),
                            );
                        }
                        _ => {}
                    }

                    let app_selector = match prompt.app.service_name.clone() {
                        Some(service_name) if !service_name.is_empty() => AppSelector::Service {
                            exe_path: prompt.app.exe_path.clone(),
                            service_name,
                        },
                        _ => AppSelector::ExePath {
                            path: prompt.app.exe_path.clone(),
                        },
                    };
                    let create_rule = match choice {
                        InteractiveVerdictChoice::AllowAlways => Some((RuleAction::Allow, None)),
                        InteractiveVerdictChoice::BlockAlways => Some((RuleAction::Block, None)),
                        InteractiveVerdictChoice::BlockOnce => Some((
                            RuleAction::Block,
                            Some(RuleSchedule {
                                days_mask: 0x7F,
                                start_minute: 0,
                                end_minute: 1440,
                                expires_at: Some(now + 5 * 60),
                            }),
                        )),
                        InteractiveVerdictChoice::AllowMinutes { minutes } => Some((
                            RuleAction::Allow,
                            Some(RuleSchedule {
                                days_mask: 0x7F,
                                start_minute: 0,
                                end_minute: 1440,
                                expires_at: Some(now + (minutes as i64) * 60),
                            }),
                        )),
                        InteractiveVerdictChoice::AllowOnce
                        | InteractiveVerdictChoice::AllowUntilExit => None,
                    };
                    let mut changed = false;
                    if let Some((action, schedule)) = create_rule {
                        let remote_ips = match scope {
                            PromptScope::ExactIp => vec![IpMatch::Cidr {
                                cidr: prompt.remote_ip.to_string(),
                            }],
                            PromptScope::App => vec![],
                        };
                        let direction = if both_directions {
                            RuleDirection::Both
                        } else {
                            match prompt.direction {
                                FlowDirection::Inbound => RuleDirection::Inbound,
                                FlowDirection::Outbound => RuleDirection::Outbound,
                            }
                        };
                        let scope_tag = match scope {
                            PromptScope::ExactIp => format!(" [{}]", prompt.remote_ip),
                            PromptScope::App => String::new(),
                        };
                        let rule = FirewallRule {
                            id: Uuid::new_v4(),
                            name: format!("Prompt {:?}: {}{}", action, prompt.app.display_name, scope_tag),
                            enabled: true,
                            profile_scope: vec![NetworkProfileKind::All],
                            app_selector: app_selector.clone(),
                            direction,
                            action,
                            protocol: ProtocolFilter::Any,
                            remote_ips,
                            remote_countries: vec![],
                            remote_ports: vec![],
                            local_ports: vec![],
                            match_child_processes: false,
                            schedule,
                            priority_order: if scope == PromptScope::ExactIp { 12 } else { 4 },
                            created_at: now,
                        };
                        let _ = self.storage.upsert_rule(&rule);
                        *self.rules.write() = self.storage.list_rules();
                        changed = true;
                    }
                    if let Some(binding) = interface_binding {
                        let existing_pol = self
                            .policies
                            .read()
                            .iter()
                            .find(|p| p.app_selector == app_selector)
                            .cloned();
                        let updated_pol = match existing_pol {
                            Some(mut p) => {
                                p.enabled = true;
                                p.interface_binding = Some(binding);
                                p
                            }
                            None => TrafficPolicy {
                                id: Uuid::new_v4(),
                                name: format!("NIC Pin: {}", prompt.app.display_name),
                                enabled: true,
                                app_selector,
                                priority: TrafficPriority::Normal,
                                dscp_marking: false,
                                max_upload_bps: None,
                                max_download_bps: None,
                                quota: None,
                                interface_binding: Some(binding),
                                dns_policy: None,
                                match_child_processes: false,
                            },
                        };
                        let _ = self.storage.upsert_policy(&updated_pol);
                        *self.policies.write() = self.storage.list_policies();
                        changed = true;
                    }
                    if changed {
                        self.apply_kernel_enforcement();
                    }

                    // Release (re-inject via WinDivertSend) or drop all held packets for this app!
                    let held_packets = self.hold_mgr.take_matching(
                        app_id,
                        scope,
                        prompt.remote_ip,
                        both_directions,
                        prompt.direction,
                    );
                    let allowed = matches!(
                        choice,
                        InteractiveVerdictChoice::AllowOnce
                            | InteractiveVerdictChoice::AllowUntilExit
                            | InteractiveVerdictChoice::AllowMinutes { .. }
                            | InteractiveVerdictChoice::AllowAlways
                    );
                    if allowed {
                        if !held_packets.is_empty() {
                            let wd_guard = self.windivert_session.lock();
                            if let Some(sess) = wd_guard.as_ref() {
                                let mut sent = 0usize;
                                for hp in held_packets {
                                    if sess.runtime.send(&sess.handle, &hp.data, &hp.addr).is_ok() {
                                        sent += 1;
                                    }
                                }
                                info!(
                                    "Released {} held packet(s) for allowed app '{}'",
                                    sent, prompt.app.display_name
                                );
                            }
                        }
                    } else if !held_packets.is_empty() {
                        info!(
                            "Dropped {} held packet(s) for blocked app '{}'",
                            held_packets.len(),
                            prompt.app.display_name
                        );
                    }
                }
                IpcResponse::Ok
            }

            // History, CSV Export, Backup & Emergency Panic Reset
            IpcRequest::QueryHistory { query } => IpcResponse::History {
                summary: self
                    .storage
                    .query_history(&query, chrono::Utc::now().timestamp()),
            },
            IpcRequest::ExportHistoryCsv { range } => {
                let (csv, rows) = self
                    .storage
                    .export_history_csv(range, chrono::Utc::now().timestamp());
                IpcResponse::CsvExport { csv, rows }
            }
            IpcRequest::ExportBackup => IpcResponse::Backup {
                backup: self.storage.export_backup(),
            },
            IpcRequest::ImportBackup { backup } => {
                if let Err(e) = self.storage.import_backup(&backup) {
                    return IpcResponse::Error {
                        message: e.to_string(),
                    };
                }
                *self.settings.write() = self.storage.load_settings();
                *self.rules.write() = self.storage.list_rules();
                *self.policies.write() = self.storage.list_policies();
                *self.filter_lists.write() = self.storage.list_filter_lists();
                *self.whitelists.write() = self.storage.list_whitelists();
                self.filter_engine.set_whitelists(self.whitelists.read().clone());
                self.apply_kernel_enforcement();
                IpcResponse::Ok
            }
            IpcRequest::ScanStaleTargets => IpcResponse::StaleScan {
                report: self.scan_stale_targets(),
            },
            IpcRequest::CleanStaleTargets { req } => IpcResponse::StaleCleaned {
                result: self.clean_stale_targets(req),
            },
            IpcRequest::PanicReset => {
                warn!("Emergency Panic Reset requested via IPC/UI!");
                {
                    let mut s = self.settings.write();
                    s.mode = EngineMode::Paused;
                    s.lockdown_mode = false;
                    let _ = self.storage.save_settings(&s);
                }
                self.hold_mgr.clear_all();
                *self.wfp.lock() = None;
                self.unload_windivert();
                let _ = panic_cleanup_wfp();
                stop_windivert_driver_service();
                IpcResponse::Ok
            }
        }
    }

    /// Scans all FirewallRules, TrafficPolicies, per-app Whitelists, and Lockdown VIP apps
    /// to identify entries pointing to deleted executables, uninstalled Windows services,
    /// or uninstalled UWP/MSIX packages.
    pub fn scan_stale_targets(&self) -> StaleScanReport {
        let mut scanner = StaleTargetScanner::new();
        let mut report = StaleScanReport::default();

        let rules = self.rules.read().clone();
        for rule in rules {
            if let Some(reason) = scanner.check_selector(&rule.app_selector) {
                report.stale_rule_ids.push(rule.id);
                report.items.push(StaleTargetItem {
                    id: rule.id.to_string(),
                    kind: StaleEntryKind::FirewallRule,
                    name: rule.name,
                    app_selector: rule.app_selector,
                    reason,
                });
            }
        }

        let policies = self.policies.read().clone();
        for pol in policies {
            if let Some(reason) = scanner.check_selector(&pol.app_selector) {
                report.stale_policy_ids.push(pol.id);
                report.items.push(StaleTargetItem {
                    id: pol.id.to_string(),
                    kind: StaleEntryKind::TrafficPolicy,
                    name: pol.name,
                    app_selector: pol.app_selector,
                    reason,
                });
            }
        }

        let whitelists = self.whitelists.read().clone();
        for wl in whitelists {
            if let Some(reason) = scanner.check_selector(&wl.app_selector) {
                report.stale_whitelist_ids.push(wl.id);
                report.items.push(StaleTargetItem {
                    id: wl.id.to_string(),
                    kind: StaleEntryKind::WhitelistEntry,
                    name: wl.pattern,
                    app_selector: wl.app_selector,
                    reason,
                });
            }
        }

        let vip_apps = self.settings.read().lockdown_vip_apps.clone();
        for vip_path in vip_apps {
            let selector = AppSelector::ExePath {
                path: vip_path.clone(),
            };
            if let Some(reason) = scanner.check_selector(&selector) {
                let short = std::path::Path::new(&vip_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&vip_path)
                    .to_string();
                report.stale_vip_paths.push(vip_path.clone());
                report.items.push(StaleTargetItem {
                    id: vip_path,
                    kind: StaleEntryKind::VipApp,
                    name: short,
                    app_selector: selector,
                    reason,
                });
            }
        }

        report
    }

    /// Batch-deletes selected stale FirewallRules, TrafficPolicies, WhitelistEntries, and VIP apps,
    /// reloading in-memory state and synchronizing kernel WFP / WinDivert enforcement only ONCE.
    pub fn clean_stale_targets(&self, req: CleanStaleRequest) -> CleanStaleResult {
        let mut result = CleanStaleResult::default();
        let mut needs_kernel_sync = false;

        if !req.rule_ids.is_empty() {
            let existing: std::collections::HashSet<Uuid> =
                self.rules.read().iter().map(|r| r.id).collect();
            for id in req.rule_ids {
                if existing.contains(&id) && self.storage.delete_rule(id).is_ok() {
                    result.deleted_rules += 1;
                }
            }
            if result.deleted_rules > 0 {
                *self.rules.write() = self.storage.list_rules();
                needs_kernel_sync = true;
            }
        }

        if !req.policy_ids.is_empty() {
            let existing: std::collections::HashSet<Uuid> =
                self.policies.read().iter().map(|p| p.id).collect();
            for id in req.policy_ids {
                if existing.contains(&id) && self.storage.delete_policy(id).is_ok() {
                    result.deleted_policies += 1;
                }
            }
            if result.deleted_policies > 0 {
                *self.policies.write() = self.storage.list_policies();
                needs_kernel_sync = true;
            }
        }

        if !req.whitelist_ids.is_empty() {
            let existing: std::collections::HashSet<Uuid> =
                self.whitelists.read().iter().map(|w| w.id).collect();
            for id in req.whitelist_ids {
                if existing.contains(&id) && self.storage.delete_whitelist(id).is_ok() {
                    self.filter_engine.remove_whitelist(id);
                    result.deleted_whitelists += 1;
                }
            }
            if result.deleted_whitelists > 0 {
                *self.whitelists.write() = self.storage.list_whitelists();
            }
        }

        if !req.vip_paths.is_empty() {
            let drop_set: std::collections::HashSet<String> = req
                .vip_paths
                .iter()
                .map(|p| p.trim().to_ascii_lowercase())
                .collect();
            let mut s = self.settings.write();
            let before = s.lockdown_vip_apps.len();
            s.lockdown_vip_apps
                .retain(|p| !drop_set.contains(&p.trim().to_ascii_lowercase()));
            let removed = before.saturating_sub(s.lockdown_vip_apps.len());
            if removed > 0 {
                result.deleted_vip_apps = removed;
                let _ = self.storage.save_settings(&s);
                needs_kernel_sync = true;
            }
        }

        if needs_kernel_sync {
            self.apply_kernel_enforcement();
        }
        info!(
            "Cleaned stale targets: rules={}, policies={}, whitelists={}, vip_apps={}",
            result.deleted_rules,
            result.deleted_policies,
            result.deleted_whitelists,
            result.deleted_vip_apps
        );
        result
    }

    fn auto_block_scanner_ip(&self, ip: IpAddr, now_unix: i64) {
        let cidr = match ip {
            IpAddr::V4(v4) => format!("{}/32", v4),
            IpAddr::V6(v6) => format!("{}/128", v6),
        };
        let rule = FirewallRule {
            id: Uuid::new_v4(),
            name: format!("Auto-Block Port Scanner: {}", ip),
            enabled: true,
            profile_scope: vec![NetworkProfileKind::All],
            app_selector: AppSelector::Any,
            direction: RuleDirection::Inbound,
            action: RuleAction::Block,
            protocol: ProtocolFilter::Any,
            remote_ips: vec![IpMatch::Cidr { cidr }],
            remote_countries: vec![],
            remote_ports: vec![],
            local_ports: vec![],
            match_child_processes: false,
            schedule: Some(RuleSchedule {
                days_mask: 0x7F,
                start_minute: 0,
                end_minute: 1440,
                expires_at: Some(now_unix + 30 * 60),
            }),
            priority_order: 15,
            created_at: now_unix,
        };
        if self.storage.upsert_rule(&rule).is_ok() {
            *self.rules.write() = self.storage.list_rules();
            self.apply_kernel_enforcement();
        }
    }

    /// 10-stage "Why Is This Blocked?" connection troubleshooter & rule simulator.
    pub async fn simulate_connection(&self, req: SimulationRequest) -> SimulationReport {
        let settings = self.settings.read().clone();
        let rules = self.rules.read().clone();
        let policies = self.policies.read().clone();

        let target = req.target_host_or_ip.trim().to_string();
        let (resolved_ip, domain_opt): (Option<IpAddr>, Option<String>) =
            if let Ok(ip) = target.parse::<IpAddr>() {
                (Some(ip), None)
            } else if !target.is_empty() {
                let dom = target.trim_end_matches('.').to_ascii_lowercase();
                let ip = tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio::net::lookup_host((dom.as_str(), req.port.max(1))),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .and_then(|mut it| it.next().map(|sa| sa.ip()));
                (ip, Some(dom))
            } else {
                (None, None)
            };

        let th = settings.language != "en";
        let geo = resolved_ip.map(|ip| self.geoip.lookup(ip));
        let country_code = geo.as_ref().and_then(|g| g.country_code.clone());
        let mut steps: Vec<SimulationStep> = Vec::with_capacity(10);
        let mut final_verdict: Option<(String, String)> = None;
        let mut matched_rule_id: Option<Uuid> = None;

        // Stage 1: Engine Mode
        let st1 = if th { "1. โหมดเอนจิน" } else { "1. Engine Mode" };
        if settings.mode == EngineMode::Paused {
            let detail = if th {
                "เอนจินกำลังหยุดชั่วคราว (Paused) — ทราฟฟิกทั้งหมดผ่านโดยไม่กรอง"
            } else {
                "Engine is Paused — all network traffic bypasses PacketWeir."
            };
            steps.push(SimulationStep {
                stage: st1.into(),
                status: "allow".into(),
                detail: detail.into(),
            });
            return SimulationReport {
                final_verdict: "allow".into(),
                summary: if th {
                    "อนุญาต (เอนจินกำลังหยุดชั่วคราว)".into()
                } else {
                    "Allowed (Engine is Paused)".into()
                },
                resolved_ip,
                country_code,
                matched_rule_id: None,
                steps,
            };
        } else {
            steps.push(SimulationStep {
                stage: st1.into(),
                status: "pass".into(),
                detail: if th {
                    format!("ทำงานอยู่ ({:?}), โปรไฟล์: {:?}", settings.mode, settings.active_profile)
                } else {
                    format!("Active ({:?}), Profile: {:?}", settings.mode, settings.active_profile)
                },
            });
        }

        // Stage 2: Emergency Lockdown / VIP-Only Mode
        let st2 = if th { "2. ล็อกดาวน์ฉุกเฉิน" } else { "2. Emergency Lockdown" };
        if settings.lockdown_mode {
            let is_vip = settings
                .lockdown_vip_apps
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&req.exe_path))
                || req.exe_path.to_ascii_lowercase().contains("packetweir");
            if is_vip {
                steps.push(SimulationStep {
                    stage: st2.into(),
                    status: "allow".into(),
                    detail: if th {
                        "เปิดโหมดล็อกดาวน์อยู่ แต่โปรแกรมนี้อยู่ในรายชื่อ ⭐ VIP"
                    } else {
                        "Lockdown is ON, and this app is on the VIP whitelist."
                    }
                    .into(),
                });
            } else {
                let msg = if th {
                    "ถูกบล็อกโดยโหมดล็อกดาวน์ฉุกเฉิน (โปรแกรมนี้ไม่ได้ตั้งเป็น VIP)".to_string()
                } else {
                    "Blocked by Emergency Internet Lockdown (app is not marked VIP).".to_string()
                };
                steps.push(SimulationStep {
                    stage: st2.into(),
                    status: "block".into(),
                    detail: msg.clone(),
                });
                final_verdict.get_or_insert(("block".into(), msg));
            }
        } else {
            steps.push(SimulationStep {
                stage: st2.into(),
                status: "pass".into(),
                detail: if th {
                    "ปิดโหมดล็อกดาวน์อยู่"
                } else {
                    "Lockdown mode is OFF."
                }
                .into(),
            });
        }

        // Stage 3: DNS / Adblock Filter Lists
        let st3 = if th { "3. ตัวกรอง DNS & Adblock" } else { "3. DNS & Adblock Filter" };
        if let Some(ref dom) = domain_opt {
            if let Some(hit) = self.filter_engine.check_domain(
                dom,
                &req.exe_path,
                req.service_name.as_deref(),
                None,
            ) {
                let msg = if th {
                    format!("โดเมน '{}' ถูกบล็อกโดยรายการกรอง '{}'", dom, hit.list_name)
                } else {
                    format!("Domain '{}' blocked by Filter List '{}'.", dom, hit.list_name)
                };
                steps.push(SimulationStep {
                    stage: st3.into(),
                    status: "block".into(),
                    detail: msg.clone(),
                });
                final_verdict.get_or_insert(("block".into(), msg));
            } else {
                steps.push(SimulationStep {
                    stage: st3.into(),
                    status: "pass".into(),
                    detail: if th {
                        format!("โดเมน '{}' ไม่อยู่ในรายการบล็อก Adblock/Hosts ที่เปิดไว้", dom)
                    } else {
                        format!("Domain '{}' is not on any enabled Adblock/Hosts list.", dom)
                    },
                });
            }
        } else {
            steps.push(SimulationStep {
                stage: st3.into(),
                status: "info".into(),
                detail: if th {
                    "เชื่อมต่อด้วย IP โดยตรง (ไม่ได้ระบุชื่อโดเมน)"
                } else {
                    "Direct IP target (no domain name provided)."
                }
                .into(),
            });
        }

        // Stage 4: Loopback & LAN Discovery Safety
        let st4 = if th { "4. คุ้มครอง Loopback / LAN" } else { "4. Loopback / LAN Safety" };
        if let Some(ip) = resolved_ip {
            if ip.is_loopback() && settings.allow_loopback {
                steps.push(SimulationStep {
                    stage: st4.into(),
                    status: "allow".into(),
                    detail: if th {
                        format!("{} เป็น Loopback และเปิดกฎคุ้มครอง Loopback อยู่", ip)
                    } else {
                        format!("{} is Loopback and Loopback Safety is ON.", ip)
                    },
                });
                final_verdict.get_or_insert((
                    "allow".into(),
                    if th {
                        "อนุญาตโดยกฎคุ้มครอง Loopback".into()
                    } else {
                        "Allowed by Loopback Safety Permit".into()
                    },
                ));
            } else if is_private_lan_ip(ip) && settings.allow_lan_discovery {
                steps.push(SimulationStep {
                    stage: st4.into(),
                    status: "allow".into(),
                    detail: if th {
                        format!("{} เป็น IP วง LAN ภายใน และเปิดอนุญาต LAN อยู่ (กฎ Block ของผู้ใช้มีลำดับสูงกว่า)", ip)
                    } else {
                        format!("{} is a Private LAN address and LAN Discovery is ON (explicit user Block rules still take priority).", ip)
                    },
                });
            } else {
                steps.push(SimulationStep {
                    stage: st4.into(),
                    status: "pass".into(),
                    detail: if th {
                        format!("IP ปลายทาง {} เป็นเครือข่ายภายนอก/สาธารณะ", ip)
                    } else {
                        format!("Target IP {} is routable public/external.", ip)
                    },
                });
            }
        } else {
            steps.push(SimulationStep {
                stage: st4.into(),
                status: "info".into(),
                detail: if th {
                    "ไม่สามารถแปลง IP ปลายทางในเครื่องได้"
                } else {
                    "Target IP could not be resolved locally."
                }
                .into(),
            });
        }

        // Stage 5: Anti-DoH Bypass
        let st5 = if th { "5. ป้องกันทะลวง DNS (Anti-DoH)" } else { "5. Anti-DoH Bypass" };
        if settings.anti_doh_bypass && (req.port == 443 || req.port == 853) {
            let is_doh_ip = resolved_ip
                .map(|ip| {
                    let s = ip.to_string();
                    packetweir_sys::KNOWN_DOH_ENDPOINTS_V4.contains(&s.as_str())
                        || packetweir_sys::KNOWN_DOH_ENDPOINTS_V6.contains(&s.as_str())
                })
                .unwrap_or(false);
            if is_doh_ip {
                let msg = if th {
                    format!(
                        "ถูกบล็อกโดย Anti-DoH Bypass (พอร์ต {} ไปยังเซิร์ฟเวอร์ DoH/DoT สาธารณะ {:?})",
                        req.port, resolved_ip
                    )
                } else {
                    format!(
                        "Blocked by Anti-DoH Bypass (port {} to public DoH/DoT resolver {:?}).",
                        req.port, resolved_ip
                    )
                };
                steps.push(SimulationStep {
                    stage: st5.into(),
                    status: "block".into(),
                    detail: msg.clone(),
                });
                final_verdict.get_or_insert(("block".into(), msg));
            } else {
                steps.push(SimulationStep {
                    stage: st5.into(),
                    status: "pass".into(),
                    detail: if th {
                        "ปลายทางไม่ใช่เซิร์ฟเวอร์ DoH/DoT สาธารณะที่ถูกสกัด"
                    } else {
                        "Target is not a blocked public DoH/DoT endpoint."
                    }
                    .into(),
                });
            }
        } else {
            steps.push(SimulationStep {
                stage: st5.into(),
                status: "pass".into(),
                detail: if th {
                    "ไม่เข้าเงื่อนไขสำหรับพอร์ตหรือการตั้งค่านี้"
                } else {
                    "Not triggered for this port/setting."
                }
                .into(),
            });
        }

        // Stage 6: Threat-Intel IP Filter List
        let st6 = if th { "6. รายการ IP อันตราย (Threat-Intel)" } else { "6. Threat-Intel IP List" };
        if let Some(ip) = resolved_ip {
            if let Some(hit) = self
                .filter_engine
                .check_ip(ip, &req.exe_path, req.service_name.as_deref(), None)
            {
                let msg = if th {
                    format!("IP {} ตรงกับรายการ Threat-Intel '{}'", ip, hit.list_name)
                } else {
                    format!("IP {} matched Threat-Intel list '{}'.", ip, hit.list_name)
                };
                steps.push(SimulationStep {
                    stage: st6.into(),
                    status: "block".into(),
                    detail: msg.clone(),
                });
                final_verdict.get_or_insert(("block".into(), msg));
            } else {
                steps.push(SimulationStep {
                    stage: st6.into(),
                    status: "pass".into(),
                    detail: if th {
                        format!("IP {} ปลอดภัย ไม่ตรงรายการ Threat-Intel CIDR", ip)
                    } else {
                        format!("IP {} is clean against Threat-Intel CIDR lists.", ip)
                    },
                });
            }
        } else {
            steps.push(SimulationStep {
                stage: st6.into(),
                status: "info".into(),
                detail: if th {
                    "ข้ามขั้นตอน (ไม่มี IP ที่แปลงได้)"
                } else {
                    "Skipped (no resolved IP)."
                }
                .into(),
            });
        }

        // Stage 7: GeoIP Country Lookup
        let st7 = if th { "7. ตรวจสอบประเทศ (GeoIP)" } else { "7. GeoIP Country" };
        let geo_desc = match (&geo, &country_code) {
            (Some(g), Some(cc)) => {
                if th {
                    format!(
                        "ประเทศ: {} ({}){}",
                        cc,
                        g.country_name.as_deref().unwrap_or("ไม่ทราบ"),
                        g.asn_org
                            .as_deref()
                            .map(|a| format!(" · {}", a))
                            .unwrap_or_default()
                    )
                } else {
                    format!(
                        "Country: {} ({}){}",
                        cc,
                        g.country_name.as_deref().unwrap_or("Unknown"),
                        g.asn_org
                            .as_deref()
                            .map(|a| format!(" · {}", a))
                            .unwrap_or_default()
                    )
                }
            }
            _ => {
                if th {
                    "ไม่ทราบประเทศ (เป็น IP ภายในหรือไม่มีฐานข้อมูล GeoIP)".into()
                } else {
                    "Country unknown (private IP or GeoIP MMDB unavailable).".into()
                }
            }
        };
        steps.push(SimulationStep {
            stage: st7.into(),
            status: "info".into(),
            detail: geo_desc,
        });

        // Stage 8: Firewall Rules (with GeoIP Country + Parent->Child Process Inheritance)
        let st8 = if th { "8. กฎไฟร์วอลล์ผู้ใช้" } else { "8. Firewall Rules" };
        let now_unix = chrono::Utc::now().timestamp();
        let local_now = Local::now();
        let eval_ip = resolved_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let eval_ctx = RuleEvalContext {
            exe_path: &req.exe_path,
            service_name: req.service_name.as_deref(),
            package_family: None,
            parent_exe_path: req.parent_exe_path.as_deref(),
            direction: req.direction,
            protocol: req.protocol,
            local_port: 0,
            remote_ip: eval_ip,
            remote_port: req.port,
            country_code: country_code.as_deref(),
            active_profile: settings.active_profile,
            now_unix,
            weekday_zero_mon: local_now.weekday().num_days_from_monday(),
            minute_of_day: (local_now.hour() * 60 + local_now.minute()) as u16,
        };
        let matched = evaluate_rules(&rules, &eval_ctx);
        match &matched {
            Some(rm) => {
                matched_rule_id = Some(rm.rule_id);
                let (st, msg) = match rm.action {
                    RuleAction::Allow => (
                        "allow",
                        if th {
                            format!("ตรงกับกฎ '{}' → อนุญาต (ALLOW)", rm.rule_name)
                        } else {
                            format!("Matched Rule '{}' -> ALLOW.", rm.rule_name)
                        },
                    ),
                    RuleAction::Block => (
                        "block",
                        if th {
                            format!("ตรงกับกฎ '{}' → บล็อก (BLOCK)", rm.rule_name)
                        } else {
                            format!("Matched Rule '{}' -> BLOCK.", rm.rule_name)
                        },
                    ),
                    RuleAction::Ask => (
                        "ask",
                        if th {
                            format!("ตรงกับกฎ '{}' → กักแพ็กเก็ตและถามผู้ใช้ (ASK)", rm.rule_name)
                        } else {
                            format!("Matched Rule '{}' -> HOLD & ASK USER.", rm.rule_name)
                        },
                    ),
                };
                steps.push(SimulationStep {
                    stage: st8.into(),
                    status: st.into(),
                    detail: msg.clone(),
                });
                final_verdict.get_or_insert((st.into(), msg));
            }
            None => {
                steps.push(SimulationStep {
                    stage: st8.into(),
                    status: "pass".into(),
                    detail: if th {
                        "ไม่ตรงกับกฎไฟร์วอลล์ของผู้ใช้ (รวม GeoIP และโปรเซสลูกแล้ว)"
                    } else {
                        "No user firewall rule matched (including GeoIP & Parent inheritance)."
                    }
                    .into(),
                });
            }
        }

        // Stage 9: Traffic Policy (Quota / Multi-NIC Strict Kill-Switch / LAN Fast-Path)
        let st9 = if th { "9. นโยบายสปีด & ช่องทางเน็ต" } else { "9. Traffic Policy & NIC" };
        let is_lan_bypassed =
            settings.bypass_lan_shaping && resolved_ip.map(is_lan_exempt_ip).unwrap_or(false);
        let synthetic_app = AppIdentity {
            app_id: 0,
            exe_path: req.exe_path.clone(),
            display_name: req.exe_path.clone(),
            service_name: req.service_name.clone(),
            package_family_name: None,
            sha256: None,
            is_signed: None,
            signer_name: None,
            is_risky_path: false,
            pid: None,
            parent_pid: None,
            parent_name: None,
            parent_exe_path: req.parent_exe_path.clone(),
            is_vip: false,
            icon_png_base64: None,
            first_seen: now_unix,
            last_seen: now_unix,
            tamper_status: packetweir_proto::TamperStatus::Unverified,
        };
        if let Some(pol) = policies.iter().find(|p| policy_matches_app(p, &synthetic_app)) {
            let mut pol_blocked = false;
            let mut details = vec![if th {
                format!("ตรงกับนโยบาย '{}' (ระดับความสำคัญ: {:?})", pol.name, pol.priority)
            } else {
                format!("Matched Policy '{}' (Priority: {:?})", pol.name, pol.priority)
            }];
            if is_lan_bypassed {
                details.push(
                    if th {
                        "ปลายทางเป็นวง LAN ภายใน — ยกเว้นการจำกัดความเร็ว / QoS / โควตาข้อมูล (วิ่งผ่าน Kernel Fast-Path เต็มสปีด)"
                    } else {
                        "Target is Local LAN — exempted from Speed Caps, QoS & Data Quotas (full-speed Kernel Fast-Path)"
                    }
                    .into(),
                );
            } else if let Some(ref q) = pol.quota {
                if q.exceeded && matches!(q.on_exceed, QuotaExceedAction::Block) {
                    pol_blocked = true;
                    details.push(
                        if th {
                            "ใช้ Data Quota เกินกำหนด → บล็อก"
                        } else {
                            "Data Quota EXCEEDED -> Block"
                        }
                        .into(),
                    );
                }
            }
            if let Some(ref binding) = pol.interface_binding {
                let dst_v6 = resolved_ip.map(|ip| ip.is_ipv6()).unwrap_or(false);
                if self.multiwan.resolve_route(binding, dst_v6).is_err() {
                    pol_blocked = true;
                    details.push(if th {
                        format!(
                            "สายเน็ต '{}' หลุด/คุณภาพตก → Strict Kill-Switch บล็อก",
                            binding.interface_name
                        )
                    } else {
                        format!(
                            "NIC '{}' DOWN/Degraded -> StrictKillSwitch BLOCK",
                            binding.interface_name
                        )
                    });
                } else {
                    details.push(if th {
                        format!("ผูกออกทางสายเน็ต '{}'", binding.interface_name)
                    } else {
                        format!("Pinned to NIC '{}'", binding.interface_name)
                    });
                }
            }
            let detail_str = details.join(" · ");
            steps.push(SimulationStep {
                stage: st9.into(),
                status: if pol_blocked { "block" } else { "info" }.into(),
                detail: detail_str.clone(),
            });
            if pol_blocked {
                final_verdict.get_or_insert(("block".into(), detail_str));
            }
        } else if is_lan_bypassed {
            steps.push(SimulationStep {
                stage: st9.into(),
                status: "allow".into(),
                detail: if th {
                    "ปลายทางเป็นวง LAN ภายใน — ยกเว้นการจำกัดความเร็ว / QoS / โควตาข้อมูล (วิ่งผ่าน Kernel Fast-Path เต็มสปีด)"
                } else {
                    "Target is Local LAN — exempted from Speed Caps, QoS & Data Quotas (full-speed Kernel Fast-Path)."
                }
                .into(),
            });
        } else {
            steps.push(SimulationStep {
                stage: st9.into(),
                status: "pass".into(),
                detail: if th {
                    "ไม่มีนโยบายจำกัดสปีด/โควตา/แยกสายเน็ตที่ตรงกัน"
                } else {
                    "No custom Speed/Quota/NIC policy matched."
                }
                .into(),
            });
        }

        // Stage 10: Interactive Ask Mode & Default Verdict
        if final_verdict.is_none() {
            if settings.ask_mode_unknown_apps && matched.is_none() {
                let msg = if th {
                    "เปิด Ask Mode สำหรับแอปไม่รู้จักอยู่ — แพ็กเก็ตจะถูกกักรอให้คุณตัดสินใจ".to_string()
                } else {
                    "Ask Mode is ON for unknown apps — packets will be HELD awaiting your decision.".to_string()
                };
                steps.push(SimulationStep {
                    stage: if th { "10. โหมดถามก่อนเชื่อมต่อ" } else { "10. Interactive Ask Mode" }.into(),
                    status: "ask".into(),
                    detail: msg.clone(),
                });
                final_verdict = Some(("ask".into(), msg));
            } else {
                let msg = if th {
                    "อนุญาตตามนโยบายเริ่มต้นของไฟร์วอลล์".to_string()
                } else {
                    "Allowed by default firewall policy.".to_string()
                };
                steps.push(SimulationStep {
                    stage: if th { "10. นโยบายเริ่มต้น" } else { "10. Default Policy" }.into(),
                    status: "allow".into(),
                    detail: msg.clone(),
                });
                final_verdict = Some(("allow".into(), msg));
            }
        } else {
            steps.push(SimulationStep {
                stage: if th { "10. สรุปผลการประเมิน" } else { "10. Final Evaluation" }.into(),
                status: "info".into(),
                detail: if th {
                    "ตัดสินผลเรียบร้อยแล้วจากด่านก่อนหน้า"
                } else {
                    "Verdict already determined by an earlier stage."
                }
                .into(),
            });
        }

        let (verdict, summary) = final_verdict.unwrap_or((
            "allow".into(),
            if th { "อนุญาต".into() } else { "Allowed".into() },
        ));
        SimulationReport {
            final_verdict: verdict,
            summary,
            resolved_ip,
            country_code,
            matched_rule_id,
            steps,
        }
    }

    pub fn shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::Relaxed);
        self.flush_telemetry_rollup();
        *self.wfp.lock() = None;
        self.unload_windivert();
        if let Some(tx) = self.dns_stop_tx.lock().take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.multiwan_stop_tx.lock().take() {
            let _ = tx.send(());
        }
        self.watchdog.mark_clean_shutdown();
    }

    pub fn data_dir(&self) -> &PathBuf {
        &self.data_dir
    }
}

fn policy_matches_app(p: &TrafficPolicy, app: &AppIdentity) -> bool {
    p.enabled
        && (p.app_selector.matches(
            &app.exe_path,
            app.service_name.as_deref(),
            app.package_family_name.as_deref(),
        ) || (p.match_child_processes
            && app
                .parent_exe_path
                .as_deref()
                .map(|parent| p.app_selector.matches(parent, None, None))
                .unwrap_or(false)))
}

fn is_non_routable_or_link_local(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast() || v4.octets()[0] >= 240,
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Returns `true` for any Local LAN, Link-Local, Unique Local IPv6 (ULA), Loopback,
/// Multicast, Broadcast, or non-routable IP address exempted by `bypass_lan_shaping`.
/// Mirrors `OUTBOUND_NON_LAN_FILTER` / `INBOUND_NON_LAN_FILTER` 1-to-1.
pub fn is_lan_exempt_ip(ip: IpAddr) -> bool {
    is_non_routable_or_link_local(ip) || is_private_lan_ip(ip)
}

fn is_excluded_from_ask_hold(app: &AppIdentity) -> bool {
    if app.exe_path.is_empty()
        || app.exe_path.eq_ignore_ascii_case("System")
        || app.exe_path.eq_ignore_ascii_case("System Idle Process")
    {
        return true;
    }
    let name_low = app.display_name.to_ascii_lowercase();
    if name_low.contains("packetweir") {
        return true;
    }
    // Critical Windows OS, Identity/AD, Remote Admin (RDP/SSH), and Hyper-V/WSL host processes
    // must never be stalled in the interactive Ask-Hold queue.
    let exe_file = std::path::Path::new(&app.exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&app.display_name)
        .to_ascii_lowercase();
    const CRITICAL_OS_EXES: &[&str] = &[
        "lsass.exe",
        "services.exe",
        "wininit.exe",
        "csrss.exe",
        "smss.exe",
        "winlogon.exe",
        "sshd.exe",
        "vmcompute.exe",
        "vmwp.exe",
        "wslservice.exe",
    ];
    if CRITICAL_OS_EXES.contains(&exe_file.as_str()) {
        return true;
    }
    if let Some(ref svc) = app.service_name {
        let svc_low = svc.to_ascii_lowercase();
        const CRITICAL_SVCS: &[&str] = &[
            "dnscache",
            "dhcp",
            "nlasvc",
            "w32time",
            "nsi",
            "rpcss",
            "dcomlaunch",
            "lsm",
            "termservice",
            "umrdpservice",
            "lanmanworkstation",
            "lanmanserver",
            "winrm",
            "bfe",
            "mpssvc",
        ];
        for core_svc in CRITICAL_SVCS {
            if svc_low.split(',').any(|part| part.trim() == *core_svc) {
                return true;
            }
        }
    }
    false
}

struct DelayedPkt {
    release_at: Instant,
    seq: u64,
    data: Vec<u8>,
    addr: packetweir_sys::WinDivertAddress,
}

impl PartialEq for DelayedPkt {
    fn eq(&self, other: &Self) -> bool {
        self.release_at == other.release_at && self.seq == other.seq
    }
}

impl Eq for DelayedPkt {}

impl PartialOrd for DelayedPkt {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DelayedPkt {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Min-heap order: earliest release_at (then lowest seq) pops first
        other
            .release_at
            .cmp(&self.release_at)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

/// Dedicated OS worker thread for Selective WinDivert Packet Diversion:
/// - Extracts TLS SNI and HTTP `Host:` headers into `HostResolverCache`
/// - Performs NetLimiter-style True Packet Hold for unknown apps / `RuleAction::Ask`
/// - Enforces Per-App & Global Token Bucket Speed Limits via a non-blocking companion Pacer thread
///   (zero Head-of-Line blocking for unthrottled apps/games/VoIP)
/// - Applies RFC 7323 Window-Scale-aware TCP Receive Window (`rwnd`) Clamping on outbound ACKs
/// - Marks DSCP QoS bits according to 5-band TrafficPriority & recalculates checksums
fn spawn_windivert_worker(ctx: WinDivertWorkerCtx) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("pw-windivert".to_string())
        .spawn(move || {
            let pacer_state: Arc<(Mutex<BinaryHeap<DelayedPkt>>, Condvar)> =
                Arc::new((Mutex::new(BinaryHeap::new()), Condvar::new()));

            let pacer_rt = Arc::clone(&ctx.runtime);
            let pacer_handle = Arc::clone(&ctx.handle);
            let pacer_stop = Arc::clone(&ctx.stop);
            let pacer_q = Arc::clone(&pacer_state);
            let pacer_thread = std::thread::Builder::new()
                .name("pw-pacer".to_string())
                .spawn(move || {
                    let (lock, cv) = &*pacer_q;
                    let mut heap = lock.lock();
                    loop {
                        if pacer_stop.load(Ordering::Relaxed) {
                            break;
                        }
                        if let Some(release_at) = heap.peek().map(|t| t.release_at) {
                            let now = Instant::now();
                            if release_at <= now {
                                if let Some(pkt) = heap.pop() {
                                    drop(heap);
                                    let _ = pacer_rt.send(&pacer_handle, &pkt.data, &pkt.addr);
                                    heap = lock.lock();
                                    continue;
                                }
                            }
                            let wait = release_at
                                .saturating_duration_since(now)
                                .min(Duration::from_millis(50));
                            cv.wait_for(&mut heap, wait);
                        } else {
                            cv.wait_for(&mut heap, Duration::from_millis(50));
                        }
                    }
                })
                .ok();

            let mut ws_map: HashMap<(u16, IpAddr, u16), u8> = HashMap::new();
            let mut delay_seq: u64 = 0;
            let mut buf = vec![0u8; 65535];
            info!("WinDivert packet worker thread active (Packet Hold + SNI + Non-Blocking Shaper + DSCP)");
            while !ctx.stop.load(Ordering::Relaxed) {
                let Ok((len, mut addr)) = ctx.runtime.recv(&ctx.handle, &mut buf) else {
                    if ctx.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    continue;
                };
                if len == 0 {
                    continue;
                }
                let pkt = &mut buf[..len];
                let outbound = addr.is_outbound();
                let direction = if outbound {
                    FlowDirection::Outbound
                } else {
                    FlowDirection::Inbound
                };

                let mut proto = FlowProtocol::Other(0);
                let mut local_port = 0u16;
                let mut remote_port = 0u16;
                let mut remote_ip: Option<IpAddr> = None;
                let mut is_tcp_syn = false;
                let mut sni_found: Option<(IpAddr, String, HostSource)> = None;

                if let Ok(sliced) = SlicedPacket::from_ip(pkt) {
                    let (src_ip, dst_ip) = match sliced.net {
                        Some(NetSlice::Ipv4(v4)) => (
                            Some(IpAddr::V4(v4.header().source_addr())),
                            Some(IpAddr::V4(v4.header().destination_addr())),
                        ),
                        Some(NetSlice::Ipv6(v6)) => (
                            Some(IpAddr::V6(v6.header().source_addr())),
                            Some(IpAddr::V6(v6.header().destination_addr())),
                        ),
                        _ => (None, None),
                    };
                    remote_ip = if outbound { dst_ip } else { src_ip };

                    match sliced.transport {
                        Some(TransportSlice::Tcp(tcp)) => {
                            proto = FlowProtocol::Tcp;
                            is_tcp_syn = tcp.syn() && !tcp.ack();
                            if outbound {
                                local_port = tcp.source_port();
                                remote_port = tcp.destination_port();
                            } else {
                                local_port = tcp.destination_port();
                                remote_port = tcp.source_port();
                            }
                            if outbound && !tcp.payload().is_empty() {
                                if let Some(rip) = remote_ip {
                                    if let Some(sni) = extract_tls_sni(tcp.payload()) {
                                        sni_found = Some((rip, sni, HostSource::TlsSni));
                                    } else if let Some(host) = extract_http_host(tcp.payload()) {
                                        sni_found = Some((rip, host, HostSource::HttpHost));
                                    }
                                }
                            }
                        }
                        Some(TransportSlice::Udp(udp)) => {
                            proto = FlowProtocol::Udp;
                            if outbound {
                                local_port = udp.source_port();
                                remote_port = udp.destination_port();
                            } else {
                                local_port = udp.destination_port();
                                remote_port = udp.source_port();
                            }
                        }
                        _ => {}
                    }
                }

                // Track negotiated RFC 7323 TCP Window Scale shift from outbound SYN options
                if outbound && is_tcp_syn {
                    if let Some(rip) = remote_ip {
                        if ws_map.len() > 4096 {
                            ws_map.clear();
                        }
                        let ws = extract_tcp_window_scale(pkt).unwrap_or(0);
                        ws_map.insert((local_port, rip, remote_port), ws);
                    }
                }

                let proto_num = proto.ip_proto_num();
                let now_inst = Instant::now();
                let (
                    bypass_lan_shaping,
                    detect_port_scans,
                    auto_block_port_scanners,
                    ask_mode_unknown_apps,
                    allow_lan_discovery,
                    active_profile,
                ) = {
                    let s = ctx.settings.read();
                    (
                        s.bypass_lan_shaping,
                        s.detect_port_scans,
                        s.auto_block_port_scanners,
                        s.ask_mode_unknown_apps,
                        s.allow_lan_discovery,
                        s.active_profile,
                    )
                };
                let (ask_rule_active, has_geo_or_child_rules) = {
                    let r_guard = ctx.rules.read();
                    (
                        r_guard.iter().any(|r| r.enabled && r.action == RuleAction::Ask),
                        r_guard.iter().any(|r| {
                            r.enabled && (!r.remote_countries.is_empty() || r.match_child_processes)
                        }),
                    )
                };
                let ask_active = ask_mode_unknown_apps || ask_rule_active;

                // Inbound Port-Scan / Connection Flood detection at packet layer
                if !outbound && detect_port_scans && local_port > 0 {
                    if let Some(rip) = remote_ip {
                        if !is_non_routable_or_link_local(rip)
                            && (is_tcp_syn || proto == FlowProtocol::Udp)
                        {
                            let now_unix = chrono::Utc::now().timestamp();
                            if let Some(scan_alert) =
                                ctx.alerts.observe_inbound_activity(rip, local_port, now_unix)
                            {
                                let _ = ctx.storage.insert_alert(&scan_alert);
                                if auto_block_port_scanners {
                                    let cidr = match rip {
                                        IpAddr::V4(v4) => format!("{}/32", v4),
                                        IpAddr::V6(v6) => format!("{}/128", v6),
                                    };
                                    let auto_rule = FirewallRule {
                                        id: Uuid::new_v4(),
                                        name: format!("Auto-Block Port Scanner: {}", rip),
                                        enabled: true,
                                        profile_scope: vec![NetworkProfileKind::All],
                                        app_selector: AppSelector::Any,
                                        direction: RuleDirection::Inbound,
                                        action: RuleAction::Block,
                                        protocol: ProtocolFilter::Any,
                                        remote_ips: vec![IpMatch::Cidr { cidr }],
                                        remote_countries: vec![],
                                        remote_ports: vec![],
                                        local_ports: vec![],
                                        match_child_processes: false,
                                        schedule: Some(RuleSchedule {
                                            days_mask: 0x7F,
                                            start_minute: 0,
                                            end_minute: 1440,
                                            expires_at: Some(now_unix + 30 * 60),
                                        }),
                                        priority_order: 15,
                                        created_at: now_unix,
                                    };
                                    if ctx.storage.upsert_rule(&auto_rule).is_ok() {
                                        *ctx.rules.write() = ctx.storage.list_rules();
                                    }
                                    continue;
                                }
                            }
                        }
                    }
                }

                // Resolve owning app_id: fast DashMap lookup, or immediate IP-Helper lookup on TCP SYN / cache miss
                let cached = ctx.port_to_app.get(&(proto_num, local_port)).map(|e| *e.value());
                let cache_stale = match cached {
                    None => true,
                    Some((_, _, _, ts)) => {
                        is_tcp_syn
                            || (proto == FlowProtocol::Udp
                                && now_inst.duration_since(ts) > Duration::from_secs(5))
                    }
                };

                let (mut app_id, priority, dscp_marking) = match cached {
                    Some((aid, p, d, _)) => (aid, p, d),
                    None => (0, TrafficPriority::Normal, false),
                };

                if outbound
                    && (is_tcp_syn || ask_active || has_geo_or_child_rules || sni_found.is_some())
                    && local_port > 0
                    && cache_stale
                {
                    if let Some(pid) = ctx.inspector.find_pid_by_local_port(proto, local_port) {
                        let now_unix = chrono::Utc::now().timestamp();
                        let app = ctx.inspector.resolve_process(pid, now_unix);
                        app_id = app.app_id;
                        ctx.app_identities.insert(app_id, app);
                        ctx.port_to_app.insert(
                            (proto_num, local_port),
                            (app_id, priority, dscp_marking, now_inst),
                        );
                    }
                }

                // Populate Passive Host Cache + Live DNS & Domain Inspector for SNI / HTTP Host
                if let Some((rip, host, src)) = sni_found {
                    ctx.host_cache
                        .insert(rip, host.clone(), src, Duration::from_secs(900));
                    if app_id != 0 {
                        if let Some(app_ref) = ctx.app_identities.get(&app_id) {
                            let src_label = match src {
                                HostSource::TlsSni => "TLS-SNI",
                                HostSource::HttpHost => "HTTP-Host",
                                _ => "Passive",
                            };
                            ctx.dns_proxy
                                .record_passive_lookup(app_ref.value(), &host, rip, src_label);
                        }
                    }
                }

                // NetLimiter-Style True Packet Hold + Real-Time GeoIP Country & Child-Process Rule Enforcement
                if outbound && (ask_active || has_geo_or_child_rules) && app_id != 0 {
                    if let Some(rip) = remote_ip {
                        if !is_non_routable_or_link_local(rip) {
                            if let Some(app_ref) = ctx.app_identities.get(&app_id) {
                                let app = app_ref.value().clone();
                                drop(app_ref);
                                // 1. Check ephemeral AllowOnce / AllowUntilExit / BlockOnce session override first
                                match ctx.hold_mgr.check_session_override(app_id, rip) {
                                    Some(RuleAction::Block) => continue, // Drop cleanly
                                    Some(RuleAction::Allow) => {}        // Proceed to send
                                    _ => {
                                        let now_unix = chrono::Utc::now().timestamp();
                                        let local_now = Local::now();
                                        let geo = ctx.geoip.lookup(rip);
                                        let eval_ctx = RuleEvalContext {
                                            exe_path: &app.exe_path,
                                            service_name: app.service_name.as_deref(),
                                            package_family: app.package_family_name.as_deref(),
                                            parent_exe_path: app.parent_exe_path.as_deref(),
                                            direction: FlowDirection::Outbound,
                                            protocol: proto,
                                            local_port,
                                            remote_ip: rip,
                                            remote_port,
                                            country_code: geo.country_code.as_deref(),
                                            active_profile,
                                            now_unix,
                                            weekday_zero_mon: local_now.weekday().num_days_from_monday(),
                                            minute_of_day: (local_now.hour() * 60 + local_now.minute()) as u16,
                                        };
                                        let matched = {
                                            let r_guard = ctx.rules.read();
                                            evaluate_rules(&r_guard, &eval_ctx)
                                        };
                                        let skip_lan = allow_lan_discovery
                                            && is_private_lan_ip(rip)
                                            && !matches!(matched, Some(ref rm) if rm.action == RuleAction::Ask);
                                        if !skip_lan {
                                            match matched {
                                                Some(ref rm) if rm.action == RuleAction::Block => {
                                                    continue; // Drop blocked packet immediately (incl. GeoIP Country & Child Rules)
                                                }
                                                Some(ref rm) if rm.action == RuleAction::Allow => {
                                                    // Explicitly allowed -> pass through
                                                }
                                                Some(ref rm)
                                                    if rm.action == RuleAction::Ask
                                                        && !is_excluded_from_ask_hold(&app) =>
                                                {
                                                    hold_and_prompt(
                                                        &ctx,
                                                        app,
                                                        proto,
                                                        local_port,
                                                        rip,
                                                        remote_port,
                                                        pkt,
                                                        addr,
                                                    );
                                                    continue; // Held in RAM (no send, no RST!)
                                                }
                                                None if ask_mode_unknown_apps
                                                    && !is_excluded_from_ask_hold(&app) =>
                                                {
                                                    hold_and_prompt(
                                                        &ctx,
                                                        app,
                                                        proto,
                                                        local_port,
                                                        rip,
                                                        remote_port,
                                                        pkt,
                                                        addr,
                                                    );
                                                    continue; // Held in RAM (no send, no RST!)
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Defense-in-depth LAN Shaper / QoS / Quota bypass: if any Local LAN packet reaches
                // the WinDivert worker, immediately re-inject with zero throttling or quota deduction.
                if bypass_lan_shaping && remote_ip.map(is_lan_exempt_ip).unwrap_or(false) {
                    let _ = ctx.runtime.send(&ctx.handle, pkt, &addr);
                    continue;
                }

                let (decision, quota_triggered, down_limit_opt) =
                    ctx.shaper
                        .evaluate_packet(app_id, direction, len, priority, Instant::now());

                if quota_triggered {
                    let _ = ctx.storage.insert_alert(&SecurityAlert {
                        id: Uuid::new_v4(),
                        timestamp: chrono::Utc::now().timestamp(),
                        severity: AlertSeverity::Warning,
                        kind: AlertKind::QuotaExceeded,
                        app_id,
                        app_name: format!("App #{}", app_id),
                        exe_path: String::new(),
                        remote_ip,
                        remote_port: None,
                        hostname: None,
                        country_code: None,
                        message: "Configured data quota reached — applied quota enforcement policy.".into(),
                        resolved: false,
                    });
                }

                if decision == ShapingDecision::Drop {
                    continue;
                }

                let eff_down_limit = down_limit_opt.or_else(|| {
                    if outbound && proto == FlowProtocol::Tcp {
                        ctx.shaper.effective_download_limit_bps(app_id)
                    } else {
                        None
                    }
                });

                let mut modified = false;
                if let Some(limit_bps) = eff_down_limit {
                    if outbound && proto == FlowProtocol::Tcp {
                        let ws_shift = remote_ip
                            .and_then(|rip| ws_map.get(&(local_port, rip, remote_port)).copied())
                            .unwrap_or(6);
                        if clamp_tcp_rwnd_in_packet(pkt, limit_bps, 35.0, ws_shift) {
                            modified = true;
                        }
                    }
                }
                if outbound && dscp_marking && priority != TrafficPriority::Normal {
                    if mark_dscp_in_packet(pkt, priority) {
                        modified = true;
                    }
                }
                if modified {
                    ctx.runtime.recalc_checksums(pkt, &mut addr);
                }

                if let ShapingDecision::Delay(wait) = decision {
                    let capped = wait.min(Duration::from_millis(50));
                    if !capped.is_zero() {
                        let (lock, cv) = &*pacer_state;
                        let mut heap = lock.lock();
                        if heap.len() < 1024 {
                            delay_seq = delay_seq.wrapping_add(1);
                            heap.push(DelayedPkt {
                                release_at: Instant::now() + capped,
                                seq: delay_seq,
                                data: pkt.to_vec(),
                                addr,
                            });
                            cv.notify_one();
                        }
                        // Unthrottled packets never wait behind throttled flows; if the pacer
                        // queue is full (>1024), drop the excess throttled packet cleanly.
                        continue;
                    }
                }

                let _ = ctx.runtime.send(&ctx.handle, pkt, &addr);
            }

            // Wake and cleanly join companion pacer thread before releasing WinDivert handle
            pacer_state.1.notify_all();
            if let Some(pt) = pacer_thread {
                let _ = pt.join();
            }
            info!("WinDivert packet worker thread exited cleanly");
        })
        .ok()
}

#[allow(clippy::too_many_arguments)]
fn hold_and_prompt(
    ctx: &WinDivertWorkerCtx,
    app: AppIdentity,
    proto: FlowProtocol,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    pkt: &[u8],
    addr: packetweir_sys::WinDivertAddress,
) {
    let app_id = app.app_id;
    ctx.hold_mgr.hold_packet(
        app_id,
        HeldPacket {
            five_tuple: (proto.ip_proto_num(), local_port, remote_ip, remote_port),
            direction: FlowDirection::Outbound,
            remote_ip,
            data: pkt.to_vec(),
            addr,
            queued_at: Instant::now(),
        },
    );
    if ctx.alerts.find_pending_prompt_for_app(app_id).is_none()
        && ctx.alerts.list_pending_prompts().len() < 8
    {
        let hostname = ctx
            .host_cache
            .lookup_or_schedule_ptr(remote_ip)
            .map(|(h, _)| h);
        let geo = ctx.geoip.lookup(remote_ip);
        info!(
            "Holding connection from '{}' -> {}:{} ({:?}) pending user confirmation",
            app.display_name, remote_ip, remote_port, proto
        );
        let _ = ctx.alerts.enqueue_interactive_prompt(
            app,
            FlowDirection::Outbound,
            proto,
            remote_ip,
            remote_port,
            hostname,
            geo.country_code,
            geo.asn_org,
            45,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packetweir_proto::StarterPresetKind;

    #[tokio::test]
    async fn engine_smoke_test_collects_live_telemetry_and_handles_requests() {
        let tmp = std::env::temp_dir().join(format!("packetweir_test_{}", Uuid::new_v4()));
        let eng = PacketWeirEngine::start(tmp.clone(), false).await.unwrap();

        match eng.handle_request(IpcRequest::GetSnapshot, false).await {
            IpcResponse::Snapshot { snapshot } => {
                assert!(!snapshot.interfaces.is_empty());
                assert!(!snapshot.flows.is_empty());
                assert!(snapshot.total_flow_count >= snapshot.flows.len());
                assert!(snapshot.flows.len() <= 200);
                assert!(snapshot.apps.iter().all(|a| a.app.icon_png_base64.is_none()));
                assert!(snapshot.status.dns_proxy_active);
                if let Some(first_app) = snapshot.apps.first() {
                    let aid = first_app.app.app_id;
                    match eng
                        .handle_request(IpcRequest::GetAppFlows { app_id: aid }, false)
                        .await
                    {
                        IpcResponse::AppFlows { flows } => {
                            assert!(flows.iter().all(|f| f.app_id == aid));
                        }
                        other => panic!("expected AppFlows, got {:?}", other),
                    }
                    match eng
                        .handle_request(IpcRequest::GetAppIcons { app_ids: vec![aid] }, false)
                        .await
                    {
                        IpcResponse::AppIcons { .. } => {}
                        other => panic!("expected AppIcons, got {:?}", other),
                    }
                }
            }
            other => panic!("expected Snapshot, got {:?}", other),
        }

        // Apply a starter preset and confirm rules persisted
        eng.handle_request(
            IpcRequest::ApplyStarterPreset {
                preset: StarterPresetKind::WindowsTelemetryBlocker,
            },
            false,
        )
        .await;
        match eng.handle_request(IpcRequest::ListRules, false).await {
            IpcResponse::Rules { rules } => assert_eq!(rules.len(), 2),
            other => panic!("expected Rules, got {:?}", other),
        }

        // Test 10-stage Rule Simulator on adblock domain
        match eng
            .handle_request(
                IpcRequest::SimulateConnection {
                    req: SimulationRequest {
                        exe_path: r"C:\Windows\System32\curl.exe".into(),
                        service_name: None,
                        parent_exe_path: None,
                        target_host_or_ip: "ads.doubleclick.net".into(),
                        port: 443,
                        protocol: FlowProtocol::Tcp,
                        direction: FlowDirection::Outbound,
                    },
                },
                false,
            )
            .await
        {
            IpcResponse::Simulation { report } => {
                assert_eq!(report.final_verdict, "block");
                assert!(report.steps.len() >= 8);
            }
            other => panic!("expected Simulation, got {:?}", other),
        }

        // Test Emergency Lockdown & VIP app toggle
        eng.handle_request(IpcRequest::SetLockdownMode { enabled: true }, false)
            .await;
        eng.handle_request(
            IpcRequest::ToggleVipApp {
                exe_path: r"C:\Windows\System32\curl.exe".into(),
                vip: true,
            },
            false,
        )
        .await;
        match eng.handle_request(IpcRequest::GetStatus, false).await {
            IpcResponse::Status { status } => assert!(status.lockdown_mode),
            other => panic!("expected Status, got {:?}", other),
        }
        eng.handle_request(IpcRequest::SetLockdownMode { enabled: false }, false)
            .await;

        // Test Stale / Uninstalled App & Service Scan + Batch Cleanup
        let stale_rule_id = Uuid::new_v4();
        let stale_svc_rule_id = Uuid::new_v4();
        let valid_rule_id = Uuid::new_v4();
        let stale_pol_id = Uuid::new_v4();
        let now_ts = chrono::Utc::now().timestamp();
        eng.handle_request(
            IpcRequest::UpsertRule {
                rule: FirewallRule {
                    id: stale_rule_id,
                    name: "Stale Deleted Exe".into(),
                    enabled: true,
                    profile_scope: vec![NetworkProfileKind::All],
                    app_selector: AppSelector::ExePath {
                        path: r"C:\NonExistent_PW_Smoke_999\removed.exe".into(),
                    },
                    direction: RuleDirection::Outbound,
                    action: RuleAction::Block,
                    protocol: ProtocolFilter::Any,
                    remote_ips: vec![],
                    remote_countries: vec![],
                    remote_ports: vec![],
                    local_ports: vec![],
                    schedule: None,
                    priority_order: 1,
                    match_child_processes: false,
                    created_at: now_ts,
                },
            },
            false,
        )
        .await;
        eng.handle_request(
            IpcRequest::UpsertRule {
                rule: FirewallRule {
                    id: stale_svc_rule_id,
                    name: "Stale Removed Service".into(),
                    enabled: true,
                    profile_scope: vec![NetworkProfileKind::All],
                    app_selector: AppSelector::Service {
                        exe_path: r"C:\Windows\System32\svchost.exe".into(),
                        service_name: "PW_UninstalledSvc_Smoke_999".into(),
                    },
                    direction: RuleDirection::Outbound,
                    action: RuleAction::Block,
                    protocol: ProtocolFilter::Any,
                    remote_ips: vec![],
                    remote_countries: vec![],
                    remote_ports: vec![],
                    local_ports: vec![],
                    schedule: None,
                    priority_order: 1,
                    match_child_processes: false,
                    created_at: now_ts,
                },
            },
            false,
        )
        .await;
        eng.handle_request(
            IpcRequest::UpsertRule {
                rule: FirewallRule {
                    id: valid_rule_id,
                    name: "Valid System Cmd".into(),
                    enabled: true,
                    profile_scope: vec![NetworkProfileKind::All],
                    app_selector: AppSelector::ExePath {
                        path: r"C:\Windows\System32\cmd.exe".into(),
                    },
                    direction: RuleDirection::Outbound,
                    action: RuleAction::Allow,
                    protocol: ProtocolFilter::Any,
                    remote_ips: vec![],
                    remote_countries: vec![],
                    remote_ports: vec![],
                    local_ports: vec![],
                    schedule: None,
                    priority_order: 1,
                    match_child_processes: false,
                    created_at: now_ts,
                },
            },
            false,
        )
        .await;
        eng.handle_request(
            IpcRequest::UpsertPolicy {
                policy: TrafficPolicy {
                    id: stale_pol_id,
                    name: "Stale Policy".into(),
                    enabled: true,
                    app_selector: AppSelector::ExePath {
                        path: r"C:\NonExistent_PW_Smoke_999\removed.exe".into(),
                    },
                    priority: TrafficPriority::Low,
                    dscp_marking: false,
                    max_upload_bps: Some(64 * 1024),
                    max_download_bps: None,
                    quota: None,
                    interface_binding: None,
                    dns_policy: None,
                    match_child_processes: false,
                },
            },
            false,
        )
        .await;

        let scan_report = match eng.handle_request(IpcRequest::ScanStaleTargets, false).await {
            IpcResponse::StaleScan { report } => report,
            other => panic!("expected StaleScan, got {:?}", other),
        };
        assert!(scan_report.stale_rule_ids.contains(&stale_rule_id));
        assert!(scan_report.stale_rule_ids.contains(&stale_svc_rule_id));
        assert!(!scan_report.stale_rule_ids.contains(&valid_rule_id));
        assert!(scan_report.stale_policy_ids.contains(&stale_pol_id));

        match eng
            .handle_request(
                IpcRequest::CleanStaleTargets {
                    req: CleanStaleRequest {
                        rule_ids: vec![stale_rule_id, stale_svc_rule_id],
                        policy_ids: vec![stale_pol_id],
                        whitelist_ids: vec![],
                        vip_paths: vec![],
                    },
                },
                false,
            )
            .await
        {
            IpcResponse::StaleCleaned { result } => {
                assert_eq!(result.deleted_rules, 2);
                assert_eq!(result.deleted_policies, 1);
            }
            other => panic!("expected StaleCleaned, got {:?}", other),
        }
        match eng.handle_request(IpcRequest::ListRules, false).await {
            IpcResponse::Rules { rules } => {
                assert!(rules.iter().any(|r| r.id == valid_rule_id));
                assert!(!rules.iter().any(|r| r.id == stale_rule_id));
                assert!(!rules.iter().any(|r| r.id == stale_svc_rule_id));
            }
            other => panic!("expected Rules, got {:?}", other),
        }

        // Verify Local LAN simulation reports Kernel Fast-Path exemption
        match eng
            .handle_request(
                IpcRequest::SimulateConnection {
                    req: SimulationRequest {
                        exe_path: r"C:\Windows\System32\cmd.exe".into(),
                        service_name: None,
                        parent_exe_path: None,
                        target_host_or_ip: "192.168.2.43".into(),
                        port: 445,
                        protocol: FlowProtocol::Tcp,
                        direction: FlowDirection::Outbound,
                    },
                },
                false,
            )
            .await
        {
            IpcResponse::Simulation { report } => {
                assert_eq!(report.final_verdict, "allow");
                assert!(
                    report.steps.iter().any(|s| s.detail.contains("Kernel Fast-Path")),
                    "expected Stage 9 LAN bypass detail in {:?}",
                    report.steps
                );
            }
            other => panic!("expected Simulation, got {:?}", other),
        }

        eng.shutdown();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn lan_exempt_ip_matches_private_link_local_multicast_only() {
        for lan in [
            "192.168.2.43",
            "10.0.0.5",
            "172.20.1.1",
            "169.254.10.20",
            "239.255.255.250",
            "255.255.255.255",
            "fe80::1",
            "fd12:3456::1",
            "ff02::1",
        ] {
            let ip: IpAddr = lan.parse().unwrap();
            assert!(is_lan_exempt_ip(ip), "expected {} to be LAN-exempt", lan);
        }
        for wan in ["1.1.1.1", "8.8.8.8", "172.32.0.1", "2606:4700:4700::1111"] {
            let ip: IpAddr = wan.parse().unwrap();
            assert!(!is_lan_exempt_ip(ip), "expected {} NOT to be LAN-exempt", wan);
        }
    }
}
