use crate::filter_engine::FilterEngine;
use dashmap::DashMap;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use hickory_resolver::config::{
    NameServerConfig, NameServerConfigGroup, Protocol, ResolverConfig, ResolverOpts,
};
use hickory_resolver::TokioAsyncResolver;
use packetweir_proto::{
    AppDnsPolicy, AppIdentity, BlockReasonKind, BlockedEvent, DnsPolicyMode, DnsQueryLogEntry,
    DnsUpstream, DnsUpstreamKind, FlowProtocol, HostSource, TrafficPolicy,
};
use packetweir_sys::SystemInspector;
use parking_lot::{Mutex, RwLock};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

/// Entry in the 3-tier IP-to-Host resolver cache (Passive DNS > TLS SNI / HTTP Host > Reverse PTR).
#[derive(Debug, Clone)]
pub struct HostCacheEntry {
    pub hostname: String,
    pub source: HostSource,
    pub cached_at: Instant,
    pub ttl: Duration,
}

/// Manages Passive DNS snooping, TLS SNI/HTTP Host insertion, and bounded background Reverse PTR lookups.
pub struct HostResolverCache {
    cache: DashMap<IpAddr, HostCacheEntry>,
    neg_ptr: DashMap<IpAddr, Instant>,
    ptr_tx: mpsc::Sender<IpAddr>,
}

impl HostResolverCache {
    pub fn new() -> Arc<Self> {
        let (ptr_tx, mut ptr_rx) = mpsc::channel::<IpAddr>(512);
        let this = Arc::new(Self {
            cache: DashMap::new(),
            neg_ptr: DashMap::new(),
            ptr_tx,
        });

        let weak_self = Arc::downgrade(&this);
        tokio::spawn(async move {
            let resolver = TokioAsyncResolver::tokio(
                ResolverConfig::cloudflare(),
                ResolverOpts::default(),
            );
            while let Some(ip) = ptr_rx.recv().await {
                let Some(strong) = weak_self.upgrade() else {
                    break;
                };
                if strong.cache.contains_key(&ip) {
                    continue;
                }
                match tokio::time::timeout(Duration::from_secs(2), resolver.reverse_lookup(ip)).await
                {
                    Ok(Ok(lookup)) => {
                        if let Some(name) = lookup.iter().next() {
                            let host = name.to_utf8().trim_end_matches('.').to_ascii_lowercase();
                            if !host.is_empty() {
                                strong.insert(ip, host, HostSource::ReversePtr, Duration::from_secs(600));
                                continue;
                            }
                        }
                        strong.neg_ptr.insert(ip, Instant::now());
                    }
                    _ => {
                        strong.neg_ptr.insert(ip, Instant::now());
                    }
                }
            }
        });

        this
    }

    pub fn insert(&self, ip: IpAddr, hostname: String, source: HostSource, ttl: Duration) {
        let priority = |s: HostSource| match s {
            HostSource::PassiveDns => 4,
            HostSource::TlsSni => 3,
            HostSource::HttpHost => 2,
            HostSource::ReversePtr => 1,
            HostSource::Local => 5,
        };
        if let Some(existing) = self.cache.get(&ip) {
            if existing.cached_at.elapsed() < existing.ttl && priority(existing.source) > priority(source) {
                return;
            }
        }
        self.cache.insert(
            ip,
            HostCacheEntry {
                hostname,
                source,
                cached_at: Instant::now(),
                ttl,
            },
        );
    }

    pub fn lookup_or_schedule_ptr(&self, ip: IpAddr) -> Option<(String, HostSource)> {
        if ip.is_loopback() {
            return Some(("localhost".to_string(), HostSource::Local));
        }
        if ip.is_unspecified() {
            return None;
        }
        if let Some(entry) = self.cache.get(&ip) {
            if entry.cached_at.elapsed() < entry.ttl {
                return Some((entry.hostname.clone(), entry.source));
            }
        }
        // Schedule non-blocking background PTR lookup if not negatively cached recently
        let should_query = self
            .neg_ptr
            .get(&ip)
            .map(|t| t.elapsed() > Duration::from_secs(300))
            .unwrap_or(true);
        if should_query {
            let _ = self.ptr_tx.try_send(ip);
        }
        None
    }

    /// Evicts expired passive DNS and negative PTR entries and caps table growth for 24/7 uptime.
    pub fn prune_expired(&self) {
        self.cache.retain(|_, v| v.cached_at.elapsed() < v.ttl);
        self.neg_ptr
            .retain(|_, ts| ts.elapsed() < Duration::from_secs(600));
        if self.cache.len() > 8192 {
            self.cache
                .retain(|_, v| v.cached_at.elapsed() < Duration::from_secs(300));
            if self.cache.len() > 8192 {
                self.cache.clear();
            }
        }
        if self.neg_ptr.len() > 8192 {
            self.neg_ptr.clear();
        }
    }
}

pub type BlockedEventCallback = Arc<dyn Fn(BlockedEvent) + Send + Sync>;

/// Local Per-App & Split DNS Proxy supporting UDP, TCP, DoT, and DoH upstreams,
/// integrated with Brave Adblock / Hosts filtering and Passive DNS caching.
pub struct PerAppDnsProxy {
    filter_engine: Arc<FilterEngine>,
    host_cache: Arc<HostResolverCache>,
    inspector: Arc<SystemInspector>,
    global_policy: RwLock<AppDnsPolicy>,
    app_policies: RwLock<Vec<TrafficPolicy>>,
    resolver_cache: DashMap<String, Arc<TokioAsyncResolver>>,
    on_blocked: RwLock<Option<BlockedEventCallback>>,
    query_log: Mutex<VecDeque<DnsQueryLogEntry>>,
    next_log_id: AtomicU64,
    passive_dedup: DashMap<(u64, String), Instant>,
}

impl PerAppDnsProxy {
    pub fn new(
        filter_engine: Arc<FilterEngine>,
        host_cache: Arc<HostResolverCache>,
        inspector: Arc<SystemInspector>,
        global_policy: AppDnsPolicy,
    ) -> Arc<Self> {
        Arc::new(Self {
            filter_engine,
            host_cache,
            inspector,
            global_policy: RwLock::new(global_policy),
            app_policies: RwLock::new(Vec::new()),
            resolver_cache: DashMap::new(),
            on_blocked: RwLock::new(None),
            query_log: Mutex::new(VecDeque::with_capacity(512)),
            next_log_id: AtomicU64::new(0),
            passive_dedup: DashMap::new(),
        })
    }

    fn push_query_log(&self, mut entry: DnsQueryLogEntry) {
        entry.id = self.next_log_id.fetch_add(1, Ordering::Relaxed) + 1;
        let mut log = self.query_log.lock();
        log.push_front(entry);
        while log.len() > 500 {
            log.pop_back();
        }
    }

    /// Records a passive domain discovery (e.g., TLS SNI or HTTP Host) into the live DNS Inspector
    /// with 10-second per-(app, domain) deduplication.
    pub fn record_passive_lookup(
        &self,
        app: &AppIdentity,
        domain: &str,
        ip: IpAddr,
        source: &str,
    ) {
        let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if dom.is_empty() {
            return;
        }
        let now_inst = Instant::now();
        let key = (app.app_id, dom.clone());
        if let Some(prev) = self.passive_dedup.get(&key) {
            if now_inst.duration_since(*prev) < Duration::from_secs(10) {
                return;
            }
        }
        if self.passive_dedup.len() > 2048 {
            self.passive_dedup
                .retain(|_, ts| now_inst.duration_since(*ts) < Duration::from_secs(30));
        }
        self.passive_dedup.insert(key, now_inst);

        self.push_query_log(DnsQueryLogEntry {
            id: 0,
            timestamp: chrono::Utc::now().timestamp(),
            app_id: app.app_id,
            app_name: app.display_name.clone(),
            exe_path: app.exe_path.clone(),
            domain: dom,
            qtype: source.to_string(),
            status: "allowed".to_string(),
            answers: vec![ip.to_string()],
            latency_ms: 0,
            upstream: format!("Passive ({})", source),
        });
    }

    pub fn list_recent_queries(&self, limit: usize) -> Vec<DnsQueryLogEntry> {
        self.query_log
            .lock()
            .iter()
            .take(limit.clamp(1, 500))
            .cloned()
            .collect()
    }

    pub fn clear_queries(&self) {
        self.query_log.lock().clear();
        self.passive_dedup.clear();
    }

    pub fn set_blocked_callback(&self, cb: BlockedEventCallback) {
        *self.on_blocked.write() = Some(cb);
    }

    pub fn update_policies(&self, global_policy: AppDnsPolicy, policies: Vec<TrafficPolicy>) {
        *self.global_policy.write() = global_policy;
        *self.app_policies.write() = policies;
    }

    /// Starts the local UDP DNS listener on `bind_addr` (e.g., `127.0.0.1:15353` or `127.0.0.1:0` in tests).
    /// Returns the actual bound `SocketAddr` and a shutdown sender.
    pub async fn start_udp(
        self: &Arc<Self>,
        bind_addr: SocketAddr,
    ) -> anyhow::Result<(SocketAddr, tokio::sync::oneshot::Sender<()>)> {
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let local_addr = socket.local_addr()?;
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let proxy = Arc::clone(self);

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            info!("Per-App Split DNS Proxy listening on udp://{}", local_addr);
            loop {
                tokio::select! {
                    _ = &mut stop_rx => {
                        info!("Per-App Split DNS Proxy stopped");
                        break;
                    }
                    recv = socket.recv_from(&mut buf) => {
                        match recv {
                            Ok((len, peer)) => {
                                let packet = buf[..len].to_vec();
                                let sock = Arc::clone(&socket);
                                let proxy_clone = Arc::clone(&proxy);
                                tokio::spawn(async move {
                                    if let Some(reply) = proxy_clone.handle_dns_query(&packet, peer).await {
                                        let _ = sock.send_to(&reply, peer).await;
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("DNS Proxy UDP recv error: {}", e);
                            }
                        }
                    }
                }
            }
        });

        Ok((local_addr, stop_tx))
    }

    /// Core DNS query pipeline:
    /// 1) Parse DNS question
    /// 2) Attribute local socket port -> PID -> AppIdentity
    /// 3) Select App-specific DNS Policy (Split Domain -> App Upstream -> Global Upstream)
    /// 4) Evaluate Adblock / Hosts Filter Lists (returning 0.0.0.0 / :: if blocked + logging BlockedEvent)
    /// 5) Resolve upstream via UDP/TCP/DoT/DoH & store returned A/AAAA records in Passive DNS Cache
    pub async fn handle_dns_query(&self, raw_query: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
        let started = Instant::now();
        let req = Message::from_bytes(raw_query).ok()?;
        let query = req.queries().first()?.clone();
        let qname = query.name().to_utf8().trim_end_matches('.').to_ascii_lowercase();
        let qtype = query.query_type();
        let qtype_str = format!("{:?}", qtype);

        // Attribute query to local process via local UDP port table
        let now = chrono::Utc::now().timestamp();
        let pid = self.inspector.find_pid_by_local_udp_port(peer.port()).unwrap_or(0);
        let app = self.inspector.resolve_process(pid, now);

        // Select matching per-app DNS policy (if any)
        let effective_policy = self.resolve_effective_dns_policy(&app.exe_path, app.service_name.as_deref(), app.package_family_name.as_deref());

        // Adblock / Filter List check (unless app opted to bypass adblock)
        if !effective_policy.bypass_adblock {
            if let Some(hit) = self.filter_engine.check_domain(
                &qname,
                &app.exe_path,
                app.service_name.as_deref(),
                app.package_family_name.as_deref(),
            ) {
                debug!("DNS blocked '{}' for {} by list '{}'", qname, app.display_name, hit.list_name);
                self.push_query_log(DnsQueryLogEntry {
                    id: 0,
                    timestamp: now,
                    app_id: app.app_id,
                    app_name: app.display_name.clone(),
                    exe_path: app.exe_path.clone(),
                    domain: qname.clone(),
                    qtype: qtype_str,
                    status: "blocked".to_string(),
                    answers: vec!["0.0.0.0".to_string()],
                    latency_ms: started.elapsed().as_millis() as u32,
                    upstream: format!("Filter: {}", hit.list_name),
                });
                if let Some(cb) = self.on_blocked.read().as_ref() {
                    cb(BlockedEvent {
                        id: 0,
                        timestamp: now,
                        app_id: app.app_id,
                        app_name: app.display_name.clone(),
                        exe_path: app.exe_path.clone(),
                        target: qname.clone(),
                        remote_ip: None,
                        port: 53,
                        protocol: FlowProtocol::Udp,
                        reason_kind: BlockReasonKind::FilterList,
                        source_name: hit.list_name.clone(),
                        source_id: Some(hit.list_id.to_string()),
                    });
                }
                return build_sinkhole_response(&req, &query);
            }
        }

        // Choose upstream (Split Domain suffix match -> App Custom Upstreams -> Global Upstreams)
        let chosen_upstream = select_upstream(&effective_policy, &qname);
        let upstream_label = chosen_upstream
            .as_ref()
            .map(|u| u.name.clone())
            .unwrap_or_else(|| "Cloudflare DoH".to_string());
        let resolver = self.get_or_build_resolver(chosen_upstream.as_ref());

        // Forward lookup
        let mut resp = Message::new();
        resp.set_id(req.id());
        resp.set_message_type(MessageType::Response);
        resp.set_op_code(req.op_code());
        resp.set_recursion_desired(req.recursion_desired());
        resp.set_recursion_available(true);
        resp.add_query(query.clone());

        let mut answers = Vec::new();
        let status: &str;

        match tokio::time::timeout(
            Duration::from_secs(4),
            resolver.lookup(query.name().clone(), qtype),
        )
        .await
        {
            Ok(Ok(lookup)) => {
                status = "allowed";
                resp.set_response_code(ResponseCode::NoError);
                for rdata in lookup.iter() {
                    // Populate Passive DNS Cache for A / AAAA records!
                    match rdata {
                        RData::A(v4) => {
                            answers.push(v4.0.to_string());
                            self.host_cache.insert(
                                IpAddr::V4(v4.0),
                                qname.clone(),
                                HostSource::PassiveDns,
                                Duration::from_secs(900),
                            );
                        }
                        RData::AAAA(v6) => {
                            answers.push(v6.0.to_string());
                            self.host_cache.insert(
                                IpAddr::V6(v6.0),
                                qname.clone(),
                                HostSource::PassiveDns,
                                Duration::from_secs(900),
                            );
                        }
                        other => {
                            if answers.len() < 4 {
                                answers.push(other.to_string());
                            }
                        }
                    }
                    let mut rec = Record::from_rdata(query.name().clone(), 120, rdata.clone());
                    rec.set_dns_class(query.query_class());
                    resp.add_answer(rec);
                }
            }
            Ok(Err(_)) => {
                status = "nxdomain";
                resp.set_response_code(ResponseCode::NXDomain);
            }
            Err(_) => {
                status = "error";
                resp.set_response_code(ResponseCode::ServFail);
            }
        }

        self.push_query_log(DnsQueryLogEntry {
            id: 0,
            timestamp: now,
            app_id: app.app_id,
            app_name: app.display_name,
            exe_path: app.exe_path,
            domain: qname,
            qtype: qtype_str,
            status: status.to_string(),
            answers,
            latency_ms: started.elapsed().as_millis() as u32,
            upstream: upstream_label,
        });

        resp.to_bytes().ok()
    }

    fn resolve_effective_dns_policy(
        &self,
        exe_path: &str,
        service_name: Option<&str>,
        package_family: Option<&str>,
    ) -> AppDnsPolicy {
        let policies = self.app_policies.read();
        for p in policies.iter().filter(|p| p.enabled) {
            if p.app_selector.matches(exe_path, service_name, package_family) {
                if let Some(dns) = &p.dns_policy {
                    if dns.mode == DnsPolicyMode::Custom {
                        return dns.clone();
                    }
                }
            }
        }
        self.global_policy.read().clone()
    }

    fn get_or_build_resolver(&self, upstream: Option<&DnsUpstream>) -> Arc<TokioAsyncResolver> {
        let key = upstream
            .map(|u| format!("{:?}:{}", u.kind, u.endpoint))
            .unwrap_or_else(|| "default_cloudflare".to_string());

        if let Some(r) = self.resolver_cache.get(&key) {
            return Arc::clone(&*r);
        }

        let cfg = match upstream {
            Some(u) => build_resolver_config(u),
            None => ResolverConfig::cloudflare(),
        };
        let mut opts = ResolverOpts::default();
        opts.timeout = Duration::from_secs(3);
        opts.attempts = 2;
        opts.cache_size = 2048;

        let resolver = Arc::new(TokioAsyncResolver::tokio(cfg, opts));
        self.resolver_cache.insert(key, Arc::clone(&resolver));
        resolver
    }
}

fn select_upstream(policy: &AppDnsPolicy, domain: &str) -> Option<DnsUpstream> {
    for split in &policy.split_domains {
        let suffix = split.domain_suffix.trim().trim_start_matches('.').to_ascii_lowercase();
        if !suffix.is_empty() && (domain == suffix || domain.ends_with(&format!(".{}", suffix))) {
            return Some(split.upstream.clone());
        }
    }
    policy.upstreams.first().cloned()
}

fn build_resolver_config(u: &DnsUpstream) -> ResolverConfig {
    let mut cfg = ResolverConfig::new();
    match u.kind {
        DnsUpstreamKind::Udp => {
            if let Ok(sa) = u.endpoint.parse::<SocketAddr>() {
                cfg.add_name_server(NameServerConfig::new(sa, Protocol::Udp));
                return cfg;
            }
            if let Ok(ip) = u.endpoint.parse::<IpAddr>() {
                cfg.add_name_server(NameServerConfig::new(SocketAddr::new(ip, 53), Protocol::Udp));
                return cfg;
            }
        }
        DnsUpstreamKind::Tcp => {
            if let Ok(sa) = u.endpoint.parse::<SocketAddr>() {
                cfg.add_name_server(NameServerConfig::new(sa, Protocol::Tcp));
                return cfg;
            }
        }
        DnsUpstreamKind::DoT => {
            let ip = u.bootstrap_ip.unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
            let dns_name = u
                .endpoint
                .trim_start_matches("tls://")
                .split(':')
                .next()
                .unwrap_or("cloudflare-dns.com")
                .to_string();
            let group = NameServerConfigGroup::from_ips_tls(&[ip], 853, dns_name, true);
            return ResolverConfig::from_parts(None, vec![], group);
        }
        DnsUpstreamKind::DoH => {
            let ip = u.bootstrap_ip.unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
            let host = u
                .endpoint
                .trim_start_matches("https://")
                .split('/')
                .next()
                .unwrap_or("cloudflare-dns.com")
                .to_string();
            let group = NameServerConfigGroup::from_ips_https(&[ip], 443, host, true);
            return ResolverConfig::from_parts(None, vec![], group);
        }
    }
    ResolverConfig::cloudflare()
}

fn build_sinkhole_response(req: &Message, query: &hickory_proto::op::Query) -> Option<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(req.op_code());
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(ResponseCode::NoError);
    resp.add_query(query.clone());

    match query.query_type() {
        RecordType::A => {
            let rec = Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::UNSPECIFIED)),
            );
            resp.add_answer(rec);
        }
        RecordType::AAAA => {
            let rec = Record::from_rdata(
                query.name().clone(),
                60,
                RData::AAAA(hickory_proto::rr::rdata::AAAA(Ipv6Addr::UNSPECIFIED)),
            );
            resp.add_answer(rec);
        }
        _ => {
            resp.set_response_code(ResponseCode::NXDomain);
        }
    }
    resp.to_bytes().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use std::str::FromStr;

    #[tokio::test]
    async fn local_dns_proxy_sinkholes_adblock_domains_over_real_udp() {
        let filter = Arc::new(FilterEngine::new());
        let host_cache = HostResolverCache::new();
        let inspector = Arc::new(SystemInspector::new());
        let proxy = PerAppDnsProxy::new(filter, host_cache, inspector, AppDnsPolicy::default());

        let (addr, stop_tx) = proxy
            .start_udp("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut msg = Message::new();
        msg.set_id(0x1337);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(
            Name::from_str("ads.doubleclick.net.").unwrap(),
            RecordType::A,
        ));
        let wire = msg.to_bytes().unwrap();
        client.send_to(&wire, addr).await.unwrap();

        let mut resp_buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut resp_buf))
            .await
            .unwrap()
            .unwrap();
        let resp = Message::from_bytes(&resp_buf[..n]).unwrap();
        assert_eq!(resp.id(), 0x1337);
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1);
        match resp.answers()[0].data() {
            Some(RData::A(a)) => assert_eq!(a.0, Ipv4Addr::UNSPECIFIED),
            other => panic!("expected sinkhole 0.0.0.0 A record, got {:?}", other),
        }

        let logged = proxy.list_recent_queries(10);
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].domain, "ads.doubleclick.net");
        assert_eq!(logged[0].status, "blocked");

        let _ = stop_tx.send(());
    }
}
