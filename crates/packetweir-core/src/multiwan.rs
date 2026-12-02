use dashmap::DashMap;
use packetweir_proto::{
    AlertKind, AlertSeverity, InterfaceBinding, InterfaceFailMode, InterfaceKind,
    NetworkInterfaceInfo, SecurityAlert,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::{debug, info, warn};
use uuid::Uuid;

// Windows WinSock options for forcing egress interface without altering global OS routing table
const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;
const IP_UNICAST_IF: i32 = 31;
const IPV6_UNICAST_IF: i32 = 31;

#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(
        s: usize,
        level: i32,
        optname: i32,
        optval: *const u8,
        optlen: i32,
    ) -> i32;
}

/// Binds a `socket2::Socket` strictly to the given Windows interface index (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`)
/// and optionally to the interface's local source IP address.
///
/// NOTE (Windows WinSock Quirk):
/// - `IP_UNICAST_IF` (IPv4) requires **network byte order** (`if_index.to_be()`).
/// - `IPV6_UNICAST_IF` (IPv6) requires **host byte order** (`if_index`).
pub fn configure_socket_for_interface(
    socket: &Socket,
    is_ipv6: bool,
    if_index: u32,
    local_bind_ip: Option<IpAddr>,
) -> anyhow::Result<()> {
    let raw = socket.as_raw_socket() as usize;
    if is_ipv6 {
        let idx_host = if_index;
        let rc = unsafe {
            setsockopt(
                raw,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                (&idx_host as *const u32) as *const u8,
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc != 0 {
            anyhow::bail!(
                "setsockopt(IPV6_UNICAST_IF={}) failed: {}",
                if_index,
                std::io::Error::last_os_error()
            );
        }
    } else {
        let idx_be = if_index.to_be();
        let rc = unsafe {
            setsockopt(
                raw,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&idx_be as *const u32) as *const u8,
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc != 0 {
            anyhow::bail!(
                "setsockopt(IP_UNICAST_IF={}) failed: {}",
                if_index,
                std::io::Error::last_os_error()
            );
        }
    }

    if let Some(ip) = local_bind_ip {
        socket.bind(&SocketAddr::new(ip, 0).into())?;
    }
    Ok(())
}

/// Creates a non-blocking `tokio::net::TcpStream` forced out of a specific Windows network interface.
pub async fn connect_tcp_via_interface(
    target: SocketAddr,
    if_index: u32,
    local_bind_ip: Option<IpAddr>,
) -> anyhow::Result<TcpStream> {
    let domain = if target.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    configure_socket_for_interface(&sock, target.is_ipv6(), if_index, local_bind_ip)?;

    let std_sock = tokio::net::TcpSocket::from_std_stream(sock.into());
    let stream = std_sock.connect(target).await?;
    Ok(stream)
}

/// Creates a bound `tokio::net::UdpSocket` forced out of a specific Windows network interface.
pub fn bind_udp_via_interface(
    is_ipv6: bool,
    if_index: u32,
    local_bind_ip: Option<IpAddr>,
) -> anyhow::Result<UdpSocket> {
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    let bind_ip = local_bind_ip.unwrap_or_else(|| {
        if is_ipv6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
    });
    configure_socket_for_interface(&sock, is_ipv6, if_index, Some(bind_ip))?;
    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

#[derive(Debug, Clone)]
pub struct NatRedirectTarget {
    pub app_id: u64,
    pub original_dst: SocketAddr,
    pub binding: InterfaceBinding,
}

#[derive(Debug, Clone)]
pub struct InterfaceHealthState {
    pub if_index: u32,
    pub luid: u64,
    pub name: String,
    pub oper_up: bool,
    pub degraded_reason: Option<String>,
    pub primary_ipv4: Option<IpAddr>,
    pub primary_ipv6: Option<IpAddr>,
}

/// Coordinates Multi-Interface per-app routing, transparent local TCP relay via `IP_UNICAST_IF`,
/// live per-NIC latency/jitter/loss probing, and `StrictKillSwitch` vs `AutoFailover` health monitoring.
pub struct MultiWanRouter {
    /// Active NAT mapping keyed by client ephemeral port when WinDivert redirects a bound app flow.
    nat_table: DashMap<u16, NatRedirectTarget>,
    /// Latest known health snapshot of each Windows NIC keyed by `interface_index`.
    nic_health: DashMap<u32, InterfaceHealthState>,
    /// Tracks whether an app's binding is currently in failover state so alerts fire on transitions only.
    failover_active: DashMap<u64, bool>,
    /// Rolling per-NIC quality probe statistics: `(avg_latency_ms, jitter_ms, loss_pct, last_8_samples)`.
    probe_stats: DashMap<u32, (Option<u32>, Option<u32>, f32, VecDeque<Option<u32>>)>,
}

impl Default for MultiWanRouter {
    fn default() -> Self {
        Self {
            nat_table: DashMap::new(),
            nic_health: DashMap::new(),
            failover_active: DashMap::new(),
            probe_stats: DashMap::new(),
        }
    }
}

impl MultiWanRouter {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn register_nat_redirect(&self, client_port: u16, target: NatRedirectTarget) {
        if self.nat_table.len() > 4096 {
            self.nat_table.clear();
        }
        self.nat_table.insert(client_port, target);
    }

    /// Probes every UP non-loopback network interface concurrently via `IP_UNICAST_IF` TCP handshake
    /// (`1.1.1.1:53`, fallback `8.8.8.8:53`) to measure live RTT latency, jitter, and packet loss.
    pub async fn probe_interfaces_once(&self, interfaces: &[NetworkInterfaceInfo]) {
        let primary_target: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let fallback_target: SocketAddr = "8.8.8.8:53".parse().unwrap();

        let mut tasks = Vec::new();
        for nic in interfaces {
            if !nic.oper_up || nic.if_type == InterfaceKind::Loopback {
                continue;
            }
            let primary_v4 = nic.ipv4_addrs.first().and_then(|s| s.parse::<IpAddr>().ok());
            if primary_v4.is_none() {
                continue;
            }
            let if_index = nic.if_index;
            tasks.push(tokio::spawn(async move {
                let start = Instant::now();
                let ok1 = tokio::time::timeout(
                    Duration::from_millis(1200),
                    connect_tcp_via_interface(primary_target, if_index, primary_v4),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
                if ok1 {
                    let rtt = (start.elapsed().as_millis() as u32).max(1);
                    return (if_index, Some(rtt));
                }
                let start2 = Instant::now();
                let ok2 = tokio::time::timeout(
                    Duration::from_millis(900),
                    connect_tcp_via_interface(fallback_target, if_index, primary_v4),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
                if ok2 {
                    let rtt = (start2.elapsed().as_millis() as u32).max(1);
                    (if_index, Some(rtt))
                } else {
                    (if_index, None)
                }
            }));
        }

        for handle in tasks {
            if let Ok((if_index, sample)) = handle.await {
                let mut entry = self
                    .probe_stats
                    .entry(if_index)
                    .or_insert_with(|| (None, None, 0.0, VecDeque::with_capacity(8)));
                entry.3.push_back(sample);
                while entry.3.len() > 8 {
                    entry.3.pop_front();
                }

                let total = entry.3.len().max(1);
                let ok_vals: Vec<u32> = entry.3.iter().filter_map(|v| *v).collect();
                let loss_pct = ((total - ok_vals.len()) as f32 / total as f32) * 100.0;

                let avg_lat = if ok_vals.is_empty() {
                    None
                } else {
                    let sum: u64 = ok_vals.iter().map(|&x| x as u64).sum();
                    Some((sum / ok_vals.len() as u64) as u32)
                };

                let jitter = if ok_vals.len() >= 2 {
                    let diffs: u64 = ok_vals
                        .windows(2)
                        .map(|w| w[0].abs_diff(w[1]) as u64)
                        .sum();
                    Some((diffs / (ok_vals.len() - 1) as u64) as u32)
                } else if ok_vals.len() == 1 {
                    Some(0)
                } else {
                    None
                };

                entry.0 = avg_lat;
                entry.1 = jitter;
                entry.2 = (loss_pct * 10.0).round() / 10.0;
            }
        }
    }

    /// Populates `latency_ms`, `jitter_ms`, and `packet_loss_pct` on an interface list from cached probe stats.
    pub fn enrich_interface_metrics(&self, interfaces: &mut [NetworkInterfaceInfo]) {
        for nic in interfaces.iter_mut() {
            if let Some(stat) = self.probe_stats.get(&nic.if_index) {
                nic.latency_ms = stat.0;
                nic.jitter_ms = stat.1;
                nic.packet_loss_pct = stat.2;
            }
        }
    }

    /// Updates NIC health states from the latest `SystemInspector::enumerate_interfaces()` snapshot
    /// (optionally degrading NICs exceeding latency/packet-loss thresholds when `smart_quality_failover` is enabled)
    /// and returns any Failover / Kill-Switch state transition alerts.
    pub fn update_interface_health(
        &self,
        interfaces: &[NetworkInterfaceInfo],
        bound_apps: &[(u64, String, String, InterfaceBinding)],
        smart_quality_failover: bool,
        max_lat_ms: u32,
        max_loss_pct: f32,
    ) -> Vec<SecurityAlert> {
        self.nic_health.clear();
        for nic in interfaces {
            let primary_ipv4 = nic.ipv4_addrs.first().and_then(|s| s.parse().ok());
            let primary_ipv6 = nic.ipv6_addrs.first().and_then(|s| s.parse().ok());
            let degraded_reason = if smart_quality_failover {
                if let Some(lat) = nic.latency_ms {
                    if lat >= max_lat_ms {
                        Some(format!("high latency {}ms >= {}ms", lat, max_lat_ms))
                    } else if nic.packet_loss_pct >= max_loss_pct {
                        Some(format!("packet loss {:.1}% >= {:.1}%", nic.packet_loss_pct, max_loss_pct))
                    } else {
                        None
                    }
                } else if nic.packet_loss_pct >= max_loss_pct && nic.packet_loss_pct > 0.0 {
                    Some(format!("packet loss {:.1}% >= {:.1}%", nic.packet_loss_pct, max_loss_pct))
                } else {
                    None
                }
            } else {
                None
            };
            let is_healthy = nic.oper_up
                && (primary_ipv4.is_some() || primary_ipv6.is_some())
                && degraded_reason.is_none();
            self.nic_health.insert(
                nic.if_index,
                InterfaceHealthState {
                    if_index: nic.if_index,
                    luid: nic.luid,
                    name: nic.friendly_name.clone(),
                    oper_up: is_healthy,
                    degraded_reason,
                    primary_ipv4,
                    primary_ipv6,
                },
            );
        }

        let mut alerts = Vec::new();
        let now = chrono::Utc::now().timestamp();

        for (app_id, app_name, exe_path, binding) in bound_apps {
            let health_entry = self.nic_health.get(&binding.interface_index);
            let nic_up = health_entry.as_ref().map(|h| h.oper_up).unwrap_or(false);
            let reason_tag = health_entry
                .as_ref()
                .and_then(|h| h.degraded_reason.clone())
                .unwrap_or_else(|| "went DOWN".to_string());
            drop(health_entry);
            let was_failed = self.failover_active.get(app_id).map(|v| *v).unwrap_or(false);

            if !nic_up && !was_failed {
                self.failover_active.insert(*app_id, true);
                let (sev, msg) = match binding.fail_mode {
                    InterfaceFailMode::StrictKillSwitch => (
                        AlertSeverity::Critical,
                        format!(
                            "Pinned interface '{}' {} — Strict Kill-Switch active for {} (traffic blocked to prevent leak)",
                            binding.interface_name, reason_tag, app_name
                        ),
                    ),
                    InterfaceFailMode::AutoFailover => (
                        AlertSeverity::Warning,
                        format!(
                            "Pinned interface '{}' {} — Auto-Failover rerouting {} to primary default interface",
                            binding.interface_name, reason_tag, app_name
                        ),
                    ),
                };
                alerts.push(SecurityAlert {
                    id: Uuid::new_v4(),
                    timestamp: now,
                    severity: sev,
                    kind: AlertKind::InterfaceFailover,
                    app_id: *app_id,
                    app_name: app_name.clone(),
                    exe_path: exe_path.clone(),
                    remote_ip: None,
                    remote_port: None,
                    hostname: None,
                    country_code: None,
                    message: msg,
                    resolved: false,
                });
            } else if nic_up && was_failed {
                self.failover_active.insert(*app_id, false);
                alerts.push(SecurityAlert {
                    id: Uuid::new_v4(),
                    timestamp: now,
                    severity: AlertSeverity::Info,
                    kind: AlertKind::InterfaceFailover,
                    app_id: *app_id,
                    app_name: app_name.clone(),
                    exe_path: exe_path.clone(),
                    remote_ip: None,
                    remote_port: None,
                    hostname: None,
                    country_code: None,
                    message: format!(
                        "Pinned interface '{}' RECOVERED — restored dedicated routing for {}",
                        binding.interface_name, app_name
                    ),
                    resolved: false,
                });
            }
        }
        alerts
    }

    pub fn is_app_failed_over(&self, app_id: u64) -> bool {
        self.failover_active.get(&app_id).map(|v| *v).unwrap_or(false)
    }

    /// Resolves effective route target for a pinned app given current interface health:
    /// - `Ok(Some((if_index, local_ip)))`: route strictly out bound interface
    /// - `Ok(None)`: AutoFailover engaged -> route via OS default gateway
    /// - `Err(_)`: StrictKillSwitch engaged -> refuse connection
    pub fn resolve_route(
        &self,
        binding: &InterfaceBinding,
        dst_is_ipv6: bool,
    ) -> Result<Option<(u32, Option<IpAddr>)>, &'static str> {
        if let Some(health) = self.nic_health.get(&binding.interface_index) {
            if health.oper_up {
                let bind_ip = if dst_is_ipv6 {
                    health.primary_ipv6
                } else {
                    health.primary_ipv4
                };
                return Ok(Some((health.if_index, bind_ip)));
            }
        }
        match binding.fail_mode {
            InterfaceFailMode::StrictKillSwitch => Err("StrictKillSwitch: pinned interface is DOWN"),
            InterfaceFailMode::AutoFailover => Ok(None),
        }
    }

    /// Starts the local transparent TCP relay listener (`127.0.0.1:0` or configured port).
    /// Flows diverted into this port are forwarded upstream strictly over the app's assigned interface.
    pub async fn start_tcp_relay(
        self: &Arc<Self>,
        bind_addr: SocketAddr,
    ) -> anyhow::Result<(SocketAddr, tokio::sync::oneshot::Sender<()>)> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let router = Arc::clone(self);

        tokio::spawn(async move {
            info!("Multi-Interface Transparent TCP Relay listening on tcp://{}", local_addr);
            loop {
                tokio::select! {
                    _ = &mut stop_rx => {
                        info!("Multi-Interface TCP Relay stopped");
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut inbound, peer)) => {
                                let r = Arc::clone(&router);
                                tokio::spawn(async move {
                                    let Some((_, target)) = r.nat_table.remove(&peer.port()) else {
                                        debug!("Multi-Interface Relay received unmapped peer {}", peer);
                                        return;
                                    };
                                    match r.resolve_route(&target.binding, target.original_dst.is_ipv6()) {
                                        Ok(Some((if_idx, bind_ip))) => {
                                            if let Ok(mut outbound) = connect_tcp_via_interface(target.original_dst, if_idx, bind_ip).await {
                                                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                                            }
                                        }
                                        Ok(None) => {
                                            // AutoFailover -> default OS route
                                            if let Ok(mut outbound) = TcpStream::connect(target.original_dst).await {
                                                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                                            }
                                        }
                                        Err(reason) => {
                                            warn!("Dropping redirected connection to {}: {}", target.original_dst, reason);
                                        }
                                    }
                                });
                            }
                            Err(e) => warn!("Multi-Interface Relay accept error: {}", e),
                        }
                    }
                }
            }
        });

        Ok((local_addr, stop_tx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_and_auto_failover_transitions_behave_accurately() {
        let router = MultiWanRouter::new();
        let nic_down = NetworkInterfaceInfo {
            if_index: 9,
            luid: 12345,
            friendly_name: "5G Hotspot".into(),
            description: "USB Tethering".into(),
            if_type: InterfaceKind::Cellular,
            oper_up: false,
            is_metered: true,
            is_default_route: false,
            ipv4_addrs: vec![],
            ipv6_addrs: vec![],
            gateways: vec![],
            link_speed_bps: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_rate_bps: 0,
            tx_rate_bps: 0,
            latency_ms: None,
            jitter_ms: None,
            packet_loss_pct: 100.0,
        };
        let ks_binding = InterfaceBinding {
            interface_luid: 12345,
            interface_index: 9,
            interface_name: "5G Hotspot".into(),
            fail_mode: InterfaceFailMode::StrictKillSwitch,
            currently_failed_over: false,
        };
        let fo_binding = InterfaceBinding {
            fail_mode: InterfaceFailMode::AutoFailover,
            ..ks_binding.clone()
        };

        let alerts = router.update_interface_health(
            &[nic_down],
            &[(100, "qbittorrent.exe".into(), r"C:\qbt.exe".into(), ks_binding.clone())],
            false,
            350,
            25.0,
        );
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, AlertSeverity::Critical);
        assert!(router.resolve_route(&ks_binding, false).is_err());
        assert_eq!(router.resolve_route(&fo_binding, false).unwrap(), None);

        // Now bring NIC back UP with healthy latency
        let mut nic_up = NetworkInterfaceInfo {
            if_index: 9,
            luid: 12345,
            friendly_name: "5G Hotspot".into(),
            description: "USB Tethering".into(),
            if_type: InterfaceKind::Cellular,
            oper_up: true,
            is_metered: true,
            is_default_route: false,
            ipv4_addrs: vec!["192.168.42.10".into()],
            ipv6_addrs: vec![],
            gateways: vec!["192.168.42.1".into()],
            link_speed_bps: 500_000_000,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_rate_bps: 0,
            tx_rate_bps: 0,
            latency_ms: Some(18),
            jitter_ms: Some(2),
            packet_loss_pct: 0.0,
        };
        let rec_alerts = router.update_interface_health(
            &[nic_up.clone()],
            &[(100, "qbittorrent.exe".into(), r"C:\qbt.exe".into(), ks_binding.clone())],
            true,
            350,
            25.0,
        );
        assert_eq!(rec_alerts.len(), 1);
        assert_eq!(rec_alerts[0].severity, AlertSeverity::Info);
        assert_eq!(
            router.resolve_route(&ks_binding, false).unwrap(),
            Some((9, Some("192.168.42.10".parse().unwrap())))
        );

        // Smart Quality Auto-Failover should degrade NIC when latency exceeds threshold
        nic_up.latency_ms = Some(480);
        let deg_alerts = router.update_interface_health(
            &[nic_up],
            &[(100, "qbittorrent.exe".into(), r"C:\qbt.exe".into(), fo_binding.clone())],
            true,
            350,
            25.0,
        );
        assert_eq!(deg_alerts.len(), 1);
        assert_eq!(deg_alerts[0].severity, AlertSeverity::Warning);
        assert_eq!(router.resolve_route(&fo_binding, false).unwrap(), None);
    }
}
