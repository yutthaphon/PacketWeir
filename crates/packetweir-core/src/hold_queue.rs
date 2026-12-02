use dashmap::DashMap;
use packetweir_proto::{FlowDirection, PromptScope, RuleAction};
use packetweir_sys::WinDivertAddress;
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const MAX_HELD_FLOWS_PER_APP: usize = 64;

/// A single raw network packet held in RAM while waiting for the user's Interactive Ask verdict.
#[derive(Clone)]
pub struct HeldPacket {
    /// `(ip_proto_num, local_port, remote_ip, remote_port)` used to deduplicate TCP SYN retransmissions.
    pub five_tuple: (u8, u16, IpAddr, u16),
    pub direction: FlowDirection,
    pub remote_ip: IpAddr,
    pub data: Vec<u8>,
    pub addr: WinDivertAddress,
    pub queued_at: Instant,
}

#[derive(Debug, Clone)]
struct SessionOverride {
    all_ips: bool,
    ips: HashSet<IpAddr>,
    expires_at: Option<Instant>,
}

impl SessionOverride {
    fn matches(&self, ip: IpAddr, now: Instant) -> bool {
        if let Some(exp) = self.expires_at {
            if now >= exp {
                return false;
            }
        }
        self.all_ips || self.ips.contains(&ip)
    }
}

/// Bounded per-app packet hold queue and ephemeral session verdict cache (`AllowOnce` / `BlockOnce`)
/// enabling NetLimiter-style connection holding without leaking bytes or triggering immediate
/// "No Internet Connection" errors while waiting for the user to confirm.
pub struct PacketHoldManager {
    queues: DashMap<u64, Vec<HeldPacket>>,
    session_allows: DashMap<u64, SessionOverride>,
    until_exit_allows: DashMap<u64, SessionOverride>,
    session_blocks: DashMap<u64, SessionOverride>,
}

impl Default for PacketHoldManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketHoldManager {
    pub fn new() -> Self {
        Self {
            queues: DashMap::new(),
            session_allows: DashMap::new(),
            until_exit_allows: DashMap::new(),
            session_blocks: DashMap::new(),
        }
    }

    /// Stores a packet for `app_id`. If an older retransmission with the exact same 5-tuple is
    /// already queued, it is replaced in-place so releasing injects one fresh packet per flow.
    pub fn hold_packet(&self, app_id: u64, pkt: HeldPacket) {
        let mut entry = self.queues.entry(app_id).or_default();
        if let Some(existing) = entry.iter_mut().find(|p| p.five_tuple == pkt.five_tuple) {
            *existing = pkt;
            return;
        }
        if entry.len() >= MAX_HELD_FLOWS_PER_APP {
            entry.remove(0);
        }
        entry.push(pkt);
    }

    /// Records a session-scoped `AllowOnce` decision so subsequent packets pass without re-prompting.
    pub fn record_allow_once(&self, app_id: u64, scope: PromptScope, ip: IpAddr) {
        self.session_blocks.remove(&app_id);
        let mut entry = self
            .session_allows
            .entry(app_id)
            .or_insert_with(|| SessionOverride {
                all_ips: false,
                ips: HashSet::new(),
                expires_at: None,
            });
        match scope {
            PromptScope::App => entry.all_ips = true,
            PromptScope::ExactIp => {
                entry.ips.insert(ip);
            }
        }
    }

    /// Records a temporary `BlockOnce` decision (in addition to WFP rule) for immediate zero-latency drops.
    pub fn record_block_once(&self, app_id: u64, scope: PromptScope, ip: IpAddr, ttl: Duration) {
        let exp = Instant::now() + ttl;
        let mut entry = self
            .session_blocks
            .entry(app_id)
            .or_insert_with(|| SessionOverride {
                all_ips: false,
                ips: HashSet::new(),
                expires_at: Some(exp),
            });
        entry.expires_at = Some(exp);
        match scope {
            PromptScope::App => entry.all_ips = true,
            PromptScope::ExactIp => {
                entry.ips.insert(ip);
            }
        }
    }

    /// Records an `AllowUntilExit` verdict that stays active until the owning executable terminates.
    pub fn record_allow_until_exit(&self, app_id: u64, scope: PromptScope, ip: IpAddr) {
        self.session_blocks.remove(&app_id);
        let mut entry = self
            .until_exit_allows
            .entry(app_id)
            .or_insert_with(|| SessionOverride {
                all_ips: false,
                ips: HashSet::new(),
                expires_at: None,
            });
        match scope {
            PromptScope::App => entry.all_ips = true,
            PromptScope::ExactIp => {
                entry.ips.insert(ip);
            }
        }
    }

    /// Revokes `AllowUntilExit` permissions for any application no longer running in OS process list.
    pub fn revoke_exited_apps(&self, alive_app_ids: &HashSet<u64>) -> usize {
        let exited: Vec<u64> = self
            .until_exit_allows
            .iter()
            .filter(|e| !alive_app_ids.contains(e.key()))
            .map(|e| *e.key())
            .collect();
        let count = exited.len();
        for id in exited {
            self.until_exit_allows.remove(&id);
        }
        count
    }

    /// Checks whether `app_id` + `ip` already has an active `AllowOnce`, `AllowUntilExit`, or `BlockOnce` override.
    pub fn check_session_override(&self, app_id: u64, ip: IpAddr) -> Option<RuleAction> {
        let now = Instant::now();
        if let Some(blk) = self.session_blocks.get(&app_id) {
            if blk.matches(ip, now) {
                return Some(RuleAction::Block);
            }
        }
        if let Some(alw) = self.session_allows.get(&app_id) {
            if alw.matches(ip, now) {
                return Some(RuleAction::Allow);
            }
        }
        if let Some(alw) = self.until_exit_allows.get(&app_id) {
            if alw.matches(ip, now) {
                return Some(RuleAction::Allow);
            }
        }
        None
    }

    /// Clears `AllowOnce` / `AllowUntilExit` / `BlockOnce` session caches (e.g., when toggling Ask Mode fresh).
    pub fn clear_session_overrides(&self) {
        self.session_allows.clear();
        self.until_exit_allows.clear();
        self.session_blocks.clear();
    }

    /// Drains all held packets for `app_id` matching the chosen scope and direction.
    pub fn take_matching(
        &self,
        app_id: u64,
        scope: PromptScope,
        ip: IpAddr,
        both_directions: bool,
        dir: FlowDirection,
    ) -> Vec<HeldPacket> {
        let mut matched = Vec::new();
        let mut remove_key = false;
        if let Some(mut entry) = self.queues.get_mut(&app_id) {
            let mut remaining = Vec::new();
            for pkt in entry.drain(..) {
                let ip_ok = scope == PromptScope::App || pkt.remote_ip == ip;
                let dir_ok = both_directions || pkt.direction == dir;
                if ip_ok && dir_ok {
                    matched.push(pkt);
                } else {
                    remaining.push(pkt);
                }
            }
            if remaining.is_empty() {
                remove_key = true;
            } else {
                *entry = remaining;
            }
        }
        if remove_key {
            self.queues.remove(&app_id);
        }
        matched
    }

    /// Drops held packets older than `max_age` and cleans expired temporary block overrides.
    pub fn prune_expired(&self, max_age: Duration) {
        let now = Instant::now();
        let mut empty_keys = Vec::new();
        for mut entry in self.queues.iter_mut() {
            entry.value_mut().retain(|p| now.duration_since(p.queued_at) <= max_age);
            if entry.value().is_empty() {
                empty_keys.push(*entry.key());
            }
        }
        for k in empty_keys {
            self.queues.remove(&k);
        }
        let expired_blocks: Vec<u64> = self
            .session_blocks
            .iter()
            .filter(|e| e.value().expires_at.map(|exp| now >= exp).unwrap_or(false))
            .map(|e| *e.key())
            .collect();
        for k in expired_blocks {
            self.session_blocks.remove(&k);
        }
    }

    /// Drops all queued packets across all apps (used on Pause / PanicReset / shutdown).
    pub fn clear_all(&self) {
        self.queues.clear();
    }

    /// Returns total packets currently held in RAM across all apps.
    pub fn total_held_packets(&self) -> usize {
        self.queues.iter().map(|e| e.value().len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_pkt(local_port: u16, ip: &str, payload: &[u8]) -> HeldPacket {
        let rip: IpAddr = ip.parse().unwrap();
        HeldPacket {
            five_tuple: (6, local_port, rip, 80),
            direction: FlowDirection::Outbound,
            remote_ip: rip,
            data: payload.to_vec(),
            addr: WinDivertAddress::default(),
            queued_at: Instant::now(),
        }
    }

    #[test]
    fn deduplicates_retransmissions_and_releases_by_scope() {
        let mgr = PacketHoldManager::new();
        mgr.hold_packet(42, mk_pkt(50001, "1.1.1.1", b"syn-1"));
        mgr.hold_packet(42, mk_pkt(50001, "1.1.1.1", b"syn-2-fresh"));
        mgr.hold_packet(42, mk_pkt(50002, "8.8.8.8", b"syn-other"));

        // Same 5-tuple replaced in-place -> 2 distinct held flows
        assert_eq!(mgr.total_held_packets(), 2);

        // Releasing ExactIp for 1.1.1.1 returns fresh syn-2-fresh and keeps 8.8.8.8 held
        let rel = mgr.take_matching(
            42,
            PromptScope::ExactIp,
            "1.1.1.1".parse().unwrap(),
            true,
            FlowDirection::Outbound,
        );
        assert_eq!(rel.len(), 1);
        assert_eq!(rel[0].data, b"syn-2-fresh");
        assert_eq!(mgr.total_held_packets(), 1);

        // Releasing App scope drains remaining flow
        let rel2 = mgr.take_matching(
            42,
            PromptScope::App,
            "8.8.8.8".parse().unwrap(),
            true,
            FlowDirection::Outbound,
        );
        assert_eq!(rel2.len(), 1);
        assert_eq!(mgr.total_held_packets(), 0);
    }

    #[test]
    fn session_allow_and_block_overrides_match_scopes() {
        let mgr = PacketHoldManager::new();
        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip2: IpAddr = "8.8.8.8".parse().unwrap();

        mgr.record_allow_once(7, PromptScope::ExactIp, ip1);
        assert_eq!(mgr.check_session_override(7, ip1), Some(RuleAction::Allow));
        assert_eq!(mgr.check_session_override(7, ip2), None);

        mgr.record_block_once(7, PromptScope::App, ip1, Duration::from_secs(60));
        assert_eq!(mgr.check_session_override(7, ip1), Some(RuleAction::Block));
        assert_eq!(mgr.check_session_override(7, ip2), Some(RuleAction::Block));
    }

    #[test]
    fn allow_until_exit_revokes_when_process_exits() {
        let mgr = PacketHoldManager::new();
        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        mgr.record_allow_until_exit(99, PromptScope::App, ip1);
        assert_eq!(mgr.check_session_override(99, ip1), Some(RuleAction::Allow));

        let mut alive = HashSet::new();
        alive.insert(99);
        assert_eq!(mgr.revoke_exited_apps(&alive), 0);
        assert_eq!(mgr.check_session_override(99, ip1), Some(RuleAction::Allow));

        alive.clear();
        assert_eq!(mgr.revoke_exited_apps(&alive), 1);
        assert_eq!(mgr.check_session_override(99, ip1), None);
    }
}
