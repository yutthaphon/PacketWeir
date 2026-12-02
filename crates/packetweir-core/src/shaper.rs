use dashmap::DashMap;
use etherparse::{Ipv4HeaderSlice, Ipv6HeaderSlice, TcpHeaderSlice};
use packetweir_proto::{
    FlowDirection, QuotaExceedAction, TrafficPolicy, TrafficPriority,
};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Verdict returned by `TrafficShaper` for each packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapingDecision {
    /// Forward immediately.
    Pass,
    /// Delay packet by `Duration` before reinjection (smooth pacing).
    Delay(Duration),
    /// Drop packet (e.g., hard quota block or CoDel AQM overflow).
    Drop,
}

#[derive(Debug, Clone)]
struct TokenBucket {
    rate_bps: f64,
    capacity_bytes: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(rate_bps: u64) -> Self {
        let rate = rate_bps.max(1024) as f64;
        // 50ms burst capacity (minimum 3 MSS = 4380 bytes so TCP packets aren't starved)
        let cap = (rate * 0.05).max(4380.0);
        Self {
            rate_bps: rate,
            capacity_bytes: cap,
            tokens: cap,
            last_refill: Instant::now(),
        }
    }

    fn update_rate(&mut self, rate_bps: u64) {
        let rate = rate_bps.max(1024) as f64;
        self.rate_bps = rate;
        self.capacity_bytes = (rate * 0.05).max(4380.0);
        if self.tokens > self.capacity_bytes {
            self.tokens = self.capacity_bytes;
        }
    }

    /// Consumes `bytes` tokens at time `now`. Returns `Duration::ZERO` if immediate,
    /// or the pacing wait duration needed to honor `rate_bps`.
    fn consume(&mut self, bytes: usize, now: Instant) -> Duration {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate_bps).min(self.capacity_bytes);
        self.last_refill = now;

        let cost = bytes as f64;
        if self.tokens >= cost {
            self.tokens -= cost;
            Duration::ZERO
        } else {
            let deficit = cost - self.tokens;
            self.tokens = 0.0;
            let wait_secs = (deficit / self.rate_bps).min(1.5);
            Duration::from_secs_f64(wait_secs)
        }
    }
}

#[derive(Debug, Clone)]
struct QuotaRuntime {
    used_bytes: u64,
    limit_bytes: u64,
    on_exceed: QuotaExceedAction,
    alerted: bool,
}

/// Hierarchical Per-App + Global Traffic Shaper, Data Quota Tracker, and DSCP/TCP-Window manipulator.
pub struct TrafficShaper {
    global_up: Mutex<Option<TokenBucket>>,
    global_down: Mutex<Option<TokenBucket>>,
    app_up: DashMap<u64, Mutex<TokenBucket>>,
    app_down: DashMap<u64, Mutex<TokenBucket>>,
    app_quotas: DashMap<u64, Mutex<QuotaRuntime>>,
    gaming_mode: std::sync::atomic::AtomicBool,
}

impl Default for TrafficShaper {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficShaper {
    pub fn new() -> Self {
        Self {
            global_up: Mutex::new(None),
            global_down: Mutex::new(None),
            app_up: DashMap::new(),
            app_down: DashMap::new(),
            app_quotas: DashMap::new(),
            gaming_mode: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn set_gaming_mode(&self, enabled: bool) {
        self.gaming_mode
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn set_global_limits(&self, max_up_bps: Option<u64>, max_down_bps: Option<u64>) {
        set_opt_bucket(&self.global_up, max_up_bps);
        set_opt_bucket(&self.global_down, max_down_bps);
    }

    pub fn set_app_limits(&self, app_id: u64, max_up_bps: Option<u64>, max_down_bps: Option<u64>) {
        match max_up_bps {
            Some(rate) if rate > 0 => {
                if let Some(existing) = self.app_up.get(&app_id) {
                    existing.lock().update_rate(rate);
                } else {
                    self.app_up.insert(app_id, Mutex::new(TokenBucket::new(rate)));
                }
            }
            _ => {
                self.app_up.remove(&app_id);
            }
        }
        match max_down_bps {
            Some(rate) if rate > 0 => {
                if let Some(existing) = self.app_down.get(&app_id) {
                    existing.lock().update_rate(rate);
                } else {
                    self.app_down.insert(app_id, Mutex::new(TokenBucket::new(rate)));
                }
            }
            _ => {
                self.app_down.remove(&app_id);
            }
        }
    }

    pub fn sync_app_quota(&self, app_id: u64, policy: &TrafficPolicy) {
        if let Some(q) = &policy.quota {
            if let Some(existing) = self.app_quotas.get(&app_id) {
                let mut g = existing.lock();
                g.limit_bytes = q.limit_bytes;
                g.on_exceed = q.on_exceed;
            } else {
                self.app_quotas.insert(
                    app_id,
                    Mutex::new(QuotaRuntime {
                        used_bytes: q.used_bytes,
                        limit_bytes: q.limit_bytes,
                        on_exceed: q.on_exceed,
                        alerted: q.exceeded,
                    }),
                );
            }
        } else {
            self.app_quotas.remove(&app_id);
        }
    }

    /// Evaluates Shaping + Quota for a packet of `bytes` belonging to `app_id`.
    /// Returns `(ShapingDecision, quota_just_exceeded: bool, effective_download_limit_bps)`.
    pub fn evaluate_packet(
        &self,
        app_id: u64,
        direction: FlowDirection,
        bytes: usize,
        priority: TrafficPriority,
        now: Instant,
    ) -> (ShapingDecision, bool, Option<u64>) {
        let mut quota_triggered = false;
        let mut quota_throttle_override: Option<(u64, u64)> = None;

        if let Some(q_entry) = self.app_quotas.get(&app_id) {
            let mut q = q_entry.lock();
            q.used_bytes = q.used_bytes.saturating_add(bytes as u64);
            if q.used_bytes >= q.limit_bytes && q.limit_bytes > 0 {
                if !q.alerted {
                    q.alerted = true;
                    quota_triggered = true;
                }
                match q.on_exceed {
                    QuotaExceedAction::Block => return (ShapingDecision::Drop, quota_triggered, None),
                    QuotaExceedAction::ThrottleTo { up_bps, down_bps } => {
                        quota_throttle_override = Some((up_bps, down_bps));
                    }
                    QuotaExceedAction::AlertOnly => {}
                }
            }
        }

        // Apply quota throttle override if exceeded
        if let Some((up_bps, down_bps)) = quota_throttle_override {
            self.set_app_limits(app_id, Some(up_bps), Some(down_bps));
        }

        // Gaming mode: clamp Background/Low priority traffic gently to protect ping
        let gaming_active = self.gaming_mode.load(std::sync::atomic::Ordering::Relaxed);
        let mut wait = Duration::ZERO;
        let mut effective_down_limit = None;

        match direction {
            FlowDirection::Outbound => {
                if let Some(b) = self.app_up.get(&app_id) {
                    wait = wait.max(b.lock().consume(bytes, now));
                }
                if let Some(g) = self.global_up.lock().as_mut() {
                    if !(gaming_active && priority == TrafficPriority::Realtime) {
                        wait = wait.max(g.consume(bytes, now));
                    }
                }
            }
            FlowDirection::Inbound => {
                if let Some(b) = self.app_down.get(&app_id) {
                    let mut guard = b.lock();
                    effective_down_limit = Some(guard.rate_bps as u64);
                    wait = wait.max(guard.consume(bytes, now));
                }
                if let Some(g) = self.global_down.lock().as_mut() {
                    let g_rate = g.rate_bps as u64;
                    effective_down_limit = Some(effective_down_limit.map_or(g_rate, |a| a.min(g_rate)));
                    if !(gaming_active && priority == TrafficPriority::Realtime) {
                        wait = wait.max(g.consume(bytes, now));
                    }
                }
            }
        }

        if gaming_active && matches!(priority, TrafficPriority::Background | TrafficPriority::Low) {
            // Soft background yield when Gaming Mode is engaged
            wait = wait.max(Duration::from_millis(8));
        }

        let decision = if wait.is_zero() {
            ShapingDecision::Pass
        } else {
            ShapingDecision::Delay(wait)
        };
        (decision, quota_triggered, effective_down_limit)
    }

    pub fn quota_used_bytes(&self, app_id: u64) -> Option<u64> {
        self.app_quotas.get(&app_id).map(|q| q.lock().used_bytes)
    }

    /// Returns the effective download rate cap (bytes/sec) for `app_id` without consuming tokens.
    /// Used on outbound TCP ACKs so `clamp_tcp_rwnd_in_packet` smoothly paces TCP downloads
    /// without needing to divert inbound TCP packets through WinDivert.
    pub fn effective_download_limit_bps(&self, app_id: u64) -> Option<u64> {
        let mut limit = self.app_down.get(&app_id).map(|b| b.lock().rate_bps as u64);
        if let Some(g) = self.global_down.lock().as_ref() {
            let g_rate = g.rate_bps as u64;
            limit = Some(limit.map_or(g_rate, |a| a.min(g_rate)));
        }
        limit
    }
}

fn set_opt_bucket(slot: &Mutex<Option<TokenBucket>>, rate_bps: Option<u64>) {
    let mut guard = slot.lock();
    match rate_bps {
        Some(rate) if rate > 0 => {
            if let Some(existing) = guard.as_mut() {
                existing.update_rate(rate);
            } else {
                *guard = Some(TokenBucket::new(rate));
            }
        }
        _ => *guard = None,
    }
}

/// Parses TCP Options (RFC 7323) from an outbound TCP `SYN` packet and extracts the negotiated
/// Window Scale shift count (`Option Kind = 3`, length = `3`, clamped to `0..=14`).
pub fn extract_tcp_window_scale(packet: &[u8]) -> Option<u8> {
    if packet.len() < 40 {
        return None;
    }
    let version = packet[0] >> 4;
    let tcp_offset = match version {
        4 => {
            let ip4 = Ipv4HeaderSlice::from_slice(packet).ok()?;
            if ip4.protocol().0 != 6 {
                return None;
            }
            ip4.slice().len()
        }
        6 => {
            let ip6 = Ipv6HeaderSlice::from_slice(packet).ok()?;
            if ip6.next_header().0 != 6 {
                return None;
            }
            ip6.slice().len()
        }
        _ => return None,
    };
    if packet.len() < tcp_offset + 20 {
        return None;
    }
    let data_offset = ((packet[tcp_offset + 12] >> 4) as usize) * 4;
    if data_offset <= 20 || packet.len() < tcp_offset + data_offset {
        return None;
    }
    let opts = &packet[tcp_offset + 20..tcp_offset + data_offset];
    let mut i = 0usize;
    while i < opts.len() {
        let kind = opts[i];
        match kind {
            0 => break, // End of Option List
            1 => {
                i += 1; // NOP
            }
            _ => {
                if i + 1 >= opts.len() {
                    break;
                }
                let len = opts[i + 1] as usize;
                if len < 2 || i + len > opts.len() {
                    break;
                }
                if kind == 3 && len == 3 {
                    return Some(opts[i + 2].min(14));
                }
                i += len;
            }
        }
    }
    None
}

/// Computes target TCP Receive Window (`rwnd`) in scaled units to smoothly throttle
/// incoming TCP downloads without causing retransmission storms.
/// Guarantees a minimum window of `2 * MSS = 2920` bytes (and scaled >= 2) to prevent zero-window deadlock.
pub fn compute_clamped_tcp_window(
    rate_limit_bps: u64,
    estimated_rtt_ms: f64,
    window_scale_shift: u8,
) -> u16 {
    let rtt_sec = (estimated_rtt_ms / 1000.0).clamp(0.010, 0.500);
    let target_bytes = ((rate_limit_bps as f64) * rtt_sec).max(2920.0);
    let shift = window_scale_shift.min(14);
    let scaled = (target_bytes as u64) >> shift;
    scaled.clamp(2, u16::MAX as u64) as u16
}

/// Rewrites the TCP Receive Window (`rwnd`) field in an IPv4/IPv6 TCP ACK packet and updates the TCP checksum.
/// Returns `true` if the window was clamped downward.
pub fn clamp_tcp_rwnd_in_packet(
    packet: &mut [u8],
    rate_limit_bps: u64,
    estimated_rtt_ms: f64,
    window_scale_shift: u8,
) -> bool {
    if packet.len() < 40 {
        return false;
    }
    let version = packet[0] >> 4;
    let tcp_offset = match version {
        4 => {
            let Ok(ip4) = Ipv4HeaderSlice::from_slice(packet) else {
                return false;
            };
            if ip4.protocol().0 != 6 {
                return false;
            }
            ip4.slice().len()
        }
        6 => {
            let Ok(ip6) = Ipv6HeaderSlice::from_slice(packet) else {
                return false;
            };
            if ip6.next_header().0 != 6 {
                return false;
            }
            ip6.slice().len()
        }
        _ => return false,
    };

    if packet.len() < tcp_offset + 20 {
        return false;
    }
    let Ok(tcp) = TcpHeaderSlice::from_slice(&packet[tcp_offset..]) else {
        return false;
    };
    if !tcp.ack() || tcp.syn() {
        return false;
    }

    let current_win = tcp.window_size();
    let target_win = compute_clamped_tcp_window(rate_limit_bps, estimated_rtt_ms, window_scale_shift);
    if current_win <= target_win {
        return false;
    }

    // TCP Window field is at offset 14..16 within TCP header
    let old_bytes = [packet[tcp_offset + 14], packet[tcp_offset + 15]];
    let new_bytes = target_win.to_be_bytes();
    packet[tcp_offset + 14] = new_bytes[0];
    packet[tcp_offset + 15] = new_bytes[1];

    // Incremental RFC 1624 checksum update on TCP checksum (offset 16..18)
    let old_csum = u16::from_be_bytes([packet[tcp_offset + 16], packet[tcp_offset + 17]]);
    let new_csum = rfc1624_update_u16(
        old_csum,
        u16::from_be_bytes(old_bytes),
        u16::from_be_bytes(new_bytes),
    );
    let csum_bytes = new_csum.to_be_bytes();
    packet[tcp_offset + 16] = csum_bytes[0];
    packet[tcp_offset + 17] = csum_bytes[1];
    true
}

/// Marks DSCP QoS bits in IPv4 TOS (`dscp << 2`, preserving ECN 2 LSBs) or IPv6 Traffic Class
/// and incrementally updates IPv4 header checksum.
pub fn mark_dscp_in_packet(packet: &mut [u8], priority: TrafficPriority) -> bool {
    if packet.len() < 20 {
        return false;
    }
    let dscp = priority.dscp_value();
    let version = packet[0] >> 4;
    match version {
        4 => {
            let old_word = u16::from_be_bytes([packet[0], packet[1]]);
            let ecn = packet[1] & 0x03;
            let new_tos = (dscp << 2) | ecn;
            if packet[1] == new_tos {
                return false;
            }
            packet[1] = new_tos;
            let new_word = u16::from_be_bytes([packet[0], packet[1]]);
            let old_csum = u16::from_be_bytes([packet[10], packet[11]]);
            let new_csum = rfc1624_update_u16(old_csum, old_word, new_word);
            let nb = new_csum.to_be_bytes();
            packet[10] = nb[0];
            packet[11] = nb[1];
            true
        }
        6 if packet.len() >= 40 => {
            let old_tc = ((packet[0] & 0x0F) << 4) | (packet[1] >> 4);
            let ecn = old_tc & 0x03;
            let new_tc = (dscp << 2) | ecn;
            if old_tc == new_tc {
                return false;
            }
            packet[0] = (packet[0] & 0xF0) | (new_tc >> 4);
            packet[1] = (packet[1] & 0x0F) | ((new_tc & 0x0F) << 4);
            true
        }
        _ => false,
    }
}

/// RFC 1624 incremental one's-complement 16-bit checksum update.
fn rfc1624_update_u16(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    let mut sum = (!old_csum as u32) + (!old_val as u32 & 0xFFFF) + (new_val as u32);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Debug, Clone)]
pub struct QueuedPacket<T> {
    pub payload: T,
    pub priority: TrafficPriority,
    pub enqueued_at: Instant,
    pub size_bytes: usize,
}

/// 5-Band Strict-Priority + CoDel AQM Packet Scheduler.
/// Ensures `Realtime` (Gaming/VoIP) packets cut immediately ahead of `Background` bulk transfers
/// while CoDel drops stale tail-bloated bulk packets to prevent bufferbloat.
pub struct PriorityPacketQueue<T> {
    bands: [VecDeque<QueuedPacket<T>>; 5],
    codel_target_ms: [u64; 5],
    max_per_band: usize,
    dropped_codel: u64,
}

impl<T> PriorityPacketQueue<T> {
    pub fn new(max_per_band: usize) -> Self {
        Self {
            bands: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
            codel_target_ms: [5, 10, 20, 35, 60],
            max_per_band: max_per_band.max(16),
            dropped_codel: 0,
        }
    }

    pub fn enqueue(&mut self, item: T, priority: TrafficPriority, size_bytes: usize, now: Instant) -> bool {
        let idx = priority.band_index();
        if self.bands[idx].len() >= self.max_per_band {
            self.dropped_codel += 1;
            return false;
        }
        self.bands[idx].push_back(QueuedPacket {
            payload: item,
            priority,
            enqueued_at: now,
            size_bytes,
        });
        true
    }

    /// Dequeues the highest-priority non-stale packet (applying CoDel sojourn limit on bulk bands).
    pub fn dequeue(&mut self, now: Instant) -> Option<QueuedPacket<T>> {
        for idx in 0..5 {
            let target = Duration::from_millis(self.codel_target_ms[idx]);
            while let Some(front) = self.bands[idx].pop_front() {
                let sojourn = now.saturating_duration_since(front.enqueued_at);
                // CoDel drops overly stale packets from lower-priority bands if backlog exists
                if idx >= 2 && sojourn > target * 3 && !self.bands[idx].is_empty() {
                    self.dropped_codel += 1;
                    continue;
                }
                return Some(front);
            }
        }
        None
    }

    pub fn total_queued(&self) -> usize {
        self.bands.iter().map(|b| b.len()).sum()
    }

    pub fn codel_drops(&self) -> u64 {
        self.dropped_codel
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    #[test]
    fn token_bucket_paces_when_exceeding_rate_limit() {
        let shaper = TrafficShaper::new();
        shaper.set_app_limits(42, Some(100_000), Some(200_000)); // 100 KB/s up
        let t0 = Instant::now();

        // Burst passes initially
        let (d1, _, _) = shaper.evaluate_packet(42, FlowDirection::Outbound, 1500, TrafficPriority::Normal, t0);
        assert_eq!(d1, ShapingDecision::Pass);

        // Consuming beyond 50ms burst (5000B) causes smooth delay
        let mut delayed = false;
        for _ in 0..10 {
            let (d, _, _) = shaper.evaluate_packet(42, FlowDirection::Outbound, 1500, TrafficPriority::Normal, t0);
            if matches!(d, ShapingDecision::Delay(dur) if !dur.is_zero()) {
                delayed = true;
            }
        }
        assert!(delayed, "expected TokenBucket pacing delay once burst is exhausted");
    }

    #[test]
    fn priority_queue_serves_realtime_ahead_of_background() {
        let mut q = PriorityPacketQueue::new(64);
        let now = Instant::now();
        q.enqueue("torrent_chunk", TrafficPriority::Background, 1400, now);
        q.enqueue("web_page", TrafficPriority::Normal, 1400, now);
        q.enqueue("valorant_udp", TrafficPriority::Realtime, 120, now);

        assert_eq!(q.dequeue(now).unwrap().payload, "valorant_udp");
        assert_eq!(q.dequeue(now).unwrap().payload, "web_page");
        assert_eq!(q.dequeue(now).unwrap().payload, "torrent_chunk");
    }

    #[test]
    fn tcp_rwnd_clamping_and_dscp_marking_preserve_valid_headers() {
        let builder = PacketBuilder::ipv4([192, 168, 1, 10], [93, 184, 216, 34], 64)
            .tcp(54321, 443, 1000, 65000)
            .ack(2000);
        let mut pkt = Vec::new();
        builder.write(&mut pkt, &[]).unwrap();

        assert!(mark_dscp_in_packet(&mut pkt, TrafficPriority::Realtime));
        assert_eq!(pkt[1] >> 2, 46); // EF DSCP

        assert!(clamp_tcp_rwnd_in_packet(&mut pkt, 100_000, 40.0, 0));
        let tcp = TcpHeaderSlice::from_slice(&pkt[20..]).unwrap();
        assert!(tcp.window_size() >= 2920 && tcp.window_size() <= 5000);
    }

    #[test]
    fn extracts_tcp_window_scale_from_syn_options() {
        // Minimal 20-byte IPv4 header (proto=6 TCP, total_len=52) + 32-byte TCP SYN header (data_offset=8)
        let mut pkt = vec![0u8; 52];
        // IPv4 header
        pkt[0] = 0x45; // version 4, IHL 5 (20 bytes)
        pkt[2] = 0x00;
        pkt[3] = 52;
        pkt[8] = 64; // TTL
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        // TCP header (offset 20..52)
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 8 << 4; // data_offset = 8 words = 32 bytes (12 bytes of TCP options)
        pkt[33] = 0x02; // SYN flag
        // TCP options at offset 40..52: MSS(2,4,0x05,0xb4), NOP(1), WindowScale(3,3,7), EOL(0), pad...
        pkt[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]);
        pkt[44] = 1; // NOP
        pkt[45..48].copy_from_slice(&[3, 3, 7]); // Window Scale shift = 7
        pkt[48] = 0; // EOL

        assert_eq!(extract_tcp_window_scale(&pkt), Some(7));
        assert!(compute_clamped_tcp_window(50_000, 30.0, 7) >= 2);
    }
}
