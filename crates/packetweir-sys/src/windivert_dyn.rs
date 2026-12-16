use libloading::{Library, Symbol};
use std::ffi::{c_char, c_void, CString};
use std::path::{Path, PathBuf};
use tracing::{info, warn};

/// WinDivert 2.2 Layer Constants
pub const WINDIVERT_LAYER_NETWORK: u32 = 0;
pub const WINDIVERT_LAYER_NETWORK_FORWARD: u32 = 1;
pub const WINDIVERT_LAYER_FLOW: u32 = 2;
pub const WINDIVERT_LAYER_SOCKET: u32 = 3;
pub const WINDIVERT_LAYER_REFLECT: u32 = 4;

/// WinDivert 2.2 Flags
pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_DROP: u64 = 0x0002;
pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;
pub const WINDIVERT_FLAG_SEND_ONLY: u64 = 0x0008;

/// WinDivert Shutdown modes
pub const WINDIVERT_SHUTDOWN_RECV: u32 = 0x1;
pub const WINDIVERT_SHUTDOWN_SEND: u32 = 0x2;
pub const WINDIVERT_SHUTDOWN_BOTH: u32 = 0x3;

/// Exact 64-byte ABI layout of `WINDIVERT_ADDRESS` in WinDivert 2.2.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    /// Bitfields: Layer(8), Event(8), Sniffed(1), Outbound(1), Loopback(1), Impostor(1), IPv6(1), IPChecksum(1), TCPChecksum(1), UDPChecksum(1), Reserved(8)
    pub flags_raw: u32,
    pub reserved2: u32,
    pub data: [u8; 64],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            flags_raw: 0,
            reserved2: 0,
            data: [0u8; 64],
        }
    }
}

impl WinDivertAddress {
    pub fn layer(&self) -> u8 {
        (self.flags_raw & 0xFF) as u8
    }

    pub fn event(&self) -> u8 {
        ((self.flags_raw >> 8) & 0xFF) as u8
    }

    pub fn is_outbound(&self) -> bool {
        ((self.flags_raw >> 17) & 1) != 0
    }

    pub fn is_loopback(&self) -> bool {
        ((self.flags_raw >> 18) & 1) != 0
    }

    pub fn is_ipv6(&self) -> bool {
        ((self.flags_raw >> 20) & 1) != 0
    }

    /// Reads `(IfIdx, SubIfIdx)` when `layer() == WINDIVERT_LAYER_NETWORK`.
    pub fn network_if_idx(&self) -> (u32, u32) {
        let if_idx = u32::from_ne_bytes(self.data[0..4].try_into().unwrap_or([0; 4]));
        let sub_idx = u32::from_ne_bytes(self.data[4..8].try_into().unwrap_or([0; 4]));
        (if_idx, sub_idx)
    }

    /// Reads Flow layer metadata `(endpoint_id, parent_endpoint_id, process_id, local_port, remote_port, protocol)`
    /// when `layer() == WINDIVERT_LAYER_FLOW`.
    pub fn flow_process_id(&self) -> u32 {
        // WINDIVERT_DATA_FLOW layout: EndpointId(u64 @0), ParentEndpointId(u64 @8), ProcessId(u32 @16)
        u32::from_ne_bytes(self.data[16..20].try_into().unwrap_or([0; 4]))
    }
}

type FnOpen = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> isize;
type FnRecv = unsafe extern "C" fn(isize, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32;
type FnSend = unsafe extern "C" fn(isize, *const c_void, u32, *mut u32, *const WinDivertAddress) -> i32;
type FnShutdown = unsafe extern "C" fn(isize, u32) -> i32;
type FnClose = unsafe extern "C" fn(isize) -> i32;
type FnCalcChecksums =
    unsafe extern "C" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> i32;

const INVALID_HANDLE_VALUE: isize = -1;

/// Dynamic runtime loader for `WinDivert.dll` (zero static `.lib` dependency, supports
/// runtime unloading for Game / Anti-Cheat Safe Mode!).
pub struct WinDivertRuntime {
    lib: Library,
    dll_path: PathBuf,
    fn_open: FnOpen,
    fn_recv: FnRecv,
    fn_send: FnSend,
    fn_shutdown: FnShutdown,
    fn_close: FnClose,
    fn_calc_checksums: FnCalcChecksums,
}

unsafe impl Send for WinDivertRuntime {}
unsafe impl Sync for WinDivertRuntime {}

impl WinDivertRuntime {
    /// Searches standard candidate directories for `WinDivert.dll` alongside `WinDivert64.sys`.
    pub fn discover_dll_path() -> Option<PathBuf> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("WinDivert.dll"));
                candidates.push(dir.join("drivers").join("WinDivert.dll"));
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("data").join("drivers").join("WinDivert.dll"));
            candidates.push(cwd.join("drivers").join("WinDivert.dll"));
        }
        if let Ok(pd) = std::env::var("ProgramData") {
            candidates.push(Path::new(&pd).join("PacketWeir").join("drivers").join("WinDivert.dll"));
        }
        candidates.into_iter().find(|p| p.exists())
    }

    pub fn load(dll_path: &Path) -> anyhow::Result<Self> {
        unsafe {
            let lib = Library::new(dll_path)?;
            let fn_open: FnOpen = *lib.get::<FnOpen>(b"WinDivertOpen\0")?;
            let fn_recv: FnRecv = *lib.get::<FnRecv>(b"WinDivertRecv\0")?;
            let fn_send: FnSend = *lib.get::<FnSend>(b"WinDivertSend\0")?;
            let fn_shutdown: FnShutdown = *lib.get::<FnShutdown>(b"WinDivertShutdown\0")?;
            let fn_close: FnClose = *lib.get::<FnClose>(b"WinDivertClose\0")?;
            let fn_calc_checksums: FnCalcChecksums =
                *lib.get::<FnCalcChecksums>(b"WinDivertHelperCalcChecksums\0")?;

            info!("Loaded WinDivert runtime dynamically from {}", dll_path.display());
            Ok(Self {
                lib,
                dll_path: dll_path.to_path_buf(),
                fn_open,
                fn_recv,
                fn_send,
                fn_shutdown,
                fn_close,
                fn_calc_checksums,
            })
        }
    }

    pub fn dll_path(&self) -> &Path {
        &self.dll_path
    }

    pub fn open_handle(
        &self,
        filter: &str,
        layer: u32,
        priority: i16,
        flags: u64,
    ) -> anyhow::Result<WinDivertHandle> {
        let c_filter = CString::new(filter)?;
        let handle = unsafe { (self.fn_open)(c_filter.as_ptr(), layer, priority, flags) };
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            let os_err = std::io::Error::last_os_error();
            anyhow::bail!("WinDivertOpen('{}', layer={}) failed: {}", filter, layer, os_err);
        }
        Ok(WinDivertHandle { handle })
    }

    pub fn recv(
        &self,
        handle: &WinDivertHandle,
        buf: &mut [u8],
    ) -> anyhow::Result<(usize, WinDivertAddress)> {
        let mut addr = WinDivertAddress::default();
        let mut read_len = 0u32;
        let ok = unsafe {
            (self.fn_recv)(
                handle.handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut read_len,
                &mut addr,
            )
        };
        if ok == 0 {
            let os_err = std::io::Error::last_os_error();
            anyhow::bail!("WinDivertRecv failed: {}", os_err);
        }
        Ok((read_len as usize, addr))
    }

    pub fn send(
        &self,
        handle: &WinDivertHandle,
        packet: &[u8],
        addr: &WinDivertAddress,
    ) -> anyhow::Result<usize> {
        let mut sent_len = 0u32;
        let ok = unsafe {
            (self.fn_send)(
                handle.handle,
                packet.as_ptr() as *const c_void,
                packet.len() as u32,
                &mut sent_len,
                addr,
            )
        };
        if ok == 0 {
            let os_err = std::io::Error::last_os_error();
            anyhow::bail!("WinDivertSend failed: {}", os_err);
        }
        Ok(sent_len as usize)
    }

    pub fn recalc_checksums(&self, packet: &mut [u8], addr: &mut WinDivertAddress) {
        unsafe {
            let _ = (self.fn_calc_checksums)(
                packet.as_mut_ptr() as *mut c_void,
                packet.len() as u32,
                addr,
                0,
            );
        }
    }

    pub fn shutdown_handle(&self, handle: &WinDivertHandle) {
        unsafe {
            let _ = (self.fn_shutdown)(handle.handle, WINDIVERT_SHUTDOWN_BOTH);
        }
    }

    pub fn shutdown_and_close(&self, handle: WinDivertHandle) {
        unsafe {
            let _ = (self.fn_shutdown)(handle.handle, WINDIVERT_SHUTDOWN_BOTH);
            let _ = (self.fn_close)(handle.handle);
        }
    }

    /// Keep `_lib` referenced so `Drop` cleanly calls `FreeLibrary` when unloading for Game Safe Mode.
    pub fn unload_for_game_safe_mode(self) {
        info!("Unloading WinDivert runtime for Game / Anti-Cheat Safe Mode");
        drop(self.lib);
    }
}

pub struct WinDivertHandle {
    handle: isize,
}

unsafe impl Send for WinDivertHandle {}
unsafe impl Sync for WinDivertHandle {}

/// Matches outbound IPv4/IPv6 packets whose destination is NOT Local LAN / Link-Local / ULA / Multicast / Broadcast.
/// Exempted IPv4: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/3 (multicast + 255.255.255.255).
/// Exempted IPv6: fe80::/10 (link-local), fc00::/7 (unique local), ff00::/8 (multicast).
pub const OUTBOUND_NON_LAN_FILTER: &str = "((ip and (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255) and (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255) and ip.DstAddr < 224.0.0.0) or (ipv6 and (ipv6.DstAddr < fe80:: or ipv6.DstAddr > febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff) and (ipv6.DstAddr < fc00:: or ipv6.DstAddr > fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff) and ipv6.DstAddr < ff00::))";

/// Matches inbound IPv4/IPv6 packets whose source (and multicast/broadcast destination) is NOT Local LAN.
pub const INBOUND_NON_LAN_FILTER: &str = "((ip and (ip.SrcAddr < 10.0.0.0 or ip.SrcAddr > 10.255.255.255) and (ip.SrcAddr < 172.16.0.0 or ip.SrcAddr > 172.31.255.255) and (ip.SrcAddr < 192.168.0.0 or ip.SrcAddr > 192.168.255.255) and (ip.SrcAddr < 169.254.0.0 or ip.SrcAddr > 169.254.255.255) and ip.SrcAddr < 224.0.0.0 and ip.DstAddr < 224.0.0.0) or (ipv6 and (ipv6.SrcAddr < fe80:: or ipv6.SrcAddr > febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff) and (ipv6.SrcAddr < fc00:: or ipv6.SrcAddr > fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff) and ipv6.SrcAddr < ff00:: and ipv6.DstAddr < ff00::))";

/// Builds a minimal selective WinDivert filter string so gigabit unthrottled flows avoid
/// unnecessary user-mode diversion AND inbound TCP `SYN-ACK` packets stay 100% in the Windows
/// kernel fast-path (eliminating `FwpsInjectNetworkReceiveAsync` collisions with WFP Inbound Block rules).
pub fn build_selective_divert_filter(
    divert_dns: bool,
    divert_outbound_shaping: bool,
    divert_inbound_udp_shaping: bool,
    divert_sni_sniff: bool,
    divert_ask_mode: bool,
) -> Option<String> {
    build_selective_divert_filter_with_lan(
        divert_dns,
        divert_outbound_shaping,
        divert_inbound_udp_shaping,
        divert_sni_sniff,
        divert_ask_mode,
        false,
    )
}

/// Builds a selective WinDivert kernel filter string with optional kernel-level Local LAN exemption.
/// When `exclude_lan` is `true`, LAN/NAS/SMB/Link-Local/Multicast traffic never leaves the Windows
/// kernel fast-path (preserving full NIC LSOv2/RSC hardware offloads and wire-speed 1–10+ Gbps).
pub fn build_selective_divert_filter_with_lan(
    divert_dns: bool,
    divert_outbound_shaping: bool,
    divert_inbound_udp_shaping: bool,
    divert_sni_sniff: bool,
    divert_ask_mode: bool,
    exclude_lan: bool,
) -> Option<String> {
    let mut clauses = Vec::new();

    if divert_outbound_shaping || divert_ask_mode {
        // Outbound TCP/UDP handles upload shaping, TCP download rwnd clamping on ACKs,
        // DSCP QoS marking, TLS SNI/HTTP Host, GeoIP rules, and NetLimiter-style Packet Hold.
        if exclude_lan {
            clauses.push(format!(
                "(outbound and (tcp or udp) and {})",
                OUTBOUND_NON_LAN_FILTER
            ));
            if divert_dns {
                // Local router DNS (e.g. 192.168.x.1:53) must still be diverted if DNS diversion is requested.
                clauses.push(
                    "(udp.DstPort == 53 or udp.SrcPort == 53 or tcp.DstPort == 53)".to_string(),
                );
            }
        } else {
            clauses.push("(outbound and (tcp or udp))".to_string());
        }
    } else {
        if divert_dns {
            clauses.push("(udp.DstPort == 53 or udp.SrcPort == 53 or tcp.DstPort == 53)".to_string());
        }
        if divert_sni_sniff {
            if exclude_lan {
                clauses.push(format!(
                    "(outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0 and {})",
                    OUTBOUND_NON_LAN_FILTER
                ));
            } else {
                clauses.push("(outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0)".to_string());
            }
        }
    }

    if divert_inbound_udp_shaping {
        // Only intercept non-DNS/non-DHCP inbound UDP when a download cap/quota is active;
        // inbound TCP is intentionally NEVER intercepted so kernel TCP SYN-ACK & gigabit recv stay intact.
        let base_in = "inbound and udp and udp.SrcPort != 53 and udp.SrcPort != 67 and udp.SrcPort != 68 and udp.SrcPort != 546 and udp.SrcPort != 547";
        if exclude_lan {
            clauses.push(format!("({} and {})", base_in, INBOUND_NON_LAN_FILTER));
        } else {
            clauses.push(format!("({})", base_in));
        }
    }

    if clauses.is_empty() {
        None
    } else if clauses.len() == 1 {
        Some(format!("!loopback and {}", clauses[0]))
    } else {
        Some(format!("!loopback and ({})", clauses.join(" or ")))
    }
}

/// Helper to explicitly check symbol visibility without unused warning.
#[allow(dead_code)]
fn _assert_symbol_type<'a>(sym: Symbol<'a, FnOpen>) {
    let _ = sym;
}

/// Stops any lingering WinDivert kernel service via `sc.exe stop WinDivert` during emergency panic reset.
pub fn stop_windivert_driver_service() {
    let status = std::process::Command::new("sc.exe")
        .args(["stop", "WinDivert"])
        .output();
    if let Ok(out) = status {
        if !out.status.success() {
            warn!("sc stop WinDivert returned non-zero (driver may already be unloaded)");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selective_filter_minimizes_overhead_when_idle() {
        assert_eq!(build_selective_divert_filter(false, false, false, false, false), None);
        let dns_only = build_selective_divert_filter(true, false, false, false, false).unwrap();
        assert!(dns_only.contains("udp.DstPort == 53"));
        assert!(!dns_only.contains("tcp.DstPort == 443"));
        let ask_only = build_selective_divert_filter(false, false, false, true, true).unwrap();
        assert_eq!(ask_only, "!loopback and (outbound and (tcp or udp))");
        let full = build_selective_divert_filter(true, true, true, true, true).unwrap();
        assert!(full.contains("outbound and (tcp or udp)"));
        assert!(full.contains("inbound and udp"));
        assert!(!full.contains("inbound and tcp"));
    }

    #[test]
    fn windivert_address_abi_size_matches_v2_2() {
        assert_eq!(std::mem::size_of::<WinDivertAddress>(), 80);
    }

    #[test]
    fn selective_filter_with_lan_exclusion_compiles_and_evaluates() {
        let sni_only = build_selective_divert_filter_with_lan(false, false, false, true, false, true).unwrap();
        assert!(sni_only.contains("tcp.DstPort == 443"));
        assert!(sni_only.contains("192.168.0.0"));

        let full = build_selective_divert_filter_with_lan(true, true, true, true, true, true).unwrap();
        assert!(full.contains("192.168.0.0"));
        assert!(full.contains("udp.DstPort == 53"));
        assert!(full.contains("inbound and udp"));
        assert!(!full.contains("inbound and tcp"));

        // If WinDivert.dll is present on disk, compile and evaluate the generated filter directly!
        let mut dll_candidates = Vec::new();
        if let Some(p) = WinDivertRuntime::discover_dll_path() {
            dll_candidates.push(p);
        }
        dll_candidates.push(PathBuf::from(r"..\..\data\drivers\WinDivert.dll"));
        dll_candidates.push(PathBuf::from(r"C:\Program Files\PacketWeir\drivers\WinDivert.dll"));

        if let Some(dll_path) = dll_candidates.into_iter().find(|p| p.exists()) {
            type FnCompile = unsafe extern "C" fn(
                *const c_char,
                u32,
                *mut c_char,
                u32,
                *mut *const c_char,
                *mut u32,
            ) -> i32;
            type FnEval =
                unsafe extern "C" fn(*const c_char, *const c_void, u32, *const WinDivertAddress) -> i32;

            unsafe {
                let lib = Library::new(&dll_path).expect("load WinDivert.dll");
                let compile: FnCompile = *lib
                    .get::<FnCompile>(b"WinDivertHelperCompileFilter\0")
                    .expect("WinDivertHelperCompileFilter");
                let eval: FnEval = *lib
                    .get::<FnEval>(b"WinDivertHelperEvalFilter\0")
                    .expect("WinDivertHelperEvalFilter");

                for expr in [&sni_only, &full] {
                    let c_expr = CString::new(expr.as_str()).unwrap();
                    let mut obj = vec![0i8; 8192];
                    let mut err_str: *const c_char = std::ptr::null();
                    let mut err_pos: u32 = 0;
                    let ok = compile(
                        c_expr.as_ptr(),
                        WINDIVERT_LAYER_NETWORK,
                        obj.as_mut_ptr(),
                        obj.len() as u32,
                        &mut err_str,
                        &mut err_pos,
                    );
                    assert_eq!(ok, 1, "WinDivertHelperCompileFilter failed at pos {} for: {}", err_pos, expr);
                }

                let make_v4_tcp = |src: [u8; 4], dst: [u8; 4], dport: u16| -> Vec<u8> {
                    let mut pkt = vec![0u8; 40];
                    pkt[0] = 0x45;
                    pkt[3] = 40;
                    pkt[8] = 64;
                    pkt[9] = 6;
                    pkt[12..16].copy_from_slice(&src);
                    pkt[16..20].copy_from_slice(&dst);
                    pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
                    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
                    pkt[32] = 0x50;
                    pkt
                };

                let c_full = CString::new(full.as_str()).unwrap();
                let addr_out = WinDivertAddress {
                    flags_raw: 1 << 17, // Outbound = 1, Loopback = 0
                    ..Default::default()
                };

                // LAN destinations MUST NOT be diverted (0)
                for lan_dst in [
                    [192, 168, 2, 43],
                    [10, 0, 0, 5],
                    [172, 24, 1, 9],
                    [169, 254, 10, 20],
                    [239, 255, 255, 250],
                ] {
                    let pkt = make_v4_tcp([192, 168, 2, 52], lan_dst, 445);
                    let m = eval(c_full.as_ptr(), pkt.as_ptr() as *const c_void, pkt.len() as u32, &addr_out);
                    assert_eq!(m, 0, "Expected LAN IP {:?} to bypass WinDivert", lan_dst);
                }

                // Public Internet destinations MUST be diverted (1)
                for wan_dst in [[1, 1, 1, 1], [8, 8, 8, 8], [172, 32, 0, 1]] {
                    let pkt = make_v4_tcp([192, 168, 2, 52], wan_dst, 443);
                    let m = eval(c_full.as_ptr(), pkt.as_ptr() as *const c_void, pkt.len() as u32, &addr_out);
                    assert_eq!(m, 1, "Expected Public IP {:?} to be diverted", wan_dst);
                }
            }
        }
    }
}
