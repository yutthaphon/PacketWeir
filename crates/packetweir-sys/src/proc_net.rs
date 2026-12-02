use crate::authenticode::{is_suspicious_exec_path, verify_file_authenticode};
use base64::Engine as _;
use dashmap::DashMap;
use packetweir_proto::{
    compute_app_id, AppIdentity, FlowDirection, FlowProtocol, InterfaceKind, NetworkInterfaceInfo,
    TamperStatus,
};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::time::{Instant, SystemTime};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::Graphics::Gdi::{
    DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS,
};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetExtendedTcpTable, GetExtendedUdpTable, GetIfTable2,
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, IF_TYPE_ETHERNET_CSMACD,
    IF_TYPE_IEEE80211, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
    MIB_IF_TABLE2, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
    MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};
use windows::Win32::Storage::Packaging::Appx::GetPackageFamilyName;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_SMALLICON};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};

#[derive(Debug, Clone)]
pub struct RawSocketEntry {
    pub pid: u32,
    pub protocol: FlowProtocol,
    pub direction: FlowDirection,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub state: String,
}

#[derive(Debug, Clone)]
struct CachedHash {
    file_len: u64,
    modified: Option<SystemTime>,
    sha256: String,
}

#[derive(Debug, Clone)]
struct CachedPidMeta {
    exe_path: String,
    display_name: String,
    package_family: Option<String>,
    fetched_at: Instant,
}

struct NicCounterPrev {
    rx_bytes: u64,
    tx_bytes: u64,
    at: Instant,
}

#[derive(Debug, Clone)]
struct CachedSig {
    file_len: u64,
    modified: Option<SystemTime>,
    is_signed: Option<bool>,
    signer_name: Option<String>,
}

/// High-efficiency Windows process, service (`svchost.exe`), icon, hash, Authenticode, process tree, socket, and NIC inspector.
pub struct SystemInspector {
    pid_cache: DashMap<u32, CachedPidMeta>,
    hash_cache: DashMap<String, CachedHash>,
    sig_cache: DashMap<String, CachedSig>,
    icon_cache: DashMap<String, Option<String>>,
    service_map: Mutex<(Instant, HashMap<u32, Vec<String>>)>,
    proc_tree_cache: Mutex<(Instant, HashMap<u32, (u32, String)>)>,
    nic_prev: Mutex<HashMap<u32, NicCounterPrev>>,
}

impl Default for SystemInspector {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemInspector {
    pub fn new() -> Self {
        Self {
            pid_cache: DashMap::new(),
            hash_cache: DashMap::new(),
            sig_cache: DashMap::new(),
            icon_cache: DashMap::new(),
            service_map: Mutex::new((Instant::now() - std::time::Duration::from_secs(60), HashMap::new())),
            proc_tree_cache: Mutex::new((Instant::now() - std::time::Duration::from_secs(60), HashMap::new())),
            nic_prev: Mutex::new(HashMap::new()),
        }
    }

    /// Enumerates all live IPv4 & IPv6 TCP and UDP endpoints with owning PIDs.
    pub fn enumerate_connections(&self) -> Vec<RawSocketEntry> {
        let mut out = Vec::with_capacity(256);
        collect_tcp4(&mut out);
        collect_tcp6(&mut out);
        collect_udp4(&mut out);
        collect_udp6(&mut out);
        out
    }

    /// Resolves a local UDP client port to its owning PID (used by the Per-App DNS Proxy).
    pub fn find_pid_by_local_udp_port(&self, local_port: u16) -> Option<u32> {
        let mut udp = Vec::with_capacity(128);
        collect_udp4(&mut udp);
        collect_udp6(&mut udp);
        udp.into_iter()
            .find(|e| e.local_port == local_port && e.pid != 0)
            .map(|e| e.pid)
    }

    /// Fast on-demand lookup mapping a live local TCP/UDP ephemeral port to its owning PID
    /// (called on first-packet WinDivert interception before the 1 Hz telemetry loop sees the socket).
    pub fn find_pid_by_local_port(&self, protocol: FlowProtocol, local_port: u16) -> Option<u32> {
        if local_port == 0 {
            return None;
        }
        match protocol {
            FlowProtocol::Tcp => {
                let mut tcp = Vec::with_capacity(192);
                collect_tcp4(&mut tcp);
                if let Some(hit) = tcp.iter().find(|e| e.local_port == local_port && e.pid != 0) {
                    return Some(hit.pid);
                }
                tcp.clear();
                collect_tcp6(&mut tcp);
                tcp.into_iter()
                    .find(|e| e.local_port == local_port && e.pid != 0)
                    .map(|e| e.pid)
            }
            FlowProtocol::Udp => self.find_pid_by_local_udp_port(local_port),
            _ => None,
        }
    }

    /// Resolves a PID into a complete `AppIdentity` including `svchost.exe` service name,
    /// UWP Package Family Name, cached SHA-256 hash, Authenticode publisher, parent process, and icon.
    pub fn resolve_process(&self, pid: u32, now_unix: i64) -> AppIdentity {
        if pid == 0 {
            let exe = "System Idle Process".to_string();
            return AppIdentity {
                app_id: compute_app_id(&exe, None, None),
                exe_path: exe.clone(),
                display_name: exe,
                service_name: None,
                package_family_name: None,
                sha256: None,
                is_signed: Some(true),
                signer_name: Some("Microsoft Windows".to_string()),
                is_risky_path: false,
                pid: Some(0),
                parent_pid: None,
                parent_name: None,
                parent_exe_path: None,
                is_vip: false,
                icon_png_base64: None,
                first_seen: now_unix,
                last_seen: now_unix,
                tamper_status: TamperStatus::Trusted,
            };
        }
        if pid == 4 {
            let exe = "System".to_string();
            return AppIdentity {
                app_id: compute_app_id(&exe, None, None),
                exe_path: exe.clone(),
                display_name: "Windows Kernel (System)".to_string(),
                service_name: None,
                package_family_name: None,
                sha256: None,
                is_signed: Some(true),
                signer_name: Some("Microsoft Windows Kernel".to_string()),
                is_risky_path: false,
                pid: Some(4),
                parent_pid: Some(0),
                parent_name: None,
                parent_exe_path: None,
                is_vip: false,
                icon_png_base64: None,
                first_seen: now_unix,
                last_seen: now_unix,
                tamper_status: TamperStatus::Trusted,
            };
        }

        let meta = self.get_or_query_pid_meta(pid);
        let service_name = self.lookup_service_for_pid(pid, &meta.exe_path);
        let display_name = match &service_name {
            Some(svc) => format!("{} [{}]", meta.display_name, svc),
            None => meta.display_name.clone(),
        };
        let app_id = compute_app_id(
            &meta.exe_path,
            service_name.as_deref(),
            meta.package_family.as_deref(),
        );
        let sha256 = self.compute_cached_sha256(&meta.exe_path);
        let (is_signed, signer_name) = self.verify_cached_authenticode(&meta.exe_path);
        let is_risky_path = is_suspicious_exec_path(&meta.exe_path);
        let (parent_pid, parent_name, parent_exe_path) = self.lookup_parent_process(pid);
        let icon_png_base64 = self.extract_cached_icon(&meta.exe_path);

        AppIdentity {
            app_id,
            exe_path: meta.exe_path,
            display_name,
            service_name,
            package_family_name: meta.package_family,
            sha256,
            is_signed,
            signer_name,
            is_risky_path,
            pid: Some(pid),
            parent_pid,
            parent_name,
            parent_exe_path,
            is_vip: false,
            icon_png_base64,
            first_seen: now_unix,
            last_seen: now_unix,
            tamper_status: TamperStatus::Unverified,
        }
    }

    /// Returns the set of `app_id`s for all currently alive OS processes (used to revoke `AllowUntilExit`
    /// only when a process actually terminates rather than merely idling between sockets).
    pub fn running_app_ids(&self) -> HashSet<u64> {
        let pids: Vec<u32> = {
            let mut guard = self.proc_tree_cache.lock();
            if guard.0.elapsed().as_secs() >= 2 {
                guard.1 = enumerate_process_tree();
                guard.0 = Instant::now();
            }
            guard.1.keys().copied().collect()
        };
        let mut alive = HashSet::with_capacity(pids.len());
        for pid in pids {
            if pid == 0 || pid == 4 {
                continue;
            }
            let meta = self.get_or_query_pid_meta(pid);
            let svc = self.lookup_service_for_pid(pid, &meta.exe_path);
            alive.insert(compute_app_id(
                &meta.exe_path,
                svc.as_deref(),
                meta.package_family.as_deref(),
            ));
            // Also insert base exe app_id without service name
            alive.insert(compute_app_id(&meta.exe_path, None, None));
        }
        alive
    }

    fn verify_cached_authenticode(&self, exe_path: &str) -> (Option<bool>, Option<String>) {
        if exe_path.starts_with("PID:") {
            return (None, None);
        }
        let path = Path::new(exe_path);
        let Ok(meta) = std::fs::metadata(path) else {
            return (None, None);
        };
        let file_len = meta.len();
        let modified = meta.modified().ok();
        let key = exe_path.to_ascii_lowercase();
        if let Some(entry) = self.sig_cache.get(&key) {
            if entry.file_len == file_len && entry.modified == modified {
                return (entry.is_signed, entry.signer_name.clone());
            }
        }
        let (is_signed, signer_name) = verify_file_authenticode(exe_path);
        self.sig_cache.insert(
            key,
            CachedSig {
                file_len,
                modified,
                is_signed,
                signer_name: signer_name.clone(),
            },
        );
        (is_signed, signer_name)
    }

    fn lookup_parent_process(&self, pid: u32) -> (Option<u32>, Option<String>, Option<String>) {
        let (ppid, fallback_name) = {
            let mut guard = self.proc_tree_cache.lock();
            if guard.0.elapsed().as_secs() >= 2 {
                guard.1 = enumerate_process_tree();
                guard.0 = Instant::now();
            }
            let Some(&(ppid, _)) = guard.1.get(&pid) else {
                return (None, None, None);
            };
            let pname = guard.1.get(&ppid).map(|(_, n)| n.clone());
            (ppid, pname)
        };
        if ppid == 0 || ppid == 4 || ppid == pid {
            return (Some(ppid), fallback_name, None);
        }
        let pmeta = self.get_or_query_pid_meta(ppid);
        let pexe = if pmeta.exe_path.starts_with("PID:") {
            None
        } else {
            Some(pmeta.exe_path)
        };
        let pname = if pmeta.display_name.starts_with("PID:") {
            fallback_name
        } else {
            Some(pmeta.display_name)
        };
        (Some(ppid), pname, pexe)
    }

    /// Computes SHA-256 of an executable path, caching by `(file_size, modified_time)` so unchanged binaries are never re-read.
    pub fn compute_cached_sha256(&self, exe_path: &str) -> Option<String> {
        let path = Path::new(exe_path);
        let meta = std::fs::metadata(path).ok()?;
        let file_len = meta.len();
        let modified = meta.modified().ok();

        let key = exe_path.to_ascii_lowercase();
        if let Some(entry) = self.hash_cache.get(&key) {
            if entry.file_len == file_len && entry.modified == modified {
                return Some(entry.sha256.clone());
            }
        }

        let mut file = File::open(path).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(file_len.to_le_bytes());

        // Full SHA-256 for binaries <= 8 MB; fast boundary+middle SHA-256 (header + mid + tail)
        // for huge binaries (>8 MB, e.g., Electron/Chromium) so first startup tick stays <150ms!
        if file_len <= 8 * 1024 * 1024 {
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
        } else {
            use std::io::{Seek, SeekFrom};
            let mut chunk = vec![0u8; 128 * 1024];
            let n1 = file.read(&mut chunk).ok()?;
            hasher.update(&chunk[..n1]);
            let _ = file.seek(SeekFrom::Start(file_len / 2));
            let n2 = file.read(&mut chunk).ok()?;
            hasher.update(&chunk[..n2]);
            let _ = file.seek(SeekFrom::End(-(chunk.len() as i64)));
            let n3 = file.read(&mut chunk).ok()?;
            hasher.update(&chunk[..n3]);
        }
        let digest = hasher.finalize();
        let hex = digest.iter().map(|b| format!("{:02x}", b)).collect::<String>();

        self.hash_cache.insert(
            key,
            CachedHash {
                file_len,
                modified,
                sha256: hex.clone(),
            },
        );
        Some(hex)
    }

    /// Enumerates active Windows network interfaces with live byte counters and speeds.
    pub fn enumerate_interfaces(&self) -> Vec<NetworkInterfaceInfo> {
        let mut stats_by_idx: HashMap<u32, (u64, u64, u64, u64, bool)> = HashMap::new();
        unsafe {
            let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
            if GetIfTable2(&mut table_ptr) == NO_ERROR && !table_ptr.is_null() {
                let count = (*table_ptr).NumEntries as usize;
                let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
                for row in rows {
                    let up = row.OperStatus == IfOperStatusUp;
                    let link = row.ReceiveLinkSpeed.max(row.TransmitLinkSpeed);
                    let luid = row.InterfaceLuid.Value;
                    stats_by_idx.insert(row.InterfaceIndex, (luid, row.InOctets, row.OutOctets, link, up));
                }
                FreeMibTable(table_ptr as *const _);
            }
        }

        let mut out = Vec::new();
        let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
        let mut buf_len: u32 = 32 * 1024;
        let mut buf: Vec<u8> = vec![0u8; buf_len as usize];

        let status = unsafe {
            let mut res = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            );
            if res == ERROR_INSUFFICIENT_BUFFER.0 {
                buf.resize(buf_len as usize, 0);
                res = GetAdaptersAddresses(
                    AF_UNSPEC.0 as u32,
                    flags,
                    None,
                    Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                    &mut buf_len,
                );
            }
            res
        };

        if status != NO_ERROR.0 {
            return out;
        }

        let now = Instant::now();
        let mut prev_guard = self.nic_prev.lock();
        let mut curr_ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;

        unsafe {
            while !curr_ptr.is_null() {
                let adapter = &*curr_ptr;
                let if_index = adapter.Anonymous1.Anonymous.IfIndex;
                let friendly_name = pwstr_to_string(adapter.FriendlyName);
                let description = pwstr_to_string(adapter.Description);

                let if_type = classify_interface_kind(adapter.IfType, &friendly_name, &description);
                let oper_up = adapter.OperStatus == IfOperStatusUp;

                let mut ipv4_addrs = Vec::new();
                let mut ipv6_addrs = Vec::new();
                let mut u_ptr = adapter.FirstUnicastAddress;
                while !u_ptr.is_null() {
                    if let Some(ip) = sockaddr_to_ip(&(*u_ptr).Address) {
                        match ip {
                            IpAddr::V4(v4) => ipv4_addrs.push(v4.to_string()),
                            IpAddr::V6(v6) => ipv6_addrs.push(v6.to_string()),
                        }
                    }
                    u_ptr = (*u_ptr).Next;
                }

                let mut gateways = Vec::new();
                let mut g_ptr = adapter.FirstGatewayAddress;
                while !g_ptr.is_null() {
                    if let Some(ip) = sockaddr_to_ip(&(*g_ptr).Address) {
                        gateways.push(ip.to_string());
                    }
                    g_ptr = (*g_ptr).Next;
                }

                let (luid, rx_bytes, tx_bytes, link_speed_bps, table_up) = stats_by_idx
                    .get(&if_index)
                    .copied()
                    .unwrap_or((adapter.Luid.Value, 0, 0, adapter.ReceiveLinkSpeed, oper_up));

                let (rx_rate_bps, tx_rate_bps) = if let Some(prev) = prev_guard.get(&if_index) {
                    let dt = now.duration_since(prev.at).as_secs_f64().max(0.1);
                    let drx = rx_bytes.saturating_sub(prev.rx_bytes);
                    let dtx = tx_bytes.saturating_sub(prev.tx_bytes);
                    (((drx as f64) / dt) as u64, ((dtx as f64) / dt) as u64)
                } else {
                    (0, 0)
                };
                prev_guard.insert(
                    if_index,
                    NicCounterPrev {
                        rx_bytes,
                        tx_bytes,
                        at: now,
                    },
                );

                let is_metered = matches!(if_type, InterfaceKind::Cellular)
                    || friendly_name.to_ascii_lowercase().contains("hotspot")
                    || description.to_ascii_lowercase().contains("mobile")
                    || description.to_ascii_lowercase().contains("cellular");

                let is_default_route = !gateways.is_empty() && (oper_up || table_up);

                out.push(NetworkInterfaceInfo {
                    if_index,
                    luid,
                    friendly_name,
                    description,
                    if_type,
                    oper_up: oper_up || table_up,
                    is_metered,
                    is_default_route,
                    ipv4_addrs,
                    ipv6_addrs,
                    gateways,
                    link_speed_bps,
                    rx_bytes,
                    tx_bytes,
                    rx_rate_bps,
                    tx_rate_bps,
                    latency_ms: None,
                    jitter_ms: None,
                    packet_loss_pct: 0.0,
                });

                curr_ptr = adapter.Next;
            }
        }

        // Put up interfaces with gateways first
        out.sort_by(|a, b| {
            b.oper_up
                .cmp(&a.oper_up)
                .then(b.is_default_route.cmp(&a.is_default_route))
                .then(a.if_index.cmp(&b.if_index))
        });
        out
    }

    fn get_or_query_pid_meta(&self, pid: u32) -> CachedPidMeta {
        let now = Instant::now();
        if let Some(cached) = self.pid_cache.get(&pid) {
            if now.duration_since(cached.fetched_at).as_secs() < 15 {
                return cached.clone();
            }
        }

        let (exe_path, package_family) = query_pid_image_and_package(pid)
            .unwrap_or_else(|| (format!("PID:{}", pid), None));
        let display_name = Path::new(&exe_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&exe_path)
            .to_string();

        let meta = CachedPidMeta {
            exe_path,
            display_name,
            package_family,
            fetched_at: now,
        };
        self.pid_cache.insert(pid, meta.clone());
        meta
    }

    fn lookup_service_for_pid(&self, pid: u32, exe_path: &str) -> Option<String> {
        let is_svchost = exe_path
            .to_ascii_lowercase()
            .ends_with("\\svchost.exe");
        if !is_svchost {
            return None;
        }
        let mut guard = self.service_map.lock();
        if guard.0.elapsed().as_secs() >= 5 {
            guard.1 = enumerate_active_services_by_pid();
            guard.0 = Instant::now();
        }
        guard
            .1
            .get(&pid)
            .map(|svcs| svcs.join(","))
    }

    fn extract_cached_icon(&self, exe_path: &str) -> Option<String> {
        if exe_path.starts_with("PID:") || !Path::new(exe_path).exists() {
            return None;
        }
        let key = exe_path.to_ascii_lowercase();
        if let Some(cached) = self.icon_cache.get(&key) {
            return cached.clone();
        }
        let encoded = extract_exe_icon_png_base64(exe_path);
        self.icon_cache.insert(key, encoded.clone());
        encoded
    }

    /// Periodic 24/7 maintenance: evicts stale PID metadata and bounds binary hash/signature/icon caches
    /// so long-running `PacketWeirService` memory stays flat even on developer workstations.
    pub fn prune_caches(&self) {
        let now = Instant::now();
        self.pid_cache
            .retain(|_, v| now.duration_since(v.fetched_at).as_secs() <= 60);
        if self.hash_cache.len() > 1024 {
            self.hash_cache.clear();
        }
        if self.sig_cache.len() > 1024 {
            self.sig_cache.clear();
        }
        if self.icon_cache.len() > 1024 {
            self.icon_cache.clear();
        }
    }
}

fn classify_interface_kind(if_type: u32, friendly: &str, desc: &str) -> InterfaceKind {
    let lower = format!("{} {}", friendly, desc).to_ascii_lowercase();
    if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
        InterfaceKind::Loopback
    } else if lower.contains("wireguard")
        || lower.contains("openvpn")
        || lower.contains("wintun")
        || lower.contains("tailscale")
        || lower.contains("vpn")
        || if_type == IF_TYPE_TUNNEL
    {
        InterfaceKind::VpnTunnel
    } else if lower.contains("cellular") || lower.contains("wwan") || lower.contains("5g") || lower.contains("lte") || if_type == 243 || if_type == 244 {
        InterfaceKind::Cellular
    } else if if_type == IF_TYPE_IEEE80211 || lower.contains("wi-fi") || lower.contains("wireless") {
        InterfaceKind::Wifi
    } else if if_type == IF_TYPE_ETHERNET_CSMACD || lower.contains("ethernet") {
        InterfaceKind::Ethernet
    } else {
        InterfaceKind::Other
    }
}

unsafe fn pwstr_to_string(ptr: PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.0.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr.0, len))
}

unsafe fn sockaddr_to_ip(sa: &SOCKET_ADDRESS) -> Option<IpAddr> {
    if sa.lpSockaddr.is_null() {
        return None;
    }
    let family = (*sa.lpSockaddr).sa_family;
    if family == AF_INET {
        let sin = &*(sa.lpSockaddr as *const SOCKADDR_IN);
        let octets = sin.sin_addr.S_un.S_addr.to_ne_bytes();
        Some(IpAddr::V4(Ipv4Addr::from(octets)))
    } else if family == AF_INET6 {
        let sin6 = &*(sa.lpSockaddr as *const SOCKADDR_IN6);
        Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)))
    } else {
        None
    }
}

fn query_pid_image_and_package(pid: u32) -> Option<(String, Option<String>)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let path = if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok()
        {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        };

        let mut pkg_len = 0u32;
        let _ = GetPackageFamilyName(handle, &mut pkg_len, None);
        let pkg = if pkg_len > 1 && pkg_len < 512 {
            let mut pbuf = vec![0u16; pkg_len as usize];
            if GetPackageFamilyName(handle, &mut pkg_len, Some(PWSTR(pbuf.as_mut_ptr()))) == NO_ERROR {
                let s = String::from_utf16_lossy(&pbuf[..pkg_len.saturating_sub(1) as usize]);
                if s.is_empty() { None } else { Some(s) }
            } else {
                None
            }
        } else {
            None
        };

        let _ = CloseHandle(handle);
        path.map(|p| (p, pkg))
    }
}

/// Enumerates all running Windows services grouped by owning PID (crucial for splitting `svchost.exe`).
pub fn enumerate_process_tree() -> HashMap<u32, (u32, String)> {
    let mut map = HashMap::with_capacity(256);
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return map;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let nul = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
                map.insert(entry.th32ProcessID, (entry.th32ParentProcessID, name));
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    map
}

fn enumerate_active_services_by_pid() -> HashMap<u32, Vec<String>> {
    let mut map: HashMap<u32, Vec<String>> = HashMap::new();
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) else {
            return map;
        };
        let mut bytes_needed = 0u32;
        let mut services_returned = 0u32;
        let mut resume_handle = 0u32;
        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            None,
            &mut bytes_needed,
            &mut services_returned,
            Some(&mut resume_handle),
            PCWSTR::null(),
        );
        if bytes_needed > 0 {
            let mut buf = vec![0u8; bytes_needed as usize + 4096];
            if EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(&mut buf),
                &mut bytes_needed,
                &mut services_returned,
                Some(&mut resume_handle),
                PCWSTR::null(),
            )
            .is_ok()
            {
                let entries = std::slice::from_raw_parts(
                    buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                    services_returned as usize,
                );
                for entry in entries {
                    let pid = entry.ServiceStatusProcess.dwProcessId;
                    if pid != 0 {
                        let name = pwstr_to_string(entry.lpServiceName);
                        if !name.is_empty() {
                            map.entry(pid).or_default().push(name);
                        }
                    }
                }
            }
        }
        let _ = CloseServiceHandle(scm);
    }
    for list in map.values_mut() {
        list.sort();
    }
    map
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn ntohs_from_u32(val: u32) -> u16 {
    u16::from_be((val & 0xffff) as u16)
}

fn collect_tcp4(out: &mut Vec<RawSocketEntry>) {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedTcpTable(None, &mut size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut cap = buf.len() as u32;
        if GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut cap,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != NO_ERROR.0
        {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            let local_addr = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
            let remote_addr = IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()));
            let local_port = ntohs_from_u32(row.dwLocalPort);
            let remote_port = ntohs_from_u32(row.dwRemotePort);
            let state = tcp_state_name(row.dwState).to_string();
            let direction = if row.dwState == 2 {
                FlowDirection::Inbound
            } else {
                FlowDirection::Outbound
            };
            out.push(RawSocketEntry {
                pid: row.dwOwningPid,
                protocol: FlowProtocol::Tcp,
                direction,
                local_addr,
                local_port,
                remote_addr,
                remote_port,
                state,
            });
        }
    }
}

fn collect_tcp6(out: &mut Vec<RawSocketEntry>) {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedTcpTable(None, &mut size, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut cap = buf.len() as u32;
        if GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut cap,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != NO_ERROR.0
        {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(
            table.table.as_ptr() as *const MIB_TCP6ROW_OWNER_PID,
            table.dwNumEntries as usize,
        );
        for row in rows {
            let local_addr = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
            let remote_addr = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr));
            let local_port = ntohs_from_u32(row.dwLocalPort);
            let remote_port = ntohs_from_u32(row.dwRemotePort);
            let state = tcp_state_name(row.dwState).to_string();
            let direction = if row.dwState == 2 {
                FlowDirection::Inbound
            } else {
                FlowDirection::Outbound
            };
            out.push(RawSocketEntry {
                pid: row.dwOwningPid,
                protocol: FlowProtocol::Tcp,
                direction,
                local_addr,
                local_port,
                remote_addr,
                remote_port,
                state,
            });
        }
    }
}

fn collect_udp4(out: &mut Vec<RawSocketEntry>) {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedUdpTable(None, &mut size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0);
        if size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut cap = buf.len() as u32;
        if GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut cap,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != NO_ERROR.0
        {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(
            table.table.as_ptr() as *const MIB_UDPROW_OWNER_PID,
            table.dwNumEntries as usize,
        );
        for row in rows {
            out.push(RawSocketEntry {
                pid: row.dwOwningPid,
                protocol: FlowProtocol::Udp,
                direction: FlowDirection::Outbound,
                local_addr: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
                local_port: ntohs_from_u32(row.dwLocalPort),
                remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                state: "UDP_BOUND".to_string(),
            });
        }
    }
}

fn collect_udp6(out: &mut Vec<RawSocketEntry>) {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedUdpTable(None, &mut size, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0);
        if size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut cap = buf.len() as u32;
        if GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut cap,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != NO_ERROR.0
        {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(
            table.table.as_ptr() as *const MIB_UDP6ROW_OWNER_PID,
            table.dwNumEntries as usize,
        );
        for row in rows {
            out.push(RawSocketEntry {
                pid: row.dwOwningPid,
                protocol: FlowProtocol::Udp,
                direction: FlowDirection::Outbound,
                local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                local_port: ntohs_from_u32(row.dwLocalPort),
                remote_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                remote_port: 0,
                state: "UDP_BOUND".to_string(),
            });
        }
    }
}

/// Extracts small application icon from a Windows executable as base64-encoded PNG.
fn extract_exe_icon_png_base64(exe_path: &str) -> Option<String> {
    let wide: Vec<u16> = OsStr::new(exe_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut shfi = SHFILEINFOW::default();
        let ret = SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(0),
            Some(&mut shfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_SMALLICON,
        );
        if ret == 0 || shfi.hIcon.is_invalid() {
            return None;
        }

        let mut icon_info = ICONINFO::default();
        let ok = GetIconInfo(shfi.hIcon, &mut icon_info).is_ok();
        let _ = DestroyIcon(shfi.hIcon);
        if !ok || icon_info.hbmColor.is_invalid() {
            if !icon_info.hbmMask.is_invalid() {
                let _ = DeleteObject(icon_info.hbmMask.into());
            }
            return None;
        }

        let mut bmp = BITMAP::default();
        let got_obj = GetObjectW(
            icon_info.hbmColor.into(),
            std::mem::size_of::<BITMAP>() as i32,
            Some(&mut bmp as *mut _ as *mut _),
        );
        let width = bmp.bmWidth.max(0) as u32;
        let height = bmp.bmHeight.max(0) as u32;

        let mut result = None;
        if got_obj > 0 && width > 0 && height > 0 && width <= 64 && height <= 64 {
            let mut bi = BITMAPINFO::default();
            bi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32), // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            };

            let mut bgra = vec![0u8; (width * height * 4) as usize];
            let hdc = GetDC(None);
            let lines = GetDIBits(
                hdc,
                icon_info.hbmColor,
                0,
                height,
                Some(bgra.as_mut_ptr() as *mut _),
                &mut bi,
                DIB_RGB_COLORS,
            );
            let _ = ReleaseDC(None, hdc);

            if lines > 0 {
                // Convert BGRA -> RGBA
                let mut rgba = bgra;
                for px in rgba.chunks_exact_mut(4) {
                    px.swap(0, 2);
                }
                let mut png_bytes = Vec::new();
                let encoded_ok = {
                    let mut encoder = png::Encoder::new(&mut png_bytes, width, height);
                    encoder.set_color(png::ColorType::Rgba);
                    encoder.set_depth(png::BitDepth::Eight);
                    encoder
                        .write_header()
                        .and_then(|mut writer| writer.write_image_data(&rgba))
                        .is_ok()
                };
                if encoded_ok {
                    result = Some(base64::engine::general_purpose::STANDARD.encode(&png_bytes));
                }
            }
        }

        let _ = DeleteObject(icon_info.hbmColor.into());
        if !icon_info.hbmMask.is_invalid() {
            let _ = DeleteObject(icon_info.hbmMask.into());
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_windows_connections_and_interfaces_enumerate_without_admin() {
        let inspector = SystemInspector::new();
        let ifaces = inspector.enumerate_interfaces();
        assert!(!ifaces.is_empty(), "expected at least one Windows network interface");

        let conns = inspector.enumerate_connections();
        assert!(!conns.is_empty(), "expected at least one active TCP/UDP socket on host");

        let pid = std::process::id();
        let identity = inspector.resolve_process(pid, 1700000000);
        assert!(identity.sha256.is_some(), "current test binary should hash cleanly");
    }
}
