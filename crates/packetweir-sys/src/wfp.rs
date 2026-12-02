use ipnet::IpNet;
use packetweir_proto::{
    AppSelector, EngineSettings, FirewallRule, InterfaceFailMode, IpMatch, NetworkProfileKind,
    ProtocolFilter, RuleAction, RuleDirection, TrafficPolicy,
};
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::str::FromStr;
use tracing::{info, warn};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::{LookupAccountNameW, PSID, SID_NAME_USE};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// Fixed PacketWeir WFP Provider GUID (used for clean enumeration and emergency panic cleanup).
pub const PACKETWEIR_PROVIDER_GUID: GUID =
    GUID::from_u128(0x9a41e821_7b6e_4e70_8d59_4c68f210a001);

/// Fixed PacketWeir WFP SubLayer GUID.
pub const PACKETWEIR_SUBLAYER_GUID: GUID =
    GUID::from_u128(0x9a41e821_7b6e_4e70_8d59_4c68f210a002);

/// Curated public DoH / DoT resolver endpoints blocked when Anti-DoH Bypass is enabled
/// (forcing browsers to gracefully use system DNS governed by PacketWeir's Per-App Split DNS).
pub const KNOWN_DOH_ENDPOINTS_V4: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "94.140.14.14",
    "94.140.15.15",
    "208.67.222.222",
    "208.67.220.220",
];

pub const KNOWN_DOH_ENDPOINTS_V6: &[&str] = &[
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2620:fe::fe",
    "2a10:50c0::ad1:ff",
];

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Safe RAII wrapper around a Windows Filtering Platform (BFE) engine session.
/// Uses `FWPM_SESSION_FLAG_DYNAMIC` by default so Windows Kernel acts as an automatic
/// OS-enforced Dead-Man's Switch: if PacketWeir exits or crashes, every filter vanishes immediately.
pub struct WfpFirewall {
    engine: HANDLE,
    active_filter_ids: Vec<u64>,
    dynamic_session: bool,
}

unsafe impl Send for WfpFirewall {}

impl WfpFirewall {
    /// Opens a WFP session and registers PacketWeir's Provider and SubLayer.
    /// Returns `Err` cleanly (e.g., `ERROR_ACCESS_DENIED`) when running unprivileged.
    pub fn open_dynamic() -> anyhow::Result<Self> {
        unsafe {
            let mut session_name = to_wide_null("PacketWeir Dynamic WFP Session");
            let session = FWPM_SESSION0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(session_name.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                flags: FWPM_SESSION_FLAG_DYNAMIC,
                ..Default::default()
            };

            let mut engine = HANDLE::default();
            let err = FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut engine,
            );
            if err != 0 {
                anyhow::bail!("FwpmEngineOpen0 failed with Win32 error 0x{:08x}", err);
            }

            let mut fw = Self {
                engine,
                active_filter_ids: Vec::new(),
                dynamic_session: true,
            };
            fw.ensure_provider_and_sublayer()?;
            info!("WFP dynamic firewall session initialized (Dead-Man's Switch active)");
            Ok(fw)
        }
    }

    fn ensure_provider_and_sublayer(&mut self) -> anyhow::Result<()> {
        unsafe {
            let err = FwpmTransactionBegin0(self.engine, 0);
            if err != 0 {
                anyhow::bail!("FwpmTransactionBegin0 failed: 0x{:08x}", err);
            }

            let mut pname = to_wide_null("PacketWeir Firewall Provider");
            let provider = FWPM_PROVIDER0 {
                providerKey: PACKETWEIR_PROVIDER_GUID,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(pname.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                ..Default::default()
            };
            let _ = FwpmProviderAdd0(self.engine, &provider, None);

            let mut sname = to_wide_null("PacketWeir Firewall SubLayer");
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: PACKETWEIR_SUBLAYER_GUID,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(sname.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                providerKey: &PACKETWEIR_PROVIDER_GUID as *const GUID as *mut GUID,
                weight: 0x7FFF,
                ..Default::default()
            };
            let _ = FwpmSubLayerAdd0(self.engine, &sublayer, None);

            let commit = FwpmTransactionCommit0(self.engine);
            if commit != 0 {
                let _ = FwpmTransactionAbort0(self.engine);
                anyhow::bail!("FwpmTransactionCommit0 failed: 0x{:08x}", commit);
            }
            Ok(())
        }
    }

    /// Atomically replaces all active WFP kernel filters with the compiled active ruleset,
    /// loopback/LAN safety rules, Anti-DoH rules, and Multi-Interface strict kill-switch filters.
    pub fn sync_filters(
        &mut self,
        settings: &EngineSettings,
        active_rules: &[FirewallRule],
        policies: &[TrafficPolicy],
    ) -> anyhow::Result<usize> {
        unsafe {
            let begin = FwpmTransactionBegin0(self.engine, 0);
            if begin != 0 {
                anyhow::bail!("FwpmTransactionBegin0 failed: 0x{:08x}", begin);
            }

            // Clear previous filters in this transaction
            for id in self.active_filter_ids.drain(..) {
                let _ = FwpmFilterDeleteById0(self.engine, id);
            }

            let mut installed = 0usize;

            // 1. Mandatory Loopback Safety Permit (weight 15 — highest priority)
            if settings.allow_loopback {
                installed += self.add_cidr_permit_pair("PacketWeir Loopback v4", "127.0.0.0/8", 15);
                installed += self.add_cidr_permit_pair("PacketWeir Loopback v6", "::1/128", 15);
            }

            // 2. Local LAN Discovery Safety Permit (weight 3 — above Lockdown catch-all weight 2,
            //    but strictly BELOW user Block rules weight 5..11 and Multi-NIC KillSwitch weight 10
            //    so explicit Block / Auto-Block Port Scanner rules ALWAYS override LAN Safe!)
            if settings.allow_lan_discovery {
                // Link-local & multicast discovery (APIPA, mDNS, SSDP, Broadcast, IPv6 Link-Local)
                for cidr in [
                    "169.254.0.0/16",
                    "224.0.0.0/4",
                    "255.255.255.255/32",
                    "fe80::/10",
                    "ff00::/8",
                ] {
                    installed += self.add_cidr_permit_pair("PacketWeir LinkLocal Safe", cidr, 3);
                }
                // RFC1918 Private LAN (skipped during Lockdown on untrusted Public Wi-Fi)
                if !(settings.lockdown_mode && settings.active_profile == NetworkProfileKind::Public)
                {
                    for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
                        installed += self.add_cidr_permit_pair("PacketWeir LAN Safe", cidr, 3);
                    }
                }
            }

            // 3. Anti-DoH Bypass & Self/Sibling Permit (PacketWeir Service + UI)
            if settings.anti_doh_bypass || settings.lockdown_mode {
                if let Ok(self_exe) = std::env::current_exe() {
                    if let Some(exe_str) = self_exe.to_str() {
                        installed += self.add_app_permit_both(exe_str, 14);
                    }
                    if let Some(dir) = self_exe.parent() {
                        for sibling in ["packetweir-ui.exe", "packetweir-service.exe"] {
                            let sib_path = dir.join(sibling);
                            if sib_path != self_exe && sib_path.exists() {
                                if let Some(s) = sib_path.to_str() {
                                    installed += self.add_app_permit_both(s, 14);
                                }
                            }
                        }
                    }
                }
            }
            if settings.anti_doh_bypass {
                for ip in KNOWN_DOH_ENDPOINTS_V4 {
                    installed += self.add_doh_block_v4(ip, 443, 6, 11);
                    installed += self.add_doh_block_v4(ip, 443, 17, 11);
                    installed += self.add_doh_block_v4(ip, 853, 6, 11);
                }
                for ip in KNOWN_DOH_ENDPOINTS_V6 {
                    installed += self.add_doh_block_v6(ip, 443, 6, 11);
                    installed += self.add_doh_block_v6(ip, 443, 17, 11);
                    installed += self.add_doh_block_v6(ip, 853, 6, 11);
                }
            }

            // 3b. Emergency 1-Click Internet Lockdown / VIP-Only Mode
            // Permits PacketWeir (weight 14), OS DNS/DHCP (weight 13), and VIP apps (weight 13),
            // while blocking all other outbound & inbound traffic globally at weight 2!
            if settings.lockdown_mode {
                installed += self.add_os_dns_dhcp_permit(13);
                for vip_exe in &settings.lockdown_vip_apps {
                    installed += self.add_app_permit_both(vip_exe, 13);
                }
                for layer in [
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                ] {
                    if self.add_raw_filter(
                        "PacketWeir Emergency Lockdown Block All",
                        layer,
                        FWP_ACTION_BLOCK,
                        2,
                        &[],
                    ) {
                        installed += 1;
                    }
                }
            }

            // 4. Multi-Interface Strict Kill-Switch Filters (FWPM_CONDITION_IP_LOCAL_INTERFACE)
            for policy in policies.iter().filter(|p| p.enabled) {
                if let Some(binding) = &policy.interface_binding {
                    if binding.fail_mode == InterfaceFailMode::StrictKillSwitch
                        && binding.interface_luid != 0
                    {
                        installed += self.add_interface_killswitch(&policy.app_selector, binding.interface_luid);
                    }
                }
            }

            // 5. User Firewall Rules (Allow / Block)
            for rule in active_rules.iter().filter(|r| r.enabled) {
                if rule.action == RuleAction::Ask {
                    continue; // Handled dynamically in interactive prompt flow
                }
                if !rule.remote_countries.is_empty() {
                    continue; // GeoIP country-scoped rules are enforced per-packet via WinDivert + GeoIpResolver
                }
                if settings.lockdown_mode && rule.action == RuleAction::Allow {
                    continue; // During Emergency Lockdown only VIP apps, OS DNS/DHCP & self are permitted
                }
                installed += self.install_user_rule(rule);
            }

            let commit = FwpmTransactionCommit0(self.engine);
            if commit != 0 {
                let _ = FwpmTransactionAbort0(self.engine);
                anyhow::bail!("FwpmTransactionCommit0 failed: 0x{:08x}", commit);
            }
            Ok(installed)
        }
    }

    unsafe fn add_app_permit_both(&mut self, exe_path: &str, weight: u8) -> usize {
        let Ok(app_blob) = get_app_id_blob(exe_path) else {
            return 0;
        };
        let mut count = 0;
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            let cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: app_blob.ptr,
                    },
                },
            };
            if self.add_raw_filter("PacketWeir App Permit", layer, FWP_ACTION_PERMIT, weight, &[cond]) {
                count += 1;
            }
        }
        count
    }

    unsafe fn add_os_dns_dhcp_permit(&mut self, weight: u8) -> usize {
        let mut count = 0;
        // Permit ICMPv6 (Neighbor Discovery / Router Advertisement, proto 58) so IPv6 never stalls during Lockdown
        let icmpv6_cond = proto_cond(58);
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            if self.add_raw_filter(
                "PacketWeir Lockdown ICMPv6 NDP",
                layer,
                FWP_ACTION_PERMIT,
                weight,
                &[icmpv6_cond],
            ) {
                count += 1;
            }
        }

        let Ok(app_blob) = get_app_id_blob(r"C:\Windows\System32\svchost.exe") else {
            return count;
        };
        // DNS (53), DHCPv4 (67, 68), DHCPv6 (546, 547)
        for port in [53u16, 67u16, 68u16, 546u16, 547u16] {
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ] {
                let conds = [
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_ALE_APP_ID,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_BYTE_BLOB_TYPE,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                byteBlob: app_blob.ptr,
                            },
                        },
                    },
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT16,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                        },
                    },
                ];
                if self.add_raw_filter("PacketWeir Lockdown DNS/DHCP", layer, FWP_ACTION_PERMIT, weight, &conds) {
                    count += 1;
                }
            }
        }
        count
    }

    unsafe fn add_cidr_permit_pair(&mut self, label: &str, cidr_str: &str, weight: u8) -> usize {
        let Ok(net) = IpNet::from_str(cidr_str) else {
            return 0;
        };
        let mut count = 0;
        match net {
            IpNet::V4(v4) => {
                let mut v4_mask = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(v4.network()),
                    mask: u32::from(v4.netmask()),
                };
                let cond = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &mut v4_mask,
                        },
                    },
                };
                for layer in [
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                ] {
                    if self.add_raw_filter(label, layer, FWP_ACTION_PERMIT, weight, &[cond]) {
                        count += 1;
                    }
                }
            }
            IpNet::V6(v6) => {
                let mut v6_mask = FWP_V6_ADDR_AND_MASK {
                    addr: v6.network().octets(),
                    prefixLength: v6.prefix_len(),
                };
                let cond = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut v6_mask,
                        },
                    },
                };
                for layer in [
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                ] {
                    if self.add_raw_filter(label, layer, FWP_ACTION_PERMIT, weight, &[cond]) {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    unsafe fn add_doh_block_v4(&mut self, ip_str: &str, port: u16, proto: u8, weight: u8) -> usize {
        let Ok(ip) = Ipv4Addr::from_str(ip_str) else {
            return 0;
        };
        let mut v4_mask = FWP_V4_ADDR_AND_MASK {
            addr: u32::from(ip),
            mask: u32::MAX,
        };
        let conds = [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut v4_mask,
                    },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                },
            },
        ];
        usize::from(self.add_raw_filter(
            "PacketWeir Anti-DoH v4",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_BLOCK,
            weight,
            &conds,
        ))
    }

    unsafe fn add_doh_block_v6(&mut self, ip_str: &str, port: u16, proto: u8, weight: u8) -> usize {
        let Ok(ip) = Ipv6Addr::from_str(ip_str) else {
            return 0;
        };
        let mut v6_mask = FWP_V6_ADDR_AND_MASK {
            addr: ip.octets(),
            prefixLength: 128,
        };
        let conds = [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut v6_mask,
                    },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                },
            },
        ];
        usize::from(self.add_raw_filter(
            "PacketWeir Anti-DoH v6",
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWP_ACTION_BLOCK,
            weight,
            &conds,
        ))
    }

    unsafe fn add_interface_killswitch(&mut self, selector: &AppSelector, mut luid: u64) -> usize {
        let exe = match selector {
            AppSelector::ExePath { path } => path.as_str(),
            AppSelector::Service { exe_path, .. } => exe_path.as_str(),
            _ => return 0,
        };
        let Ok(app_blob) = get_app_id_blob(exe) else {
            return 0;
        };
        let mut count = 0;
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            let block_non_bound = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            byteBlob: app_blob.ptr,
                        },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_NOT_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint64: &mut luid,
                        },
                    },
                },
            ];
            if self.add_raw_filter(
                "PacketWeir Multi-NIC Strict KillSwitch",
                layer,
                FWP_ACTION_BLOCK,
                10,
                &block_non_bound,
            ) {
                count += 1;
            }
        }
        count
    }

    unsafe fn install_user_rule(&mut self, rule: &FirewallRule) -> usize {
        let action = match rule.action {
            RuleAction::Allow => FWP_ACTION_PERMIT,
            RuleAction::Block => FWP_ACTION_BLOCK,
            RuleAction::Ask => return 0,
        };
        let weight = (8i32 + (rule.priority_order.clamp(-3, 3))).clamp(5, 11) as u8;

        let mut app_blob_holder: Option<AppIdBlob> = None;
        let mut sid_buf_holder: Option<Vec<u8>> = None;

        match &rule.app_selector {
            AppSelector::Any => {}
            AppSelector::ExePath { path } => {
                if let Ok(b) = get_app_id_blob(path) {
                    app_blob_holder = Some(b);
                } else {
                    return 0;
                }
            }
            AppSelector::Service {
                exe_path,
                service_name,
            } => {
                let primary_svc = service_name.split(',').next().unwrap_or("").trim();
                if primary_svc.is_empty() {
                    return 0;
                }
                let Some(sid_bytes) = lookup_service_sid(primary_svc) else {
                    warn!(
                        "Skipping kernel WFP rule '{}': could not resolve NT SERVICE SID for '{}' (preventing unscoped svchost.exe filter)",
                        rule.name, primary_svc
                    );
                    return 0;
                };
                sid_buf_holder = Some(sid_bytes);
                if !exe_path.is_empty() {
                    if let Ok(b) = get_app_id_blob(exe_path) {
                        app_blob_holder = Some(b);
                    }
                }
            }
            AppSelector::Package { .. } => {
                // UWP package matching handled in user-mode + AppId when resolved
            }
        }

        let mut layers_v4 = Vec::new();
        let mut layers_v6 = Vec::new();
        match rule.direction {
            RuleDirection::Outbound => {
                layers_v4.push(FWPM_LAYER_ALE_AUTH_CONNECT_V4);
                layers_v6.push(FWPM_LAYER_ALE_AUTH_CONNECT_V6);
            }
            RuleDirection::Inbound => {
                layers_v4.push(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
                layers_v6.push(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
            }
            RuleDirection::Both => {
                layers_v4.push(FWPM_LAYER_ALE_AUTH_CONNECT_V4);
                layers_v4.push(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
                layers_v6.push(FWPM_LAYER_ALE_AUTH_CONNECT_V6);
                layers_v6.push(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
            }
        }

        let mut installed = 0usize;

        // Build shared base conditions (AppId, Service SID, Protocol, Remote Ports)
        let mut base_conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        if let Some(blob) = &app_blob_holder {
            base_conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob.ptr },
                },
            });
        }
        if let Some(sid) = &mut sid_buf_holder {
            base_conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_USER_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_SID,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        sid: sid.as_mut_ptr() as *mut _,
                    },
                },
            });
        }
        match rule.protocol {
            ProtocolFilter::Any => {}
            ProtocolFilter::Tcp => base_conds.push(proto_cond(6)),
            ProtocolFilter::Udp => base_conds.push(proto_cond(17)),
            ProtocolFilter::Icmp => base_conds.push(proto_cond(1)),
            ProtocolFilter::Custom { proto } => base_conds.push(proto_cond(proto)),
        }

        let mut port_ranges: Vec<FWP_RANGE0> = rule
            .remote_ports
            .iter()
            .map(|r| FWP_RANGE0 {
                valueLow: FWP_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_VALUE0_0 { uint16: r.start },
                },
                valueHigh: FWP_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_VALUE0_0 { uint16: r.end },
                },
            })
            .collect();
        for pr in &mut port_ranges {
            base_conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_RANGE,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_RANGE_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { rangeValue: pr },
                },
            });
        }

        let ip_matches = if rule.remote_ips.is_empty() {
            vec![IpMatch::Any]
        } else {
            rule.remote_ips.clone()
        };

        for ip_match in &ip_matches {
            match ip_match {
                IpMatch::Any => {
                    for layer in layers_v4.iter().chain(layers_v6.iter()) {
                        if self.add_raw_filter(&rule.name, *layer, action, weight, &base_conds) {
                            installed += 1;
                        }
                    }
                }
                IpMatch::Cidr { cidr } => {
                    if let Ok(net) = IpNet::from_str(cidr.trim()) {
                        match net {
                            IpNet::V4(v4) => {
                                let mut m = FWP_V4_ADDR_AND_MASK {
                                    addr: u32::from(v4.network()),
                                    mask: u32::from(v4.netmask()),
                                };
                                let mut conds = base_conds.clone();
                                conds.push(FWPM_FILTER_CONDITION0 {
                                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                    matchType: FWP_MATCH_EQUAL,
                                    conditionValue: FWP_CONDITION_VALUE0 {
                                        r#type: FWP_V4_ADDR_MASK,
                                        Anonymous: FWP_CONDITION_VALUE0_0 {
                                            v4AddrMask: &mut m,
                                        },
                                    },
                                });
                                for &layer in &layers_v4 {
                                    if self.add_raw_filter(&rule.name, layer, action, weight, &conds) {
                                        installed += 1;
                                    }
                                }
                            }
                            IpNet::V6(v6) => {
                                let mut m = FWP_V6_ADDR_AND_MASK {
                                    addr: v6.network().octets(),
                                    prefixLength: v6.prefix_len(),
                                };
                                let mut conds = base_conds.clone();
                                conds.push(FWPM_FILTER_CONDITION0 {
                                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                    matchType: FWP_MATCH_EQUAL,
                                    conditionValue: FWP_CONDITION_VALUE0 {
                                        r#type: FWP_V6_ADDR_MASK,
                                        Anonymous: FWP_CONDITION_VALUE0_0 {
                                            v6AddrMask: &mut m,
                                        },
                                    },
                                });
                                for &layer in &layers_v6 {
                                    if self.add_raw_filter(&rule.name, layer, action, weight, &conds) {
                                        installed += 1;
                                    }
                                }
                            }
                        }
                    }
                }
                IpMatch::Range { start, end } => {
                    if let (IpAddr::V4(s), IpAddr::V4(e)) = (*start, *end) {
                        let mut rng = FWP_RANGE0 {
                            valueLow: FWP_VALUE0 {
                                r#type: FWP_UINT32,
                                Anonymous: FWP_VALUE0_0 {
                                    uint32: u32::from(s),
                                },
                            },
                            valueHigh: FWP_VALUE0 {
                                r#type: FWP_UINT32,
                                Anonymous: FWP_VALUE0_0 {
                                    uint32: u32::from(e),
                                },
                            },
                        };
                        let mut conds = base_conds.clone();
                        conds.push(FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            matchType: FWP_MATCH_RANGE,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_RANGE_TYPE,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    rangeValue: &mut rng,
                                },
                            },
                        });
                        for &layer in &layers_v4 {
                            if self.add_raw_filter(&rule.name, layer, action, weight, &conds) {
                                installed += 1;
                            }
                        }
                    }
                }
            }
        }
        installed
    }

    unsafe fn add_raw_filter(
        &mut self,
        name: &str,
        layer_key: GUID,
        action_type: FWP_ACTION_TYPE,
        weight: u8,
        conditions: &[FWPM_FILTER_CONDITION0],
    ) -> bool {
        let mut wide_name = to_wide_null(name);
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(wide_name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            providerKey: &PACKETWEIR_PROVIDER_GUID as *const GUID as *mut GUID,
            layerKey: layer_key,
            subLayerKey: PACKETWEIR_SUBLAYER_GUID,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                std::ptr::null_mut()
            } else {
                conditions.as_ptr() as *mut FWPM_FILTER_CONDITION0
            },
            action: FWPM_ACTION0 {
                r#type: action_type,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut filter_id = 0u64;
        let err = FwpmFilterAdd0(self.engine, &filter, None, Some(&mut filter_id));
        if err == 0 {
            self.active_filter_ids.push(filter_id);
            true
        } else {
            warn!("FwpmFilterAdd0('{}') failed: 0x{:08x}", name, err);
            false
        }
    }

    pub fn is_dynamic(&self) -> bool {
        self.dynamic_session
    }
}

impl Drop for WfpFirewall {
    fn drop(&mut self) {
        unsafe {
            if !self.engine.is_invalid() {
                let _ = FwpmEngineClose0(self.engine);
            }
        }
    }
}

struct AppIdBlob {
    ptr: *mut FWP_BYTE_BLOB,
}

impl Drop for AppIdBlob {
    fn drop(&mut self) {
        unsafe {
            if !self.ptr.is_null() {
                let mut raw = self.ptr as *mut std::ffi::c_void;
                FwpmFreeMemory0(&mut raw);
            }
        }
    }
}

unsafe fn get_app_id_blob(exe_path: &str) -> anyhow::Result<AppIdBlob> {
    let wide = to_wide_null(exe_path);
    let mut ptr: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    let err = FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut ptr);
    if err != 0 || ptr.is_null() {
        anyhow::bail!("FwpmGetAppIdFromFileName0('{}') failed: 0x{:08x}", exe_path, err);
    }
    Ok(AppIdBlob { ptr })
}

fn proto_cond(proto: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
        },
    }
}

/// Resolves a Windows service name (`wuauserv`, `Dnscache`, etc.) into its `NT SERVICE\<name>` SID bytes.
pub fn lookup_service_sid(service_name: &str) -> Option<Vec<u8>> {
    let account = to_wide_null(&format!(r"NT SERVICE\{}", service_name.trim()));
    let mut sid_len = 0u32;
    let mut domain_len = 0u32;
    let mut sid_use = SID_NAME_USE::default();
    unsafe {
        let _ = LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(account.as_ptr()),
            Some(PSID::default()),
            &mut sid_len,
            None,
            &mut domain_len,
            &mut sid_use,
        );
        if sid_len == 0 {
            return None;
        }
        let mut sid_buf = vec![0u8; sid_len as usize];
        let mut domain_buf = vec![0u16; domain_len.max(1) as usize];
        if LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(account.as_ptr()),
            Some(PSID(sid_buf.as_mut_ptr() as *mut _)),
            &mut sid_len,
            Some(PWSTR(domain_buf.as_mut_ptr())),
            &mut domain_len,
            &mut sid_use,
        )
        .is_ok()
        {
            Some(sid_buf)
        } else {
            None
        }
    }
}

/// Emergency Fail-Safe Panic Cleanup: deletes any persistent or lingering PacketWeir
/// WFP filters, sublayers, and providers so network access is guaranteed clean.
pub fn panic_cleanup_wfp() -> anyhow::Result<usize> {
    unsafe {
        let mut engine = HANDLE::default();
        let err = FwpmEngineOpen0(
            PCWSTR::null(),
            RPC_C_AUTHN_WINNT,
            None,
            None,
            &mut engine,
        );
        if err != 0 {
            anyhow::bail!("FwpmEngineOpen0 for panic cleanup failed: 0x{:08x}", err);
        }

        let mut deleted = 0usize;
        let _ = FwpmTransactionBegin0(engine, 0);

        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &PACKETWEIR_PROVIDER_GUID as *const GUID as *mut GUID,
            enumType: FWP_FILTER_ENUM_OVERLAPPING,
            actionMask: 0xFFFFFFFF,
            ..Default::default()
        };
        let mut enum_handle = HANDLE::default();
        if FwpmFilterCreateEnumHandle0(engine, Some(&template), &mut enum_handle) == 0 {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut num = 0u32;
            if FwpmFilterEnum0(engine, enum_handle, 4096, &mut entries, &mut num) == 0
                && !entries.is_null()
            {
                let slice = std::slice::from_raw_parts(entries, num as usize);
                for &f_ptr in slice {
                    if !f_ptr.is_null() {
                        if FwpmFilterDeleteById0(engine, (*f_ptr).filterId) == 0 {
                            deleted += 1;
                        }
                    }
                }
                let mut raw = entries as *mut std::ffi::c_void;
                FwpmFreeMemory0(&mut raw);
            }
            let _ = FwpmFilterDestroyEnumHandle0(engine, enum_handle);
        }

        let _ = FwpmSubLayerDeleteByKey0(engine, &PACKETWEIR_SUBLAYER_GUID);
        let _ = FwpmProviderDeleteByKey0(engine, &PACKETWEIR_PROVIDER_GUID);
        let _ = FwpmTransactionCommit0(engine);
        let _ = FwpmEngineClose0(engine);
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_sid_lookup_works_for_standard_windows_service() {
        let sid = lookup_service_sid("Dnscache");
        assert!(sid.is_some(), "NT SERVICE\\Dnscache should resolve to a SID on Windows");
    }

    #[test]
    fn refuses_unscoped_svchost_service_sid_lookup_for_nonexistent_service() {
        let sid = lookup_service_sid("NonExistentService_AuditCheck_9999");
        assert!(
            sid.is_none(),
            "Unknown service name must return None so WFP never installs an unscoped svchost.exe block"
        );
    }
}
