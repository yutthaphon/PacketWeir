use packetweir_proto::{
    AppSelector, FirewallRule, NetworkProfileKind, PortRange, PrivilegeLevel, ProtocolFilter,
    RuleAction, RuleDirection,
};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use uuid::Uuid;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_SZ,
    REG_VALUE_TYPE,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Checks whether the current process is running with elevated Administrator privileges.
pub fn is_current_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

pub fn current_privilege_level() -> PrivilegeLevel {
    if is_current_process_elevated() {
        PrivilegeLevel::Administrator
    } else {
        PrivilegeLevel::StandardUser
    }
}

/// Returns current process Working Set RAM in kilobytes for live resource monitoring.
pub fn current_process_ram_kb() -> u64 {
    unsafe {
        let mut counters = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        if K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut counters,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
        .as_bool()
        {
            (counters.WorkingSetSize / 1024) as u64
        } else {
            0
        }
    }
}

/// Launches an executable with UAC elevation (`runas`).
pub fn run_elevated_command(exe_path: &str, args: &str) -> anyhow::Result<()> {
    let verb = to_wide_null("runas");
    let file = to_wide_null(exe_path);
    let params = to_wide_null(args);
    let ret = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (ret.0 as isize) <= 32 {
        anyhow::bail!(
            "ShellExecuteW(runas) failed with code {} for '{}'",
            ret.0 as isize,
            exe_path
        );
    }
    Ok(())
}

/// Owned Windows `SECURITY_ATTRIBUTES` built from SDDL so a `SYSTEM` Named Pipe server
/// accepts connections from Medium-IL Authenticated Users (desktop `packetweir-ui.exe`) without Access Denied.
pub struct PipeSecurityAttributes {
    sd: PSECURITY_DESCRIPTOR,
    sa: SECURITY_ATTRIBUTES,
}

impl PipeSecurityAttributes {
    /// Creates `D:(A;;FA;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;ME)` when elevated,
    /// or `D:(A;;FA;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)` when running unprivileged.
    pub fn allow_authenticated_users() -> anyhow::Result<Self> {
        let sddl_str = if is_current_process_elevated() {
            "D:(A;;FA;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;ME)"
        } else {
            "D:(A;;FA;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)"
        };
        let wide = to_wide_null(sddl_str);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )?;
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        Ok(Self { sd, sa })
    }

    pub fn as_mut_ptr(&mut self) -> *mut std::ffi::c_void {
        (&mut self.sa as *mut SECURITY_ATTRIBUTES) as *mut std::ffi::c_void
    }
}

impl Drop for PipeSecurityAttributes {
    fn drop(&mut self) {
        if !self.sd.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.sd.0)));
            }
        }
    }
}

const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE_NAME: &str = "PacketWeir";

/// Enables or disables automatic startup of PacketWeir UI (in Zero-RAM System Tray `--minimized` mode)
/// under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub fn set_ui_autostart_enabled(enabled: bool, ui_exe_path: &str) -> anyhow::Result<()> {
    let subkey = to_wide_null(RUN_KEY_PATH);
    let val_name = to_wide_null(AUTOSTART_VALUE_NAME);
    unsafe {
        let mut hkey = HKEY::default();
        let err = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_SET_VALUE | KEY_READ,
            &mut hkey,
        );
        if err != ERROR_SUCCESS {
            anyhow::bail!("RegOpenKeyExW(HKCU Run) failed: {:?}", err);
        }
        let res = if enabled {
            let cmd = format!("\"{}\" --minimized", ui_exe_path.trim());
            let wide_cmd = to_wide_null(&cmd);
            let byte_slice = std::slice::from_raw_parts(
                wide_cmd.as_ptr() as *const u8,
                wide_cmd.len() * 2,
            );
            RegSetValueExW(hkey, PCWSTR(val_name.as_ptr()), Some(0), REG_SZ, Some(byte_slice))
        } else {
            let del = RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr()));
            if del == ERROR_SUCCESS || del.0 == 2 {
                ERROR_SUCCESS
            } else {
                del
            }
        };
        let _ = RegCloseKey(hkey);
        if res != ERROR_SUCCESS {
            anyhow::bail!("Failed updating HKCU Run autostart key: {:?}", res);
        }
    }
    Ok(())
}

/// Checks whether PacketWeir is registered under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub fn is_ui_autostart_enabled() -> bool {
    let subkey = to_wide_null(RUN_KEY_PATH);
    let val_name = to_wide_null(AUTOSTART_VALUE_NAME);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return false;
        }
        let mut val_type = REG_VALUE_TYPE::default();
        let mut data_len = 0u32;
        let exists = RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut data_len),
        ) == ERROR_SUCCESS
            && data_len > 2;
        let _ = RegCloseKey(hkey);
        exists
    }
}

/// Reads active per-application rules from Windows Defender Firewall registry store
/// (`HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`)
/// so users can import their existing Windows Firewall configuration during First-Run Setup.
pub fn read_windows_firewall_app_rules() -> Vec<FirewallRule> {
    let key_path = to_wide_null(
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
    );
    let mut rules = Vec::new();
    let mut seen = HashSet::new();
    let now = chrono::Utc::now().timestamp();

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_path.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return rules;
        }

        let mut index = 0u32;
        let mut name_buf = vec![0u16; 512];
        let mut data_buf = vec![0u8; 8192];

        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut val_type = 0u32;

            let status = RegEnumValueW(
                hkey,
                index,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut val_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            );
            index += 1;

            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS || val_type != REG_SZ.0 || data_len < 4 {
                continue;
            }
            let u16_len = (data_len as usize) / 2;
            let u16_slice = std::slice::from_raw_parts(data_buf.as_ptr() as *const u16, u16_len);
            let raw = String::from_utf16_lossy(u16_slice)
                .trim_end_matches('\0')
                .to_string();

            if let Some(rule) = parse_winfw_rule_string(&raw, now) {
                let dedup_key = format!(
                    "{:?}|{:?}|{:?}|{:?}",
                    rule.app_selector, rule.direction, rule.action, rule.protocol
                );
                if seen.insert(dedup_key) {
                    rules.push(rule);
                    if rules.len() >= 120 {
                        break;
                    }
                }
            }
        }
        let _ = RegCloseKey(hkey);
    }
    rules
}

fn expand_win_env(path: &str) -> String {
    let mut out = path.to_string();
    for (token, env_key, fallback) in [
        ("%SystemRoot%", "SystemRoot", r"C:\Windows"),
        ("%systemroot%", "SystemRoot", r"C:\Windows"),
        ("%ProgramFiles%", "ProgramFiles", r"C:\Program Files"),
        ("%ProgramFiles(x86)%", "ProgramFiles(x86)", r"C:\Program Files (x86)"),
        ("%ProgramData%", "ProgramData", r"C:\ProgramData"),
    ] {
        if out.contains(token) {
            let val = std::env::var(env_key).unwrap_or_else(|_| fallback.to_string());
            out = out.replace(token, &val);
        }
    }
    out
}

fn parse_winfw_rule_string(raw: &str, now_unix: i64) -> Option<FirewallRule> {
    let mut active = false;
    let mut action = None;
    let mut dir = None;
    let mut app_path = None;
    let mut svc_name = None;
    let mut protocol = ProtocolFilter::Any;
    let mut name = None;
    let mut local_ports = Vec::new();
    let mut remote_ports = Vec::new();

    for part in raw.split('|') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k {
            "Active" => active = v.eq_ignore_ascii_case("TRUE"),
            "Action" => {
                if v.eq_ignore_ascii_case("Allow") {
                    action = Some(RuleAction::Allow);
                } else if v.eq_ignore_ascii_case("Block") {
                    action = Some(RuleAction::Block);
                }
            }
            "Dir" => {
                if v.eq_ignore_ascii_case("In") {
                    dir = Some(RuleDirection::Inbound);
                } else if v.eq_ignore_ascii_case("Out") {
                    dir = Some(RuleDirection::Outbound);
                }
            }
            "App" => app_path = Some(expand_win_env(v)),
            "Svc" => {
                if v != "*" && !v.is_empty() {
                    svc_name = Some(v.to_string());
                }
            }
            "Protocol" => {
                protocol = match v {
                    "6" => ProtocolFilter::Tcp,
                    "17" => ProtocolFilter::Udp,
                    "1" | "58" => ProtocolFilter::Icmp,
                    other => other
                        .parse::<u8>()
                        .map(|proto| ProtocolFilter::Custom { proto })
                        .unwrap_or(ProtocolFilter::Any),
                };
            }
            "LPort" => {
                if let Ok(p) = v.parse::<u16>() {
                    local_ports.push(PortRange::single(p));
                }
            }
            "RPort" => {
                if let Ok(p) = v.parse::<u16>() {
                    remote_ports.push(PortRange::single(p));
                }
            }
            "Name" => {
                if !v.starts_with('@') {
                    name = Some(v.to_string());
                }
            }
            _ => {}
        }
    }

    if !active {
        return None;
    }
    let exe = app_path?;
    if !exe.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let action = action?;
    let direction = dir?;

    let short = std::path::Path::new(&exe)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("app.exe");
    let rule_name = name.unwrap_or_else(|| match &svc_name {
        Some(svc) => format!("WinFW: {} [{}]", short, svc),
        None => format!("WinFW: {}", short),
    });
    let app_selector = match svc_name {
        Some(service_name) => AppSelector::Service {
            exe_path: exe,
            service_name,
        },
        None => AppSelector::ExePath { path: exe },
    };

    Some(FirewallRule {
        id: Uuid::new_v4(),
        name: rule_name,
        enabled: true,
        profile_scope: vec![NetworkProfileKind::All],
        app_selector,
        direction,
        action,
        protocol,
        remote_ips: vec![],
        remote_countries: vec![],
        remote_ports,
        local_ports,
        schedule: None,
        priority_order: 2,
        match_child_processes: false,
        created_at: now_unix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privilege_and_ram_query_work() {
        let _ = current_privilege_level();
        assert!(current_process_ram_kb() > 0);
    }
}
