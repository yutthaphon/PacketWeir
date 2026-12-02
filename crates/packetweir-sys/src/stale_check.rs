use packetweir_proto::{AppSelector, StaleReason};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::core::{HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::Storage::Packaging::Appx::GetPackagesByPackageFamily;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_HANDLE, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS,
};

const ERROR_SERVICE_DOES_NOT_EXIST_WIN32: u32 = 1060;

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// False-positive-safe Windows target existence checker for `AppSelector`s.
///
/// Only reports a target as stale when Windows definitively confirms the file,
/// service, or UWP package does not exist (never on `ERROR_ACCESS_DENIED` or
/// sharing/locking errors). Memoizes results across a scan pass so checking
/// hundreds of rules finishes in `< 2 ms`.
pub struct StaleTargetScanner {
    exe_cache: HashMap<String, bool>,
    svc_cache: HashMap<String, bool>,
    pkg_cache: HashMap<String, bool>,
    scm: Option<SC_HANDLE>,
    scm_attempted: bool,
    /// `None` = not loaded yet; `Some(None)` = store unreadable (conservative fallback);
    /// `Some(Some(set))` = lowercase installed package families + full names across all users.
    all_user_packages: Option<Option<HashSet<String>>>,
}

impl Default for StaleTargetScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for StaleTargetScanner {
    fn drop(&mut self) {
        if let Some(h) = self.scm.take() {
            unsafe {
                let _ = CloseServiceHandle(h);
            }
        }
    }
}

impl StaleTargetScanner {
    pub fn new() -> Self {
        Self {
            exe_cache: HashMap::new(),
            svc_cache: HashMap::new(),
            pkg_cache: HashMap::new(),
            scm: None,
            scm_attempted: false,
            all_user_packages: None,
        }
    }

    /// Returns `Some(StaleReason)` only when the target executable, Windows service,
    /// or UWP package is definitively missing/uninstalled.
    pub fn check_selector(&mut self, selector: &AppSelector) -> Option<StaleReason> {
        match selector {
            AppSelector::Any => None,
            AppSelector::ExePath { path } => {
                if self.is_exe_missing(path) {
                    Some(StaleReason::ExecutableNotFound)
                } else {
                    None
                }
            }
            AppSelector::Service {
                exe_path,
                service_name,
            } => {
                let svc = service_name.trim();
                if !svc.is_empty() && self.is_service_missing(svc) {
                    return Some(StaleReason::ServiceNotFound);
                }
                let exe = exe_path.trim();
                if !exe.is_empty() && self.is_exe_missing(exe) {
                    return Some(StaleReason::ExecutableNotFound);
                }
                None
            }
            AppSelector::Package { family_name } => {
                let fam = family_name.trim();
                if !fam.is_empty() && self.is_package_missing(fam) {
                    Some(StaleReason::PackageNotFound)
                } else {
                    None
                }
            }
        }
    }

    pub fn is_exe_missing(&mut self, raw_path: &str) -> bool {
        let trimmed = raw_path.trim().trim_matches('"').trim();
        if trimmed.is_empty() {
            return false;
        }
        let key = trimmed.to_ascii_lowercase();
        if let Some(&cached) = self.exe_cache.get(&key) {
            return cached;
        }

        let missing = check_exe_missing_uncached(trimmed);
        self.exe_cache.insert(key, missing);
        missing
    }

    pub fn is_service_missing(&mut self, service_name: &str) -> bool {
        let trimmed = service_name.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return false;
        }
        let key = trimmed.to_ascii_lowercase();
        if let Some(&cached) = self.svc_cache.get(&key) {
            return cached;
        }

        if !self.scm_attempted {
            self.scm_attempted = true;
            self.scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT).ok() };
        }

        let missing = check_service_missing_uncached(self.scm, trimmed);
        self.svc_cache.insert(key, missing);
        missing
    }

    pub fn is_package_missing(&mut self, family_name: &str) -> bool {
        let trimmed = family_name.trim();
        if trimmed.is_empty() {
            return false;
        }
        let key = trimmed.to_ascii_lowercase();
        if let Some(&cached) = self.pkg_cache.get(&key) {
            return cached;
        }

        // Fast check 1: Current user packages via Win32 Appx API
        if current_user_has_package_family(trimmed) {
            self.pkg_cache.insert(key, false);
            return false;
        }

        // Check 2: All-user Appx registry store (required when running as SYSTEM in Session 0)
        if self.all_user_packages.is_none() {
            self.all_user_packages = Some(load_all_user_installed_packages());
        }
        let missing = match &self.all_user_packages {
            Some(Some(installed)) => !installed.contains(&key),
            // If registry store could not be opened, conservatively report as existing
            _ => false,
        };
        self.pkg_cache.insert(key, missing);
        missing
    }
}

fn expand_system_env_vars(raw: &str) -> String {
    let mut out = raw.to_string();
    let pairs: &[(&str, &str, &str)] = &[
        ("%systemroot%", "SystemRoot", r"C:\Windows"),
        ("%windir%", "SystemRoot", r"C:\Windows"),
        ("%programfiles%", "ProgramFiles", r"C:\Program Files"),
        (
            "%programfiles(x86)%",
            "ProgramFiles(x86)",
            r"C:\Program Files (x86)",
        ),
        ("%programdata%", "ProgramData", r"C:\ProgramData"),
    ];
    for &(token_lc, env_key, fallback) in pairs {
        loop {
            let lower = out.to_ascii_lowercase();
            let Some(pos) = lower.find(token_lc) else {
                break;
            };
            let val = std::env::var(env_key).unwrap_or_else(|_| fallback.to_string());
            out.replace_range(pos..pos + token_lc.len(), &val);
        }
    }
    out
}

fn check_exe_missing_uncached(trimmed: &str) -> bool {
    let lc = trimmed.to_ascii_lowercase();

    // Kernel / OS pseudo-identities and non-Win32 device paths are never stale files
    if matches!(
        lc.as_str(),
        "system"
            | "system idle process"
            | "registry"
            | "memory compression"
            | "secure system"
            | "vmmem"
            | "vmmemwsl"
    ) || lc.starts_with("pid:")
        || lc.starts_with(r"\device\")
    {
        return false;
    }

    let expanded = expand_system_env_vars(trimmed);
    // Conservatively skip paths with unexpanded per-user env vars (e.g. %USERPROFILE% under SYSTEM)
    if expanded.contains('%') {
        return false;
    }

    // Use symlink_metadata (GetFileAttributesExW) so WindowsApps APPEXECLINK reparse points work cleanly
    match std::fs::symlink_metadata(&expanded) {
        Ok(meta) => meta.is_dir(),
        Err(err) => matches!(
            err.raw_os_error(),
            Some(2)    // ERROR_FILE_NOT_FOUND
            | Some(3)  // ERROR_PATH_NOT_FOUND
            | Some(15) // ERROR_INVALID_DRIVE
            | Some(123)// ERROR_INVALID_NAME
            | Some(267) // ERROR_DIRECTORY
        ),
    }
}

fn per_user_service_base_name(service_name: &str) -> Option<&str> {
    let (base, suffix) = service_name.rsplit_once('_')?;
    if !base.is_empty()
        && !suffix.is_empty()
        && suffix.len() <= 8
        && suffix.chars().all(|c| c.is_ascii_hexdigit())
    {
        Some(base)
    } else {
        None
    }
}

fn check_service_missing_uncached(scm: Option<SC_HANDLE>, service_name: &str) -> bool {
    let mut candidates = Vec::with_capacity(2);
    candidates.push(service_name);
    if let Some(base) = per_user_service_base_name(service_name) {
        candidates.push(base);
    }

    if let Some(scm_handle) = scm {
        let missing_hr = HRESULT::from_win32(ERROR_SERVICE_DOES_NOT_EXIST_WIN32);
        for cand in &candidates {
            let wide = to_wide_null(cand);
            match unsafe { OpenServiceW(scm_handle, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS) } {
                Ok(h) => {
                    unsafe {
                        let _ = CloseServiceHandle(h);
                    }
                    return false;
                }
                Err(e) => {
                    // Anything other than ERROR_SERVICE_DOES_NOT_EXIST (e.g. ACCESS_DENIED) means it exists
                    if e.code() != missing_hr {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    // Fallback when SCM couldn't be opened: check HKLM\SYSTEM\CurrentControlSet\Services\<name>
    for cand in &candidates {
        let reg_path = to_wide_null(&format!(r"SYSTEM\CurrentControlSet\Services\{}", cand));
        let mut hkey = HKEY::default();
        let st = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(reg_path.as_ptr()),
                Some(0),
                KEY_READ,
                &mut hkey,
            )
        };
        if st == ERROR_SUCCESS {
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            return false;
        }
        if st != ERROR_FILE_NOT_FOUND {
            return false;
        }
    }
    true
}

fn current_user_has_package_family(family_name: &str) -> bool {
    let wide = to_wide_null(family_name);
    let mut count = 0u32;
    let mut buf_len = 0u32;
    unsafe {
        let _ = GetPackagesByPackageFamily(
            PCWSTR(wide.as_ptr()),
            &mut count,
            None,
            &mut buf_len,
            None,
        );
    }
    count > 0
}

fn enum_subkey_names(hkey: HKEY) -> Vec<String> {
    let mut out = Vec::new();
    let mut idx = 0u32;
    let mut buf = vec![0u16; 512];
    loop {
        let mut len = buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        idx += 1;
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_SUCCESS && len > 0 {
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
    }
    out
}

fn load_all_user_installed_packages() -> Option<HashSet<String>> {
    let root_path =
        to_wide_null(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore");
    let mut root_key = HKEY::default();
    let st = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(root_path.as_ptr()),
            Some(0),
            KEY_READ,
            &mut root_key,
        )
    };
    if st != ERROR_SUCCESS {
        return None;
    }

    let mut installed = HashSet::new();
    let stores = enum_subkey_names(root_key);
    for store in stores {
        let lc = store.to_ascii_lowercase();
        let is_active_store = matches!(
            lc.as_str(),
            "inboxapplications" | "applications" | "staged" | "updatedapplications"
        ) || lc.starts_with("s-1-5-");
        if !is_active_store {
            continue;
        }

        let sub_wide = to_wide_null(&store);
        let mut sub_key = HKEY::default();
        let sub_st = unsafe {
            RegOpenKeyExW(
                root_key,
                PCWSTR(sub_wide.as_ptr()),
                Some(0),
                KEY_READ,
                &mut sub_key,
            )
        };
        if sub_st != ERROR_SUCCESS {
            continue;
        }
        for full_name in enum_subkey_names(sub_key) {
            let full_lc = full_name.to_ascii_lowercase();
            if let (Some(first), Some(last)) = (full_lc.split('_').next(), full_lc.rsplit('_').next())
            {
                if !first.is_empty() && !last.is_empty() {
                    installed.insert(format!("{}_{}", first, last));
                }
            }
            installed.insert(full_lc);
        }
        unsafe {
            let _ = RegCloseKey(sub_key);
        }
    }

    unsafe {
        let _ = RegCloseKey(root_key);
    }
    Some(installed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_existing_and_missing_executables_safely() {
        let mut scanner = StaleTargetScanner::new();

        // Real Windows binaries & env-var paths must NEVER be marked missing
        assert_eq!(
            scanner.check_selector(&AppSelector::ExePath {
                path: r"C:\Windows\System32\cmd.exe".into()
            }),
            None
        );
        assert_eq!(
            scanner.check_selector(&AppSelector::ExePath {
                path: r"%SystemRoot%\System32\svchost.exe".into()
            }),
            None
        );
        assert_eq!(
            scanner.check_selector(&AppSelector::ExePath {
                path: "System".into()
            }),
            None
        );
        assert_eq!(scanner.check_selector(&AppSelector::Any), None);

        // Deleted / nonexistent executable must be flagged
        assert_eq!(
            scanner.check_selector(&AppSelector::ExePath {
                path: r"C:\NonExistent_PacketWeir_Test_999\uninstalled_app.exe".into()
            }),
            Some(StaleReason::ExecutableNotFound)
        );
    }

    #[test]
    fn detects_existing_and_missing_windows_services_safely() {
        let mut scanner = StaleTargetScanner::new();

        // Standard Windows service must NOT be flagged
        assert_eq!(
            scanner.check_selector(&AppSelector::Service {
                exe_path: r"C:\Windows\System32\svchost.exe".into(),
                service_name: "Dnscache".into(),
            }),
            None
        );

        // Per-user LUID suffix falls back to base template service when present
        if !scanner.is_service_missing("CDPUserSvc") {
            assert_eq!(
                scanner.check_selector(&AppSelector::Service {
                    exe_path: r"C:\Windows\System32\svchost.exe".into(),
                    service_name: "CDPUserSvc_1a2b3c".into(),
                }),
                None
            );
        }

        // Uninstalled service must be flagged as ServiceNotFound
        assert_eq!(
            scanner.check_selector(&AppSelector::Service {
                exe_path: r"C:\Windows\System32\svchost.exe".into(),
                service_name: "PacketWeir_FakeUninstalledSvc_99999".into(),
            }),
            Some(StaleReason::ServiceNotFound)
        );
    }

    #[test]
    fn detects_missing_uwp_packages_safely() {
        let mut scanner = StaleTargetScanner::new();
        assert_eq!(
            scanner.check_selector(&AppSelector::Package {
                family_name: "FakeVendor.UninstalledApp_12345abcde".into(),
            }),
            Some(StaleReason::PackageNotFound)
        );
    }
}
