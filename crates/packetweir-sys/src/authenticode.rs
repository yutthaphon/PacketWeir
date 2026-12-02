use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext, CryptCATAdminCalcHashFromFileHandle,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext,
};
use windows::Win32::Security::Cryptography::{
    CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE,
};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Checks whether a binary executes from a high-risk temporary / download / public folder.
pub fn is_suspicious_exec_path(exe_path: &str) -> bool {
    let low = exe_path.to_ascii_lowercase().replace('/', "\\");
    for marker in [
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\downloads\\",
        "\\users\\public\\",
        "\\$recycle.bin\\",
    ] {
        if low.contains(marker) {
            return true;
        }
    }
    false
}

/// Offline Authenticode + Windows OS Catalog verification using `WinVerifyTrust`.
/// Uses `WTD_CACHE_ONLY_URL_RETRIEVAL` + `WTD_REVOKE_NONE` so verification NEVER triggers
/// outbound network traffic or blocks the engine!
/// Returns `(Some(true), Some(publisher))` if validly signed, `(Some(false), None)` if unsigned/invalid,
/// or `(None, None)` if the file path does not exist.
pub fn verify_file_authenticode(exe_path: &str) -> (Option<bool>, Option<String>) {
    if exe_path.is_empty() || exe_path.starts_with("PID:") || !Path::new(exe_path).exists() {
        return (None, None);
    }

    let wide = to_wide_null(exe_path);
    unsafe {
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        };

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA) as *mut _,
        );

        let mut signer_name = None;
        if status == 0 && !data.hWVTStateData.is_invalid() && !data.hWVTStateData.0.is_null() {
            let prov_data = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !prov_data.is_null() {
                let sgnr = WTHelperGetProvSignerFromChain(prov_data, 0, false, 0);
                if !sgnr.is_null() {
                    let cert = WTHelperGetProvCertFromChain(sgnr, 0);
                    if !cert.is_null() && !(*cert).pCert.is_null() {
                        let mut name_buf = [0u16; 256];
                        let len = CertGetNameStringW(
                            (*cert).pCert,
                            CERT_NAME_SIMPLE_DISPLAY_TYPE,
                            0,
                            None,
                            Some(&mut name_buf),
                        );
                        if len > 1 {
                            let s = String::from_utf16_lossy(&name_buf[..(len as usize - 1)]);
                            if !s.trim().is_empty() {
                                signer_name = Some(s.trim().to_string());
                            }
                        }
                    }
                }
            }
        }

        // Always release WinTrust state data to prevent handle/memory leaks!
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA) as *mut _,
        );

        if status == 0 {
            return (
                Some(true),
                signer_name.or_else(|| Some("Verified Publisher".to_string())),
            );
        }
    }

    // Fallback for Windows OS Catalog-signed inbox binaries (e.g. curl.exe, svchost.exe, notepad.exe)
    if is_catalog_signed(exe_path) {
        return (Some(true), Some("Microsoft Windows (Catalog)".to_string()));
    }

    (Some(false), None)
}

fn is_catalog_signed(exe_path: &str) -> bool {
    let Ok(file) = File::open(exe_path) else {
        return false;
    };
    let hfile = HANDLE(file.as_raw_handle() as *mut _);
    unsafe {
        let mut hcat_admin: isize = 0;
        if CryptCATAdminAcquireContext(&mut hcat_admin, None, None).is_err() || hcat_admin == 0 {
            return false;
        }
        let mut hash_len = 0u32;
        let _ = CryptCATAdminCalcHashFromFileHandle(hfile, &mut hash_len, None, None);
        let mut signed = false;
        if hash_len > 0 && hash_len <= 128 {
            let mut hash = vec![0u8; hash_len as usize];
            if CryptCATAdminCalcHashFromFileHandle(
                hfile,
                &mut hash_len,
                Some(hash.as_mut_ptr()),
                None,
            )
            .as_bool()
            {
                let hcat_info =
                    CryptCATAdminEnumCatalogFromHash(hcat_admin, &hash[..hash_len as usize], None, None);
                if hcat_info != 0 {
                    signed = true;
                    let _ = CryptCATAdminReleaseCatalogContext(hcat_admin, hcat_info, 0);
                }
            }
        }
        let _ = CryptCATAdminReleaseContext(hcat_admin, 0);
        signed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_suspicious_paths_and_verifies_windows_binary() {
        assert!(is_suspicious_exec_path(
            r"C:\Users\alice\Downloads\installer.exe"
        ));
        assert!(is_suspicious_exec_path(
            r"C:\Users\alice\AppData\Local\Temp\dropper.exe"
        ));
        assert!(!is_suspicious_exec_path(r"C:\Windows\System32\curl.exe"));

        if Path::new(r"C:\Windows\System32\curl.exe").exists() {
            let (signed, signer) = verify_file_authenticode(r"C:\Windows\System32\curl.exe");
            assert_eq!(signed, Some(true));
            assert!(signer.is_some());
        }
    }
}
