pub mod ipc;
pub mod models;

pub use ipc::*;
pub use models::*;

/// Named Pipe path used between `packetweir-service` and `packetweir-ui`.
pub const DEFAULT_IPC_PIPE: &str = r"\\.\pipe\PacketWeirIPC";

/// Deterministic FNV-1a 64-bit hash used for stable `app_id` generation across restarts.
pub fn compute_app_id(
    exe_path: &str,
    service_name: Option<&str>,
    package_family: Option<&str>,
) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    let prime: u64 = 0x00000100000001b3;

    let mut feed = |s: &str| {
        for b in s.as_bytes() {
            hash ^= b.to_ascii_lowercase() as u64;
            hash = hash.wrapping_mul(prime);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(prime);
    };

    feed(exe_path.trim());
    if let Some(svc) = service_name {
        feed(svc.trim());
    }
    if let Some(pkg) = package_family {
        feed(pkg.trim());
    }
    // Mask to 53 bits so app_id is 100% lossless in JavaScript IEEE-754 Number (<= 2^53 - 1)
    // and always positive in SQLite signed 64-bit INTEGER columns.
    hash & 0x001F_FFFF_FFFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_id_is_case_insensitive_and_distinguishes_svchost_services() {
        let a = compute_app_id(r"C:\Windows\System32\svchost.exe", Some("wuauserv"), None);
        let b = compute_app_id(r"c:\windows\system32\SVCHOST.EXE", Some("WUAUSERV"), None);
        let c = compute_app_id(r"C:\Windows\System32\svchost.exe", Some("Dnscache"), None);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
