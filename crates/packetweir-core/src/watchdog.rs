use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tracing::{error, info, warn};

#[derive(Debug, Default, Serialize, Deserialize)]
struct CrashGuardFile {
    recent_unclean_starts: Vec<i64>,
    clean_shutdown: bool,
}

/// Fail-Safe Watchdog:
/// 1) Tracks rapid crash-loops (>3 unclean starts within 60 seconds -> boots into Safe Mode).
/// 2) Installs a global Rust panic hook that purges WFP filters & stops WinDivert so the user's
///    internet connection is NEVER left locked out!
pub struct CrashWatchdog {
    guard_path: PathBuf,
    crash_loop_detected: bool,
}

impl CrashWatchdog {
    pub fn startup(data_dir: &Path) -> Self {
        let _ = std::fs::create_dir_all(data_dir);
        let guard_path = data_dir.join("crash_guard.json");
        let now = chrono::Utc::now().timestamp();

        let mut state: CrashGuardFile = std::fs::read_to_string(&guard_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(CrashGuardFile {
                recent_unclean_starts: Vec::new(),
                clean_shutdown: true,
            });

        // Keep only crashes in the last 60 seconds
        state.recent_unclean_starts.retain(|&ts| now - ts <= 60);
        if !state.clean_shutdown {
            state.recent_unclean_starts.push(now);
        }

        let crash_loop_detected = state.recent_unclean_starts.len() >= 3;
        if crash_loop_detected {
            warn!(
                "Crash-loop detected ({} unclean restarts in 60s) — engaging Fail-Safe Mode",
                state.recent_unclean_starts.len()
            );
        }

        state.clean_shutdown = false;
        if let Ok(json) = serde_json::to_string_pretty(&state) {
            let _ = std::fs::write(&guard_path, json);
        }

        Self {
            guard_path,
            crash_loop_detected,
        }
    }

    pub fn crash_loop_detected(&self) -> bool {
        self.crash_loop_detected
    }

    pub fn mark_healthy_uptime(&self) {
        let state = CrashGuardFile {
            recent_unclean_starts: Vec::new(),
            clean_shutdown: false,
        };
        if let Ok(json) = serde_json::to_string_pretty(&state) {
            let _ = std::fs::write(&self.guard_path, json);
        }
    }

    pub fn mark_clean_shutdown(&self) {
        let state = CrashGuardFile {
            recent_unclean_starts: Vec::new(),
            clean_shutdown: true,
        };
        if let Ok(json) = serde_json::to_string_pretty(&state) {
            let _ = std::fs::write(&self.guard_path, json);
        }
        info!("CrashWatchdog marked clean shutdown");
    }
}

static PANIC_HOOK_ONCE: std::sync::Once = std::sync::Once::new();

/// Installs an emergency panic hook that cleans up WFP and WinDivert before aborting/unwinding.
/// Guarded by `Once` so repeated engine restarts or unit tests never chain duplicate hooks.
pub fn install_panic_failsafe() {
    PANIC_HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            error!("PANIC in PacketWeir — executing Emergency Fail-Safe Network Cleanup!");
            let _ = packetweir_sys::panic_cleanup_wfp();
            packetweir_sys::stop_windivert_driver_service();
            prev(info);
        }));
    });
}
