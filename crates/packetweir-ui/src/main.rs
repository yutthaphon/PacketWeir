#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod updater;

use commands::{ensure_prompt_popup_window, toggle_mini_widget_window};
use packetweir_core::engine::default_data_dir;
use packetweir_core::PacketWeirEngine;
use packetweir_proto::{EngineMode, IpcRequest, IpcResponse, DEFAULT_IPC_PIPE};
use packetweir_service::{is_service_ipc_reachable, send_ipc_request};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::window::Color;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tokio::sync::RwLock;
use tracing::{info, warn};

pub(crate) const WEBVIEW_DIET_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,TranslateUI";

static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

const ERROR_ALREADY_EXISTS: u32 = 183;
const WAIT_OBJECT_0: u32 = 0;

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *const std::ffi::c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> *mut std::ffi::c_void;
    fn CreateEventW(
        lp_event_attributes: *const std::ffi::c_void,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> *mut std::ffi::c_void;
    fn SetEvent(h_event: *mut std::ffi::c_void) -> i32;
    fn WaitForSingleObject(h_handle: *mut std::ffi::c_void, dw_milliseconds: u32) -> u32;
    fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
    fn GetLastError() -> u32;
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct SingleInstanceGuard {
    mutex: *mut std::ffi::c_void,
    show_event: *mut std::ffi::c_void,
}

impl SingleInstanceGuard {
    /// Acquires a per-session Win32 named mutex (`Local\PacketWeirUiSingleInstance`).
    /// Returns `None` if another UI instance is already running (signaling it to open/focus its
    /// main window unless this second launch passed `--minimized`).
    fn acquire_or_signal_existing(is_minimized: bool) -> Option<Self> {
        let ev_name = to_wide_null(r"Local\PacketWeirUiShowMainEvent");
        let mtx_name = to_wide_null(r"Local\PacketWeirUiSingleInstance");
        unsafe {
            let show_event = CreateEventW(std::ptr::null(), 0, 0, ev_name.as_ptr());
            let mutex = CreateMutexW(std::ptr::null(), 0, mtx_name.as_ptr());
            let err = GetLastError();
            if !mutex.is_null() && err == ERROR_ALREADY_EXISTS {
                if !is_minimized && !show_event.is_null() {
                    let _ = SetEvent(show_event);
                }
                CloseHandle(mutex);
                if !show_event.is_null() {
                    CloseHandle(show_event);
                }
                return None;
            }
            Some(Self { mutex, show_event })
        }
    }

    fn show_event_addr(&self) -> usize {
        self.show_event as usize
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.show_event.is_null() {
                CloseHandle(self.show_event);
            }
            if !self.mutex.is_null() {
                CloseHandle(self.mutex);
            }
        }
    }
}

pub enum BackendTarget {
    RemoteServiceIpc,
    EmbeddedEngine(Arc<PacketWeirEngine>),
}

/// Dual-mode UI backend: seamlessly communicates with the elevated `packetweir-service.exe`
/// over Named Pipe IPC when available, or hosts `PacketWeirEngine` in-process as an automatic fallback.
pub struct UiState {
    target: RwLock<BackendTarget>,
    pub update_cache: Arc<parking_lot::Mutex<Option<updater::UpdateCheckResult>>>,
}

impl UiState {
    pub async fn connect_or_boot_embedded() -> anyhow::Result<Self> {
        if is_service_ipc_reachable().await {
            info!("Connected to PacketWeir Windows Service over {}", DEFAULT_IPC_PIPE);
            return Ok(Self {
                target: RwLock::new(BackendTarget::RemoteServiceIpc),
                update_cache: Arc::new(parking_lot::Mutex::new(None)),
            });
        }
        info!("Windows Service IPC not detected — booting embedded in-process PacketWeirEngine");
        let engine = PacketWeirEngine::start(default_data_dir(), false).await?;
        Ok(Self {
            target: RwLock::new(BackendTarget::EmbeddedEngine(engine)),
            update_cache: Arc::new(parking_lot::Mutex::new(None)),
        })
    }

    pub async fn dispatch(&self, req: IpcRequest) -> anyhow::Result<IpcResponse> {
        let guard = self.target.read().await;
        match &*guard {
            BackendTarget::RemoteServiceIpc => {
                match send_ipc_request(DEFAULT_IPC_PIPE, &req).await {
                    Ok(resp) => Ok(resp),
                    Err(e) => {
                        warn!("Service IPC error ({}) — falling back gracefully", e);
                        Err(e)
                    }
                }
            }
            BackendTarget::EmbeddedEngine(eng) => Ok(eng.handle_request(req, false).await),
        }
    }

    pub async fn shutdown_if_embedded(&self) {
        let guard = self.target.read().await;
        if let BackendTarget::EmbeddedEngine(eng) = &*guard {
            eng.shutdown();
        }
    }
}

struct TrayMenuItems {
    open: MenuItem<tauri::Wry>,
    widget: MenuItem<tauri::Wry>,
    gaming: MenuItem<tauri::Wry>,
    lockdown: MenuItem<tauri::Wry>,
    safemode: MenuItem<tauri::Wry>,
    pause: MenuItem<tauri::Wry>,
    panic: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
}

fn tray_labels(lang: &str) -> (&'static str, &'static str, &'static str, &'static str, &'static str, &'static str, &'static str, &'static str) {
    if lang == "en" {
        (
            "Open PacketWeir",
            "Toggle Mini Speed Widget",
            "Toggle Gaming QoS Mode",
            "Toggle Internet Lockdown (VIP Only)",
            "Game Safe Mode (WFP Only)",
            "Pause / Resume Filtering",
            "Emergency Panic Reset",
            "Quit PacketWeir",
        )
    } else {
        (
            "เปิดหน้าต่าง PacketWeir",
            "เปิด / ปิด มินิวิดเจ็ตความเร็ว",
            "สลับโหมดเล่นเกม (Gaming QoS)",
            "สลับโหมดล็อกดาวน์ (เฉพาะ VIP)",
            "โหมดเกมปลอดภัย (WFP เท่านั้น)",
            "พัก / ทำงานต่อ (Pause / Resume)",
            "รีเซ็ตฉุกเฉิน (Emergency Panic Reset)",
            "ออกจาก PacketWeir",
        )
    }
}

pub(crate) fn update_tray_language(app: &AppHandle, lang: &str) {
    if let Some(items) = app.try_state::<TrayMenuItems>() {
        let (open, widget, gaming, lockdown, safemode, pause, panic, quit) = tray_labels(lang);
        let _ = items.open.set_text(open);
        let _ = items.widget.set_text(widget);
        let _ = items.gaming.set_text(gaming);
        let _ = items.lockdown.set_text(lockdown);
        let _ = items.safemode.set_text(safemode);
        let _ = items.pause.set_text(pause);
        let _ = items.panic.set_text(panic);
        let _ = items.quit.set_text(quit);
    }
}

pub(crate) fn open_or_focus_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    } else {
        let _ = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
            .title("PacketWeir — Network Firewall, Traffic Shaper & Privacy Suite")
            .inner_size(1240.0, 780.0)
            .min_inner_size(960.0, 620.0)
            .center()
            .background_color(Color(8, 13, 20, 255))
            .additional_browser_args(WEBVIEW_DIET_ARGS)
            .build();
    }
}

fn main() {
    let is_minimized = std::env::args().any(|a| a.eq_ignore_ascii_case("--minimized"));
    let Some(single_instance) = SingleInstanceGuard::acquire_or_signal_existing(is_minimized) else {
        return;
    };
    let show_event_addr = single_instance.show_event_addr();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let state = tauri::async_runtime::block_on(UiState::connect_or_boot_embedded())
        .expect("Failed to initialize PacketWeir engine");
    let initial_lang = tauri::async_runtime::block_on(async {
        match state.dispatch(IpcRequest::GetSettings).await {
            Ok(IpcResponse::Settings { settings }) => settings.language,
            _ => "th".to_string(),
        }
    });

    let app = tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            commands::get_snapshot,
            commands::get_widget_snapshot,
            commands::get_app_icons,
            commands::get_app_flows,
            commands::get_settings,
            commands::update_settings,
            commands::set_engine_mode,
            commands::set_gaming_mode,
            commands::set_active_profile,
            commands::set_lockdown_mode,
            commands::toggle_vip_app,
            commands::list_rules,
            commands::upsert_rule,
            commands::delete_rule,
            commands::apply_starter_preset,
            commands::import_windows_firewall_rules,
            commands::simulate_connection,
            commands::list_policies,
            commands::upsert_policy,
            commands::delete_policy,
            commands::list_filter_lists,
            commands::upsert_filter_list,
            commands::delete_filter_list,
            commands::refresh_filter_list,
            commands::list_blocked_events,
            commands::list_dns_queries,
            commands::clear_dns_queries,
            commands::list_whitelists,
            commands::add_whitelist,
            commands::delete_whitelist,
            commands::list_alerts,
            commands::mark_alert_resolved,
            commands::mark_all_alerts_resolved,
            commands::clear_alerts,
            commands::approve_app_hash,
            commands::answer_prompt,
            commands::query_history,
            commands::save_history_csv,
            commands::export_backup,
            commands::import_backup,
            commands::scan_stale_targets,
            commands::clean_stale_targets,
            commands::panic_reset,
            commands::install_and_start_service,
            commands::set_autostart,
            commands::get_autostart,
            commands::open_main_window,
            commands::close_prompt_window,
            commands::report_window_ready,
            commands::toggle_mini_widget,
            commands::get_app_about_info,
            commands::get_update_status,
            commands::check_for_updates,
            commands::open_external_url,
        ])
        .setup(move |app| {
            // Listen for second-instance shortcut activations and wake the main window immediately
            if show_event_addr != 0 {
                let wake_handle = app.handle().clone();
                let _ = std::thread::Builder::new()
                    .name("pw-ui-single-instance".to_string())
                    .spawn(move || {
                        let ev = show_event_addr as *mut std::ffi::c_void;
                        while !QUIT_REQUESTED.load(Ordering::Relaxed) {
                            let rc = unsafe { WaitForSingleObject(ev, 500) };
                            if rc == WAIT_OBJECT_0 {
                                let h = wake_handle.clone();
                                tauri::async_runtime::spawn(async move {
                                    open_or_focus_main_window(&h);
                                });
                            }
                        }
                    });
            }

            // Build lightweight System Tray Menu (localized to current language)
            let (l_open, l_widget, l_gaming, l_lockdown, l_safemode, l_pause, l_panic, l_quit) =
                tray_labels(&initial_lang);
            let open_item = MenuItem::with_id(app, "open", l_open, true, None::<&str>)?;
            let widget_item = MenuItem::with_id(app, "widget", l_widget, true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let gaming_item = MenuItem::with_id(app, "gaming", l_gaming, true, None::<&str>)?;
            let lockdown_item = MenuItem::with_id(app, "lockdown", l_lockdown, true, None::<&str>)?;
            let safe_item = MenuItem::with_id(app, "safemode", l_safemode, true, None::<&str>)?;
            let pause_item = MenuItem::with_id(app, "pause", l_pause, true, None::<&str>)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let panic_item = MenuItem::with_id(app, "panic", l_panic, true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", l_quit, true, None::<&str>)?;

            let menu = Menu::with_items(
                app,
                &[
                    &open_item,
                    &widget_item,
                    &sep1,
                    &gaming_item,
                    &lockdown_item,
                    &safe_item,
                    &pause_item,
                    &sep2,
                    &panic_item,
                    &quit_item,
                ],
            )?;

            app.manage(TrayMenuItems {
                open: open_item,
                widget: widget_item,
                gaming: gaming_item,
                lockdown: lockdown_item,
                safemode: safe_item,
                pause: pause_item,
                panic: panic_item,
                quit: quit_item,
            });

            let mut tray_builder = TrayIconBuilder::with_id("packetweir-tray")
                .tooltip("PacketWeir — Network Firewall & Shaper")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let handle = tray.app_handle().clone();
                        tauri::async_runtime::spawn(async move {
                            open_or_focus_main_window(&handle);
                        });
                    }
                })
                .on_menu_event(|app, event| {
                    let handle = app.clone();
                    match event.id.as_ref() {
                        "open" => {
                            tauri::async_runtime::spawn(async move {
                                open_or_focus_main_window(&handle);
                            });
                        }
                        "widget" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = toggle_mini_widget_window(&handle);
                            });
                        }
                        "gaming" => {
                            tauri::async_runtime::spawn(async move {
                                let st = handle.state::<UiState>();
                                if let Ok(IpcResponse::Settings { settings }) =
                                    st.dispatch(IpcRequest::GetSettings).await
                                {
                                    let _ = st
                                        .dispatch(IpcRequest::SetGamingMode {
                                            enabled: !settings.gaming_mode,
                                        })
                                        .await;
                                }
                            });
                        }
                        "lockdown" => {
                            tauri::async_runtime::spawn(async move {
                                let st = handle.state::<UiState>();
                                if let Ok(IpcResponse::Settings { settings }) =
                                    st.dispatch(IpcRequest::GetSettings).await
                                {
                                    let _ = st
                                        .dispatch(IpcRequest::SetLockdownMode {
                                            enabled: !settings.lockdown_mode,
                                        })
                                        .await;
                                }
                            });
                        }
                        "safemode" => {
                            tauri::async_runtime::spawn(async move {
                                let st = handle.state::<UiState>();
                                let _ = st
                                    .dispatch(IpcRequest::SetEngineMode {
                                        mode: EngineMode::GameSafeWfpOnly,
                                    })
                                    .await;
                            });
                        }
                        "pause" => {
                            tauri::async_runtime::spawn(async move {
                                let st = handle.state::<UiState>();
                                if let Ok(IpcResponse::Settings { settings }) =
                                    st.dispatch(IpcRequest::GetSettings).await
                                {
                                    let next = if settings.mode == EngineMode::Paused {
                                        EngineMode::StandardFull
                                    } else {
                                        EngineMode::Paused
                                    };
                                    let _ = st.dispatch(IpcRequest::SetEngineMode { mode: next }).await;
                                }
                            });
                        }
                        "panic" => {
                            tauri::async_runtime::spawn(async move {
                                let st = handle.state::<UiState>();
                                let _ = st.dispatch(IpcRequest::PanicReset).await;
                            });
                        }
                        "quit" => {
                            QUIT_REQUESTED.store(true, Ordering::SeqCst);
                            let h2 = handle.clone();
                            tauri::async_runtime::spawn(async move {
                                let st = h2.state::<UiState>();
                                st.shutdown_if_embedded().await;
                                h2.exit(0);
                            });
                        }
                        _ => {}
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            tray_builder.build(app)?;

            // Auto-start with Windows (--minimized): destroy main WebView2 immediately for Zero-RAM System Tray!
            if std::env::args().any(|a| a.eq_ignore_ascii_case("--minimized")) {
                if let Some(main_win) = app.get_webview_window("main") {
                    let _ = main_win.destroy();
                    info!("Launched with --minimized -> Zero-RAM System Tray mode active");
                }
            }

            // Optional CLI flag to auto-open floating Mini Speed Widget off the UI thread
            if std::env::args().any(|a| a.eq_ignore_ascii_case("--open-widget")) {
                let w_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    let _ = toggle_mini_widget_window(&w_handle);
                });
            }

            // Lightweight Prompt Watcher (400ms, ~35 bytes JSON):
            // - Pops up the standalone Ask dialog in < 0.4s even while minimized to Zero-RAM System Tray.
            // - Signals open windows via a 0-payload `prompts-changed` event only when pending prompts change.
            // - Dashboard/Widget telemetry uses visibility-aware, single-in-flight pull polling from JS
            //   so minimized/occluded WebView2 windows never accumulate ExecuteScript queues in V8!
            let emitter_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(400));
                let mut last_prompt_sig: Option<(uuid::Uuid, usize)> = None;
                loop {
                    interval.tick().await;
                    if QUIT_REQUESTED.load(Ordering::Relaxed) {
                        break;
                    }
                    let st = emitter_handle.state::<UiState>();
                    let has_main = emitter_handle.get_webview_window("main").is_some();

                    let mut prompt_changed = false;
                    if let Ok(IpcResponse::PendingPrompts { prompts }) =
                        st.dispatch(IpcRequest::GetPendingPrompts).await
                    {
                        let sig = prompts.first().map(|p| (p.prompt_id, prompts.len()));
                        if sig != last_prompt_sig {
                            prompt_changed = true;
                            last_prompt_sig = sig;
                        }
                        if !prompts.is_empty() && !has_main {
                            let _ = ensure_prompt_popup_window(&emitter_handle);
                        } else if prompts.is_empty() {
                            if let Some(pw) = emitter_handle.get_webview_window("prompt") {
                                let _ = pw.destroy();
                            }
                        }
                    }

                    if prompt_changed && !emitter_handle.webview_windows().is_empty() {
                        let _ = emitter_handle.emit("prompts-changed", ());
                    }
                }
            });

            // Automatic background GitHub Release update check (runs once in unprivileged UI process)
            let upd_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                if QUIT_REQUESTED.load(Ordering::Relaxed) {
                    return;
                }
                let st = upd_handle.state::<UiState>();
                let auto_check = match st.dispatch(IpcRequest::GetSettings).await {
                    Ok(IpcResponse::Settings { settings }) => settings.auto_check_updates,
                    _ => true,
                };
                if auto_check {
                    let res = updater::fetch_latest_github_release().await;
                    *st.update_cache.lock() = Some(res.clone());
                    let _ = upd_handle.emit("update-status", &res);
                }
            });

            Ok(())
        })
        // Zero-RAM Tray Mode: Closing the main window destroys WebView2 completely instead of hiding it!
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    if !QUIT_REQUESTED.load(Ordering::SeqCst) {
                        api.prevent_close();
                        let _ = window.destroy();
                        info!("Main WebView2 destroyed -> GUI RAM dropped to 0 MB (Tray active)");
                    }
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("Failed to build PacketWeir Tauri application");

    app.run(|_app_handle, event| {
        if let RunEvent::ExitRequested { api, .. } = event {
            if !QUIT_REQUESTED.load(Ordering::SeqCst) {
                api.prevent_exit();
            }
        }
    });
    drop(single_instance);
}
