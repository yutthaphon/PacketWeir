use crate::{updater, UiState};
use packetweir_proto::{
    BlockedEvent, CleanStaleRequest, CleanStaleResult, DnsQueryLogEntry, EngineMode,
    EngineSettings, FilterListSubscription, FirewallRule, HistoryQuery, HistoryRange,
    HistorySummary, InteractiveVerdictChoice, InterfaceBinding, IpcRequest, IpcResponse, LiveFlow,
    NetworkProfileKind, PromptScope, SecurityAlert, SimulationReport, SimulationRequest,
    StaleScanReport, StarterPresetKind, SystemConfigBackup, TelemetrySnapshot, TrafficPolicy,
    WhitelistEntry,
};
use std::collections::HashMap;
use tauri::window::Color;
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
use uuid::Uuid;

async fn exec(state: &UiState, req: IpcRequest) -> Result<IpcResponse, String> {
    let resp = state.dispatch(req).await.map_err(|e| e.to_string())?;
    if let IpcResponse::Error { message } = resp {
        return Err(message);
    }
    Ok(resp)
}

#[tauri::command]
pub async fn get_snapshot(state: State<'_, UiState>) -> Result<TelemetrySnapshot, String> {
    match exec(&state, IpcRequest::GetSnapshot).await? {
        IpcResponse::Snapshot { snapshot } => Ok(snapshot),
        _ => Err("Unexpected response for GetSnapshot".into()),
    }
}

#[tauri::command]
pub async fn get_widget_snapshot(state: State<'_, UiState>) -> Result<TelemetrySnapshot, String> {
    match exec(&state, IpcRequest::GetSnapshot).await? {
        IpcResponse::Snapshot { mut snapshot } => {
            snapshot.apps.clear();
            snapshot.flows.clear();
            Ok(snapshot)
        }
        _ => Err("Unexpected response for GetSnapshot".into()),
    }
}

#[tauri::command]
pub async fn get_app_icons(
    state: State<'_, UiState>,
    app_ids: Vec<u64>,
) -> Result<HashMap<u64, String>, String> {
    match exec(&state, IpcRequest::GetAppIcons { app_ids }).await? {
        IpcResponse::AppIcons { icons } => Ok(icons),
        _ => Err("Unexpected response for GetAppIcons".into()),
    }
}

#[tauri::command]
pub async fn get_app_flows(
    state: State<'_, UiState>,
    app_id: u64,
) -> Result<Vec<LiveFlow>, String> {
    match exec(&state, IpcRequest::GetAppFlows { app_id }).await? {
        IpcResponse::AppFlows { flows } => Ok(flows),
        _ => Err("Unexpected response for GetAppFlows".into()),
    }
}

#[tauri::command]
pub async fn get_settings(state: State<'_, UiState>) -> Result<EngineSettings, String> {
    match exec(&state, IpcRequest::GetSettings).await? {
        IpcResponse::Settings { settings } => Ok(settings),
        _ => Err("Unexpected response for GetSettings".into()),
    }
}

#[tauri::command]
pub async fn update_settings(
    app: AppHandle,
    state: State<'_, UiState>,
    settings: EngineSettings,
) -> Result<(), String> {
    let lang = settings.language.clone();
    exec(&state, IpcRequest::UpdateSettings { settings }).await?;
    let _ = app.emit("lang-changed", &lang);
    crate::update_tray_language(&app, &lang);
    Ok(())
}

#[tauri::command]
pub async fn set_engine_mode(state: State<'_, UiState>, mode: EngineMode) -> Result<(), String> {
    exec(&state, IpcRequest::SetEngineMode { mode }).await?;
    Ok(())
}

#[tauri::command]
pub async fn set_gaming_mode(state: State<'_, UiState>, enabled: bool) -> Result<(), String> {
    exec(&state, IpcRequest::SetGamingMode { enabled }).await?;
    Ok(())
}

#[tauri::command]
pub async fn set_active_profile(
    state: State<'_, UiState>,
    profile: NetworkProfileKind,
) -> Result<(), String> {
    exec(&state, IpcRequest::SetActiveProfile { profile }).await?;
    Ok(())
}

#[tauri::command]
pub async fn set_lockdown_mode(state: State<'_, UiState>, enabled: bool) -> Result<(), String> {
    exec(&state, IpcRequest::SetLockdownMode { enabled }).await?;
    Ok(())
}

#[tauri::command]
pub async fn toggle_vip_app(
    state: State<'_, UiState>,
    exe_path: String,
    vip: bool,
) -> Result<(), String> {
    exec(&state, IpcRequest::ToggleVipApp { exe_path, vip }).await?;
    Ok(())
}

#[tauri::command]
pub async fn simulate_connection(
    state: State<'_, UiState>,
    req: SimulationRequest,
) -> Result<SimulationReport, String> {
    match exec(&state, IpcRequest::SimulateConnection { req }).await? {
        IpcResponse::Simulation { report } => Ok(report),
        _ => Err("Unexpected response for SimulateConnection".into()),
    }
}

#[tauri::command]
pub async fn list_dns_queries(
    state: State<'_, UiState>,
    limit: usize,
) -> Result<Vec<DnsQueryLogEntry>, String> {
    match exec(&state, IpcRequest::ListDnsQueries { limit }).await? {
        IpcResponse::DnsQueries { queries } => Ok(queries),
        _ => Err("Unexpected response for ListDnsQueries".into()),
    }
}

#[tauri::command]
pub async fn clear_dns_queries(state: State<'_, UiState>) -> Result<(), String> {
    exec(&state, IpcRequest::ClearDnsQueries).await?;
    Ok(())
}

#[tauri::command]
pub async fn save_history_csv(
    state: State<'_, UiState>,
    range: HistoryRange,
) -> Result<String, String> {
    match exec(&state, IpcRequest::ExportHistoryCsv { range }).await? {
        IpcResponse::CsvExport { csv, rows } => {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let filename = format!("packetweir-history-{}.csv", ts);
            let out_dir = std::env::var("USERPROFILE")
                .map(|home| std::path::PathBuf::from(home).join("Downloads"))
                .ok()
                .filter(|p| p.exists())
                .unwrap_or_else(packetweir_core::engine::default_data_dir);
            let _ = std::fs::create_dir_all(&out_dir);
            let out_path = out_dir.join(&filename);
            std::fs::write(&out_path, csv.as_bytes()).map_err(|e| e.to_string())?;
            Ok(format!("{} ({} rows)", out_path.display(), rows))
        }
        _ => Err("Unexpected response for ExportHistoryCsv".into()),
    }
}

#[tauri::command]
pub async fn list_rules(state: State<'_, UiState>) -> Result<Vec<FirewallRule>, String> {
    match exec(&state, IpcRequest::ListRules).await? {
        IpcResponse::Rules { rules } => Ok(rules),
        _ => Err("Unexpected response for ListRules".into()),
    }
}

#[tauri::command]
pub async fn upsert_rule(state: State<'_, UiState>, rule: FirewallRule) -> Result<(), String> {
    exec(&state, IpcRequest::UpsertRule { rule }).await?;
    Ok(())
}

#[tauri::command]
pub async fn delete_rule(state: State<'_, UiState>, id: Uuid) -> Result<(), String> {
    exec(&state, IpcRequest::DeleteRule { id }).await?;
    Ok(())
}

#[tauri::command]
pub async fn apply_starter_preset(
    state: State<'_, UiState>,
    preset: StarterPresetKind,
) -> Result<(), String> {
    exec(&state, IpcRequest::ApplyStarterPreset { preset }).await?;
    Ok(())
}

#[tauri::command]
pub async fn import_windows_firewall_rules(state: State<'_, UiState>) -> Result<usize, String> {
    match exec(&state, IpcRequest::ImportWindowsFirewallRules).await? {
        IpcResponse::ImportedCount { count } => Ok(count),
        _ => Err("Unexpected response for ImportWindowsFirewallRules".into()),
    }
}

#[tauri::command]
pub async fn list_policies(state: State<'_, UiState>) -> Result<Vec<TrafficPolicy>, String> {
    match exec(&state, IpcRequest::ListPolicies).await? {
        IpcResponse::Policies { policies } => Ok(policies),
        _ => Err("Unexpected response for ListPolicies".into()),
    }
}

#[tauri::command]
pub async fn upsert_policy(
    state: State<'_, UiState>,
    policy: TrafficPolicy,
) -> Result<(), String> {
    exec(&state, IpcRequest::UpsertPolicy { policy }).await?;
    Ok(())
}

#[tauri::command]
pub async fn delete_policy(state: State<'_, UiState>, id: Uuid) -> Result<(), String> {
    exec(&state, IpcRequest::DeletePolicy { id }).await?;
    Ok(())
}

#[tauri::command]
pub async fn list_filter_lists(
    state: State<'_, UiState>,
) -> Result<Vec<FilterListSubscription>, String> {
    match exec(&state, IpcRequest::ListFilterLists).await? {
        IpcResponse::FilterLists { lists } => Ok(lists),
        _ => Err("Unexpected response for ListFilterLists".into()),
    }
}

#[tauri::command]
pub async fn upsert_filter_list(
    state: State<'_, UiState>,
    list: FilterListSubscription,
) -> Result<(), String> {
    exec(&state, IpcRequest::UpsertFilterList { list }).await?;
    Ok(())
}

#[tauri::command]
pub async fn delete_filter_list(state: State<'_, UiState>, id: Uuid) -> Result<(), String> {
    exec(&state, IpcRequest::DeleteFilterList { id }).await?;
    Ok(())
}

#[tauri::command]
pub async fn refresh_filter_list(state: State<'_, UiState>, id: Uuid) -> Result<(), String> {
    exec(&state, IpcRequest::RefreshFilterList { id }).await?;
    Ok(())
}

#[tauri::command]
pub async fn list_blocked_events(
    state: State<'_, UiState>,
    limit: usize,
) -> Result<Vec<BlockedEvent>, String> {
    match exec(&state, IpcRequest::ListBlockedEvents { limit }).await? {
        IpcResponse::BlockedEvents { events } => Ok(events),
        _ => Err("Unexpected response for ListBlockedEvents".into()),
    }
}

#[tauri::command]
pub async fn list_whitelists(state: State<'_, UiState>) -> Result<Vec<WhitelistEntry>, String> {
    match exec(&state, IpcRequest::ListWhitelists).await? {
        IpcResponse::Whitelists { entries } => Ok(entries),
        _ => Err("Unexpected response for ListWhitelists".into()),
    }
}

#[tauri::command]
pub async fn add_whitelist(state: State<'_, UiState>, entry: WhitelistEntry) -> Result<(), String> {
    exec(&state, IpcRequest::AddWhitelist { entry }).await?;
    Ok(())
}

#[tauri::command]
pub async fn delete_whitelist(state: State<'_, UiState>, id: Uuid) -> Result<(), String> {
    exec(&state, IpcRequest::DeleteWhitelist { id }).await?;
    Ok(())
}

#[tauri::command]
pub async fn list_alerts(
    state: State<'_, UiState>,
    limit: usize,
) -> Result<Vec<SecurityAlert>, String> {
    match exec(&state, IpcRequest::ListAlerts { limit }).await? {
        IpcResponse::Alerts { alerts } => Ok(alerts),
        _ => Err("Unexpected response for ListAlerts".into()),
    }
}

#[tauri::command]
pub async fn mark_alert_resolved(state: State<'_, UiState>, id: Uuid) -> Result<(), String> {
    exec(&state, IpcRequest::MarkAlertResolved { id }).await?;
    Ok(())
}

#[tauri::command]
pub async fn mark_all_alerts_resolved(state: State<'_, UiState>) -> Result<(), String> {
    exec(&state, IpcRequest::MarkAllAlertsResolved).await?;
    Ok(())
}

#[tauri::command]
pub async fn clear_alerts(state: State<'_, UiState>) -> Result<(), String> {
    exec(&state, IpcRequest::ClearAlerts).await?;
    Ok(())
}

#[tauri::command]
pub async fn approve_app_hash(state: State<'_, UiState>, app_id: u64) -> Result<(), String> {
    exec(&state, IpcRequest::ApproveAppHash { app_id }).await?;
    Ok(())
}

#[tauri::command]
pub async fn answer_prompt(
    state: State<'_, UiState>,
    prompt_id: Uuid,
    choice: InteractiveVerdictChoice,
    scope: Option<PromptScope>,
    both_directions: Option<bool>,
    interface_binding: Option<InterfaceBinding>,
) -> Result<(), String> {
    exec(
        &state,
        IpcRequest::AnswerPrompt {
            prompt_id,
            choice,
            scope: scope.unwrap_or_default(),
            both_directions: both_directions.unwrap_or(false),
            interface_binding,
        },
    )
    .await?;
    Ok(())
}

#[tauri::command]
pub async fn query_history(
    state: State<'_, UiState>,
    query: HistoryQuery,
) -> Result<HistorySummary, String> {
    match exec(&state, IpcRequest::QueryHistory { query }).await? {
        IpcResponse::History { summary } => Ok(summary),
        _ => Err("Unexpected response for QueryHistory".into()),
    }
}

#[tauri::command]
pub async fn export_backup(state: State<'_, UiState>) -> Result<SystemConfigBackup, String> {
    match exec(&state, IpcRequest::ExportBackup).await? {
        IpcResponse::Backup { backup } => Ok(backup),
        _ => Err("Unexpected response for ExportBackup".into()),
    }
}

#[tauri::command]
pub async fn import_backup(
    state: State<'_, UiState>,
    backup: SystemConfigBackup,
) -> Result<(), String> {
    exec(&state, IpcRequest::ImportBackup { backup }).await?;
    Ok(())
}

#[tauri::command]
pub async fn scan_stale_targets(state: State<'_, UiState>) -> Result<StaleScanReport, String> {
    match exec(&state, IpcRequest::ScanStaleTargets).await? {
        IpcResponse::StaleScan { report } => Ok(report),
        _ => Err("Unexpected response for ScanStaleTargets".into()),
    }
}

#[tauri::command]
pub async fn clean_stale_targets(
    state: State<'_, UiState>,
    req: CleanStaleRequest,
) -> Result<CleanStaleResult, String> {
    match exec(&state, IpcRequest::CleanStaleTargets { req }).await? {
        IpcResponse::StaleCleaned { result } => Ok(result),
        _ => Err("Unexpected response for CleanStaleTargets".into()),
    }
}

#[tauri::command]
pub async fn panic_reset(state: State<'_, UiState>) -> Result<(), String> {
    exec(&state, IpcRequest::PanicReset).await?;
    Ok(())
}

#[tauri::command]
pub async fn install_and_start_service() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe
        .parent()
        .ok_or_else(|| "Unable to locate executable directory".to_string())?;
    let service_exe = dir.join("packetweir-service.exe");
    if !service_exe.exists() {
        return Err(format!(
            "packetweir-service.exe not found next to UI ({})",
            service_exe.display()
        ));
    }
    packetweir_sys::run_elevated_command(&service_exe.to_string_lossy(), "--install-and-start")
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn set_autostart(state: State<'_, UiState>, enabled: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    packetweir_sys::set_ui_autostart_enabled(enabled, &exe.to_string_lossy())
        .map_err(|e| e.to_string())?;
    if let Ok(IpcResponse::Settings { mut settings }) =
        exec(&state, IpcRequest::GetSettings).await
    {
        settings.start_with_windows = enabled;
        let _ = exec(&state, IpcRequest::UpdateSettings { settings }).await;
    }
    Ok(())
}

#[tauri::command]
pub fn get_autostart() -> bool {
    packetweir_sys::is_ui_autostart_enabled()
}

#[tauri::command]
pub async fn open_main_window(app: AppHandle) -> Result<(), String> {
    crate::open_or_focus_main_window(&app);
    Ok(())
}

#[tauri::command]
pub async fn close_prompt_window(app: AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window("prompt") {
        let _ = win.destroy();
    }
    Ok(())
}

#[tauri::command]
pub async fn report_window_ready(label: String) -> Result<(), String> {
    use std::io::Write;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let log_path = std::env::temp_dir().join("packetweir-ui-ready.log");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        let _ = writeln!(f, "{} {}", ts, label);
    }
    Ok(())
}

#[tauri::command]
pub async fn toggle_mini_widget(app: AppHandle) -> Result<(), String> {
    toggle_mini_widget_window(&app).map_err(|e| e.to_string())
}

pub fn toggle_mini_widget_window(app: &AppHandle) -> anyhow::Result<()> {
    if let Some(win) = app.get_webview_window("widget") {
        // Destroy completely so WebView2 memory returns to 0 MB immediately
        let _ = win.destroy();
    } else {
        // IMPORTANT: Must run off the Win32 UI thread (async command / spawned task) to avoid
        // WebView2 CreateCoreWebView2Controller deadlock (wry#583), and use identical browser args.
        let builder = WebviewWindowBuilder::new(
            app,
            "widget",
            WebviewUrl::App("index.html".into()),
        )
        .title("PacketWeir Mini")
        .inner_size(310.0, 128.0)
        .resizable(false)
        .decorations(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .background_color(Color(8, 13, 20, 255))
        .additional_browser_args(crate::WEBVIEW_DIET_ARGS);

        let win = builder.build()?;
        if let Ok(Some(mon)) = win.primary_monitor() {
            let scale = mon.scale_factor();
            let size = mon.size();
            let logical_w = (size.width as f64) / scale;
            let logical_h = (size.height as f64) / scale;
            let _ = win.set_position(tauri::LogicalPosition::new(
                (logical_w - 330.0).max(20.0),
                (logical_h - 190.0).max(20.0),
            ));
        }
    }
    Ok(())
}

#[tauri::command]
pub fn get_app_about_info() -> updater::AppAboutInfo {
    updater::build_about_info()
}

#[tauri::command]
pub fn get_update_status(state: State<'_, UiState>) -> Option<updater::UpdateCheckResult> {
    state.update_cache.lock().clone()
}

#[tauri::command]
pub async fn check_for_updates(
    app: AppHandle,
    state: State<'_, UiState>,
) -> Result<updater::UpdateCheckResult, String> {
    let res = updater::fetch_latest_github_release().await;
    *state.update_cache.lock() = Some(res.clone());
    let _ = app.emit("update-status", &res);
    Ok(res)
}

#[tauri::command]
pub fn open_external_url(url: String) -> Result<(), String> {
    updater::open_allowed_external_url(&url)
}

pub fn ensure_prompt_popup_window(app: &AppHandle) -> anyhow::Result<()> {
    if let Some(win) = app.get_webview_window("prompt") {
        let _ = win.show();
        let _ = win.set_focus();
        return Ok(());
    }
    let win = WebviewWindowBuilder::new(
        app,
        "prompt",
        WebviewUrl::App("index.html".into()),
    )
    .title("PacketWeir — New Connection Alert")
    .inner_size(480.0, 440.0)
    .resizable(false)
    .decorations(true)
    .always_on_top(true)
    .background_color(Color(8, 13, 20, 255))
    .additional_browser_args(crate::WEBVIEW_DIET_ARGS)
    .build()?;

    if let Ok(Some(mon)) = win.primary_monitor() {
        let scale = mon.scale_factor();
        let size = mon.size();
        let logical_w = (size.width as f64) / scale;
        let logical_h = (size.height as f64) / scale;
        let _ = win.set_position(tauri::LogicalPosition::new(
            (logical_w - 500.0).max(20.0),
            (logical_h - 500.0).max(20.0),
        ));
    }
    Ok(())
}
