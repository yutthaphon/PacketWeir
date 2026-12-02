use crate::models::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("IPC frame exceeds maximum size ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("IPC frame incomplete")]
    Incomplete,
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetStatus,
    GetSnapshot,
    GetAppIcons { app_ids: Vec<u64> },
    GetAppFlows { app_id: u64 },
    GetSettings,
    UpdateSettings { settings: EngineSettings },
    SetEngineMode { mode: EngineMode },
    SetGamingMode { enabled: bool },
    SetActiveProfile { profile: NetworkProfileKind },
    SetLockdownMode { enabled: bool },
    ToggleVipApp { exe_path: String, vip: bool },

    // Rules & Presets
    ListRules,
    UpsertRule { rule: FirewallRule },
    DeleteRule { id: Uuid },
    ApplyStarterPreset { preset: StarterPresetKind },
    ImportWindowsFirewallRules,
    SimulateConnection { req: SimulationRequest },

    // Traffic Policies (Speed Limit / QoS Priority / Data Quota / Multi-Interface / Per-App DNS)
    ListPolicies,
    UpsertPolicy { policy: TrafficPolicy },
    DeletePolicy { id: Uuid },

    // Filter Lists & Whitelist & Blocked Log & Live DNS Inspector
    ListFilterLists,
    UpsertFilterList { list: FilterListSubscription },
    DeleteFilterList { id: Uuid },
    RefreshFilterList { id: Uuid },
    ListBlockedEvents { limit: usize },
    ListDnsQueries { limit: usize },
    ClearDnsQueries,
    ListWhitelists,
    AddWhitelist { entry: WhitelistEntry },
    DeleteWhitelist { id: Uuid },

    // Alerts & Interactive Prompts & App Trust
    GetPendingPrompts,
    ListAlerts { limit: usize },
    MarkAlertResolved { id: Uuid },
    MarkAllAlertsResolved,
    ClearAlerts,
    ApproveAppHash { app_id: u64 },
    AnswerPrompt {
        prompt_id: Uuid,
        choice: InteractiveVerdictChoice,
        #[serde(default)]
        scope: PromptScope,
        #[serde(default)]
        both_directions: bool,
        #[serde(default)]
        interface_binding: Option<InterfaceBinding>,
    },

    // History & Backup & Maintenance & Emergency
    QueryHistory { query: HistoryQuery },
    ExportHistoryCsv { range: HistoryRange },
    ExportBackup,
    ImportBackup { backup: SystemConfigBackup },
    ScanStaleTargets,
    CleanStaleTargets { req: CleanStaleRequest },
    PanicReset,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "res", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong,
    Ok,
    Error { message: String },
    Status { status: EngineStatus },
    Snapshot { snapshot: TelemetrySnapshot },
    AppIcons { icons: std::collections::HashMap<u64, String> },
    AppFlows { flows: Vec<LiveFlow> },
    Settings { settings: EngineSettings },
    Rules { rules: Vec<FirewallRule> },
    Policies { policies: Vec<TrafficPolicy> },
    FilterLists { lists: Vec<FilterListSubscription> },
    BlockedEvents { events: Vec<BlockedEvent> },
    DnsQueries { queries: Vec<DnsQueryLogEntry> },
    Whitelists { entries: Vec<WhitelistEntry> },
    Alerts { alerts: Vec<SecurityAlert> },
    PendingPrompts { prompts: Vec<PendingPrompt> },
    Simulation { report: SimulationReport },
    History { summary: HistorySummary },
    CsvExport { csv: String, rows: usize },
    Backup { backup: SystemConfigBackup },
    ImportedCount { count: usize },
    StaleScan { report: StaleScanReport },
    StaleCleaned { result: CleanStaleResult },
}

/// Encode a serializable message into a 4-byte little-endian length-prefixed frame.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, CodecError> {
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge(payload.len()));
    }
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&payload);
    Ok(buf)
}

/// Decode a length-prefixed payload (after reading the 4-byte header).
pub fn decode_payload<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Result<T, CodecError> {
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge(payload.len()));
    }
    Ok(serde_json::from_slice(payload)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_frame_roundtrip() {
        let req = IpcRequest::SetGamingMode { enabled: true };
        let frame = encode_frame(&req).unwrap();
        let len = u32::from_le_bytes(frame[0..4].try_into().unwrap()) as usize;
        assert_eq!(len, frame.len() - 4);
        let decoded: IpcRequest = decode_payload(&frame[4..]).unwrap();
        match decoded {
            IpcRequest::SetGamingMode { enabled } => assert!(enabled),
            _ => panic!("unexpected variant"),
        }
    }
}
