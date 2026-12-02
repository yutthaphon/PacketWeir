use packetweir_core::PacketWeirEngine;
use packetweir_proto::{decode_payload, encode_frame, IpcRequest, IpcResponse, DEFAULT_IPC_PIPE};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
use tokio::sync::{broadcast, oneshot};
use tracing::{debug, info, warn};

const PIPE_ACCEPTOR_INSTANCES: usize = 8;
const ERROR_PIPE_BUSY: i32 = 231;

fn create_pipe_instance(pipe_name: &str, first: bool) -> std::io::Result<NamedPipeServer> {
    let mut opts = ServerOptions::new();
    if first {
        opts.first_pipe_instance(true);
    }
    if let Ok(mut sec) = packetweir_sys::PipeSecurityAttributes::allow_authenticated_users() {
        unsafe { opts.create_with_security_attributes_raw(pipe_name, sec.as_mut_ptr()) }
    } else {
        opts.create(pipe_name)
    }
}

/// Runs a multi-client Windows Named Pipe IPC server exposing `PacketWeirEngine`.
/// Pre-spawns `PIPE_ACCEPTOR_INSTANCES` concurrent pipe servers so parallel UI `Promise.all`
/// calls and 1Hz telemetry polling never hit `ERROR_PIPE_BUSY (231)`.
pub async fn start_ipc_server(
    pipe_name: String,
    engine: Arc<PacketWeirEngine>,
) -> anyhow::Result<oneshot::Sender<()>> {
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let (bcast_tx, _) = broadcast::channel::<()>(1);

    // Pre-create initial pool of Named Pipe server instances with Authenticated Users + Medium-IL DACL.
    let mut servers = Vec::with_capacity(PIPE_ACCEPTOR_INSTANCES);
    servers.push(create_pipe_instance(&pipe_name, true)?);
    for _ in 1..PIPE_ACCEPTOR_INSTANCES {
        if let Ok(inst) = create_pipe_instance(&pipe_name, false) {
            servers.push(inst);
        }
    }

    info!(
        "PacketWeir Named Pipe IPC Server listening on {} ({} concurrent instances)",
        pipe_name,
        servers.len()
    );

    for (slot_idx, mut server) in servers.into_iter().enumerate() {
        let pipe_name_clone = pipe_name.clone();
        let eng_clone = Arc::clone(&engine);
        let mut slot_stop_rx = bcast_tx.subscribe();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = slot_stop_rx.recv() => {
                        debug!("Named Pipe IPC acceptor #{} shutting down", slot_idx);
                        break;
                    }
                    res = server.connect() => {
                        match res {
                            Ok(()) => {
                                let connected = server;
                                match create_pipe_instance(&pipe_name_clone, false) {
                                    Ok(next) => server = next,
                                    Err(e) => {
                                        warn!("Failed to recycle Named Pipe instance #{}: {}", slot_idx, e);
                                        break;
                                    }
                                }
                                let eng = Arc::clone(&eng_clone);
                                tokio::spawn(async move {
                                    handle_ipc_client(connected, eng).await;
                                });
                            }
                            Err(e) => {
                                warn!("Named Pipe connect error on slot #{}: {}", slot_idx, e);
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });
    }

    tokio::spawn(async move {
        let _ = stop_rx.await;
        info!("Named Pipe IPC Server shutting down");
        let _ = bcast_tx.send(());
    });

    Ok(stop_tx)
}

async fn handle_ipc_client(mut pipe: NamedPipeServer, engine: Arc<PacketWeirEngine>) {
    let mut len_buf = [0u8; 4];
    loop {
        if pipe.read_exact(&mut len_buf).await.is_err() {
            debug!("IPC client disconnected");
            break;
        }
        let payload_len = u32::from_le_bytes(len_buf) as usize;
        if payload_len == 0 || payload_len > packetweir_proto::MAX_IPC_FRAME_BYTES {
            break;
        }
        let mut payload = vec![0u8; payload_len];
        if pipe.read_exact(&mut payload).await.is_err() {
            break;
        }
        let resp = match decode_payload::<IpcRequest>(&payload) {
            Ok(req) => engine.handle_request(req, true).await,
            Err(e) => IpcResponse::Error {
                message: format!("Invalid IPC request: {}", e),
            },
        };
        let Ok(frame) = encode_frame(&resp) else {
            break;
        };
        if pipe.write_all(&frame).await.is_err() {
            break;
        }
    }
}

/// Lightweight client for sending requests to `packetweir-service.exe` over `\\.\pipe\PacketWeirIPC`.
/// Automatically retries briefly on `ERROR_PIPE_BUSY (231)` when bursts of requests arrive concurrently.
pub async fn send_ipc_request(pipe_name: &str, req: &IpcRequest) -> anyhow::Result<IpcResponse> {
    let mut client = None;
    let mut last_err = None;
    for _ in 0..50 {
        match ClientOptions::new().open(pipe_name) {
            Ok(c) => {
                client = Some(c);
                break;
            }
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY)
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                last_err = Some(e);
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let mut client = match client {
        Some(c) => c,
        None => {
            return Err(last_err
                .map(anyhow::Error::from)
                .unwrap_or_else(|| anyhow::anyhow!("Named pipe busy timeout")));
        }
    };

    let frame = encode_frame(req)?;
    client.write_all(&frame).await?;
    client.flush().await?;

    let mut len_buf = [0u8; 4];
    client.read_exact(&mut len_buf).await?;
    let payload_len = u32::from_le_bytes(len_buf) as usize;
    let mut payload = vec![0u8; payload_len];
    client.read_exact(&mut payload).await?;
    let resp: IpcResponse = decode_payload(&payload)?;
    Ok(resp)
}

/// Checks if the PacketWeir Windows Service daemon is currently alive on `DEFAULT_IPC_PIPE`.
pub async fn is_service_ipc_reachable() -> bool {
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(400),
            send_ipc_request(DEFAULT_IPC_PIPE, &IpcRequest::Ping),
        )
        .await,
        Ok(Ok(IpcResponse::Pong))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn named_pipe_ipc_roundtrip_serves_live_engine() {
        let pipe = format!(r"\\.\pipe\PacketWeirIPC_Test_{}", Uuid::new_v4().simple());
        let tmp = std::env::temp_dir().join(format!("pw_ipc_{}", Uuid::new_v4()));
        let engine = PacketWeirEngine::start(tmp.clone(), true).await.unwrap();
        let stop = start_ipc_server(pipe.clone(), Arc::clone(&engine))
            .await
            .unwrap();

        let pong = send_ipc_request(&pipe, &IpcRequest::Ping).await.unwrap();
        assert!(matches!(pong, IpcResponse::Pong));

        let status = send_ipc_request(&pipe, &IpcRequest::GetStatus).await.unwrap();
        match status {
            IpcResponse::Status { status } => {
                assert!(status.connected_via_service_ipc);
                assert!(status.dns_proxy_active);
            }
            other => panic!("unexpected IPC response: {:?}", other),
        }

        let _ = stop.send(());
        engine.shutdown();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn named_pipe_handles_ten_concurrent_clients_without_pipe_busy() {
        let pipe = format!(r"\\.\pipe\PacketWeirIPC_Burst_{}", Uuid::new_v4().simple());
        let tmp = std::env::temp_dir().join(format!("pw_ipc_burst_{}", Uuid::new_v4()));
        let engine = PacketWeirEngine::start(tmp.clone(), true).await.unwrap();
        let stop = start_ipc_server(pipe.clone(), Arc::clone(&engine))
            .await
            .unwrap();

        let mut join_set = tokio::task::JoinSet::new();
        for i in 0..10 {
            let p = pipe.clone();
            join_set.spawn(async move {
                let req = match i % 3 {
                    0 => IpcRequest::GetSnapshot,
                    1 => IpcRequest::ListAlerts { limit: 50 },
                    _ => IpcRequest::GetSettings,
                };
                send_ipc_request(&p, &req).await
            });
        }

        let mut ok_count = 0usize;
        while let Some(res) = join_set.join_next().await {
            let resp = res.unwrap().unwrap();
            assert!(!matches!(resp, IpcResponse::Error { .. }));
            ok_count += 1;
        }
        assert_eq!(ok_count, 10);

        let _ = stop.send(());
        engine.shutdown();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
