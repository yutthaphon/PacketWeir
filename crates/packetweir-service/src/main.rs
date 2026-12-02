use packetweir_core::engine::default_data_dir;
use packetweir_core::PacketWeirEngine;
use packetweir_proto::DEFAULT_IPC_PIPE;
use packetweir_service::start_ipc_server;
use std::ffi::OsString;
use std::os::windows::process::CommandExt;
use std::time::Duration;
use tracing::{error, info, warn};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

const SERVICE_NAME: &str = "PacketWeirService";
const SERVICE_DISPLAY: &str = "PacketWeir Network Firewall & Traffic Shaper";
const SERVICE_DESC: &str =
    "Open-source per-application firewall, bandwidth shaper, QoS, multi-interface router, and split DNS engine.";

define_windows_service!(ffi_service_main, service_main);

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("--console");

    match mode {
        "--service" => {
            service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
        }
        "--console" => {
            run_console_daemon()?;
        }
        "--install" => {
            install_service()?;
            println!("Installed Windows Service '{}'", SERVICE_NAME);
        }
        "--install-and-start" => {
            install_service()?;
            start_service()?;
            println!("Installed and started Windows Service '{}'", SERVICE_NAME);
        }
        "--uninstall" => {
            uninstall_service()?;
            println!("Uninstalled Windows Service '{}'", SERVICE_NAME);
        }
        "--start" => {
            start_service()?;
            println!("Started Windows Service '{}'", SERVICE_NAME);
        }
        "--stop" => {
            stop_service()?;
            println!("Stopped Windows Service '{}'", SERVICE_NAME);
        }
        "--panic-reset" => {
            run_panic_reset();
        }
        "--help" | "-h" => {
            println!("PacketWeir Background Service & Fail-Safe CLI");
            println!("Usage: packetweir-service [OPTION]");
            println!("  --console            Run foreground daemon + Named Pipe IPC");
            println!("  --service            Run as Windows Service (invoked by SCM)");
            println!("  --install            Register PacketWeirService (requires Admin)");
            println!("  --install-and-start  Register and start service (requires Admin)");
            println!("  --uninstall          Unregister PacketWeirService (requires Admin)");
            println!("  --start / --stop     Control service state (requires Admin)");
            println!("  --panic-reset        Emergency Fail-Safe: purge WFP filters & stop WinDivert");
        }
        other => {
            eprintln!("Unknown option '{}'. Use --help for usage.", other);
            std::process::exit(2);
        }
    }
    Ok(())
}

fn run_panic_reset() {
    println!("[PacketWeir Fail-Safe] Purging all PacketWeir WFP filters and stopping WinDivert...");
    match packetweir_sys::panic_cleanup_wfp() {
        Ok(n) => println!("[PacketWeir Fail-Safe] Removed {} WFP filters/sublayers.", n),
        Err(e) => println!(
            "[PacketWeir Fail-Safe] WFP cleanup notice (may require Administrator): {}",
            e
        ),
    }
    packetweir_sys::stop_windivert_driver_service();
    println!("[PacketWeir Fail-Safe] Network state reset complete.");
}

fn run_console_daemon() -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let data_dir = default_data_dir();
        let engine = PacketWeirEngine::start(data_dir, true).await?;
        let ipc_stop = start_ipc_server(DEFAULT_IPC_PIPE.to_string(), engine.clone()).await?;
        info!("PacketWeir console daemon ready. Press Ctrl+C to stop cleanly.");
        let _ = tokio::signal::ctrl_c().await;
        info!("Shutdown signal received — releasing WFP & WinDivert cleanly");
        let _ = ipc_stop.send(());
        engine.shutdown();
        Ok(())
    })
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_windows_service() {
        error!("Windows service terminated with error: {}", e);
    }
}

fn run_windows_service() -> anyhow::Result<()> {
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

    let status_handle = service_control_handler::register(SERVICE_NAME, move |control_event| {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    })?;

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let mut exit_code = ServiceExitCode::Win32(0);
    rt.block_on(async {
        let data_dir = default_data_dir();
        match PacketWeirEngine::start(data_dir, true).await {
            Ok(engine) => {
                let ipc_stop = match start_ipc_server(DEFAULT_IPC_PIPE.to_string(), engine.clone()).await {
                    Ok(tx) => Some(tx),
                    Err(e) => {
                        error!("Failed to start Named Pipe IPC server: {}", e);
                        None
                    }
                };
                let _ = tokio::task::spawn_blocking(move || stop_rx.recv()).await;

                // Notify SCM that clean shutdown is underway so WFP/WinDivert/SQLite flush safely
                let _ = status_handle.set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: ServiceState::StopPending,
                    controls_accepted: ServiceControlAccept::empty(),
                    exit_code: ServiceExitCode::Win32(0),
                    checkpoint: 1,
                    wait_hint: Duration::from_secs(10),
                    process_id: None,
                });

                if let Some(tx) = ipc_stop {
                    let _ = tx.send(());
                }
                engine.shutdown();
            }
            Err(e) => {
                error!("PacketWeirEngine failed to start in Windows Service mode: {}", e);
                exit_code = ServiceExitCode::ServiceSpecific(1);
            }
        }
    });

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;
    Ok(())
}

fn install_service() -> anyhow::Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let exe_path = std::env::current_exe()?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments: vec![OsString::from("--service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = match manager.create_service(&info, ServiceAccess::CHANGE_CONFIG) {
        Ok(svc) => svc,
        Err(_) => {
            // In-place upgrade: service already exists -> update executable path & config cleanly
            let existing = manager.open_service(SERVICE_NAME, ServiceAccess::CHANGE_CONFIG)?;
            existing.change_config(&info)?;
            existing
        }
    };
    let _ = service.set_description(SERVICE_DESC);

    // Configure Windows SCM automatic crash recovery (restart after 3s, 5s, then stop on 3rd crash)
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if let Err(e) = std::process::Command::new("sc.exe")
        .args([
            "failure",
            SERVICE_NAME,
            "reset=",
            "86400",
            "actions=",
            "restart/3000/restart/5000/none/0",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
    {
        warn!("Unable to configure SCM recovery actions: {}", e);
    }
    let _ = std::process::Command::new("sc.exe")
        .args(["failureflag", SERVICE_NAME, "1"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    Ok(())
}

fn uninstall_service() -> anyhow::Result<()> {
    let _ = stop_service();
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::DELETE)?;
    service.delete()?;
    Ok(())
}

fn start_service() -> anyhow::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::START)?;
    service.start(&[OsString::new()][..0])?;
    Ok(())
}

fn stop_service() -> anyhow::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::STOP)?;
    let _ = service.stop()?;
    Ok(())
}
