#![cfg_attr(not(test), windows_subsystem = "windows")]

mod archive;
mod gui;
mod installer;

use archive::{inspect_self_exe, pack_directory_to_sfx};
use gui::{run_wizard_gui, WizardMode};
use installer::{
    is_elevated, launch_installed_ui, relaunch_elevated_and_wait, run_install, run_uninstall,
    InstallOptions,
};
use std::path::PathBuf;
use windows::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};

fn try_attach_parent_console() {
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // 1. Packer mode: `packetweir-setup.exe --pack <staging_dir> <output_exe>` (runs unprivileged!)
    if args.first().map(|s| s.as_str()) == Some("--pack") {
        try_attach_parent_console();
        if args.len() < 3 {
            eprintln!("Usage: packetweir-setup --pack <staging_dir> <output_exe>");
            std::process::exit(2);
        }
        let self_exe = std::env::current_exe().expect("cannot determine current_exe");
        let stage_dir = PathBuf::from(&args[1]);
        let output_exe = PathBuf::from(&args[2]);
        match pack_directory_to_sfx(&self_exe, &stage_dir, &output_exe) {
            Ok((files, raw_bytes)) => {
                let out_len = std::fs::metadata(&output_exe).map(|m| m.len()).unwrap_or(0);
                println!(
                    "PACK_OK files={} raw_bytes={} sfx_bytes={} out={}",
                    files,
                    raw_bytes,
                    out_len,
                    output_exe.display()
                );
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("PACK_ERR: {:#}", e);
                std::process::exit(1);
            }
        }
    }

    let self_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            try_attach_parent_console();
            eprintln!("Failed to resolve current_exe: {}", e);
            std::process::exit(1);
        }
    };

    let (pe_stub, payload_opt) = match inspect_self_exe(&self_exe) {
        Ok(pair) => pair,
        Err(e) => {
            try_attach_parent_console();
            eprintln!("Failed to read executable payload: {:#}", e);
            std::process::exit(1);
        }
    };

    // 2. Non-destructive GUI smoke test (renders Win32 wizard & writes SETUP_GUI_READY_OK)
    if args.iter().any(|a| a.eq_ignore_ascii_case("--gui-smoke-test")) {
        let mode = match payload_opt {
            Some(payload) => WizardMode::Install {
                pe_stub,
                payload,
                defaults: InstallOptions::default(),
            },
            None => WizardMode::Uninstall {
                install_dir: self_exe
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| InstallOptions::default().install_dir),
            },
        };
        if let Err(e) = run_wizard_gui(mode, true) {
            try_attach_parent_console();
            eprintln!("GUI_SMOKE_ERR: {:#}", e);
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    // Parse CLI flags
    let mut silent = false;
    let mut force_uninstall = false;
    let mut purge_data = false;
    let mut custom_dir: Option<PathBuf> = None;
    let mut no_service = false;
    let mut no_desktop = false;
    let mut no_startmenu = false;
    let mut no_autostart = false;
    let mut launch_flag = false;

    let mut idx = 0;
    while idx < args.len() {
        let a = &args[idx];
        let low = a.to_ascii_lowercase();
        if matches!(low.as_str(), "/s" | "/silent" | "/verysilent" | "--silent" | "-q") {
            silent = true;
        } else if matches!(low.as_str(), "/u" | "/uninstall" | "--uninstall") {
            force_uninstall = true;
        } else if low == "--purge-data" || low == "/purge" {
            purge_data = true;
        } else if low == "--no-service" {
            no_service = true;
        } else if low == "--no-desktop" {
            no_desktop = true;
        } else if low == "--no-startmenu" {
            no_startmenu = true;
        } else if low == "--no-autostart" {
            no_autostart = true;
        } else if low == "--launch" {
            launch_flag = true;
        } else if low == "--dir" && idx + 1 < args.len() {
            idx += 1;
            custom_dir = Some(PathBuf::from(&args[idx]));
        } else if let Some(rest) = a.strip_prefix("/D=").or_else(|| a.strip_prefix("/d=")) {
            if !rest.is_empty() {
                custom_dir = Some(PathBuf::from(rest));
            }
        }
        idx += 1;
    }

    // 3. Ensure Administrator elevation (triggers UAC prompt automatically for standard users)
    if !is_elevated() {
        match relaunch_elevated_and_wait(&args) {
            Ok(code) => std::process::exit(code),
            Err(_) => std::process::exit(1223), // ERROR_CANCELLED
        }
    }

    if silent {
        try_attach_parent_console();
    }

    let is_uninstall = force_uninstall || payload_opt.is_none();

    if is_uninstall {
        let install_dir = custom_dir.unwrap_or_else(|| {
            self_exe
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| InstallOptions::default().install_dir)
        });
        if silent {
            let mut log = |pct: u32, msg: &str| println!("[{:>3}%] {}", pct, msg);
            if let Err(e) = run_uninstall(&install_dir, purge_data, &mut log) {
                eprintln!("UNINSTALL_ERR: {:#}", e);
                std::process::exit(1);
            }
            println!("UNINSTALL_OK");
            std::process::exit(0);
        } else if let Err(e) = run_wizard_gui(WizardMode::Uninstall { install_dir }, false) {
            eprintln!("UNINSTALL_GUI_ERR: {:#}", e);
            std::process::exit(1);
        }
    } else {
        let payload = payload_opt.expect("payload checked above");
        let mut opts = InstallOptions::default();
        if let Some(d) = custom_dir {
            opts.install_dir = d;
        }
        opts.install_service = !no_service;
        opts.desktop_shortcut = !no_desktop;
        opts.start_menu_shortcut = !no_startmenu;
        opts.autostart_minimized = !no_autostart;
        opts.launch_after_install = if silent { launch_flag } else { true };

        if silent {
            let mut log = |pct: u32, msg: &str| println!("[{:>3}%] {}", pct, msg);
            if let Err(e) = run_install(&pe_stub, &payload, &opts, &mut log) {
                eprintln!("INSTALL_ERR: {:#}", e);
                std::process::exit(1);
            }
            if opts.launch_after_install {
                launch_installed_ui(&opts.install_dir);
            }
            println!("INSTALL_OK");
            std::process::exit(0);
        } else if let Err(e) = run_wizard_gui(
            WizardMode::Install {
                pe_stub,
                payload,
                defaults: opts,
            },
            false,
        ) {
            eprintln!("INSTALL_GUI_ERR: {:#}", e);
            std::process::exit(1);
        }
    }
}
