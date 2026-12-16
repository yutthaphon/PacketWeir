use crate::archive::extract_payload;
use anyhow::{bail, Context, Result};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use windows::core::{w, Interface, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
};
use windows::Win32::UI::Shell::{
    IShellLinkW, ShellExecuteExW, ShellExecuteW, ShellLink, SEE_MASK_NOCLOSEPROCESS,
    SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const UNINSTALL_REG_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\PacketWeir";
const RUN_REG_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VAL_NAME: &str = "PacketWeir";

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub install_dir: PathBuf,
    pub install_service: bool,
    pub desktop_shortcut: bool,
    pub start_menu_shortcut: bool,
    pub autostart_minimized: bool,
    pub launch_after_install: bool,
}

impl Default for InstallOptions {
    fn default() -> Self {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        Self {
            install_dir: PathBuf::from(pf).join("PacketWeir"),
            install_service: true,
            desktop_shortcut: true,
            start_menu_shortcut: true,
            autostart_minimized: true,
            launch_after_install: true,
        }
    }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn program_data_dir() -> PathBuf {
    let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    PathBuf::from(pd).join("PacketWeir")
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

fn quote_win_arg(arg: &str) -> String {
    if arg.is_empty() || arg.contains([' ', '\t', '"']) {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

/// Re-launches the current executable elevated via UAC (`runas`) and waits for it to exit.
pub fn relaunch_elevated_and_wait(args: &[String]) -> Result<i32> {
    let self_exe = std::env::current_exe().context("Cannot resolve current_exe")?;
    let file_w = to_wide_null(&self_exe.to_string_lossy());
    let params_str = args
        .iter()
        .map(|a| quote_win_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let params_w = to_wide_null(&params_str);

    unsafe {
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: w!("runas"),
            lpFile: PCWSTR(file_w.as_ptr()),
            lpParameters: if params_str.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(params_w.as_ptr())
            },
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        ShellExecuteExW(&mut sei).context("UAC elevation canceled or failed")?;
        if !sei.hProcess.is_invalid() {
            let _ = WaitForSingleObject(sei.hProcess, INFINITE);
            let mut exit_code = 0u32;
            let _ = GetExitCodeProcess(sei.hProcess, &mut exit_code);
            let _ = CloseHandle(sei.hProcess);
            return Ok(exit_code as i32);
        }
    }
    Ok(0)
}

fn run_hidden(program: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

pub fn launch_installed_ui(install_dir: &Path) {
    let ui_exe = install_dir.join("packetweir-ui.exe");
    if !ui_exe.exists() {
        return;
    }
    let file_w = to_wide_null(&ui_exe.to_string_lossy());
    let dir_w = to_wide_null(&install_dir.to_string_lossy());
    unsafe {
        let _ = ShellExecuteW(
            None,
            w!("open"),
            PCWSTR(file_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR(dir_w.as_ptr()),
            SW_SHOWNORMAL,
        );
    }
}

pub fn create_shortcut(
    lnk_path: &Path,
    target_exe: &Path,
    args: &str,
    work_dir: &Path,
    desc: &str,
    icon_path: &Path,
) -> Result<()> {
    if let Some(parent) = lnk_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let lnk_w = to_wide_null(&lnk_path.to_string_lossy());
    let target_w = to_wide_null(&target_exe.to_string_lossy());
    let args_w = to_wide_null(args);
    let dir_w = to_wide_null(&work_dir.to_string_lossy());
    let desc_w = to_wide_null(desc);
    let icon_w = to_wide_null(&icon_path.to_string_lossy());

    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let need_uninit = hr.is_ok();

        let res: Result<()> = (|| {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .context("CoCreateInstance(ShellLink) failed")?;
            link.SetPath(PCWSTR(target_w.as_ptr()))?;
            if !args.is_empty() {
                link.SetArguments(PCWSTR(args_w.as_ptr()))?;
            }
            link.SetWorkingDirectory(PCWSTR(dir_w.as_ptr()))?;
            link.SetDescription(PCWSTR(desc_w.as_ptr()))?;
            link.SetIconLocation(PCWSTR(icon_w.as_ptr()), 0)?;
            let pf: IPersistFile = link.cast()?;
            pf.Save(PCWSTR(lnk_w.as_ptr()), true)?;
            Ok(())
        })();

        if need_uninit {
            CoUninitialize();
        }
        res
    }
}

fn reg_set_sz(hkey: HKEY, name: &str, val: &str) -> Result<()> {
    let name_w = to_wide_null(name);
    let val_w = to_wide_null(val);
    unsafe {
        let bytes = std::slice::from_raw_parts(val_w.as_ptr() as *const u8, val_w.len() * 2);
        let rc = RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), Some(0), REG_SZ, Some(bytes));
        if rc != ERROR_SUCCESS {
            bail!("RegSetValueExW('{}') failed: {:?}", name, rc);
        }
    }
    Ok(())
}

fn reg_set_dword(hkey: HKEY, name: &str, val: u32) -> Result<()> {
    let name_w = to_wide_null(name);
    let bytes = val.to_le_bytes();
    unsafe {
        let rc = RegSetValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            Some(0),
            REG_DWORD,
            Some(&bytes),
        );
        if rc != ERROR_SUCCESS {
            bail!("RegSetValueExW('{}') failed: {:?}", name, rc);
        }
    }
    Ok(())
}

fn set_autostart_hklm(enabled: bool, ui_exe: &Path) -> Result<()> {
    let subkey = to_wide_null(RUN_REG_PATH);
    let val_name = to_wide_null(RUN_VAL_NAME);
    unsafe {
        let mut hkey = HKEY::default();
        let rc = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_SET_VALUE | KEY_READ,
            &mut hkey,
        );
        if rc != ERROR_SUCCESS {
            bail!("RegOpenKeyExW(HKLM Run) failed: {:?}", rc);
        }
        let res = if enabled {
            let cmd = format!("\"{}\" --minimized", ui_exe.display());
            reg_set_sz(hkey, RUN_VAL_NAME, &cmd)
        } else {
            let del = RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr()));
            if del == ERROR_SUCCESS || del.0 == 2 {
                Ok(())
            } else {
                Err(anyhow::anyhow!("RegDeleteValueW failed: {:?}", del))
            }
        };
        let _ = RegCloseKey(hkey);
        res
    }
}

fn clear_autostart_both_hives() {
    let subkey = to_wide_null(RUN_REG_PATH);
    let val_name = to_wide_null(RUN_VAL_NAME);
    for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                root,
                PCWSTR(subkey.as_ptr()),
                Some(0),
                KEY_SET_VALUE,
                &mut hkey,
            ) == ERROR_SUCCESS
            {
                let _ = RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr()));
                let _ = RegCloseKey(hkey);
            }
        }
    }
}

fn register_uninstall_entry(install_dir: &Path, total_bytes: u64) -> Result<()> {
    let subkey = to_wide_null(UNINSTALL_REG_PATH);
    let ui_exe = install_dir.join("packetweir-ui.exe");
    let uninst_exe = install_dir.join("uninstall.exe");
    let estimated_kb = ((total_bytes / 1024).max(1)) as u32;

    unsafe {
        let mut hkey = HKEY::default();
        let rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        );
        if rc != ERROR_SUCCESS {
            bail!("RegCreateKeyExW(Uninstall\\PacketWeir) failed: {:?}", rc);
        }
        let res = (|| {
            reg_set_sz(hkey, "DisplayName", "PacketWeir")?;
            reg_set_sz(hkey, "DisplayVersion", APP_VERSION)?;
            reg_set_sz(hkey, "Publisher", "PacketWeir Contributors")?;
            reg_set_sz(hkey, "DisplayIcon", &format!("{},0", ui_exe.display()))?;
            reg_set_sz(hkey, "InstallLocation", &install_dir.to_string_lossy())?;
            reg_set_sz(hkey, "UninstallString", &format!("\"{}\"", uninst_exe.display()))?;
            reg_set_sz(
                hkey,
                "QuietUninstallString",
                &format!("\"{}\" /S", uninst_exe.display()),
            )?;
            reg_set_sz(hkey, "URLInfoAbout", "https://github.com/yutthaphon/PacketWeir")?;
            reg_set_dword(hkey, "EstimatedSize", estimated_kb)?;
            reg_set_dword(hkey, "NoModify", 1)?;
            reg_set_dword(hkey, "NoRepair", 1)?;
            Ok(())
        })();
        let _ = RegCloseKey(hkey);
        res
    }
}

fn delete_uninstall_entry() {
    let subkey = to_wide_null(UNINSTALL_REG_PATH);
    unsafe {
        let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(subkey.as_ptr()));
    }
}

fn start_menu_dir() -> PathBuf {
    let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    PathBuf::from(pd)
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("PacketWeir")
}

fn public_desktop_lnk() -> PathBuf {
    let pub_dir = std::env::var("PUBLIC").unwrap_or_else(|_| r"C:\Users\Public".to_string());
    PathBuf::from(pub_dir).join("Desktop").join("PacketWeir.lnk")
}

fn copy_dir_files(src: &Path, dst: &Path) -> Result<()> {
    if !src.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)?.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name() {
                std::fs::copy(&p, dst.join(name))?;
            }
        }
    }
    Ok(())
}

/// Executes full installation of PacketWeir into `opts.install_dir`.
pub fn run_install(
    pe_stub: &[u8],
    compressed_payload: &[u8],
    opts: &InstallOptions,
    progress: &mut dyn FnMut(u32, &str),
) -> Result<()> {
    progress(5, "กำลังหยุด PacketWeir และเซอร์วิสเดิม (Stopping existing instances)...");
    let _ = run_hidden("taskkill.exe", &["/F", "/IM", "packetweir-ui.exe"]);
    let _ = run_hidden("sc.exe", &["stop", "PacketWeirService"]);
    let _ = run_hidden("taskkill.exe", &["/F", "/IM", "packetweir-service.exe"]);
    let _ = run_hidden("sc.exe", &["stop", "WinDivert"]);
    std::thread::sleep(Duration::from_millis(750));

    progress(15, &format!("กำลังสร้างโฟลเดอร์ '{}'...", opts.install_dir.display()));
    let data_dir = program_data_dir();
    std::fs::create_dir_all(&opts.install_dir)
        .with_context(|| format!("Failed to create '{}'", opts.install_dir.display()))?;
    std::fs::create_dir_all(data_dir.join("drivers"))?;
    std::fs::create_dir_all(data_dir.join("geoip"))?;

    progress(20, "กำลังแตกไฟล์โปรแกรม ไดรเวอร์ และฐานข้อมูล GeoIP...");
    let extracted_bytes = extract_payload(compressed_payload, &opts.install_dir, &mut |rel, i, total| {
        let pct = 20 + ((i as u32 * 45) / (total.max(1) as u32));
        progress(pct, &format!("แตกไฟล์ ({}/{}): {}", i, total, rel));
    })?;

    // Mirror WinDivert drivers & GeoIP MMDB into ProgramData for SYSTEM service reliability
    progress(68, "กำลังคัดลอก WinDivert และฐานข้อมูล GeoIP ลง ProgramData...");
    copy_dir_files(&opts.install_dir.join("drivers"), &data_dir.join("drivers"))?;
    copy_dir_files(&opts.install_dir.join("geoip"), &data_dir.join("geoip"))?;

    // Write clean PE stub (~350 KB without SFX payload) as uninstall.exe
    progress(74, "กำลังสร้างตัวถอนการติดตั้ง (uninstall.exe)...");
    let uninst_path = opts.install_dir.join("uninstall.exe");
    std::fs::write(&uninst_path, pe_stub)
        .with_context(|| format!("Failed to write '{}'", uninst_path.display()))?;

    let ui_exe = opts.install_dir.join("packetweir-ui.exe");
    let svc_exe = opts.install_dir.join("packetweir-service.exe");

    if opts.install_service && svc_exe.exists() {
        progress(82, "กำลังลงทะเบียนและเริ่มทำงาน PacketWeirService (Windows Service)...");
        let out = run_hidden(&svc_exe.to_string_lossy(), &["--install-and-start"])
            .context("Failed to execute packetweir-service.exe --install-and-start")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            bail!(
                "PacketWeirService registration failed (rc={:?}): {} {}",
                out.status.code(),
                stdout.trim(),
                stderr.trim()
            );
        }
        std::thread::sleep(Duration::from_millis(600));
    }

    if opts.start_menu_shortcut {
        progress(88, "กำลังสร้างทางลัดใน Start Menu...");
        let sm = start_menu_dir();
        create_shortcut(
            &sm.join("PacketWeir.lnk"),
            &ui_exe,
            "",
            &opts.install_dir,
            "PacketWeir — Network Firewall, Traffic Shaper & Privacy Suite",
            &ui_exe,
        )?;
        create_shortcut(
            &sm.join("Uninstall PacketWeir.lnk"),
            &uninst_path,
            "",
            &opts.install_dir,
            "Uninstall PacketWeir",
            &uninst_path,
        )?;
    }

    if opts.desktop_shortcut {
        progress(92, "กำลังสร้างทางลัดบนหน้าจอ Desktop...");
        create_shortcut(
            &public_desktop_lnk(),
            &ui_exe,
            "",
            &opts.install_dir,
            "PacketWeir — Network Firewall, Traffic Shaper & Privacy Suite",
            &ui_exe,
        )?;
    }

    progress(96, "กำลังลงทะเบียนใน Windows Installed Apps & Auto-Start...");
    let total_installed_bytes = extracted_bytes + pe_stub.len() as u64;
    register_uninstall_entry(&opts.install_dir, total_installed_bytes)?;
    set_autostart_hklm(opts.autostart_minimized, &ui_exe)?;

    progress(
        100,
        &format!("ติดตั้ง PacketWeir v{} เสร็จสมบูรณ์!", APP_VERSION),
    );
    Ok(())
}

/// Executes clean uninstallation of PacketWeir from `install_dir`.
pub fn run_uninstall(
    install_dir: &Path,
    purge_data: bool,
    progress: &mut dyn FnMut(u32, &str),
) -> Result<()> {
    progress(10, "กำลังหยุดการทำงานของ PacketWeir UI และ PacketWeirService...");
    let _ = run_hidden("taskkill.exe", &["/F", "/IM", "packetweir-ui.exe"]);

    let svc_exe = install_dir.join("packetweir-service.exe");
    if svc_exe.exists() {
        let _ = run_hidden(&svc_exe.to_string_lossy(), &["--uninstall"]);
    }
    let _ = run_hidden("sc.exe", &["stop", "PacketWeirService"]);
    let _ = run_hidden("taskkill.exe", &["/F", "/IM", "packetweir-service.exe"]);
    let _ = run_hidden("sc.exe", &["delete", "PacketWeirService"]);
    let _ = run_hidden("sc.exe", &["stop", "WinDivert"]);
    std::thread::sleep(Duration::from_millis(750));

    progress(35, "กำลังลบทางลัด Start Menu และ Desktop...");
    let _ = std::fs::remove_dir_all(start_menu_dir());
    let _ = std::fs::remove_file(public_desktop_lnk());
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let _ = std::fs::remove_file(PathBuf::from(profile).join("Desktop").join("PacketWeir.lnk"));
    }

    progress(55, "กำลังลบรายการ Auto-Start และ Windows Installed Apps...");
    clear_autostart_both_hives();
    delete_uninstall_entry();

    progress(75, &format!("กำลังลบไฟล์โปรแกรมใน '{}'...", install_dir.display()));
    let self_exe = std::env::current_exe().ok();
    if install_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(install_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(ref me) = self_exe {
                    if p.to_string_lossy().eq_ignore_ascii_case(&me.to_string_lossy()) {
                        continue;
                    }
                }
                if p.is_dir() {
                    let _ = std::fs::remove_dir_all(&p);
                } else {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }

    if purge_data {
        progress(88, "กำลังลบข้อมูลการตั้งค่าและประวัติใน ProgramData...");
        let _ = std::fs::remove_dir_all(program_data_dir());
    }

    progress(95, "กำลังตั้งเวลาลบไฟล์ uninstall.exe และโฟลเดอร์หลักหลังปิดโปรแกรม...");
    if let Some(me) = self_exe {
        let me_str = me.to_string_lossy().to_string();
        let dir_str = install_dir.to_string_lossy().to_string();
        // Use raw_arg (so Rust does NOT backslash-escape quotes for cmd.exe) and set CWD to %TEMP%
        // so cmd.exe does not hold a directory lock on install_dir while deleting it.
        let raw_cmd = format!(
            "/C \"ping 127.0.0.1 -n 3 > nul & del /f /q \"{}\" > nul 2>&1 & rmdir /s /q \"{}\" > nul 2>&1\"",
            me_str, dir_str
        );
        let _ = Command::new("cmd.exe")
            .raw_arg(raw_cmd)
            .current_dir(std::env::temp_dir())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }

    progress(100, "ถอนการติดตั้ง PacketWeir เรียบร้อยแล้ว!");
    Ok(())
}
