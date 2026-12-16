use crate::installer::{
    launch_installed_ui, run_install, run_uninstall, to_wide_null, InstallOptions, APP_VERSION,
};
use anyhow::{anyhow, Result};
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateFontW, CreateSolidBrush, DeleteObject, SetBkColor, SetBkMode, SetTextColor,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, FF_DONTCARE,
    FW_BOLD, FW_NORMAL, HBRUSH, HDC, HFONT, OUT_DEFAULT_PRECIS, TRANSPARENT,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{
    InitCommonControlsEx, ICC_PROGRESS_CLASS, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX,
    PBM_SETPOS, PBM_SETRANGE32,
};
use windows::Win32::UI::HiDpi::GetDpiForSystem;
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::Shell::{
    SHBrowseForFolderW, SHGetPathFromIDListW, BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS,
    BROWSEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
    GetMessageW, GetSystemMetrics, GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW,
    KillTimer, LoadCursorW, LoadIconW, MessageBoxW, PostMessageW, PostQuitMessage,
    RegisterClassExW, SendMessageW, SetTimer, SetWindowLongPtrW, SetWindowTextW, ShowWindow,
    TranslateMessage, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_PUSHBUTTON,
    CS_HREDRAW, CS_VREDRAW, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY,
    GWLP_USERDATA, HMENU, IDC_ARROW, IDI_APPLICATION, MB_ICONERROR, MB_ICONINFORMATION, MB_OK,
    MSG, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE,
    WM_COMMAND, WM_CTLCOLORBTN, WM_CTLCOLORSTATIC, WM_DESTROY, WM_NCDESTROY, WM_SETFONT,
    WM_TIMER, WNDCLASSEXW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_EX_CLIENTEDGE, WS_MINIMIZEBOX,
    WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

const SS_LEFT_STYLE: WINDOW_STYLE = WINDOW_STYLE(0);

const WM_SETUP_PROGRESS: u32 = WM_APP + 1;
const WM_SETUP_DONE: u32 = WM_APP + 2;
const SMOKE_TIMER_ID: usize = 101;

const ID_EDIT_DIR: usize = 1001;
const ID_BTN_BROWSE: usize = 1002;
const ID_CHK_SERVICE: usize = 1003;
const ID_CHK_DESKTOP: usize = 1004;
const ID_CHK_STARTMENU: usize = 1005;
const ID_CHK_AUTOSTART: usize = 1006;
const ID_CHK_LAUNCH: usize = 1007;
const ID_CHK_PURGE: usize = 1008;
const ID_PROGRESS: usize = 1009;
const ID_LOG_BOX: usize = 1010;
const ID_BTN_ACTION: usize = 1011;
const ID_BTN_CANCEL: usize = 1012;

const BST_CHECKED_VAL: usize = 1;

pub enum WizardMode {
    Install {
        pe_stub: Vec<u8>,
        payload: Vec<u8>,
        defaults: InstallOptions,
    },
    Uninstall {
        install_dir: PathBuf,
    },
}

struct WizardState {
    mode: WizardMode,
    smoke_test: bool,
    busy: bool,
    finished_ok: bool,
    installed_dir: PathBuf,
    launch_after_finish: bool,

    hwnd_dir: HWND,
    hwnd_browse: HWND,
    hwnd_chk_svc: HWND,
    hwnd_chk_desk: HWND,
    hwnd_chk_sm: HWND,
    hwnd_chk_auto: HWND,
    hwnd_chk_launch: HWND,
    hwnd_chk_purge: HWND,
    hwnd_progress: HWND,
    hwnd_log: HWND,
    hwnd_btn_action: HWND,
    hwnd_btn_cancel: HWND,

    font_title: HFONT,
    font_body: HFONT,
    bg_brush: HBRUSH,
    log_queue: Arc<Mutex<Vec<String>>>,
    error_holder: Arc<Mutex<Option<String>>>,
}

fn scale(px: i32, dpi: u32) -> i32 {
    (px * dpi as i32 + 48) / 96
}

fn set_font(hwnd: HWND, font: HFONT) {
    unsafe {
        SendMessageW(
            hwnd,
            WM_SETFONT,
            Some(WPARAM(font.0 as usize)),
            Some(LPARAM(1)),
        );
    }
}

fn is_checked(hwnd: HWND) -> bool {
    if hwnd.0.is_null() {
        return false;
    }
    unsafe { SendMessageW(hwnd, BM_GETCHECK, None, None).0 as usize == BST_CHECKED_VAL }
}

fn set_checked(hwnd: HWND, checked: bool) {
    if hwnd.0.is_null() {
        return;
    }
    unsafe {
        SendMessageW(
            hwnd,
            BM_SETCHECK,
            Some(WPARAM(if checked { BST_CHECKED_VAL } else { 0 })),
            None,
        );
    }
}

fn read_window_text(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        let copied = GetWindowTextW(hwnd, &mut buf);
        String::from_utf16_lossy(&buf[..copied as usize])
    }
}

fn browse_for_folder(owner: HWND) -> Option<String> {
    unsafe {
        let title = to_wide_null("เลือกโฟลเดอร์สำหรับติดตั้ง PacketWeir");
        let mut bi = BROWSEINFOW {
            hwndOwner: owner,
            lpszTitle: PCWSTR(title.as_ptr()),
            ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
            ..Default::default()
        };
        let pidl = SHBrowseForFolderW(&mut bi);
        if pidl.is_null() {
            return None;
        }
        let mut buf = [0u16; 260];
        let ok = SHGetPathFromIDListW(pidl, &mut buf).as_bool();
        CoTaskMemFree(Some(pidl as *const c_void));
        if ok {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..end]))
        } else {
            None
        }
    }
}

fn create_child(
    ex_style: WINDOW_EX_STYLE,
    class_name: PCWSTR,
    text: &str,
    style: WINDOW_STYLE,
    x: i32,
    y: i32,
    w_px: i32,
    h_px: i32,
    parent: HWND,
    id: usize,
    hinst: HINSTANCE,
    font: HFONT,
) -> HWND {
    let text_w = to_wide_null(text);
    let hwnd = unsafe {
        CreateWindowExW(
            ex_style,
            class_name,
            PCWSTR(text_w.as_ptr()),
            style,
            x,
            y,
            w_px,
            h_px,
            Some(parent),
            if id == 0 {
                None
            } else {
                Some(HMENU(id as *mut c_void))
            },
            Some(hinst),
            None,
        )
        .unwrap_or_default()
    };
    if !hwnd.0.is_null() {
        set_font(hwnd, font);
    }
    hwnd
}

pub fn run_wizard_gui(mode: WizardMode, smoke_test: bool) -> Result<()> {
    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);

        let hmod = GetModuleHandleW(None)?;
        let hinst: HINSTANCE = hmod.into();
        let dpi = GetDpiForSystem().max(96);
        let s = |px: i32| scale(px, dpi);

        let class_name = w!("PacketWeirSetupWizardClass");
        let bg_brush = CreateSolidBrush(COLORREF(0x00F5_F2EE)); // crisp light Win11 neutral surface

        let icon = LoadIconW(Some(hinst), PCWSTR(1 as *const u16))
            .or_else(|_| LoadIconW(None, IDI_APPLICATION))
            .unwrap_or_default();

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wizard_wnd_proc),
            hInstance: hinst,
            hIcon: icon,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: bg_brush,
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassExW(&wc);

        let is_install = matches!(mode, WizardMode::Install { .. });
        let win_w = s(if is_install { 590 } else { 520 });
        let win_h = s(if is_install { 475 } else { 340 });
        let scr_w = GetSystemMetrics(SM_CXSCREEN);
        let scr_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((scr_w - win_w) / 2).max(20);
        let pos_y = ((scr_h - win_h) / 2).max(20);

        let title = if is_install {
            format!("PacketWeir v{} Setup", APP_VERSION)
        } else {
            format!("Uninstall PacketWeir v{}", APP_VERSION)
        };
        let title_w = to_wide_null(&title);

        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class_name,
            PCWSTR(title_w.as_ptr()),
            WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE,
            pos_x,
            pos_y,
            win_w,
            win_h,
            None,
            None,
            Some(hinst),
            None,
        )?;

        let font_title = CreateFontW(
            -s(19),
            0,
            0,
            0,
            FW_BOLD.0 as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            (DEFAULT_PITCH.0 | FF_DONTCARE.0) as u32,
            w!("Segoe UI"),
        );
        let font_body = CreateFontW(
            -s(13),
            0,
            0,
            0,
            FW_NORMAL.0 as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            (DEFAULT_PITCH.0 | FF_DONTCARE.0) as u32,
            w!("Segoe UI"),
        );

        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let cw = rc.right - rc.left;
        let pad = s(18);
        let full_w = cw - pad * 2;

        let mut st = Box::new(WizardState {
            installed_dir: match &mode {
                WizardMode::Install { defaults, .. } => defaults.install_dir.clone(),
                WizardMode::Uninstall { install_dir } => install_dir.clone(),
            },
            mode,
            smoke_test,
            busy: false,
            finished_ok: false,
            launch_after_finish: true,
            hwnd_dir: HWND::default(),
            hwnd_browse: HWND::default(),
            hwnd_chk_svc: HWND::default(),
            hwnd_chk_desk: HWND::default(),
            hwnd_chk_sm: HWND::default(),
            hwnd_chk_auto: HWND::default(),
            hwnd_chk_launch: HWND::default(),
            hwnd_chk_purge: HWND::default(),
            hwnd_progress: HWND::default(),
            hwnd_log: HWND::default(),
            hwnd_btn_action: HWND::default(),
            hwnd_btn_cancel: HWND::default(),
            font_title,
            font_body,
            bg_brush,
            log_queue: Arc::new(Mutex::new(Vec::new())),
            error_holder: Arc::new(Mutex::new(None)),
        });

        let mut y = s(14);
        if is_install {
            let defaults = match &st.mode {
                WizardMode::Install { defaults, .. } => defaults.clone(),
                _ => InstallOptions::default(),
            };
            create_child(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                &format!("PacketWeir v{} — Setup Wizard", APP_VERSION),
                WS_CHILD | WS_VISIBLE | SS_LEFT_STYLE,
                pad,
                y,
                full_w,
                s(26),
                hwnd,
                0,
                hinst,
                font_title,
            );
            y += s(26);
            create_child(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                "Windows Application Firewall, Traffic Shaper, Multi-Interface & Split DNS Suite (GPL-3.0)",
                WS_CHILD | WS_VISIBLE | SS_LEFT_STYLE,
                pad,
                y,
                full_w,
                s(20),
                hwnd,
                0,
                hinst,
                font_body,
            );
            y += s(28);

            create_child(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                "โฟลเดอร์ติดตั้ง (Install Location):",
                WS_CHILD | WS_VISIBLE | SS_LEFT_STYLE,
                pad,
                y,
                full_w,
                s(18),
                hwnd,
                0,
                hinst,
                font_body,
            );
            y += s(20);

            let browse_w = s(92);
            st.hwnd_dir = create_child(
                WS_EX_CLIENTEDGE,
                w!("EDIT"),
                &defaults.install_dir.to_string_lossy(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(ES_AUTOHSCROLL as u32),
                pad,
                y,
                full_w - browse_w - s(8),
                s(24),
                hwnd,
                ID_EDIT_DIR,
                hinst,
                font_body,
            );
            st.hwnd_browse = create_child(
                WINDOW_EX_STYLE(0),
                w!("BUTTON"),
                "Browse...",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_PUSHBUTTON as u32),
                pad + full_w - browse_w,
                y,
                browse_w,
                s(24),
                hwnd,
                ID_BTN_BROWSE,
                hinst,
                font_body,
            );
            y += s(32);

            let mk_chk = |label: &str, id: usize, y_pos: i32, checked: bool| -> HWND {
                let h = create_child(
                    WINDOW_EX_STYLE(0),
                    w!("BUTTON"),
                    label,
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_AUTOCHECKBOX as u32),
                    pad,
                    y_pos,
                    full_w,
                    s(20),
                    hwnd,
                    id,
                    hinst,
                    font_body,
                );
                set_checked(h, checked);
                h
            };

            st.hwnd_chk_svc = mk_chk(
                "ติดตั้งและเริ่ม PacketWeirService เบื้องหลังอัตโนมัติ (แนะนำ — Kernel WFP + WinDivert)",
                ID_CHK_SERVICE,
                y,
                defaults.install_service,
            );
            y += s(23);
            st.hwnd_chk_desk = mk_chk(
                "สร้างไอคอนทางลัดบนหน้าจอ Desktop (PacketWeir.lnk)",
                ID_CHK_DESKTOP,
                y,
                defaults.desktop_shortcut,
            );
            y += s(23);
            st.hwnd_chk_sm = mk_chk(
                "สร้างทางลัดใน Start Menu (PacketWeir & Uninstall)",
                ID_CHK_STARTMENU,
                y,
                defaults.start_menu_shortcut,
            );
            y += s(23);
            st.hwnd_chk_auto = mk_chk(
                "เปิดอัตโนมัติพร้อม Windows แบบพับเก็บ Tray (--minimized ใช้ GUI RAM 0 MB)",
                ID_CHK_AUTOSTART,
                y,
                defaults.autostart_minimized,
            );
            y += s(23);
            st.hwnd_chk_launch = mk_chk(
                "เปิดโปรแกรม PacketWeir ทันทีเมื่อติดตั้งเสร็จสิ้น",
                ID_CHK_LAUNCH,
                y,
                defaults.launch_after_install,
            );
            y += s(28);
        } else {
            create_child(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                &format!("ถอนการติดตั้ง PacketWeir v{}", APP_VERSION),
                WS_CHILD | WS_VISIBLE | SS_LEFT_STYLE,
                pad,
                y,
                full_w,
                s(26),
                hwnd,
                0,
                hinst,
                font_title,
            );
            y += s(28);
            create_child(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                &format!(
                    "โฟลเดอร์ที่ตรวจพบ: {}",
                    st.installed_dir.display()
                ),
                WS_CHILD | WS_VISIBLE | SS_LEFT_STYLE,
                pad,
                y,
                full_w,
                s(20),
                hwnd,
                0,
                hinst,
                font_body,
            );
            y += s(26);
            st.hwnd_chk_purge = create_child(
                WINDOW_EX_STYLE(0),
                w!("BUTTON"),
                "ลบฐานข้อมูลประวัติและกฎทั้งหมดใน C:\\ProgramData\\PacketWeir ด้วย (Purge Data)",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_AUTOCHECKBOX as u32),
                pad,
                y,
                full_w,
                s(22),
                hwnd,
                ID_CHK_PURGE,
                hinst,
                font_body,
            );
            set_checked(st.hwnd_chk_purge, false);
            y += s(30);
        }

        // Progress Bar
        st.hwnd_progress = create_child(
            WINDOW_EX_STYLE(0),
            w!("msctls_progress32"),
            "",
            WS_CHILD | WS_VISIBLE,
            pad,
            y,
            full_w,
            s(18),
            hwnd,
            ID_PROGRESS,
            hinst,
            font_body,
        );
        SendMessageW(
            st.hwnd_progress,
            PBM_SETRANGE32,
            Some(WPARAM(0)),
            Some(LPARAM(100)),
        );
        y += s(26);

        // Log output box
        let btn_h = s(30);
        let log_h = (rc.bottom - y - btn_h - s(24)).max(s(70));
        st.hwnd_log = create_child(
            WS_EX_CLIENTEDGE,
            w!("EDIT"),
            if is_install {
                "พร้อมติดตั้ง PacketWeir — กดปุ่ม \"ติดตั้ง (Install)\" เพื่อเริ่มดำเนินการ"
            } else {
                "พร้อมถอนการติดตั้ง PacketWeir — กดปุ่ม \"ถอนการติดตั้ง\" เพื่อยืนยัน"
            },
            WS_CHILD
                | WS_VISIBLE
                | WS_VSCROLL
                | WS_BORDER
                | WINDOW_STYLE((ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY) as u32),
            pad,
            y,
            full_w,
            log_h,
            hwnd,
            ID_LOG_BOX,
            hinst,
            font_body,
        );

        let btn_y = rc.bottom - btn_h - s(14);
        let btn_w = s(140);
        st.hwnd_btn_cancel = create_child(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            "ยกเลิก (Cancel)",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_PUSHBUTTON as u32),
            pad + full_w - btn_w,
            btn_y,
            btn_w,
            btn_h,
            hwnd,
            ID_BTN_CANCEL,
            hinst,
            font_body,
        );
        st.hwnd_btn_action = create_child(
            WINDOW_EX_STYLE(0),
            w!("BUTTON"),
            if is_install {
                "ติดตั้ง (Install)"
            } else {
                "ถอนการติดตั้ง"
            },
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_DEFPUSHBUTTON as u32),
            pad + full_w - btn_w * 2 - s(10),
            btn_y,
            btn_w,
            btn_h,
            hwnd,
            ID_BTN_ACTION,
            hinst,
            font_body,
        );

        let raw_ptr = Box::into_raw(st);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ptr as isize);

        let _ = ShowWindow(hwnd, SW_SHOW);

        if smoke_test {
            let _ = SetTimer(Some(hwnd), SMOKE_TIMER_ID, 700, None);
        }

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if msg.wParam.0 != 0 {
            return Err(anyhow!("Setup GUI exited with error code {}", msg.wParam.0));
        }
    }
    Ok(())
}

fn append_log_box(hwnd_log: HWND, lines: &[String]) {
    if lines.is_empty() || hwnd_log.0.is_null() {
        return;
    }
    let mut existing = read_window_text(hwnd_log);
    for l in lines {
        if !existing.is_empty() {
            existing.push_str("\r\n");
        }
        existing.push_str(l);
    }
    let wide = to_wide_null(&existing);
    unsafe {
        let _ = SetWindowTextW(hwnd_log, PCWSTR(wide.as_ptr()));
    }
}

fn disable_inputs(st: &WizardState, enable: bool) {
    for h in [
        st.hwnd_dir,
        st.hwnd_browse,
        st.hwnd_chk_svc,
        st.hwnd_chk_desk,
        st.hwnd_chk_sm,
        st.hwnd_chk_auto,
        st.hwnd_chk_launch,
        st.hwnd_chk_purge,
        st.hwnd_btn_action,
        st.hwnd_btn_cancel,
    ] {
        if !h.0.is_null() {
            unsafe {
                let _ = EnableWindow(h, enable);
            }
        }
    }
}

fn start_worker(hwnd: HWND, st: &mut WizardState) {
    st.busy = true;
    disable_inputs(st, false);
    if let Ok(mut q) = st.log_queue.lock() {
        q.clear();
    }
    if let Ok(mut e) = st.error_holder.lock() {
        *e = None;
    }
    let clear_w = to_wide_null("");
    unsafe {
        let _ = SetWindowTextW(st.hwnd_log, PCWSTR(clear_w.as_ptr()));
    }

    let hwnd_raw = hwnd.0 as usize;
    let queue = Arc::clone(&st.log_queue);
    let err_holder = Arc::clone(&st.error_holder);

    match &st.mode {
        WizardMode::Install {
            pe_stub, payload, ..
        } => {
            let dir_text = read_window_text(st.hwnd_dir).trim().to_string();
            let install_dir = if dir_text.is_empty() {
                InstallOptions::default().install_dir
            } else {
                PathBuf::from(dir_text)
            };
            st.installed_dir = install_dir.clone();
            st.launch_after_finish = is_checked(st.hwnd_chk_launch);
            let opts = InstallOptions {
                install_dir,
                install_service: is_checked(st.hwnd_chk_svc),
                desktop_shortcut: is_checked(st.hwnd_chk_desk),
                start_menu_shortcut: is_checked(st.hwnd_chk_sm),
                autostart_minimized: is_checked(st.hwnd_chk_auto),
                launch_after_install: st.launch_after_finish,
            };
            let stub = pe_stub.clone();
            let data = payload.clone();

            std::thread::spawn(move || {
                let mut cb = |pct: u32, msg: &str| {
                    if let Ok(mut q) = queue.lock() {
                        q.push(format!("[{:>3}%] {}", pct, msg));
                    }
                    unsafe {
                        let _ = PostMessageW(
                            Some(HWND(hwnd_raw as *mut c_void)),
                            WM_SETUP_PROGRESS,
                            WPARAM(pct as usize),
                            LPARAM(0),
                        );
                    }
                };
                let ok = match run_install(&stub, &data, &opts, &mut cb) {
                    Ok(()) => 1usize,
                    Err(e) => {
                        if let Ok(mut er) = err_holder.lock() {
                            *er = Some(format!("{:#}", e));
                        }
                        0usize
                    }
                };
                unsafe {
                    let _ = PostMessageW(
                        Some(HWND(hwnd_raw as *mut c_void)),
                        WM_SETUP_DONE,
                        WPARAM(ok),
                        LPARAM(0),
                    );
                }
            });
        }
        WizardMode::Uninstall { install_dir } => {
            let dir = install_dir.clone();
            let purge = is_checked(st.hwnd_chk_purge);
            std::thread::spawn(move || {
                let mut cb = |pct: u32, msg: &str| {
                    if let Ok(mut q) = queue.lock() {
                        q.push(format!("[{:>3}%] {}", pct, msg));
                    }
                    unsafe {
                        let _ = PostMessageW(
                            Some(HWND(hwnd_raw as *mut c_void)),
                            WM_SETUP_PROGRESS,
                            WPARAM(pct as usize),
                            LPARAM(0),
                        );
                    }
                };
                let ok = match run_uninstall(&dir, purge, &mut cb) {
                    Ok(()) => 1usize,
                    Err(e) => {
                        if let Ok(mut er) = err_holder.lock() {
                            *er = Some(format!("{:#}", e));
                        }
                        0usize
                    }
                };
                unsafe {
                    let _ = PostMessageW(
                        Some(HWND(hwnd_raw as *mut c_void)),
                        WM_SETUP_DONE,
                        WPARAM(ok),
                        LPARAM(0),
                    );
                }
            });
        }
    }
}

unsafe extern "system" fn wizard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WizardState;
    match msg {
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            if !ptr.is_null() {
                let st = &*ptr;
                let hdc = HDC(wparam.0 as *mut c_void);
                SetBkMode(hdc, TRANSPARENT);
                SetBkColor(hdc, COLORREF(0x00F5_F2EE));
                SetTextColor(hdc, COLORREF(0x001E_1A16));
                return LRESULT(st.bg_brush.0 as isize);
            }
        }
        WM_TIMER => {
            if wparam.0 == SMOKE_TIMER_ID && !ptr.is_null() {
                let _ = KillTimer(Some(hwnd), SMOKE_TIMER_ID);
                let st = &*ptr;
                if st.smoke_test {
                    let log_path = std::env::temp_dir().join("packetweir-setup-gui.log");
                    let _ = std::fs::write(&log_path, "SETUP_GUI_READY_OK\r\n");
                }
                let _ = DestroyWindow(hwnd);
                return LRESULT(0);
            }
        }
        WM_COMMAND => {
            if !ptr.is_null() {
                let st = &mut *ptr;
                let ctrl_id = wparam.0 & 0xFFFF;
                match ctrl_id {
                    ID_BTN_BROWSE => {
                        if !st.busy {
                            if let Some(chosen) = browse_for_folder(hwnd) {
                                let w_dir = to_wide_null(&chosen);
                                let _ = SetWindowTextW(st.hwnd_dir, PCWSTR(w_dir.as_ptr()));
                            }
                        }
                    }
                    ID_BTN_ACTION => {
                        if st.finished_ok {
                            if matches!(st.mode, WizardMode::Install { .. })
                                && st.launch_after_finish
                            {
                                launch_installed_ui(&st.installed_dir);
                            }
                            let _ = DestroyWindow(hwnd);
                        } else if !st.busy {
                            start_worker(hwnd, st);
                        }
                    }
                    ID_BTN_CANCEL => {
                        if !st.busy {
                            let _ = DestroyWindow(hwnd);
                        }
                    }
                    _ => {}
                }
            }
        }
        WM_SETUP_PROGRESS => {
            if !ptr.is_null() {
                let st = &*ptr;
                SendMessageW(
                    st.hwnd_progress,
                    PBM_SETPOS,
                    Some(WPARAM(wparam.0)),
                    None,
                );
                let drained: Vec<String> = st
                    .log_queue
                    .lock()
                    .map(|mut q| q.drain(..).collect())
                    .unwrap_or_default();
                append_log_box(st.hwnd_log, &drained);
            }
            return LRESULT(0);
        }
        WM_SETUP_DONE => {
            if !ptr.is_null() {
                let st = &mut *ptr;
                st.busy = false;
                let drained: Vec<String> = st
                    .log_queue
                    .lock()
                    .map(|mut q| q.drain(..).collect())
                    .unwrap_or_default();
                append_log_box(st.hwnd_log, &drained);

                if wparam.0 == 1 {
                    st.finished_ok = true;
                    SendMessageW(st.hwnd_progress, PBM_SETPOS, Some(WPARAM(100)), None);
                    let finish_w = to_wide_null("เสร็จสิ้น (Finish)");
                    let _ = SetWindowTextW(st.hwnd_btn_action, PCWSTR(finish_w.as_ptr()));
                    let _ = EnableWindow(st.hwnd_btn_action, true);
                    let _ = EnableWindow(st.hwnd_btn_cancel, false);
                    let done_title = to_wide_null("PacketWeir Setup");
                    let done_text = if matches!(st.mode, WizardMode::Install { .. }) {
                        format!("ติดตั้ง PacketWeir v{} เสร็จสมบูรณ์แล้ว!", APP_VERSION)
                    } else {
                        "ถอนการติดตั้ง PacketWeir เรียบร้อยแล้ว!".to_string()
                    };
                    let done_msg = to_wide_null(&done_text);
                    MessageBoxW(
                        Some(hwnd),
                        PCWSTR(done_msg.as_ptr()),
                        PCWSTR(done_title.as_ptr()),
                        MB_OK | MB_ICONINFORMATION,
                    );
                } else {
                    disable_inputs(st, true);
                    let err_text = st
                        .error_holder
                        .lock()
                        .ok()
                        .and_then(|e| e.clone())
                        .unwrap_or_else(|| "Unknown setup error".to_string());
                    append_log_box(st.hwnd_log, &[format!("ERROR: {}", err_text)]);
                    let title_w = to_wide_null("PacketWeir Setup Error");
                    let body_w = to_wide_null(&err_text);
                    MessageBoxW(
                        Some(hwnd),
                        PCWSTR(body_w.as_ptr()),
                        PCWSTR(title_w.as_ptr()),
                        MB_OK | MB_ICONERROR,
                    );
                }
            }
            return LRESULT(0);
        }
        WM_CLOSE => {
            if !ptr.is_null() && (*ptr).busy {
                return LRESULT(0);
            }
            let _ = DestroyWindow(hwnd);
            return LRESULT(0);
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            return LRESULT(0);
        }
        WM_NCDESTROY => {
            if !ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let boxed = Box::from_raw(ptr);
                let _ = DeleteObject(boxed.font_title.into());
                let _ = DeleteObject(boxed.font_body.into());
                let _ = DeleteObject(boxed.bg_brush.into());
            }
        }
        _ => {}
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}
