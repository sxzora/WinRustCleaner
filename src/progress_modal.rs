#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use crate::actions::{
    execute_cleanup_with_progress, run_system_command_streaming, ActionExecutionResult,
    CleanupProgress,
};
use crate::gfx::GpCanvas;
use crate::theme::{blend_color, darken, lighten, to_argb, ThemePalette, THEME_PRESETS};
use crate::types::format_bytes;
use crate::win32::{init_com_sta, set_clipboard_text, to_wide_null};
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

const CW_USEDEFAULT: i32 = 0x8000_0000u32 as i32;
const WS_OVERLAPPED: u32 = 0x0000_0000;
const WS_CAPTION: u32 = 0x00C0_0000;
const WS_SYSMENU: u32 = 0x0008_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_TABSTOP: u32 = 0x0001_0000;
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_EX_DLGMODALFRAME: u32 = 0x0000_0001;

const BS_OWNERDRAW: u32 = 0x0000_000B;
const ES_MULTILINE: u32 = 0x0004;
const ES_READONLY: u32 = 0x0800;
const ES_AUTOVSCROLL: u32 = 0x0040;

const WM_CREATE: u32 = 0x0001;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_DRAWITEM: u32 = 0x002B;
const WM_SETFONT: u32 = 0x0030;
const WM_COMMAND: u32 = 0x0111;
const WM_TIMER: u32 = 0x0113;
const WM_CTLCOLOREDIT: u32 = 0x0133;
const WM_CTLCOLORSTATIC: u32 = 0x0138;
const WM_APP: u32 = 0x8000;
const WM_PROG_CLEANUP_UPDATE: u32 = WM_APP + 21;
const WM_PROG_CLEANUP_DONE: u32 = WM_APP + 22;
const WM_PROG_TOOL_LINE: u32 = WM_APP + 23;
const WM_PROG_TOOL_DONE: u32 = WM_APP + 24;

const EM_SETSEL: u32 = 0x00B1;
const EM_SCROLLCARET: u32 = 0x00B7;
const EM_REPLACESEL: u32 = 0x00C2;
const EM_LIMITTEXT: u32 = 0x00C5;
const BN_CLICKED: u16 = 0;

const MB_YESNO: u32 = 0x0000_0004;
const MB_ICONQUESTION: u32 = 0x0000_0020;
const IDYES: i32 = 6;

const SW_SHOW: i32 = 5;
const GWLP_USERDATA: i32 = -21;
const IDC_ARROW: usize = 32512;
const DEFAULT_GUI_FONT: i32 = 17;
const TRANSPARENT_BK: i32 = 1;
const ODS_SELECTED: u32 = 0x0001;
const ODS_DISABLED: u32 = 0x0004;

const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_RIGHT: u32 = 0x0002;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_NOPREFIX: u32 = 0x0800;
const DT_END_ELLIPSIS: u32 = 0x8000;
const DT_PATH_ELLIPSIS: u32 = 0x4000;

const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWA_CAPTION_COLOR: u32 = 35;
const DWMWA_TEXT_COLOR: u32 = 36;
const DWMWCP_ROUND: u32 = 2;

const TIMER_ANIM_ID: usize = 1;

const IDC_PM_LOG: u16 = 501;
const IDC_PM_STOP: u16 = 502;
const IDC_PM_COPY: u16 = 503;
const IDC_PM_RESCAN: u16 = 504;
const IDC_PM_CLOSE: u16 = 505;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct RECT {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
#[derive(Default)]
struct POINT {
    x: i32,
    y: i32,
}

#[repr(C)]
struct CREATESTRUCTW {
    lpCreateParams: *const c_void,
    hInstance: isize,
    hMenu: isize,
    hwndParent: isize,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: i32,
    lpszName: *const u16,
    lpszClass: *const u16,
    dwExStyle: u32,
}

#[repr(C)]
struct PAINTSTRUCT {
    hdc: isize,
    fErase: i32,
    rcPaint: RECT,
    fRestore: i32,
    fIncUpdate: i32,
    rgbReserved: [u8; 32],
}

#[repr(C)]
struct DRAWITEMSTRUCT {
    CtlType: u32,
    CtlID: u32,
    itemID: u32,
    itemAction: u32,
    itemState: u32,
    hwndItem: isize,
    hDC: isize,
    rcItem: RECT,
    itemData: usize,
}

#[repr(C)]
struct MSG {
    hwnd: isize,
    message: u32,
    wParam: usize,
    lParam: isize,
    time: u32,
    pt: POINT,
}

#[repr(C)]
struct WNDCLASSEXW {
    cbSize: u32,
    style: u32,
    lpfnWndProc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
    cbClsExtra: i32,
    cbWndExtra: i32,
    hInstance: isize,
    hIcon: isize,
    hCursor: isize,
    hbrBackground: isize,
    lpszMenuName: *const u16,
    lpszClassName: *const u16,
    hIconSm: isize,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
}

#[link(name = "user32")]
extern "system" {
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn RegisterClassExW(lpwcx: *const WNDCLASSEXW) -> u16;
    fn CreateWindowExW(
        dwExStyle: u32,
        lpClassName: *const u16,
        lpWindowName: *const u16,
        dwStyle: u32,
        X: i32,
        Y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: isize,
        hMenu: isize,
        hInstance: isize,
        lpParam: *const c_void,
    ) -> isize;
    fn DefWindowProcW(hWnd: isize, Msg: u32, wParam: usize, lParam: isize) -> isize;
    fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
    fn UpdateWindow(hWnd: isize) -> i32;
    fn GetMessageW(lpMsg: *mut MSG, hWnd: isize, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
    fn TranslateMessage(lpMsg: *const MSG) -> i32;
    fn DispatchMessageW(lpMsg: *const MSG) -> isize;
    fn PostMessageW(hWnd: isize, Msg: u32, wParam: usize, lParam: isize) -> i32;
    fn SendMessageW(hWnd: isize, Msg: u32, wParam: usize, lParam: isize) -> isize;
    fn SetWindowTextW(hWnd: isize, lpString: *const u16) -> i32;
    fn GetWindowTextLengthW(hWnd: isize) -> i32;
    fn GetWindowTextW(hWnd: isize, lpString: *mut u16, nMaxCount: i32) -> i32;
    fn EnableWindow(hWnd: isize, bEnable: i32) -> i32;
    fn MoveWindow(hWnd: isize, X: i32, Y: i32, nWidth: i32, nHeight: i32, bRepaint: i32) -> i32;
    fn GetClientRect(hWnd: isize, lpRect: *mut RECT) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut RECT) -> i32;
    fn LoadCursorW(hInstance: isize, lpCursorName: *const u16) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn MessageBoxW(hWnd: isize, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
    fn DestroyWindow(hWnd: isize) -> i32;
    fn SetForegroundWindow(hWnd: isize) -> i32;
    fn SetTimer(hWnd: isize, nIDEvent: usize, uElapse: u32, lpTimerFunc: *const c_void) -> usize;
    fn KillTimer(hWnd: isize, uIDEvent: usize) -> i32;
    fn BeginPaint(hWnd: isize, lpPaint: *mut PAINTSTRUCT) -> isize;
    fn EndPaint(hWnd: isize, lpPaint: *const PAINTSTRUCT) -> i32;
    fn InvalidateRect(hWnd: isize, lpRect: *const RECT, bErase: i32) -> i32;
    fn DrawTextW(hdc: isize, lpchText: *const u16, cchText: i32, lprc: *mut RECT, format: u32) -> i32;
    fn AdjustWindowRectEx(lpRect: *mut RECT, dwStyle: u32, bMenu: i32, dwExStyle: u32) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateFontW(
        cHeight: i32,
        cWidth: i32,
        cEscapement: i32,
        cOrientation: i32,
        cWeight: i32,
        bItalic: u32,
        bUnderline: u32,
        bStrikeOut: u32,
        iCharSet: u32,
        iOutPrecision: u32,
        iClipPrecision: u32,
        iQuality: u32,
        iPitchAndFamily: u32,
        pszFaceName: *const u16,
    ) -> isize;
    fn CreateSolidBrush(color: u32) -> isize;
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn GetStockObject(i: i32) -> isize;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetBkColor(hdc: isize, color: u32) -> u32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
    fn BitBlt(
        hdc: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdcSrc: isize,
        x1: i32,
        y1: i32,
        rop: u32,
    ) -> i32;
    fn DeleteDC(hdc: isize) -> i32;
}

#[link(name = "uxtheme")]
extern "system" {
    fn SetWindowTheme(hwnd: isize, pszSubAppName: *const u16, pszSubIdList: *const u16) -> i32;
}

#[link(name = "dwmapi")]
extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: isize,
        dwAttribute: u32,
        pvAttribute: *const c_void,
        cbAttribute: u32,
    ) -> i32;
}

pub enum ProgressJob {
    Cleanup {
        title: String,
        paths: Vec<String>,
        use_recycle_bin: bool,
        total_bytes_hint: u64,
    },
    Tool {
        title: String,
        program: String,
        args: Vec<String>,
    },
}

pub enum ProgressOutcome {
    Cleanup {
        result: ActionExecutionResult,
        request_rescan: bool,
    },
    Tool {
        title: String,
        result: Result<String, String>,
    },
}

struct ModalState {
    hwnd: isize,
    dpi: u32,
    theme: ThemePalette,
    is_cleanup: bool,
    use_recycle_bin: bool,
    title: String,
    mode_badge: String,
    phase: String,
    current_item: String,
    target_idx: usize,
    target_total: usize,
    done_bytes: u64,
    total_bytes: u64,
    freed_bytes: u64,
    deleted_items: u64,
    skipped_locked: u64,
    error_count: u64,
    blocked_count: u64,
    tool_pct: Option<f64>,
    tool_lines: u64,
    log_buffer: String,
    log_line_count: u64,
    finished: bool,
    cancelled: bool,
    has_fatal_error: bool,
    request_rescan: bool,
    closed: bool,
    start_time: Instant,
    anim_tick: u32,
    cancel_flag: Arc<AtomicBool>,
    cleanup_result: Option<ActionExecutionResult>,
    tool_result: Option<(String, Result<String, String>)>,
    font_ui: isize,
    font_bold: isize,
    font_title: isize,
    font_kpi: isize,
    font_small: isize,
    font_mono: isize,
    br_card: isize,
    hwnd_log: isize,
    btn_stop: isize,
    btn_rescan: isize,
    btn_close: isize,
}

struct CreateInit {
    job: ProgressJob,
    dpi: u32,
    theme: ThemePalette,
}

fn scale(px: i32, dpi: u32) -> i32 {
    (px * dpi as i32 + 48) / 96
}

fn create_font(dpi: u32, face: &str, pt: i32, weight: i32) -> isize {
    let h = -((pt * dpi as i32 + 36) / 72);
    let wf = to_wide_null(face);
    let f = unsafe { CreateFontW(h, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, wf.as_ptr()) };
    if f == 0 {
        unsafe { GetStockObject(DEFAULT_GUI_FONT) }
    } else {
        f
    }
}

fn set_text(hwnd: isize, s: &str) {
    let w = to_wide_null(s);
    unsafe {
        SetWindowTextW(hwnd, w.as_ptr());
    }
}

fn get_text(hwnd: isize) -> String {
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    let n = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

fn format_mmss(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{:02}:{:02}:{:02}", h, m, s)
    } else {
        format!("{:02}:{:02}", m, s)
    }
}

unsafe fn apply_modal_chrome(hwnd: isize, t: &ThemePalette) {
    let dark: i32 = if t.is_light { 0 } else { 1 };
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
        (&dark as *const i32).cast(),
        4,
    );
    let round: u32 = DWMWCP_ROUND;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_WINDOW_CORNER_PREFERENCE,
        (&round as *const u32).cast(),
        4,
    );
    let cap = t.bg_top;
    let _ = DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, (&cap as *const u32).cast(), 4);
    let txt = t.text;
    let _ = DwmSetWindowAttribute(hwnd, DWMWA_TEXT_COLOR, (&txt as *const u32).cast(), 4);
    let brd = t.border;
    let _ = DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, (&brd as *const u32).cast(), 4);
}

unsafe fn draw_txt(hdc: isize, s: &str, rc: RECT, font: isize, color: u32, flags: u32) {
    let old_f = SelectObject(hdc, font);
    SetTextColor(hdc, color);
    SetBkMode(hdc, TRANSPARENT_BK);
    let mut r = rc;
    let w = to_wide_null(s);
    DrawTextW(hdc, w.as_ptr(), -1, &mut r, flags | DT_NOPREFIX);
    SelectObject(hdc, old_f);
}

unsafe fn append_log_line(st: &mut ModalState, line: &str) {
    let clean = line.replace('\r', "").replace('\n', " ");
    if clean.is_empty() {
        return;
    }
    let formatted = format!("{}\r\n", clean);
    st.log_buffer.push_str(&formatted);
    st.log_line_count += 1;

    if st.log_buffer.len() > 180_000 {
        if let Some(pos) = st.log_buffer[40_000..].find('\n') {
            st.log_buffer.drain(..40_000 + pos + 1);
            set_text(st.hwnd_log, &st.log_buffer);
            let len = st.log_buffer.len() as isize;
            SendMessageW(st.hwnd_log, EM_SETSEL, len as usize, len);
            SendMessageW(st.hwnd_log, EM_SCROLLCARET, 0, 0);
            return;
        }
    }

    let wlen = GetWindowTextLengthW(st.hwnd_log) as isize;
    SendMessageW(st.hwnd_log, EM_SETSEL, wlen as usize, wlen);
    let w = to_wide_null(&formatted);
    SendMessageW(st.hwnd_log, EM_REPLACESEL, 0, w.as_ptr() as isize);
    SendMessageW(st.hwnd_log, EM_SCROLLCARET, 0, 0);
}

fn ensure_class_registered(hinst: isize) -> Vec<u16> {
    let cls = to_wide_null("WinRustCleanerProgressModal");
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: 0x0003,
        lpfnWndProc: modal_wnd_proc,
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: 0,
        hCursor: unsafe { LoadCursorW(0, IDC_ARROW as *const u16) },
        hbrBackground: 0,
        lpszMenuName: ptr::null(),
        lpszClassName: cls.as_ptr(),
        hIconSm: 0,
    };
    unsafe {
        RegisterClassExW(&wc);
    }
    cls
}

pub fn run_progress_modal(
    parent: isize,
    theme: ThemePalette,
    job: ProgressJob,
) -> Option<ProgressOutcome> {
    let hinst = unsafe { GetModuleHandleW(ptr::null()) };
    let cls = ensure_class_registered(hinst);
    let dpi = unsafe {
        if parent != 0 {
            GetDpiForWindow(parent).max(96)
        } else {
            96
        }
    };

    let client_w = scale(740, dpi);
    let client_h = scale(520, dpi);
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let ex_style = WS_EX_DLGMODALFRAME;
    let mut adj = RECT {
        left: 0,
        top: 0,
        right: client_w,
        bottom: client_h,
    };
    unsafe {
        AdjustWindowRectEx(&mut adj, style, 0, ex_style);
    }
    let win_w = adj.right - adj.left;
    let win_h = adj.bottom - adj.top;

    let (pos_x, pos_y) = unsafe {
        if parent != 0 {
            let mut pr = RECT::default();
            GetWindowRect(parent, &mut pr);
            let px = pr.left + ((pr.right - pr.left) - win_w) / 2;
            let py = pr.top + ((pr.bottom - pr.top) - win_h) / 2;
            (px.max(20), py.max(20))
        } else {
            (CW_USEDEFAULT, CW_USEDEFAULT)
        }
    };

    let wnd_title = match &job {
        ProgressJob::Cleanup { title, .. } => format!("WinRustCleaner — {}", title),
        ProgressJob::Tool { title, .. } => format!("WinRustCleaner — {}", title),
    };
    let wtitle = to_wide_null(&wnd_title);

    let init = Box::new(CreateInit { job, dpi, theme });
    let hwnd = unsafe {
        CreateWindowExW(
            ex_style,
            cls.as_ptr(),
            wtitle.as_ptr(),
            style,
            pos_x,
            pos_y,
            win_w,
            win_h,
            parent,
            0,
            hinst,
            Box::into_raw(init) as *const c_void,
        )
    };
    if hwnd == 0 {
        return None;
    }

    unsafe {
        apply_modal_chrome(hwnd, &theme);
        if parent != 0 {
            EnableWindow(parent, 0);
        }
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        let mut msg: MSG = std::mem::zeroed();
        loop {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            if st_ptr.is_null() || (*st_ptr).closed {
                break;
            }
            let gm = GetMessageW(&mut msg, 0, 0, 0);
            if gm <= 0 {
                break;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let outcome = {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            if !st_ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let mut st = Box::from_raw(st_ptr);
                let res = if st.is_cleanup {
                    st.cleanup_result.take().map(|r| ProgressOutcome::Cleanup {
                        result: r,
                        request_rescan: st.request_rescan,
                    })
                } else {
                    st.tool_result
                        .take()
                        .map(|(t, r)| ProgressOutcome::Tool { title: t, result: r })
                };
                cleanup_gdi(&st);
                res
            } else {
                None
            }
        };

        if parent != 0 {
            EnableWindow(parent, 1);
            SetForegroundWindow(parent);
        }
        DestroyWindow(hwnd);
        outcome
    }
}

pub fn run_modal_self_test() -> Result<(), String> {
    let hinst = unsafe { GetModuleHandleW(ptr::null()) };
    let cls = ensure_class_registered(hinst);
    let temp_dir = std::env::temp_dir().join("win_rust_cleaner_modal_selftest");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).map_err(|e| e.to_string())?;
    let test_file = temp_dir.join("probe.tmp");
    std::fs::write(&test_file, vec![0u8; 4096]).map_err(|e| e.to_string())?;

    let init = Box::new(CreateInit {
        job: ProgressJob::Cleanup {
            title: "Self-Test Modal".to_string(),
            paths: vec![test_file.to_string_lossy().to_string()],
            use_recycle_bin: false,
            total_bytes_hint: 4096,
        },
        dpi: 96,
        theme: THEME_PRESETS[0].palette,
    });
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            cls.as_ptr(),
            to_wide_null("SelfTestModal").as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN,
            0,
            0,
            740,
            520,
            0,
            0,
            hinst,
            Box::into_raw(init) as *const c_void,
        )
    };
    if hwnd == 0 {
        return Err("Modal CreateWindowExW failed".to_string());
    }
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        while Instant::now() < deadline {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            if st_ptr.is_null() {
                break;
            }
            if (*st_ptr).finished {
                (*st_ptr).closed = true;
                break;
            }
            if GetMessageW(&mut msg, 0, 0, 0) <= 0 {
                break;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
        let ok = if !st_ptr.is_null() {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let st = Box::from_raw(st_ptr);
            let done = st.finished && st.freed_bytes == 4096;
            cleanup_gdi(&st);
            done
        } else {
            false
        };
        DestroyWindow(hwnd);
        let _ = std::fs::remove_dir_all(&temp_dir);
        if ok {
            Ok(())
        } else {
            Err("Modal did not complete cleanup properly".to_string())
        }
    }
}

unsafe fn cleanup_gdi(st: &ModalState) {
    KillTimer(st.hwnd, TIMER_ANIM_ID);
    for f in [
        st.font_ui,
        st.font_bold,
        st.font_title,
        st.font_kpi,
        st.font_small,
        st.font_mono,
    ] {
        if f != 0 {
            DeleteObject(f);
        }
    }
    if st.br_card != 0 {
        DeleteObject(st.br_card);
    }
}

fn create_child(
    parent: isize,
    hinst: isize,
    class: &str,
    text: &str,
    style: u32,
    id: u16,
    font: isize,
) -> isize {
    let wc = to_wide_null(class);
    let wt = to_wide_null(text);
    let h = unsafe {
        CreateWindowExW(
            0,
            wc.as_ptr(),
            wt.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            0,
            0,
            10,
            10,
            parent,
            id as isize,
            hinst,
            ptr::null(),
        )
    };
    if h != 0 && font != 0 {
        unsafe {
            SendMessageW(h, WM_SETFONT, font as usize, 1);
        }
    }
    h
}

unsafe extern "system" fn modal_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        WM_CREATE => {
            let cs = &*(lparam as *const CREATESTRUCTW);
            let init = *Box::from_raw(cs.lpCreateParams as *mut CreateInit);
            let d = init.dpi;
            let t = init.theme;
            let hinst = GetModuleHandleW(ptr::null());

            let font_ui = create_font(d, "Segoe UI", 9, 400);
            let font_bold = create_font(d, "Segoe UI", 9, 600);
            let font_title = create_font(d, "Segoe UI", 13, 700);
            let font_kpi = create_font(d, "Segoe UI", 13, 700);
            let font_small = create_font(d, "Segoe UI", 8, 400);
            let font_mono = create_font(d, "Consolas", 8, 400);
            let br_card = CreateSolidBrush(t.list_bg);

            let hwnd_log = create_child(
                hwnd,
                hinst,
                "EDIT",
                "",
                WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                IDC_PM_LOG,
                font_mono,
            );
            SendMessageW(hwnd_log, EM_LIMITTEXT, 0, 0);
            let w_theme = to_wide_null(if t.is_light { "Explorer" } else { "DarkMode_Explorer" });
            let _ = SetWindowTheme(hwnd_log, w_theme.as_ptr(), ptr::null());

            let btn_stop = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Stop operation",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_PM_STOP,
                font_bold,
            );
            let btn_copy = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Copy log",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_PM_COPY,
                font_ui,
            );
            let btn_rescan = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Rescan drive",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_PM_RESCAN,
                font_bold,
            );
            let btn_close = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Close",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_PM_CLOSE,
                font_bold,
            );
            EnableWindow(btn_rescan, 0);
            EnableWindow(btn_close, 0);

            let pad = scale(18, d);
            let mut client = RECT::default();
            GetClientRect(hwnd, &mut client);
            let w = client.right - client.left;
            let h = client.bottom - client.top;

            let btn_h = scale(34, d);
            let btn_y = h - pad - btn_h;
            let log_frame_y = scale(264, d);
            let log_frame_h = (btn_y - scale(14, d) - log_frame_y).max(scale(110, d));
            MoveWindow(
                hwnd_log,
                pad + scale(10, d),
                log_frame_y + scale(26, d),
                (w - 2 * pad - scale(20, d)).max(120),
                (log_frame_h - scale(34, d)).max(60),
                1,
            );

            MoveWindow(btn_stop, pad, btn_y, scale(144, d), btn_h, 1);
            let close_w = scale(104, d);
            let rescan_w = scale(136, d);
            let copy_w = scale(112, d);
            let mut rx = w - pad - close_w;
            MoveWindow(btn_close, rx, btn_y, close_w, btn_h, 1);
            rx -= rescan_w + scale(8, d);
            MoveWindow(btn_rescan, rx, btn_y, rescan_w, btn_h, 1);
            rx -= copy_w + scale(8, d);
            MoveWindow(btn_copy, rx, btn_y, copy_w, btn_h, 1);

            let cancel_flag = Arc::new(AtomicBool::new(false));
            let (is_cleanup, use_recycle_bin, title, mode_badge, total_bytes, target_total) =
                match &init.job {
                    ProgressJob::Cleanup {
                        title,
                        paths,
                        use_recycle_bin,
                        total_bytes_hint,
                    } => (
                        true,
                        *use_recycle_bin,
                        title.clone(),
                        if *use_recycle_bin {
                            "RECYCLE BIN".to_string()
                        } else {
                            "PERMANENT DELETE".to_string()
                        },
                        *total_bytes_hint,
                        paths.len(),
                    ),
                    ProgressJob::Tool { title, .. } => (
                        false,
                        false,
                        title.clone(),
                        "WINDOWS TOOL".to_string(),
                        0,
                        0,
                    ),
                };

            let st = Box::new(ModalState {
                hwnd,
                dpi: d,
                theme: t,
                is_cleanup,
                use_recycle_bin,
                title,
                mode_badge,
                phase: "Initializing...".to_string(),
                current_item: String::new(),
                target_idx: 0,
                target_total,
                done_bytes: 0,
                total_bytes,
                freed_bytes: 0,
                deleted_items: 0,
                skipped_locked: 0,
                error_count: 0,
                blocked_count: 0,
                tool_pct: None,
                tool_lines: 0,
                log_buffer: String::with_capacity(16 * 1024),
                log_line_count: 0,
                finished: false,
                cancelled: false,
                has_fatal_error: false,
                request_rescan: false,
                closed: false,
                start_time: Instant::now(),
                anim_tick: 0,
                cancel_flag: Arc::clone(&cancel_flag),
                cleanup_result: None,
                tool_result: None,
                font_ui,
                font_bold,
                font_title,
                font_kpi,
                font_small,
                font_mono,
                br_card,
                hwnd_log,
                btn_stop,
                btn_rescan,
                btn_close,
            });
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(st) as isize);
            SetTimer(hwnd, TIMER_ANIM_ID, 33, ptr::null());

            match init.job {
                ProgressJob::Cleanup {
                    paths,
                    use_recycle_bin,
                    total_bytes_hint,
                    ..
                } => {
                    thread::spawn(move || {
                        init_com_sta();
                        let res = execute_cleanup_with_progress(
                            0,
                            &paths,
                            use_recycle_bin,
                            total_bytes_hint,
                            &cancel_flag,
                            |prog| {
                                let boxed = Box::new(prog);
                                PostMessageW(
                                    hwnd,
                                    WM_PROG_CLEANUP_UPDATE,
                                    0,
                                    Box::into_raw(boxed) as isize,
                                );
                            },
                        );
                        PostMessageW(
                            hwnd,
                            WM_PROG_CLEANUP_DONE,
                            0,
                            Box::into_raw(Box::new(res)) as isize,
                        );
                    });
                }
                ProgressJob::Tool {
                    title,
                    program,
                    args,
                } => {
                    let st_ref = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
                    if !st_ref.is_null() {
                        (*st_ref).phase = format!("Running: {} {}", program, args.join(" "));
                        append_log_line(&mut *st_ref, &format!("> {} {}", program, args.join(" ")));
                    }
                    thread::spawn(move || {
                        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                        let res = run_system_command_streaming(
                            &program,
                            &refs,
                            cancel_flag,
                            |line, pct| {
                                let boxed = Box::new((line, pct));
                                PostMessageW(
                                    hwnd,
                                    WM_PROG_TOOL_LINE,
                                    0,
                                    Box::into_raw(boxed) as isize,
                                );
                            },
                        );
                        let boxed = Box::new((title, res));
                        PostMessageW(hwnd, WM_PROG_TOOL_DONE, 0, Box::into_raw(boxed) as isize);
                    });
                }
            }
            0
        }

        WM_ERASEBKGND => 1,

        WM_TIMER => {
            if wparam == TIMER_ANIM_ID {
                let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
                if !st_ptr.is_null() {
                    let st = &mut *st_ptr;
                    st.anim_tick = st.anim_tick.wrapping_add(1);
                    if !st.finished {
                        InvalidateRect(hwnd, ptr::null(), 0);
                    }
                }
            }
            0
        }

        WM_PAINT => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if !st_ptr.is_null() {
                paint_modal(&*st_ptr, hdc);
            }
            EndPaint(hwnd, &ps);
            0
        }

        WM_DRAWITEM => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            if !st_ptr.is_null() {
                let dis = &*(lparam as *const DRAWITEMSTRUCT);
                draw_modal_button(&*st_ptr, dis);
                return 1;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            if !st_ptr.is_null() {
                let st = &*st_ptr;
                let hdc = wparam as isize;
                SetBkColor(hdc, st.theme.list_bg);
                SetTextColor(hdc, st.theme.text_soft);
                return st.br_card;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        WM_CLOSE => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                if st.finished {
                    st.closed = true;
                } else {
                    request_cancel(st);
                }
            }
            0
        }

        WM_COMMAND => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                let id = (wparam & 0xFFFF) as u16;
                let code = ((wparam >> 16) & 0xFFFF) as u16;
                if code == BN_CLICKED {
                    match id {
                        IDC_PM_STOP => request_cancel(st),
                        IDC_PM_COPY => {
                            if set_clipboard_text(hwnd, &st.log_buffer) {
                                append_log_line(st, "[INFO] Log copied to clipboard.");
                            }
                        }
                        IDC_PM_RESCAN => {
                            if st.finished {
                                st.request_rescan = true;
                                st.closed = true;
                            }
                        }
                        IDC_PM_CLOSE => {
                            if st.finished {
                                st.closed = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
            0
        }

        WM_PROG_CLEANUP_UPDATE => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            let prog = Box::from_raw(lparam as *mut CleanupProgress);
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                st.phase = prog.phase;
                st.current_item = if prog.current_item.is_empty() {
                    prog.current_target
                } else {
                    prog.current_item
                };
                st.target_idx = prog.target_idx;
                st.target_total = prog.target_total;
                st.done_bytes = prog.done_bytes;
                st.total_bytes = prog.total_bytes;
                st.freed_bytes = prog.freed_bytes;
                st.deleted_items = prog.deleted_items;
                st.skipped_locked = prog.skipped_locked;
                st.error_count = prog.error_count;
                st.blocked_count = prog.blocked_count;
                if let Some(ref line) = prog.log_line {
                    append_log_line(st, line);
                }
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }

        WM_PROG_CLEANUP_DONE => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            let res = *Box::from_raw(lparam as *mut ActionExecutionResult);
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                st.finished = true;
                st.cancelled = res.cancelled;
                st.freed_bytes = res.freed_bytes;
                st.deleted_items = res.deleted_items;
                st.skipped_locked = res.skipped_locked;
                st.error_count = res.errors.len() as u64;
                st.blocked_count = res.blocked.len() as u64;
                if !res.cancelled {
                    st.done_bytes = st.total_bytes.max(st.done_bytes);
                }
                st.mode_badge = if res.cancelled {
                    "STOPPED".to_string()
                } else if !res.errors.is_empty() {
                    "DONE (WARNINGS)".to_string()
                } else {
                    "COMPLETED".to_string()
                };
                st.phase = if res.cancelled {
                    "Stopped cleanly by user.".to_string()
                } else {
                    "Cleanup finished. Click Rescan drive to refresh sizes.".to_string()
                };
                st.current_item.clear();
                st.cleanup_result = Some(res);
                KillTimer(hwnd, TIMER_ANIM_ID);
                EnableWindow(st.btn_stop, 0);
                set_text(st.btn_stop, "Done");
                EnableWindow(st.btn_rescan, 1);
                EnableWindow(st.btn_close, 1);
                set_text(hwnd, &format!("{} — {}", st.mode_badge, st.title));
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }

        WM_PROG_TOOL_LINE => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            let payload = Box::from_raw(lparam as *mut (String, Option<f64>));
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                let (line, pct) = *payload;
                st.tool_lines += 1;
                if let Some(p) = pct {
                    st.tool_pct = Some(p);
                }
                st.current_item = line.clone();
                append_log_line(st, &line);
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }

        WM_PROG_TOOL_DONE => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ModalState;
            let payload = Box::from_raw(lparam as *mut (String, Result<String, String>));
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                let (title, res) = *payload;
                st.finished = true;
                st.current_item.clear();
                match &res {
                    Ok(_) => {
                        st.tool_pct = Some(100.0);
                        st.mode_badge = "COMPLETED".to_string();
                        st.phase = "Command finished successfully.".to_string();
                        append_log_line(st, "=== COMPLETED ===");
                    }
                    Err(e) => {
                        let is_cancel = e.contains("interrompue");
                        st.cancelled = is_cancel;
                        st.has_fatal_error = !is_cancel;
                        st.mode_badge = if is_cancel {
                            "STOPPED".to_string()
                        } else {
                            "ERROR".to_string()
                        };
                        st.phase = e.lines().next().unwrap_or("Execution failed").to_string();
                        append_log_line(st, &format!("=== {} ===", st.phase));
                    }
                }
                st.tool_result = Some((title, res));
                KillTimer(hwnd, TIMER_ANIM_ID);
                EnableWindow(st.btn_stop, 0);
                set_text(st.btn_stop, "Done");
                EnableWindow(st.btn_close, 1);
                set_text(hwnd, &format!("{} — {}", st.mode_badge, st.title));
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }

        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn request_cancel(st: &mut ModalState) {
    if st.finished || st.cancel_flag.load(Ordering::Relaxed) {
        return;
    }
    let ans = MessageBoxW(
        st.hwnd,
        to_wide_null(
            "Stop the running operation?\r\nAlready processed items remain removed; remaining items will be skipped cleanly.",
        )
        .as_ptr(),
        to_wide_null("Stop operation").as_ptr(),
        MB_YESNO | MB_ICONQUESTION,
    );
    if ans == IDYES {
        st.cancel_flag.store(true, Ordering::Relaxed);
        set_text(st.btn_stop, "Stopping...");
        EnableWindow(st.btn_stop, 0);
        st.phase = "Stopping cleanly after active item...".to_string();
        InvalidateRect(st.hwnd, ptr::null(), 0);
    }
}

unsafe fn paint_modal(st: &ModalState, hdc_screen: isize) {
    let mut client = RECT::default();
    GetClientRect(st.hwnd, &mut client);
    let w = (client.right - client.left).max(1);
    let h = (client.bottom - client.top).max(1);
    let d = st.dpi;
    let pad = scale(18, d);
    let t = &st.theme;

    let mem_dc = CreateCompatibleDC(hdc_screen);
    let bmp = CreateCompatibleBitmap(hdc_screen, w, h);
    let old_bmp = SelectObject(mem_dc, bmp);

    let gp = GpCanvas::from_hdc(mem_dc);
    if let Some(ref g) = gp {
        g.draw_ambient_backdrop(w, h, t);
    }

    let accent = if st.has_fatal_error {
        t.crit
    } else if st.cancelled {
        t.cond
    } else if st.finished {
        if st.error_count > 0 { t.cond } else { t.safe }
    } else if st.is_cleanup {
        if st.use_recycle_bin { t.cond } else { t.safe }
    } else {
        t.accent
    };

    let elapsed_secs = st.start_time.elapsed().as_secs_f64();

    // Badge pill
    let badge_w = scale(168, d);
    let badge_rc = RECT {
        left: pad,
        top: scale(14, d),
        right: pad + badge_w,
        bottom: scale(34, d),
    };
    if let Some(ref g) = gp {
        g.fill_draw_round_rect(
            badge_rc.left,
            badge_rc.top,
            badge_rc.right - badge_rc.left,
            badge_rc.bottom - badge_rc.top,
            scale(10, d),
            to_argb(accent, if t.is_light { 36 } else { 42 }),
            to_argb(accent, 195),
            1.2,
        );
    }
    draw_txt(
        mem_dc,
        &st.mode_badge,
        badge_rc,
        st.font_small,
        accent,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    let eta_str = if !st.finished && st.is_cleanup && st.total_bytes > 0 && st.done_bytes > 0 && elapsed_secs >= 0.8 {
        let rate = st.done_bytes as f64 / elapsed_secs;
        let rem = st.total_bytes.saturating_sub(st.done_bytes);
        if rate > 1.0 && rem > 0 {
            format!("  •  ~{} left", format_mmss((rem as f64 / rate) as u64))
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    let timer_txt = format!("Elapsed: {}{}", format_mmss(elapsed_secs as u64), eta_str);
    draw_txt(
        mem_dc,
        &timer_txt,
        RECT {
            left: badge_rc.right + scale(12, d),
            top: scale(14, d),
            right: w - pad,
            bottom: scale(34, d),
        },
        st.font_small,
        t.muted,
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
    );

    draw_txt(
        mem_dc,
        &st.title,
        RECT {
            left: pad,
            top: scale(42, d),
            right: w - pad,
            bottom: scale(66, d),
        },
        st.font_title,
        t.text,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_txt(
        mem_dc,
        &st.phase,
        RECT {
            left: pad,
            top: scale(66, d),
            right: w - pad,
            bottom: scale(84, d),
        },
        st.font_ui,
        t.text_soft,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // Smooth GDI+ Progress bar
    let bx = pad;
    let by = scale(92, d);
    let bw = w - 2 * pad;
    let bh = scale(20, d);
    let determinate_pct: Option<f64> = if st.is_cleanup {
        if st.finished && !st.cancelled {
            Some(100.0)
        } else if st.total_bytes > 0 {
            Some(((st.done_bytes as f64 / st.total_bytes as f64) * 100.0).clamp(0.0, 100.0))
        } else if st.target_total > 0 {
            Some(((st.target_idx as f64 / st.target_total as f64) * 100.0).clamp(0.0, 100.0))
        } else {
            None
        }
    } else {
        st.tool_pct
    };

    if let Some(ref g) = gp {
        g.fill_draw_round_rect(
            bx,
            by,
            bw,
            bh,
            bh / 2,
            to_argb(t.list_bg, 210),
            to_argb(t.border, t.border_alpha),
            1.0,
        );
        if let Some(pct) = determinate_pct {
            let fw = ((bw - 2) as f64 * (pct / 100.0)) as i32;
            if fw > 4 {
                g.fill_round_grad_h(
                    bx + 1,
                    by + 1,
                    fw.min(bw - 2),
                    bh - 2,
                    (bh - 2) / 2,
                    to_argb(accent, 235),
                    to_argb(lighten(accent, 0.25), 245),
                    None,
                );
                if !st.finished && fw > scale(28, d) {
                    let travel = (fw - scale(24, d)).max(1);
                    let pos = ((st.anim_tick as i32) * scale(4, d)) % travel;
                    g.fill_round_rect(
                        bx + 2 + pos,
                        by + 2,
                        scale(22, d),
                        bh - 4,
                        (bh - 4) / 2,
                        to_argb(0x00FF_FFFF, 70),
                    );
                }
            }
        } else {
            let seg_w = bw / 3;
            let travel = (bw - seg_w - 4).max(1);
            let p = (st.anim_tick as f64 * 0.08).sin() * 0.5 + 0.5;
            let sx = bx + 2 + (travel as f64 * p) as i32;
            g.fill_round_grad_h(
                sx,
                by + 2,
                seg_w,
                bh - 4,
                (bh - 4) / 2,
                to_argb(accent, 190),
                to_argb(lighten(accent, 0.3), 245),
                None,
            );
        }
    }

    if let Some(pct) = determinate_pct {
        draw_txt(
            mem_dc,
            &format!("{:.1}%", pct),
            RECT {
                left: pad,
                top: scale(116, d),
                right: pad + scale(100, d),
                bottom: scale(134, d),
            },
            st.font_bold,
            accent,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let right_sub = if st.is_cleanup && st.total_bytes > 0 {
            format!("{} / {}", format_bytes(st.done_bytes), format_bytes(st.total_bytes))
        } else {
            format!("{} line(s) received", st.tool_lines)
        };
        draw_txt(
            mem_dc,
            &right_sub,
            RECT {
                left: pad + scale(110, d),
                top: scale(116, d),
                right: w - pad,
                bottom: scale(134, d),
            },
            st.font_small,
            t.muted,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );
    } else {
        draw_txt(
            mem_dc,
            "System command running...",
            RECT {
                left: pad,
                top: scale(116, d),
                right: w - pad,
                bottom: scale(134, d),
            },
            st.font_small,
            t.muted,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
    }

    // 4 glass KPI cards
    let cards_y = scale(142, d);
    let cards_h = scale(62, d);
    let gap = scale(10, d);
    let card_w = (w - 2 * pad - 3 * gap) / 4;
    let speed_str = if st.is_cleanup && elapsed_secs >= 0.4 {
        format!("{}/s", format_bytes((st.done_bytes as f64 / elapsed_secs) as u64))
    } else if !st.is_cleanup {
        format!("{} lines", st.tool_lines)
    } else {
        "Measuring...".to_string()
    };

    let card_specs: [(&str, String, String, u32); 4] = if st.is_cleanup {
        [
            ("PROGRESS", format!("{} / {}", st.target_idx, st.target_total), speed_str, t.accent),
            (
                "SPACE FREED",
                format_bytes(st.freed_bytes),
                if st.use_recycle_bin { "sent to Recycle Bin" } else { "freed on SSD" }.to_string(),
                t.safe,
            ),
            (
                "PROCESSED",
                format!("{}", st.deleted_items),
                if st.skipped_locked > 0 {
                    format!("{} locked skipped", st.skipped_locked)
                } else {
                    "0 locked".to_string()
                },
                if st.skipped_locked > 0 { t.cond } else { t.text },
            ),
            (
                "SAFETY / ERRORS",
                if st.error_count == 0 { "0 errors".to_string() } else { format!("{} errors", st.error_count) },
                format!("{} blocked", st.blocked_count),
                if st.error_count > 0 { t.crit } else { t.safe },
            ),
        ]
    } else {
        [
            (
                "STATUS",
                if st.finished {
                    if st.has_fatal_error { "Failed" } else if st.cancelled { "Stopped" } else { "Done" }
                } else {
                    "Running"
                }.to_string(),
                if st.finished { "finished" } else { "active" }.to_string(),
                accent,
            ),
            (
                "PERCENT",
                match st.tool_pct { Some(p) => format!("{:.1}%", p), None => "Auto".to_string() },
                "reported by Windows".to_string(),
                t.accent,
            ),
            ("OUTPUT", format!("{}", st.tool_lines), "log line(s)".to_string(), t.text),
            ("ELAPSED", format_mmss(elapsed_secs as u64), "wall time".to_string(), t.safe),
        ]
    };

    for (i, (lbl, val, sub, col)) in card_specs.iter().enumerate() {
        let cx = pad + i as i32 * (card_w + gap);
        let cw = if i == 3 { w - pad - cx } else { card_w };
        if let Some(ref g) = gp {
            g.fill_draw_round_rect(
                cx,
                cards_y,
                cw,
                cards_h,
                scale(10, d),
                to_argb(t.card_bg, t.card_alpha),
                to_argb(t.border, t.border_alpha),
                1.0,
            );
            g.fill_round_rect(
                cx + scale(12, d),
                cards_y + 1,
                cw - scale(24, d),
                scale(3, d),
                2,
                to_argb(*col, 220),
            );
        }
        let cp = scale(12, d);
        draw_txt(
            mem_dc,
            lbl,
            RECT { left: cx + cp, top: cards_y + scale(7, d), right: cx + cw - cp, bottom: cards_y + scale(21, d) },
            st.font_small,
            t.muted,
            DT_LEFT | DT_SINGLELINE,
        );
        draw_txt(
            mem_dc,
            val,
            RECT { left: cx + cp, top: cards_y + scale(20, d), right: cx + cw - cp, bottom: cards_y + scale(42, d) },
            st.font_kpi,
            *col,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_txt(
            mem_dc,
            sub,
            RECT { left: cx + cp, top: cards_y + scale(42, d), right: cx + cw - cp, bottom: cards_y + cards_h - scale(4, d) },
            st.font_small,
            t.text_soft,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    // Current path glass card
    let cur_y = scale(214, d);
    let cur_h = scale(40, d);
    if let Some(ref g) = gp {
        g.fill_draw_round_rect(
            pad,
            cur_y,
            w - 2 * pad,
            cur_h,
            scale(9, d),
            to_argb(t.card_bg, t.card_alpha),
            to_argb(t.border, t.border_alpha),
            1.0,
        );
    }
    draw_txt(
        mem_dc,
        "ACTIVE",
        RECT { left: pad + scale(12, d), top: cur_y + scale(4, d), right: w - pad, bottom: cur_y + scale(18, d) },
        st.font_small,
        accent,
        DT_LEFT | DT_SINGLELINE,
    );
    let cur_txt = if st.current_item.is_empty() {
        if st.finished { "Idle — operation closed." } else { "Preparing..." }
    } else {
        st.current_item.as_str()
    };
    draw_txt(
        mem_dc,
        cur_txt,
        RECT { left: pad + scale(12, d), top: cur_y + scale(18, d), right: w - pad - scale(12, d), bottom: cur_y + cur_h - scale(4, d) },
        st.font_mono,
        t.text,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS,
    );

    // Log card frame
    let btn_h = scale(34, d);
    let btn_y = h - pad - btn_h;
    let lf_y = scale(264, d);
    let lf_h = btn_y - scale(14, d) - lf_y;
    if let Some(ref g) = gp {
        g.fill_draw_round_rect(
            pad,
            lf_y,
            w - 2 * pad,
            lf_h,
            scale(10, d),
            to_argb(t.list_bg, 225),
            to_argb(t.border, t.border_alpha),
            1.0,
        );
    }
    draw_txt(
        mem_dc,
        "REAL-TIME LOG",
        RECT { left: pad + scale(12, d), top: lf_y + scale(6, d), right: w - pad - scale(120, d), bottom: lf_y + scale(22, d) },
        st.font_small,
        t.muted,
        DT_LEFT | DT_SINGLELINE,
    );
    draw_txt(
        mem_dc,
        &format!("{} lines", st.log_line_count),
        RECT { left: w - pad - scale(130, d), top: lf_y + scale(6, d), right: w - pad - scale(12, d), bottom: lf_y + scale(22, d) },
        st.font_small,
        t.muted,
        DT_RIGHT | DT_SINGLELINE,
    );

    drop(gp);
    BitBlt(hdc_screen, 0, 0, w, h, mem_dc, 0, 0, 0x00CC_0020);
    SelectObject(mem_dc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem_dc);
}

unsafe fn draw_modal_button(st: &ModalState, dis: &DRAWITEMSTRUCT) {
    let d = st.dpi;
    let hdc = dis.hDC;
    let rc = dis.rcItem;
    let id = dis.CtlID as u16;
    let disabled = (dis.itemState & ODS_DISABLED) != 0;
    let pressed = (dis.itemState & ODS_SELECTED) != 0;
    let t = &st.theme;

    let (base, brd, fg) = match id {
        IDC_PM_STOP => (blend_color(t.bg_bot, t.crit, 0.28), t.crit, t.text),
        IDC_PM_RESCAN => (blend_color(t.bg_bot, t.accent, 0.65), t.accent, 0x00FF_FFFF),
        IDC_PM_CLOSE => {
            let acc = if st.has_fatal_error { t.cond } else { t.safe };
            (blend_color(t.bg_bot, acc, 0.35), acc, t.text)
        }
        _ => (t.card_alt, t.border, t.text),
    };

    let bg = if disabled {
        t.solid_card()
    } else if pressed {
        darken(base, 0.2)
    } else {
        base
    };
    let bcol = if disabled { to_argb(t.border, 70) } else { to_argb(brd, 210) };
    let tcol = if disabled { t.muted } else { fg };

    if let Some(g) = GpCanvas::from_hdc(hdc) {
        g.fill_rect_argb(rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, to_argb(t.bg_bot, 255));
        g.fill_draw_round_rect(
            rc.left + 1,
            rc.top + 1,
            (rc.right - rc.left - 2).max(2),
            (rc.bottom - rc.top - 2).max(2),
            scale(8, d),
            to_argb(bg, 235),
            bcol,
            1.1,
        );
    }
    let label = get_text(dis.hwndItem);
    draw_txt(
        hdc,
        &label,
        rc,
        if id == IDC_PM_COPY { st.font_ui } else { st.font_bold },
        tcol,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
}
