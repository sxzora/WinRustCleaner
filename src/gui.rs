#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use crate::actions::{
    append_audit_log, describe_cleanup_behavior, dry_run_targets, inspect_path_preview,
    is_hard_blocked_path, launch_uninstaller, ActionExecutionResult,
};
use crate::activity::build_audit_report;
use crate::gfx::{pick_color_dialog, GdiplusSession, GpCanvas, IconKind};
use crate::progress_modal::{run_progress_modal, ProgressJob, ProgressOutcome};
use crate::report::write_html_report;
use crate::scanner::{run_scan, ScanConfig};
use crate::theme::{
    blend_color, darken, lighten, load_theme_state, save_theme_state, to_argb, ThemePalette,
    ThemeState, UiLang, THEME_PRESETS,
};
use crate::types::{
    format_age_lang, format_bytes_lang, format_unix_date, AuditReport, DriveInfo, ScanProgress,
    Verdict,
};
use crate::win32::{
    browse_for_folder, enumerate_drives, format_drive_combo_label_lang, is_process_elevated,
    open_file_default, relaunch_as_admin, set_clipboard_text, shell_empty_recycle_bin,
    shell_open_in_explorer, to_wide_null,
};
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

const CW_USEDEFAULT: i32 = 0x8000_0000u32 as i32;
const WS_POPUP: u32 = 0x8000_0000;
const WS_THICKFRAME: u32 = 0x0004_0000;
const WS_MINIMIZEBOX: u32 = 0x0002_0000;
const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_TABSTOP: u32 = 0x0001_0000;
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const WS_SYSMENU: u32 = 0x0008_0000;

const BS_OWNERDRAW: u32 = 0x0000_000B;
const ES_MULTILINE: u32 = 0x0004;
const ES_READONLY: u32 = 0x0800;
const ES_AUTOVSCROLL: u32 = 0x0040;
const ES_AUTOHSCROLL: u32 = 0x0080;

const LVS_REPORT: u32 = 0x0001;
const LVS_SHOWSELALWAYS: u32 = 0x0008;
const LVS_EX_FULLROWSELECT: u32 = 0x0000_0020;
const LVS_EX_CHECKBOXES: u32 = 0x0000_0004;
const LVS_EX_DOUBLEBUFFER: u32 = 0x0001_0000;
const LVSIL_SMALL: i32 = 1;
const ILC_COLOR32: u32 = 0x0020;

const PBS_MARQUEE: u32 = 0x08;
const PBM_SETMARQUEE: u32 = 0x0400 + 10;
const EM_SETCUEBANNER: u32 = 0x1501;

const TTS_ALWAYSTIP: u32 = 0x01;
const TTS_NOPREFIX: u32 = 0x02;
const TTF_IDISHWND: u32 = 0x0001;
const TTF_SUBCLASS: u32 = 0x0010;
const TTDT_INITIAL: usize = 3;
const TTM_ACTIVATE: u32 = 0x0400 + 1;
const TTM_SETDELAYTIME: u32 = 0x0400 + 3;
const TTM_SETMAXTIPWIDTH: u32 = 0x0400 + 24;
const TTM_ADDTOOLW: u32 = 0x0400 + 50;
const TTM_NEWTOOLRECTW: u32 = 0x0400 + 52;

const TIP_ID_DRIVE: usize = 9001;
const TIP_ID_EXACT: usize = 9002;
const TIP_ID_VERDICT: usize = 9003;

const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_GETMINMAXINFO: u32 = 0x0024;
const WM_DRAWITEM: u32 = 0x002B;
const WM_MEASUREITEM: u32 = 0x002C;
const WM_SETFONT: u32 = 0x0030;
const WM_NOTIFY: u32 = 0x004E;
const WM_NCCALCSIZE: u32 = 0x0083;
const WM_NCHITTEST: u32 = 0x0084;
const WM_KEYDOWN: u32 = 0x0100;
const WM_COMMAND: u32 = 0x0111;
const WM_CTLCOLOREDIT: u32 = 0x0133;
const WM_CTLCOLORLISTBOX: u32 = 0x0134;
const WM_CTLCOLORBTN: u32 = 0x0135;
const WM_CTLCOLORSTATIC: u32 = 0x0138;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_MOUSELEAVE: u32 = 0x02A3;
const WM_DPICHANGED: u32 = 0x02E0;
const WM_APP: u32 = 0x8000;
const WM_APP_PROGRESS: u32 = WM_APP + 1;
const WM_APP_SCAN_DONE: u32 = WM_APP + 2;
const WM_APP_PREVIEW_DONE: u32 = WM_APP + 5;

const ODT_MENU: u32 = 1;
const MF_OWNERDRAW: u32 = 0x0100;
const MIM_BACKGROUND: u32 = 0x0000_0002;
const MIM_STYLE: u32 = 0x0000_0010;
const MNS_NOCHECK: u32 = 0x8000_0000;
const TPM_LEFTALIGN: u32 = 0x0000;
const TPM_TOPALIGN: u32 = 0x0000;
const TPM_NONOTIFY: u32 = 0x0080;
const TPM_RETURNCMD: u32 = 0x0100;
const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;

const HTCLIENT: isize = 1;
const HTCAPTION: isize = 2;
const HTLEFT: isize = 10;
const HTRIGHT: isize = 11;
const HTTOP: isize = 12;
const HTTOPLEFT: isize = 13;
const HTTOPRIGHT: isize = 14;
const HTBOTTOM: isize = 15;
const HTBOTTOMLEFT: isize = 16;
const HTBOTTOMRIGHT: isize = 17;
const TME_LEAVE: u32 = 0x0000_0002;
const MONITOR_DEFAULTTONEAREST: u32 = 2;

const EN_CHANGE: u16 = 0x0300;
const BN_CLICKED: u16 = 0;

const LVM_FIRST: u32 = 0x1000;
const LVM_SETBKCOLOR: u32 = LVM_FIRST + 1;
const LVM_SETIMAGELIST: u32 = LVM_FIRST + 3;
const LVM_DELETEALLITEMS: u32 = LVM_FIRST + 9;
const LVM_GETNEXTITEM: u32 = LVM_FIRST + 12;
const LVM_DELETECOLUMN: u32 = LVM_FIRST + 28;
const LVM_SETCOLUMNWIDTH: u32 = LVM_FIRST + 30;
const LVM_GETHEADER: u32 = LVM_FIRST + 31;
const LVM_SETTEXTCOLOR: u32 = LVM_FIRST + 36;
const LVM_SETTEXTBKCOLOR: u32 = LVM_FIRST + 38;
const LVM_SETITEMSTATE: u32 = LVM_FIRST + 43;
const LVM_GETITEMSTATE: u32 = LVM_FIRST + 44;
const LVM_SETEXTENDEDLISTVIEWSTYLE: u32 = LVM_FIRST + 54;
const LVM_INSERTITEMW: u32 = LVM_FIRST + 77;
const LVM_INSERTCOLUMNW: u32 = LVM_FIRST + 97;
const LVM_SETITEMTEXTW: u32 = LVM_FIRST + 116;
const LVIS_STATEIMAGEMASK: u32 = 0xF000;
const LVNI_SELECTED: usize = 0x0002;
const LVIS_SELECTED: u32 = 0x0002;

const LVN_FIRST: u32 = 0u32.wrapping_sub(100);
const LVN_ITEMCHANGED: u32 = LVN_FIRST.wrapping_sub(1);
const LVN_COLUMNCLICK: u32 = LVN_FIRST.wrapping_sub(8);
const NM_DBLCLK: u32 = 0u32.wrapping_sub(3);
const NM_CUSTOMDRAW: u32 = 0u32.wrapping_sub(12);

const CDDS_PREPAINT: u32 = 0x0000_0001;
const CDDS_ITEM: u32 = 0x0001_0000;
const CDDS_ITEMPREPAINT: u32 = CDDS_ITEM | CDDS_PREPAINT;
const CDDS_SUBITEM: u32 = 0x0002_0000;
const CDRF_DODEFAULT: isize = 0;
const CDRF_NEWFONT: isize = 0x0000_0002;
const CDRF_SKIPDEFAULT: isize = 0x0000_0004;
const CDRF_NOTIFYITEMDRAW: isize = 0x0000_0020;
const CDRF_NOTIFYSUBITEMDRAW: isize = 0x0000_0020;

const HDM_GETITEMW: u32 = 0x1200 + 11;
const HDI_TEXT: u32 = 0x0002;
const HDI_FORMAT: u32 = 0x0004;
const HDF_RIGHT: i32 = 0x0001;

const LVCF_FMT: u32 = 0x0001;
const LVCF_WIDTH: u32 = 0x0002;
const LVCF_TEXT: u32 = 0x0004;
const LVCFMT_LEFT: i32 = 0;
const LVCFMT_RIGHT: i32 = 1;
const LVIF_TEXT: u32 = 0x0001;
const LVIF_PARAM: u32 = 0x0004;
const LVIF_STATE: u32 = 0x0008;

const ICC_LISTVIEW_CLASSES: u32 = 0x0000_0001;
const ICC_BAR_CLASSES: u32 = 0x0000_0004;
const ICC_TAB_CLASSES: u32 = 0x0000_0008;
const ICC_PROGRESS_CLASS: u32 = 0x0000_0020;
const ICC_STANDARD_CLASSES: u32 = 0x0000_4000;

const MB_OK: u32 = 0x0000_0000;
const MB_YESNO: u32 = 0x0000_0004;
const MB_ICONINFORMATION: u32 = 0x0000_0040;
const MB_ICONWARNING: u32 = 0x0000_0030;
const MB_ICONERROR: u32 = 0x0000_0010;
const MB_ICONQUESTION: u32 = 0x0000_0020;
const IDYES: i32 = 6;

const SW_SHOW: i32 = 5;
const SW_HIDE: i32 = 0;
const SW_MINIMIZE: i32 = 6;
const SW_MAXIMIZE: i32 = 3;
const SW_RESTORE: i32 = 9;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_FRAMECHANGED: u32 = 0x0020;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOSIZE: u32 = 0x0001;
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
const DT_WORDBREAK: u32 = 0x0010;
const DT_SINGLELINE: u32 = 0x0020;
const DT_NOPREFIX: u32 = 0x0800;
const DT_END_ELLIPSIS: u32 = 0x8000;

const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWCP_ROUND: u32 = 2;

const VK_K: usize = 0x4B;
const VK_CONTROL: i32 = 0x11;

const IDC_BTN_BROWSE: u16 = 102;
const IDC_BTN_SCAN: u16 = 103;
const IDC_BTN_HTML: u16 = 106;
const IDC_BTN_REFRESH_DRIVES: u16 = 107;
const IDC_PROGRESS: u16 = 109;
const IDC_EDIT_SEARCH: u16 = 111;
const IDC_BTN_SELECT_SAFE: u16 = 112;
const IDC_BTN_UNCHECK_ALL: u16 = 113;
const IDC_LISTVIEW: u16 = 115;
const IDC_EDIT_DETAIL: u16 = 116;
const IDC_BTN_DRYRUN: u16 = 117;
const IDC_BTN_RECYCLE: u16 = 118;
const IDC_BTN_PURGE_DIRECT: u16 = 119;
const IDC_BTN_EXPLORER: u16 = 120;
const IDC_BTN_COPY: u16 = 121;
const IDC_BTN_UNINSTALL: u16 = 122;

const NAV_OVERVIEW: usize = 0;
const NAV_FINDINGS: usize = 1;
const NAV_TOP_DIRS: usize = 2;
const NAV_DORMANT: usize = 3;
const NAV_TOP_FILES: usize = 4;
const NAV_APPS: usize = 5;
const NAV_TOOLS: usize = 6;
const NAV_LOGS: usize = 7;
const NAV_PERSONALIZE: usize = 8;
const NAV_ABOUT: usize = 9;
const NAV_COUNT: usize = 10;

const SWATCH_COUNT: usize = 7;

#[repr(C)]
struct MARGINS {
    cxLeftWidth: i32,
    cxRightWidth: i32,
    cyTopHeight: i32,
    cyBottomHeight: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct RECT {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl RECT {
    fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }
    fn w(&self) -> i32 {
        (self.right - self.left).max(0)
    }
    fn h(&self) -> i32 {
        (self.bottom - self.top).max(0)
    }
}

#[repr(C)]
#[derive(Default)]
struct POINT {
    x: i32,
    y: i32,
}

#[repr(C)]
struct MONITORINFO {
    cbSize: u32,
    rcMonitor: RECT,
    rcWork: RECT,
    dwFlags: u32,
}

#[repr(C)]
struct TRACKMOUSEEVENT {
    cbSize: u32,
    dwFlags: u32,
    hwndTrack: isize,
    dwHoverTime: u32,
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
struct MEASUREITEMSTRUCT {
    CtlType: u32,
    CtlID: u32,
    itemID: u32,
    itemWidth: u32,
    itemHeight: u32,
    itemData: usize,
}

#[repr(C)]
struct MENUINFO {
    cbSize: u32,
    fMask: u32,
    dwStyle: u32,
    cyMax: u32,
    hbrBack: isize,
    dwContextHelpID: u32,
    dwMenuData: usize,
}

#[repr(C)]
struct BITMAPINFOHEADER {
    biSize: u32,
    biWidth: i32,
    biHeight: i32,
    biPlanes: u16,
    biBitCount: u16,
    biCompression: u32,
    biSizeImage: u32,
    biXPelsPerMeter: i32,
    biYPelsPerMeter: i32,
    biClrUsed: u32,
    biClrImportant: u32,
}

#[repr(C)]
struct BITMAPINFO {
    bmiHeader: BITMAPINFOHEADER,
    bmiColors: [u32; 1],
}

#[repr(C)]
struct MINMAXINFO {
    ptReserved: POINT,
    ptMaxSize: POINT,
    ptMaxPosition: POINT,
    ptMinTrackSize: POINT,
    ptMaxTrackSize: POINT,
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

#[repr(C)]
struct INITCOMMONCONTROLSEX {
    dwSize: u32,
    dwICC: u32,
}

#[repr(C)]
struct NMHDR {
    hwndFrom: isize,
    idFrom: usize,
    code: u32,
}

#[repr(C)]
struct NMLISTVIEW {
    hdr: NMHDR,
    iItem: i32,
    iSubItem: i32,
    uNewState: u32,
    uOldState: u32,
    uChanged: u32,
    ptAction: POINT,
    lParam: isize,
}

#[repr(C)]
struct NMCUSTOMDRAW {
    hdr: NMHDR,
    dwDrawStage: u32,
    hdc: isize,
    rc: RECT,
    dwItemSpec: usize,
    uItemState: u32,
    lItemlParam: isize,
}

#[repr(C)]
struct NMLVCUSTOMDRAW {
    nmcd: NMCUSTOMDRAW,
    clrText: u32,
    clrTextBk: u32,
    iSubItem: i32,
    dwItemType: u32,
    clrFace: u32,
    iIconEffect: i32,
    iIconPhase: i32,
    iPartId: i32,
    iStateId: i32,
    rcText: RECT,
    uAlign: u32,
}

#[repr(C)]
struct LVCOLUMNW {
    mask: u32,
    fmt: i32,
    cx: i32,
    pszText: *mut u16,
    cchTextMax: i32,
    iSubItem: i32,
    iImage: i32,
    iOrder: i32,
    cxMin: i32,
    cxDefault: i32,
    cxIdeal: i32,
}

#[repr(C)]
struct LVITEMW {
    mask: u32,
    iItem: i32,
    iSubItem: i32,
    state: u32,
    stateMask: u32,
    pszText: *mut u16,
    cchTextMax: i32,
    iImage: i32,
    lParam: isize,
    iIndent: i32,
    iGroupId: i32,
    cColumns: u32,
    puColumns: *mut u32,
    piColFmt: *mut i32,
    iGroup: i32,
}

#[repr(C)]
struct HDITEMW {
    mask: u32,
    cxy: i32,
    pszText: *mut u16,
    hbm: isize,
    cchTextMax: i32,
    fmt: i32,
    lParam: isize,
    iImage: i32,
    iOrder: i32,
    type_: u32,
    pvFilter: *mut c_void,
    state: u32,
}

#[repr(C)]
struct TTTOOLINFOW {
    cbSize: u32,
    uFlags: u32,
    hwnd: isize,
    uId: usize,
    rect: RECT,
    hinst: isize,
    lpszText: *mut u16,
    lParam: isize,
    lpReserved: *mut c_void,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
}

#[link(name = "user32")]
extern "system" {
    fn SetProcessDpiAwarenessContext(value: isize) -> i32;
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
    fn IsZoomed(hWnd: isize) -> i32;
    fn GetMessageW(lpMsg: *mut MSG, hWnd: isize, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
    fn TranslateMessage(lpMsg: *const MSG) -> i32;
    fn DispatchMessageW(lpMsg: *const MSG) -> isize;
    fn PostQuitMessage(nExitCode: i32);
    fn PostMessageW(hWnd: isize, Msg: u32, wParam: usize, lParam: isize) -> i32;
    fn SendMessageW(hWnd: isize, Msg: u32, wParam: usize, lParam: isize) -> isize;
    fn SetWindowTextW(hWnd: isize, lpString: *const u16) -> i32;
    fn GetWindowTextLengthW(hWnd: isize) -> i32;
    fn GetWindowTextW(hWnd: isize, lpString: *mut u16, nMaxCount: i32) -> i32;
    fn EnableWindow(hWnd: isize, bEnable: i32) -> i32;
    fn MoveWindow(hWnd: isize, X: i32, Y: i32, nWidth: i32, nHeight: i32, bRepaint: i32) -> i32;
    fn SetWindowPos(
        hWnd: isize,
        hWndInsertAfter: isize,
        X: i32,
        Y: i32,
        cx: i32,
        cy: i32,
        uFlags: u32,
    ) -> i32;
    fn GetClientRect(hWnd: isize, lpRect: *mut RECT) -> i32;
    fn GetWindowRect(hWnd: isize, lpRect: *mut RECT) -> i32;
    fn ScreenToClient(hWnd: isize, lpPoint: *mut POINT) -> i32;
    fn ClientToScreen(hWnd: isize, lpPoint: *mut POINT) -> i32;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(hMenu: isize, uFlags: u32, uIDNewItem: usize, lpNewItem: *const u16) -> i32;
    fn TrackPopupMenu(
        hMenu: isize,
        uFlags: u32,
        x: i32,
        y: i32,
        nReserved: i32,
        hWnd: isize,
        prcRect: *const RECT,
    ) -> i32;
    fn DestroyMenu(hMenu: isize) -> i32;
    fn SetMenuInfo(hmenu: isize, lpcmi: *const MENUINFO) -> i32;
    fn LoadCursorW(hInstance: isize, lpCursorName: *const u16) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn MessageBoxW(hWnd: isize, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
    fn DestroyWindow(hWnd: isize) -> i32;
    fn BeginPaint(hWnd: isize, lpPaint: *mut PAINTSTRUCT) -> isize;
    fn EndPaint(hWnd: isize, lpPaint: *const PAINTSTRUCT) -> i32;
    fn InvalidateRect(hWnd: isize, lpRect: *const RECT, bErase: i32) -> i32;
    fn DrawTextW(hdc: isize, lpchText: *const u16, cchText: i32, lprc: *mut RECT, format: u32) -> i32;
    fn SetFocus(hWnd: isize) -> isize;
    fn GetKeyState(nVirtKey: i32) -> i16;
    fn TrackMouseEvent(lpEventTrack: *mut TRACKMOUSEEVENT) -> i32;
    fn FillRect(hDC: isize, lprc: *const RECT, hbr: isize) -> i32;
    fn MonitorFromWindow(hwnd: isize, dwFlags: u32) -> isize;
    fn GetMonitorInfoW(hMonitor: isize, lpmi: *mut MONITORINFO) -> i32;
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
    fn CreateDIBSection(
        hdc: isize,
        pbmi: *const BITMAPINFO,
        usage: u32,
        ppvBits: *mut *mut c_void,
        hSection: isize,
        offset: u32,
    ) -> isize;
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

type SubclassProc =
    unsafe extern "system" fn(isize, u32, usize, isize, usize, usize) -> isize;

#[link(name = "comctl32")]
extern "system" {
    fn InitCommonControlsEx(picce: *const INITCOMMONCONTROLSEX) -> i32;
    fn ImageList_Create(cx: i32, cy: i32, flags: u32, cInitial: i32, cGrow: i32) -> isize;
    fn ImageList_Destroy(himl: isize) -> i32;
    fn SetWindowSubclass(
        hWnd: isize,
        pfnSubclass: SubclassProc,
        uIdSubclass: usize,
        dwRefData: usize,
    ) -> i32;
    fn DefSubclassProc(hWnd: isize, uMsg: u32, wParam: usize, lParam: isize) -> isize;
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
    fn DwmExtendFrameIntoClientArea(hwnd: isize, pMarInset: *const MARGINS) -> i32;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PresetTool {
    CleanTempAll,
    CleanGpuAndBrowserCaches,
    CleanWindowsUpdateCache,
    EmptyRecycleBin,
    DismAnalyze,
    DismCleanup,
    EnumDriversPnp,
    HiberOff,
    HiberReduced,
    HiberOn,
    WslList,
    WslShutdown,
    OpenCleanMgr,
}

#[derive(Clone)]
struct RowEntry {
    checked: bool,
    cols: Vec<String>,
    verdict: Verdict,
    title: String,
    category: String,
    age_label: String,
    file_count: u64,
    path: String,
    why: String,
    action_hint: String,
    installed_match: String,
    detail_plain: String,
    size_bytes: u64,
    age_ts: u64,
    uninstall_cmd: String,
    preset: Option<PresetTool>,
}

struct SelectionStats {
    checked_count: usize,
    checked_bytes: u64,
    safe_count: usize,
    cond_count: usize,
    user_count: usize,
    crit_count: usize,
    blocked_count: usize,
    all_safe: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HoverTarget {
    None,
    CaptionMin,
    CaptionMax,
    CaptionClose,
    Nav(usize),
    AdminBadge,
    DriveDropdown,
    ExactToggle,
    VerdictDropdown,
    ThemeCard(usize),
    Swatch(usize),
    LangEn,
    LangFr,
    ResetTheme,
    QuickScan,
    QuickSafe,
    QuickTheme,
    AboutGitHub,
    AboutLog,
    AboutCleanMgr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingPopup {
    None,
    Drive,
    Verdict,
}

struct Controls {
    btn_browse: isize,
    btn_scan: isize,
    btn_html: isize,
    btn_refresh_drives: isize,
    progress: isize,
    edit_search: isize,
    btn_select_safe: isize,
    btn_uncheck_all: isize,
    listview: isize,
    edit_detail: isize,
    btn_dryrun: isize,
    btn_recycle: isize,
    btn_purge_direct: isize,
    btn_explorer: isize,
    btn_copy: isize,
    btn_uninstall: isize,
    tooltip: isize,
}

struct LayoutRects {
    sidebar: RECT,
    brand_card: RECT,
    search_pill: RECT,
    nav_items: [RECT; NAV_COUNT],
    admin_pill: RECT,
    cap_min: RECT,
    cap_max: RECT,
    cap_close: RECT,
    header_drag: RECT,
    content: RECT,
    drive_pill: RECT,
    exact_toggle: RECT,
    verdict_pill: RECT,
    // Overview
    ov_hero: RECT,
    ov_kpis: [RECT; 4],
    ov_cat_card: RECT,
    ov_act_card: RECT,
    ov_quick_btns: [RECT; 3],
    // List view frames
    lv_frame: RECT,
    sel_banner: RECT,
    inspector_card: RECT,
    preview_frame: RECT,
    // Personalization
    style_card: RECT,
    theme_cards: [RECT; THEME_PRESETS.len()],
    colors_card: RECT,
    swatch_rects: [RECT; SWATCH_COUNT],
    lang_card: RECT,
    lang_en_btn: RECT,
    lang_fr_btn: RECT,
    reset_theme_btn: RECT,
    // About
    about_card: RECT,
    about_btns: [RECT; 3],
}

impl Default for LayoutRects {
    fn default() -> Self {
        Self {
            sidebar: RECT::default(),
            brand_card: RECT::default(),
            search_pill: RECT::default(),
            nav_items: [RECT::default(); NAV_COUNT],
            admin_pill: RECT::default(),
            cap_min: RECT::default(),
            cap_max: RECT::default(),
            cap_close: RECT::default(),
            header_drag: RECT::default(),
            content: RECT::default(),
            drive_pill: RECT::default(),
            exact_toggle: RECT::default(),
            verdict_pill: RECT::default(),
            ov_hero: RECT::default(),
            ov_kpis: [RECT::default(); 4],
            ov_cat_card: RECT::default(),
            ov_act_card: RECT::default(),
            ov_quick_btns: [RECT::default(); 3],
            lv_frame: RECT::default(),
            sel_banner: RECT::default(),
            inspector_card: RECT::default(),
            preview_frame: RECT::default(),
            style_card: RECT::default(),
            theme_cards: [RECT::default(); THEME_PRESETS.len()],
            colors_card: RECT::default(),
            swatch_rects: [RECT::default(); SWATCH_COUNT],
            lang_card: RECT::default(),
            lang_en_btn: RECT::default(),
            lang_fr_btn: RECT::default(),
            reset_theme_btn: RECT::default(),
            about_card: RECT::default(),
            about_btns: [RECT::default(); 3],
        }
    }
}

struct AppState {
    hwnd: isize,
    dpi: u32,
    theme_state: ThemeState,
    elevated: bool,
    font_ui: isize,
    font_bold: isize,
    font_h1: isize,
    font_h2: isize,
    font_kpi: isize,
    font_small: isize,
    font_mono: isize,
    br_bg: isize,
    br_input: isize,
    br_list: isize,
    br_card: isize,
    bg_dc: isize,
    bg_bmp: isize,
    bg_bits: *mut u8,
    bg_w: i32,
    bg_h: i32,
    row_imagelist: isize,
    ctrls: Controls,
    rects: LayoutRects,
    drives: Vec<DriveInfo>,
    selected_drive_idx: usize,
    custom_path: Option<String>,
    exact_winsxs: bool,
    popup_items: Vec<(String, bool)>,
    report: Option<AuditReport>,
    is_scanning: bool,
    is_busy_action: bool,
    scan_progress_text: String,
    cancel_flag: Option<Arc<AtomicBool>>,
    active_nav: usize,
    hover: HoverTarget,
    tracking_mouse: bool,
    verdict_filter: usize,
    search_text: String,
    visible_rows: Vec<RowEntry>,
    selected_idx: Option<usize>,
    sort_col: usize,
    sort_desc: bool,
    is_populating: bool,
    action_logs: Vec<String>,
    last_tool_output: String,
    show_result_in_preview: bool,
    preview_seq: Arc<AtomicU64>,
    last_preview_path: String,
}

fn tr(lang: UiLang, en: &'static str, fr: &'static str) -> &'static str {
    match lang {
        UiLang::En => en,
        UiLang::Fr => fr,
    }
}

fn scale(px: i32, dpi: u32) -> i32 {
    (px * dpi as i32 + 48) / 96
}

fn set_text(hwnd: isize, text: &str) {
    let w = to_wide_null(text);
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

fn msgbox(hwnd: isize, title: &str, body: &str, flags: u32) -> i32 {
    let wt = to_wide_null(title);
    let wb = to_wide_null(body);
    unsafe { MessageBoxW(hwnd, wb.as_ptr(), wt.as_ptr(), flags) }
}

fn create_font(dpi: u32, face: &str, pt: i32, weight: i32) -> isize {
    let height = -((pt * dpi as i32 + 36) / 72);
    let wface = to_wide_null(face);
    let f = unsafe { CreateFontW(height, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, wface.as_ptr()) };
    if f == 0 {
        unsafe { GetStockObject(DEFAULT_GUI_FONT) }
    } else {
        f
    }
}

unsafe fn draw_txt(hdc: isize, text: &str, rc: RECT, font: isize, color: u32, flags: u32) {
    let old_f = SelectObject(hdc, font);
    SetTextColor(hdc, color);
    SetBkMode(hdc, TRANSPARENT_BK);
    let mut r = rc;
    let w = to_wide_null(text);
    DrawTextW(hdc, w.as_ptr(), -1, &mut r, flags | DT_NOPREFIX);
    SelectObject(hdc, old_f);
}

unsafe fn apply_dwm_frame(hwnd: isize, t: &ThemePalette) {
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
    let margins = MARGINS {
        cxLeftWidth: 1,
        cxRightWidth: 1,
        cyTopHeight: 1,
        cyBottomHeight: 1,
    };
    let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);
}

const BAYER4: [[i16; 4]; 4] = [
    [0, 8, 2, 10],
    [12, 4, 14, 6],
    [3, 11, 1, 9],
    [15, 7, 13, 5],
];

unsafe fn rebuild_backdrop_cache(st: &mut AppState, force: bool) {
    let mut rc = RECT::default();
    GetClientRect(st.hwnd, &mut rc);
    let w = rc.w().max(1);
    let h = rc.h().max(1);
    if !force && st.bg_dc != 0 && st.bg_w == w && st.bg_h == h {
        return;
    }
    if st.bg_dc != 0 {
        DeleteDC(st.bg_dc);
        st.bg_dc = 0;
    }
    if st.bg_bmp != 0 {
        DeleteObject(st.bg_bmp);
        st.bg_bmp = 0;
    }
    st.bg_bits = ptr::null_mut();

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h, // top-down
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [0],
    };
    let mut bits: *mut c_void = ptr::null_mut();
    let dc = CreateCompatibleDC(0);
    let bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut bits, 0, 0);
    if dc == 0 || bmp == 0 || bits.is_null() {
        if bmp != 0 { DeleteObject(bmp); }
        if dc != 0 { DeleteDC(dc); }
        return;
    }
    SelectObject(dc, bmp);
    if let Some(g) = GpCanvas::from_hdc(dc) {
        g.draw_ambient_backdrop(w, h, &st.theme_state.palette);
    }
    // 4x4 ordered Bayer dithering (+/-1 LSB) to eliminate dark gradient banding
    let px_ptr = bits as *mut u8;
    for y in 0..h {
        let row_off = (y as usize) * (w as usize) * 4;
        let brow = &BAYER4[(y as usize) & 3];
        for x in 0..w {
            let off = row_off + (x as usize) * 4;
            let bval = brow[(x as usize) & 3];
            let d = if bval < 4 { -1i16 } else if bval >= 12 { 1i16 } else { 0i16 };
            if d != 0 {
                let b = (*px_ptr.add(off) as i16 + d).clamp(0, 255) as u8;
                let g = (*px_ptr.add(off + 1) as i16 + d).clamp(0, 255) as u8;
                let r = (*px_ptr.add(off + 2) as i16 + d).clamp(0, 255) as u8;
                *px_ptr.add(off) = b;
                *px_ptr.add(off + 1) = g;
                *px_ptr.add(off + 2) = r;
            }
        }
    }
    st.bg_dc = dc;
    st.bg_bmp = bmp;
    st.bg_bits = px_ptr;
    st.bg_w = w;
    st.bg_h = h;
}

unsafe fn rebuild_theme_resources(st: &mut AppState) {
    let t = st.theme_state.palette;
    for b in [st.br_bg, st.br_input, st.br_list, st.br_card] {
        if b != 0 {
            DeleteObject(b);
        }
    }
    st.br_bg = CreateSolidBrush(t.solid_sidebar());
    st.br_input = CreateSolidBrush(t.input_bg);
    st.br_list = CreateSolidBrush(t.list_bg);
    st.br_card = CreateSolidBrush(t.solid_card());

    apply_dwm_frame(st.hwnd, &t);
    rebuild_backdrop_cache(st, true);

    let theme_name = to_wide_null(if t.is_light { "Explorer" } else { "DarkMode_Explorer" });
    let items_name = to_wide_null(if t.is_light { "ItemsView" } else { "DarkMode_ItemsView" });
    for ctrl in [st.ctrls.listview, st.ctrls.edit_detail, st.ctrls.edit_search] {
        let _ = SetWindowTheme(ctrl, theme_name.as_ptr(), ptr::null());
    }
    let hdr = SendMessageW(st.ctrls.listview, LVM_GETHEADER, 0, 0);
    if hdr != 0 {
        let _ = SetWindowTheme(hdr, items_name.as_ptr(), ptr::null());
    }
    SendMessageW(st.ctrls.listview, LVM_SETBKCOLOR, 0, t.list_bg as isize);
    SendMessageW(st.ctrls.listview, LVM_SETTEXTBKCOLOR, 0, t.list_bg as isize);
    SendMessageW(st.ctrls.listview, LVM_SETTEXTCOLOR, 0, t.text as isize);
    InvalidateRect(st.ctrls.listview, ptr::null(), 1);
    InvalidateRect(st.ctrls.edit_detail, ptr::null(), 1);
    InvalidateRect(st.ctrls.edit_search, ptr::null(), 1);
    InvalidateRect(st.hwnd, ptr::null(), 0);
}

fn nav_label(idx: usize, lang: UiLang) -> &'static str {
    match idx {
        NAV_OVERVIEW => tr(lang, "Overview", "Vue d'ensemble"),
        NAV_FINDINGS => tr(lang, "Recommendations", "Recommandations"),
        NAV_TOP_DIRS => tr(lang, "Largest folders", "Gros dossiers"),
        NAV_DORMANT => tr(lang, "Dormant folders", "Dormants"),
        NAV_TOP_FILES => tr(lang, "Largest files", "Gros fichiers"),
        NAV_APPS => tr(lang, "Apps & Prefetch", "Programmes"),
        NAV_TOOLS => tr(lang, "Windows Tools", "Outils Windows"),
        NAV_LOGS => tr(lang, "Logs & Diag", "Journal / Diag"),
        NAV_PERSONALIZE => tr(lang, "Personalization", "Personnalisation"),
        _ => tr(lang, "About", "A propos"),
    }
}

fn nav_icon(idx: usize) -> IconKind {
    match idx {
        NAV_OVERVIEW => IconKind::Overview,
        NAV_FINDINGS => IconKind::Shield,
        NAV_TOP_DIRS => IconKind::Folder,
        NAV_DORMANT => IconKind::Clock,
        NAV_TOP_FILES => IconKind::File,
        NAV_APPS => IconKind::Apps,
        NAV_TOOLS => IconKind::Tools,
        NAV_LOGS => IconKind::Logs,
        NAV_PERSONALIZE => IconKind::Palette,
        _ => IconKind::About,
    }
}

fn page_subtitle(idx: usize, lang: UiLang) -> &'static str {
    match idx {
        NAV_OVERVIEW => tr(
            lang,
            "Disk health • Activity breakdown • Quick actions",
            "Sante du disque • Activite • Actions rapides",
        ),
        NAV_FINDINGS => tr(
            lang,
            "Safe cleanup • Review • Protected OS • Real-time preview",
            "Nettoyage sur • A verifier • OS protege • Apercu reel",
        ),
        NAV_TOP_DIRS => tr(
            lang,
            "Heaviest directories sorted by real allocated size",
            "Dossiers les plus lourds tries par taille disque reelle",
        ),
        NAV_DORMANT => tr(
            lang,
            "Stale heavy directories unused for months",
            "Gros dossiers inactifs depuis plusieurs mois",
        ),
        NAV_TOP_FILES => tr(
            lang,
            "Largest individual files across the scanned drive",
            "Plus gros fichiers individuels sur le volume scanne",
        ),
        NAV_APPS => tr(
            lang,
            "Installed registry apps • Prefetch execution history",
            "Logiciels installes • Historique Prefetch",
        ),
        NAV_TOOLS => tr(
            lang,
            "One-click caches • DISM WinSxS • Drivers • Power • WSL2",
            "Caches 1-clic • DISM WinSxS • Pilotes • Energie • WSL2",
        ),
        NAV_LOGS => tr(
            lang,
            "Action history • Skipped junctions • Access errors",
            "Historique • Jonctions ignorees • Acces refuses",
        ),
        NAV_PERSONALIZE => tr(
            lang,
            "WinRust style • Your colors • Appearance • Language",
            "Style WinRust • Vos couleurs • Apparence • Langue",
        ),
        _ => tr(
            lang,
            "Zero-dependency native Rust disk analyzer",
            "Analyseur disque Rust natif sans dependance",
        ),
    }
}

fn is_list_nav(nav: usize) -> bool {
    (NAV_FINDINGS..=NAV_LOGS).contains(&nav)
}

fn nav_to_tab(nav: usize) -> usize {
    nav.saturating_sub(NAV_FINDINGS)
}

fn verdict_accent(t: &ThemePalette, v: Verdict) -> u32 {
    match v {
        Verdict::SafeToDelete => t.safe,
        Verdict::ConditionalReview => t.cond,
        Verdict::UserData => t.user,
        Verdict::CriticalDoNotTouch => t.crit,
    }
}

fn verdict_row_colors(t: &ThemePalette, v: Verdict, odd: bool) -> (u32, u32) {
    match v {
        Verdict::SafeToDelete => (t.safe_row(odd), t.safe),
        Verdict::ConditionalReview => (t.cond_row(odd), t.cond),
        Verdict::UserData => (t.user_row(odd), t.user),
        Verdict::CriticalDoNotTouch => (t.crit_row(odd), t.crit),
    }
}

fn compute_selection_stats(st: &AppState) -> SelectionStats {
    let mut stats = SelectionStats {
        checked_count: 0,
        checked_bytes: 0,
        safe_count: 0,
        cond_count: 0,
        user_count: 0,
        crit_count: 0,
        blocked_count: 0,
        all_safe: false,
    };
    for r in &st.visible_rows {
        if r.checked && !r.path.is_empty() {
            stats.checked_count += 1;
            stats.checked_bytes += r.size_bytes;
            if is_hard_blocked_path(&r.path).is_some() {
                stats.blocked_count += 1;
            }
            match r.verdict {
                Verdict::SafeToDelete => stats.safe_count += 1,
                Verdict::ConditionalReview => stats.cond_count += 1,
                Verdict::UserData => stats.user_count += 1,
                Verdict::CriticalDoNotTouch => stats.crit_count += 1,
            }
        }
    }
    stats.all_safe = stats.checked_count > 0
        && stats.safe_count == stats.checked_count
        && stats.blocked_count == 0;
    stats
}

pub fn run_gui(initial_path: Option<String>) {
    let _gdip = GdiplusSession::start();
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES
                | ICC_BAR_CLASSES
                | ICC_TAB_CLASSES
                | ICC_PROGRESS_CLASS
                | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);
    }

    let hinst = unsafe { GetModuleHandleW(ptr::null()) };
    let cls_name = to_wide_null("WinRustCleanerGlassWnd");
    let wnd_title = to_wide_null("WinRustCleaner");

    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: 0x0003,
        lpfnWndProc: wnd_proc,
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: 0,
        hCursor: unsafe { LoadCursorW(0, IDC_ARROW as *const u16) },
        hbrBackground: 0,
        lpszMenuName: ptr::null(),
        lpszClassName: cls_name.as_ptr(),
        hIconSm: 0,
    };

    unsafe {
        RegisterClassExW(&wc);
    }

    let initial_boxed = Box::new(initial_path);
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls_name.as_ptr(),
            wnd_title.as_ptr(),
            WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1380,
            840,
            0,
            0,
            hinst,
            Box::into_raw(initial_boxed) as *const c_void,
        )
    };

    if hwnd == 0 {
        return;
    }

    unsafe {
        SetWindowPos(hwnd, 0, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            if msg.message == WM_KEYDOWN
                && msg.wParam == VK_K
                && (GetKeyState(VK_CONTROL) as u16 & 0x8000) != 0
            {
                let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
                if !st_ptr.is_null() {
                    SetFocus((*st_ptr).ctrls.edit_search);
                    continue;
                }
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

pub fn run_gui_self_test() -> Result<(usize, usize), String> {
    let _gdip = GdiplusSession::start();
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES
                | ICC_BAR_CLASSES
                | ICC_TAB_CLASSES
                | ICC_PROGRESS_CLASS
                | ICC_STANDARD_CLASSES,
        };
        if InitCommonControlsEx(&icc) == 0 {
            return Err("InitCommonControlsEx failed".to_string());
        }
    }
    let hinst = unsafe { GetModuleHandleW(ptr::null()) };
    let cls_name = to_wide_null("WinRustCleanerGlassSelfTest");
    let wnd_title = to_wide_null("SelfTest");
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: 0x0003,
        lpfnWndProc: wnd_proc,
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: 0,
        hCursor: unsafe { LoadCursorW(0, IDC_ARROW as *const u16) },
        hbrBackground: 0,
        lpszMenuName: ptr::null(),
        lpszClassName: cls_name.as_ptr(),
        hIconSm: 0,
    };
    unsafe {
        RegisterClassExW(&wc);
        let initial_boxed: Box<Option<String>> = Box::new(None);
        let hwnd = CreateWindowExW(
            0,
            cls_name.as_ptr(),
            wnd_title.as_ptr(),
            WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU | WS_CLIPCHILDREN,
            0,
            0,
            1280,
            800,
            0,
            0,
            hinst,
            Box::into_raw(initial_boxed) as *const c_void,
        );
        if hwnd == 0 {
            return Err("CreateWindowExW failed".to_string());
        }
        let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
        if st_ptr.is_null() {
            DestroyWindow(hwnd);
            return Err("AppState null".to_string());
        }
        let st = &mut *st_ptr;
        let drive_count = st.drives.len();
        st.active_nav = NAV_TOOLS;
        rebuild_table(st);
        let preset_count = st.visible_rows.len();
        DestroyWindow(hwnd);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Ok((drive_count, preset_count))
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

unsafe fn create_tooltip_control(parent: isize, hinst: isize) -> isize {
    let cls = to_wide_null("tooltips_class32");
    let tip = CreateWindowExW(
        0x0000_0008,
        cls.as_ptr(),
        ptr::null(),
        WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        parent,
        0,
        hinst,
        ptr::null(),
    );
    if tip != 0 {
        let w_dark = to_wide_null("DarkMode_Explorer");
        let _ = SetWindowTheme(tip, w_dark.as_ptr(), ptr::null());
        SendMessageW(tip, TTM_SETMAXTIPWIDTH, 0, 380);
        SendMessageW(tip, TTM_SETDELAYTIME, TTDT_INITIAL, 250);
        SendMessageW(tip, TTM_ACTIVATE, 1, 0);
    }
    tip
}

unsafe fn add_tooltip(tip: isize, parent: isize, ctrl: isize, text: &str) {
    if tip == 0 || ctrl == 0 {
        return;
    }
    let mut w = to_wide_null(text);
    let ti = TTTOOLINFOW {
        cbSize: std::mem::size_of::<TTTOOLINFOW>() as u32,
        uFlags: TTF_IDISHWND | TTF_SUBCLASS,
        hwnd: parent,
        uId: ctrl as usize,
        rect: RECT::default(),
        hinst: 0,
        lpszText: w.as_mut_ptr(),
        lParam: 0,
        lpReserved: ptr::null_mut(),
    };
    SendMessageW(tip, TTM_ADDTOOLW, 0, (&ti as *const TTTOOLINFOW) as isize);
}

unsafe fn add_tooltip_rect(tip: isize, parent: isize, uid: usize, rc: RECT, text: &str) {
    if tip == 0 {
        return;
    }
    let mut w = to_wide_null(text);
    let ti = TTTOOLINFOW {
        cbSize: std::mem::size_of::<TTTOOLINFOW>() as u32,
        uFlags: TTF_SUBCLASS,
        hwnd: parent,
        uId: uid,
        rect: rc,
        hinst: 0,
        lpszText: w.as_mut_ptr(),
        lParam: 0,
        lpReserved: ptr::null_mut(),
    };
    SendMessageW(tip, TTM_ADDTOOLW, 0, (&ti as *const TTTOOLINFOW) as isize);
}

unsafe fn update_tooltip_rect(tip: isize, parent: isize, uid: usize, rc: RECT) {
    if tip == 0 {
        return;
    }
    let ti = TTTOOLINFOW {
        cbSize: std::mem::size_of::<TTTOOLINFOW>() as u32,
        uFlags: TTF_SUBCLASS,
        hwnd: parent,
        uId: uid,
        rect: rc,
        hinst: 0,
        lpszText: ptr::null_mut(),
        lParam: 0,
        lpReserved: ptr::null_mut(),
    };
    SendMessageW(tip, TTM_NEWTOOLRECTW, 0, (&ti as *const TTTOOLINFOW) as isize);
}

fn verdict_filter_label(idx: usize, lang: UiLang) -> &'static str {
    match idx {
        1 => tr(lang, "SAFE / UNUSED", "SUR / INUTILE"),
        2 => tr(lang, "REVIEW", "A VERIFIER"),
        3 => tr(lang, "USER DATA", "DONNEES PERSO"),
        4 => tr(lang, "CRITICAL / OS", "CRITIQUE / OS"),
        _ => tr(lang, "All verdicts", "Tous verdicts"),
    }
}

unsafe extern "system" fn wnd_proc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_NCCALCSIZE => {
            if wparam != 0 && IsZoomed(hwnd) != 0 {
                // Keep maximized frameless window strictly within monitor work area (don't cover taskbar)
                let rc = &mut *(lparam as *mut RECT);
                let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                let mut mi = MONITORINFO {
                    cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                    rcMonitor: RECT::default(),
                    rcWork: RECT::default(),
                    dwFlags: 0,
                };
                if GetMonitorInfoW(mon, &mut mi) != 0 {
                    *rc = mi.rcWork;
                }
            }
            0
        }

        WM_NCHITTEST => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            let sx = (lparam & 0xFFFF) as i16 as i32;
            let sy = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let mut wr = RECT::default();
            GetWindowRect(hwnd, &mut wr);
            let border = 6;
            if IsZoomed(hwnd) == 0 {
                let left = sx < wr.left + border;
                let right = sx >= wr.right - border;
                let top = sy < wr.top + border;
                let bottom = sy >= wr.bottom - border;
                if top && left { return HTTOPLEFT; }
                if top && right { return HTTOPRIGHT; }
                if bottom && left { return HTBOTTOMLEFT; }
                if bottom && right { return HTBOTTOMRIGHT; }
                if left { return HTLEFT; }
                if right { return HTRIGHT; }
                if top { return HTTOP; }
                if bottom { return HTBOTTOM; }
            }
            let mut pt = POINT { x: sx, y: sy };
            ScreenToClient(hwnd, &mut pt);
            if !st_ptr.is_null() {
                let st = &*st_ptr;
                if st.rects.cap_min.contains(pt.x, pt.y)
                    || st.rects.cap_max.contains(pt.x, pt.y)
                    || st.rects.cap_close.contains(pt.x, pt.y)
                {
                    return HTCLIENT;
                }
                if st.rects.header_drag.contains(pt.x, pt.y)
                    && !st.rects.brand_card.contains(pt.x, pt.y)
                {
                    return HTCAPTION;
                }
            }
            HTCLIENT
        }

        WM_CREATE => {
            let cs = &*(lparam as *const CREATESTRUCTW);
            let init_path: Option<String> = if !cs.lpCreateParams.is_null() {
                *Box::from_raw(cs.lpCreateParams as *mut Option<String>)
            } else {
                None
            };

            let dpi = GetDpiForWindow(hwnd).max(96);
            let theme_state = load_theme_state();
            let t = theme_state.palette;
            let lang = theme_state.lang;
            let elevated = is_process_elevated();

            let font_ui = create_font(dpi, "Segoe UI", 9, 400);
            let font_bold = create_font(dpi, "Segoe UI", 9, 600);
            let font_h1 = create_font(dpi, "Segoe UI", 18, 700);
            let font_h2 = create_font(dpi, "Segoe UI", 11, 600);
            let font_kpi = create_font(dpi, "Segoe UI", 15, 700);
            let font_small = create_font(dpi, "Segoe UI", 8, 400);
            let font_mono = create_font(dpi, "Consolas", 9, 400);

            let br_bg = CreateSolidBrush(t.solid_sidebar());
            let br_input = CreateSolidBrush(t.input_bg);
            let br_list = CreateSolidBrush(t.list_bg);
            let br_card = CreateSolidBrush(t.solid_card());
            let row_imagelist = ImageList_Create(1, scale(28, dpi), ILC_COLOR32, 1, 1);
            let hinst = GetModuleHandleW(ptr::null());

            let btn_browse = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Folder...", "Dossier..."),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_BROWSE,
                font_ui,
            );
            let btn_scan = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Scan", "Scanner"),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_SCAN,
                font_bold,
            );
            let btn_html = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Export HTML", "Export HTML"),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_HTML,
                font_ui,
            );
            EnableWindow(btn_html, 0);
            let btn_refresh_drives = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Refresh", "Actualiser"),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_REFRESH_DRIVES,
                font_ui,
            );
            let progress = create_child(hwnd, hinst, "msctls_progress32", "", PBS_MARQUEE, IDC_PROGRESS, 0);
            ShowWindow(progress, SW_HIDE);

            let edit_search = create_child(
                hwnd,
                hinst,
                "EDIT",
                "",
                WS_TABSTOP | ES_AUTOHSCROLL,
                IDC_EDIT_SEARCH,
                font_ui,
            );
            let cue = to_wide_null(tr(lang, "Search...", "Rechercher..."));
            SendMessageW(edit_search, EM_SETCUEBANNER, 1, cue.as_ptr() as isize);

            let btn_select_safe = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Select Safe", "Cocher SUR"),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_SELECT_SAFE,
                font_bold,
            );
            let btn_uncheck_all = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Clear", "Decocher"),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_UNCHECK_ALL,
                font_ui,
            );

            let listview = create_child(
                hwnd,
                hinst,
                "SysListView32",
                "",
                LVS_REPORT | LVS_SHOWSELALWAYS | WS_TABSTOP,
                IDC_LISTVIEW,
                font_ui,
            );
            let ex_style = LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_CHECKBOXES;
            SendMessageW(listview, LVM_SETEXTENDEDLISTVIEWSTYLE, ex_style as usize, ex_style as isize);
            if row_imagelist != 0 {
                SendMessageW(listview, LVM_SETIMAGELIST, LVSIL_SMALL as usize, row_imagelist);
            }
            SetWindowSubclass(listview, listview_header_subclass_proc, 1, hwnd as usize);

            let edit_detail = create_child(
                hwnd,
                hinst,
                "EDIT",
                "",
                WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                IDC_EDIT_DETAIL,
                font_mono,
            );

            let btn_dryrun = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Simulate (0 del.)", "Simuler (0 suppr.)"),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_DRYRUN,
                font_bold,
            );
            let btn_recycle = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Recycle Bin", "Corbeille"),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_RECYCLE,
                font_bold,
            );
            let btn_purge_direct = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Delete Safe", "Suppr. def. (SUR)"),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_PURGE_DIRECT,
                font_bold,
            );
            let btn_explorer = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Explorer", "Explorateur"),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_EXPLORER,
                font_ui,
            );
            let btn_copy = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Copy path", "Copier"),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_COPY,
                font_ui,
            );
            let btn_uninstall = create_child(
                hwnd,
                hinst,
                "BUTTON",
                tr(lang, "Run / Uninstall", "Executer"),
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_UNINSTALL,
                font_bold,
            );

            let tooltip = create_tooltip_control(hwnd, hinst);
            add_tooltip_rect(tooltip, hwnd, TIP_ID_DRIVE, RECT::default(), "Select any drive (C:, D:, USB, network) to analyze.");
            add_tooltip_rect(tooltip, hwnd, TIP_ID_EXACT, RECT::default(), "Deduplicate NTFS hardlinks for true WinSxS SSD footprint (slower).");
            add_tooltip_rect(tooltip, hwnd, TIP_ID_VERDICT, RECT::default(), "Filter rows by safety verdict.");
            add_tooltip(tooltip, hwnd, btn_browse, "Pick a specific folder instead of a full drive.");
            add_tooltip(tooltip, hwnd, btn_scan, "Start or stop read-only scan (modifies nothing).");
            add_tooltip(tooltip, hwnd, btn_html, "Export a standalone offline interactive HTML report.");
            add_tooltip(tooltip, hwnd, btn_refresh_drives, "Refresh mounted drives and free space.");
            add_tooltip(tooltip, hwnd, btn_dryrun, "Zero-deletion simulation: counts exact files, reclaimable bytes, and blocked paths.");
            add_tooltip(tooltip, hwnd, btn_recycle, "Move selected items to Recycle Bin (recoverable).");
            add_tooltip(tooltip, hwnd, btn_purge_direct, "Permanent direct delete — unlocked only when all checked items are SAFE.");
            add_tooltip(tooltip, hwnd, btn_explorer, "Open selected folder or reveal file in Explorer.");
            add_tooltip(tooltip, hwnd, btn_copy, "Copy full path to clipboard.");
            add_tooltip(tooltip, hwnd, btn_uninstall, "Launch selected Windows maintenance tool or official uninstaller.");

            let mut state = Box::new(AppState {
                hwnd,
                dpi,
                theme_state,
                elevated,
                font_ui,
                font_bold,
                font_h1,
                font_h2,
                font_kpi,
                font_small,
                font_mono,
                br_bg,
                br_input,
                br_list,
                br_card,
                bg_dc: 0,
                bg_bmp: 0,
                bg_bits: ptr::null_mut(),
                bg_w: 0,
                bg_h: 0,
                row_imagelist,
                ctrls: Controls {
                    btn_browse,
                    btn_scan,
                    btn_html,
                    btn_refresh_drives,
                    progress,
                    edit_search,
                    btn_select_safe,
                    btn_uncheck_all,
                    listview,
                    edit_detail,
                    btn_dryrun,
                    btn_recycle,
                    btn_purge_direct,
                    btn_explorer,
                    btn_copy,
                    btn_uninstall,
                    tooltip,
                },
                rects: LayoutRects::default(),
                drives: Vec::new(),
                selected_drive_idx: 0,
                custom_path: init_path,
                exact_winsxs: false,
                popup_items: Vec::new(),
                report: None,
                is_scanning: false,
                is_busy_action: false,
                scan_progress_text: String::new(),
                cancel_flag: None,
                active_nav: NAV_OVERVIEW,
                hover: HoverTarget::None,
                tracking_mouse: false,
                verdict_filter: 0,
                search_text: String::new(),
                visible_rows: Vec::new(),
                selected_idx: None,
                sort_col: 0,
                sort_desc: true,
                is_populating: false,
                action_logs: vec![format!(
                    "WinRustCleaner started ({}).",
                    if elevated { "Administrator" } else { "Standard user" }
                )],
                last_tool_output: String::new(),
                show_result_in_preview: false,
                preview_seq: Arc::new(AtomicU64::new(0)),
                last_preview_path: String::new(),
            });

            rebuild_theme_resources(&mut state);
            populate_drives_combo(&mut state);
            layout_controls(&mut state);
            sync_page_visibility(&state);
            refresh_contextual_ui(&state);

            SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);
            0
        }

        WM_ERASEBKGND => 1,

        WM_PAINT => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if !st_ptr.is_null() {
                paint_window(&*st_ptr, hdc);
            }
            EndPaint(hwnd, &ps);
            0
        }

        WM_MEASUREITEM => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let mis = &mut *(lparam as *mut MEASUREITEMSTRUCT);
                if mis.CtlType == ODT_MENU {
                    measure_popup_menu_item(&*st_ptr, mis);
                    return 1;
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        WM_DRAWITEM => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let dis = &*(lparam as *const DRAWITEMSTRUCT);
                if dis.CtlType == ODT_MENU {
                    draw_popup_menu_item(&*st_ptr, dis);
                } else {
                    draw_owner_button(&*st_ptr, dis);
                }
                return 1;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let st = &*st_ptr;
                let t = &st.theme_state.palette;
                let hdc = wparam as isize;
                if lparam == st.ctrls.edit_detail {
                    SetBkColor(hdc, t.list_bg);
                    SetTextColor(hdc, t.text_soft);
                    return st.br_list;
                }
                SetBkMode(hdc, TRANSPARENT_BK);
                SetTextColor(hdc, t.text);
                return st.br_bg;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let st = &*st_ptr;
                let t = &st.theme_state.palette;
                let hdc = wparam as isize;
                if lparam == st.ctrls.edit_detail {
                    SetBkColor(hdc, t.list_bg);
                    SetTextColor(hdc, t.text_soft);
                    return st.br_list;
                }
                SetBkColor(hdc, t.input_bg);
                SetTextColor(hdc, t.text);
                return st.br_input;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        WM_MOUSEMOVE => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                if !st.tracking_mouse {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    TrackMouseEvent(&mut tme);
                    st.tracking_mouse = true;
                }
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let h = hit_test_ui(st, x, y);
                if h != st.hover {
                    st.hover = h;
                    InvalidateRect(hwnd, ptr::null(), 0);
                }
            }
            0
        }

        WM_MOUSELEAVE => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                st.tracking_mouse = false;
                if st.hover != HoverTarget::None {
                    st.hover = HoverTarget::None;
                    InvalidateRect(hwnd, ptr::null(), 0);
                }
            }
            0
        }

        WM_LBUTTONDOWN => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let pending = {
                    let st = &mut *st_ptr;
                    let target = hit_test_ui(st, x, y);
                    on_canvas_click(st, target)
                };
                if pending != PendingPopup::None {
                    show_themed_popup(hwnd, st_ptr, pending);
                }
            }
            0
        }

        WM_GETMINMAXINFO => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            let dpi = if !st_ptr.is_null() { (*st_ptr).dpi } else { 96 };
            let mmi = &mut *(lparam as *mut MINMAXINFO);
            mmi.ptMinTrackSize.x = scale(1120, dpi);
            mmi.ptMinTrackSize.y = scale(680, dpi);
            0
        }

        WM_SIZE => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                rebuild_backdrop_cache(st, false);
                layout_controls(st);
                if is_list_nav(st.active_nav) {
                    fit_listview_columns(st);
                }
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }

        WM_DPICHANGED => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                st.dpi = (wparam & 0xFFFF) as u32;
                let rc = &*(lparam as *const RECT);
                SetWindowPos(
                    hwnd,
                    0,
                    rc.left,
                    rc.top,
                    rc.right - rc.left,
                    rc.bottom - rc.top,
                    SWP_NOZORDER,
                );
                layout_controls(st);
                fit_listview_columns(st);
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }

        WM_COMMAND => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if st_ptr.is_null() {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            let st = &mut *st_ptr;
            let id = (wparam & 0xFFFF) as u16;
            let code = ((wparam >> 16) & 0xFFFF) as u16;

            match (id, code) {
                (IDC_BTN_SCAN, BN_CLICKED) => on_scan_clicked(st),
                (IDC_BTN_BROWSE, BN_CLICKED) => on_browse_clicked(st),
                (IDC_BTN_REFRESH_DRIVES, BN_CLICKED) => {
                    populate_drives_combo(st);
                    log_gui(st, "Drive list refreshed.");
                    InvalidateRect(hwnd, ptr::null(), 0);
                }
                (IDC_BTN_HTML, BN_CLICKED) => on_export_html(st),
                (IDC_EDIT_SEARCH, EN_CHANGE) => {
                    st.search_text = get_text(st.ctrls.edit_search).trim().to_ascii_lowercase();
                    if is_list_nav(st.active_nav) {
                        rebuild_table(st);
                    } else if !st.search_text.is_empty() && st.active_nav != NAV_PERSONALIZE {
                        switch_nav(st, NAV_FINDINGS);
                    }
                }
                (IDC_BTN_SELECT_SAFE, BN_CLICKED) => set_checks_for_safe(st, true),
                (IDC_BTN_UNCHECK_ALL, BN_CLICKED) => set_checks_for_safe(st, false),
                (IDC_BTN_DRYRUN, BN_CLICKED) => on_dry_run_clicked(st),
                (IDC_BTN_RECYCLE, BN_CLICKED) => on_execute_cleanup_clicked(st, true),
                (IDC_BTN_PURGE_DIRECT, BN_CLICKED) => on_execute_cleanup_clicked(st, false),
                (IDC_BTN_EXPLORER, BN_CLICKED) => on_open_explorer(st),
                (IDC_BTN_COPY, BN_CLICKED) => on_copy_path(st),
                (IDC_BTN_UNINSTALL, BN_CLICKED) => on_run_tool_or_uninstall(st),
                _ => {}
            }
            0
        }

        WM_NOTIFY => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if st_ptr.is_null() {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            let st = &mut *st_ptr;
            let hdr = &*(lparam as *const NMHDR);
            if hdr.hwndFrom == st.ctrls.listview {
                match hdr.code {
                    NM_CUSTOMDRAW => {
                        return handle_listview_custom_draw(st, lparam as *mut NMLVCUSTOMDRAW);
                    }
                    LVN_ITEMCHANGED => {
                        if !st.is_populating {
                            let nmlv = &*(lparam as *const NMLISTVIEW);
                            if nmlv.iItem >= 0 && (nmlv.iItem as usize) < st.visible_rows.len() {
                                let row_idx = nmlv.iItem as usize;
                                let state_bits = SendMessageW(
                                    st.ctrls.listview,
                                    LVM_GETITEMSTATE,
                                    row_idx,
                                    LVIS_STATEIMAGEMASK as isize,
                                ) as u32;
                                let checked = ((state_bits >> 12) & 0xF) == 2;
                                let chk_changed = st.visible_rows[row_idx].checked != checked;
                                st.visible_rows[row_idx].checked = checked;
                                let sel_on = (nmlv.uNewState & LVIS_SELECTED) != 0
                                    && (nmlv.uOldState & LVIS_SELECTED) == 0;
                                if sel_on {
                                    st.selected_idx = Some(row_idx);
                                    st.show_result_in_preview = false;
                                    trigger_preview_for_row(st, row_idx);
                                    refresh_contextual_ui(st);
                                } else if chk_changed {
                                    refresh_contextual_ui(st);
                                }
                            }
                        }
                        return 0;
                    }
                    LVN_COLUMNCLICK => {
                        let nmlv = &*(lparam as *const NMLISTVIEW);
                        let col = nmlv.iSubItem.max(0) as usize;
                        if st.sort_col == col {
                            st.sort_desc = !st.sort_desc;
                        } else {
                            st.sort_col = col;
                            st.sort_desc = true;
                        }
                        sort_and_repopulate(st);
                        return 0;
                    }
                    NM_DBLCLK => {
                        if st.active_nav == NAV_TOOLS {
                            on_run_tool_or_uninstall(st);
                        } else {
                            on_open_explorer(st);
                        }
                        return 0;
                    }
                    _ => {}
                }
            }
            0
        }

        WM_APP_PROGRESS => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            let prog = Box::from_raw(lparam as *mut ScanProgress);
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                let en = st.theme_state.lang == UiLang::En;
                st.scan_progress_text = format!(
                    "{}: {} {}  •  {} {}  •  {}",
                    if en { "Scanning" } else { "Scan" },
                    prog.dirs,
                    if en { "folders" } else { "dossiers" },
                    prog.files,
                    if en { "files" } else { "fichiers" },
                    format_bytes_lang(prog.bytes, en)
                );
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }

        WM_APP_SCAN_DONE => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            let rep = Box::from_raw(lparam as *mut AuditReport);
            if !st_ptr.is_null() {
                let st = &mut *st_ptr;
                st.is_scanning = false;
                st.cancel_flag = None;
                st.scan_progress_text.clear();
                ShowWindow(st.ctrls.progress, SW_HIDE);
                SendMessageW(st.ctrls.progress, PBM_SETMARQUEE, 0, 0);
                set_text(st.ctrls.btn_scan, tr(st.theme_state.lang, "Scan", "Scanner"));
                EnableWindow(st.ctrls.btn_browse, 1);
                EnableWindow(st.ctrls.btn_html, 1);

                let en = st.theme_state.lang == UiLang::En;
                let root = &rep.scan.dirs[0];
                let summary = format!(
                    "Scan done in {:.2}s on {} | {} | {} folders | {} files | Safe: {} | Review: {} | Critical: {}",
                    rep.scan.elapsed_ms as f64 / 1000.0,
                    rep.scan.root_path,
                    format_bytes_lang(root.total_bytes, en),
                    root.total_dirs + 1,
                    root.total_files,
                    format_bytes_lang(rep.safe_reclaim_bytes, en),
                    format_bytes_lang(rep.conditional_reclaim_bytes, en),
                    format_bytes_lang(rep.critical_bytes, en),
                );
                log_gui(st, &summary);
                st.report = Some(*rep);
                if is_list_nav(st.active_nav) {
                    rebuild_table(st);
                }
                refresh_contextual_ui(st);
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }

        WM_APP_PREVIEW_DONE => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            let payload = Box::from_raw(lparam as *mut (u64, String));
            if !st_ptr.is_null() {
                let st = &*st_ptr;
                let (seq, text) = *payload;
                if !st.show_result_in_preview && seq == st.preview_seq.load(Ordering::Relaxed) {
                    set_text(st.ctrls.edit_detail, &text);
                }
            }
            0
        }

        WM_DESTROY => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let st = Box::from_raw(st_ptr);
                if let Some(ref c) = st.cancel_flag {
                    c.store(true, Ordering::Relaxed);
                }
                for f in [
                    st.font_ui,
                    st.font_bold,
                    st.font_h1,
                    st.font_h2,
                    st.font_kpi,
                    st.font_small,
                    st.font_mono,
                ] {
                    if f != 0 {
                        DeleteObject(f);
                    }
                }
                for b in [st.br_bg, st.br_input, st.br_list, st.br_card] {
                    if b != 0 {
                        DeleteObject(b);
                    }
                }
                if st.bg_dc != 0 {
                    DeleteDC(st.bg_dc);
                }
                if st.bg_bmp != 0 {
                    DeleteObject(st.bg_bmp);
                }
                if st.row_imagelist != 0 {
                    ImageList_Destroy(st.row_imagelist);
                }
            }
            PostQuitMessage(0);
            0
        }

        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn hit_test_ui(st: &AppState, x: i32, y: i32) -> HoverTarget {
    if st.rects.cap_close.contains(x, y) { return HoverTarget::CaptionClose; }
    if st.rects.cap_max.contains(x, y) { return HoverTarget::CaptionMax; }
    if st.rects.cap_min.contains(x, y) { return HoverTarget::CaptionMin; }
    if st.rects.admin_pill.contains(x, y) { return HoverTarget::AdminBadge; }
    for (i, r) in st.rects.nav_items.iter().enumerate() {
        if r.contains(x, y) { return HoverTarget::Nav(i); }
    }
    if st.active_nav <= NAV_LOGS {
        if st.rects.drive_pill.contains(x, y) { return HoverTarget::DriveDropdown; }
        if st.rects.exact_toggle.contains(x, y) { return HoverTarget::ExactToggle; }
    }
    if matches!(st.active_nav, NAV_FINDINGS | NAV_TOP_DIRS | NAV_DORMANT | NAV_TOP_FILES)
        && st.rects.verdict_pill.contains(x, y)
    {
        return HoverTarget::VerdictDropdown;
    }
    if st.active_nav == NAV_PERSONALIZE {
        for (i, r) in st.rects.theme_cards.iter().enumerate() {
            if r.contains(x, y) { return HoverTarget::ThemeCard(i); }
        }
        for (i, r) in st.rects.swatch_rects.iter().enumerate() {
            if r.contains(x, y) { return HoverTarget::Swatch(i); }
        }
        if st.rects.lang_en_btn.contains(x, y) { return HoverTarget::LangEn; }
        if st.rects.lang_fr_btn.contains(x, y) { return HoverTarget::LangFr; }
        if st.rects.reset_theme_btn.contains(x, y) { return HoverTarget::ResetTheme; }
    } else if st.active_nav == NAV_OVERVIEW {
        if st.rects.ov_quick_btns[0].contains(x, y) { return HoverTarget::QuickScan; }
        if st.rects.ov_quick_btns[1].contains(x, y) { return HoverTarget::QuickSafe; }
        if st.rects.ov_quick_btns[2].contains(x, y) { return HoverTarget::QuickTheme; }
    } else if st.active_nav == NAV_ABOUT {
        if st.rects.about_btns[0].contains(x, y) { return HoverTarget::AboutGitHub; }
        if st.rects.about_btns[1].contains(x, y) { return HoverTarget::AboutLog; }
        if st.rects.about_btns[2].contains(x, y) { return HoverTarget::AboutCleanMgr; }
    }
    HoverTarget::None
}

unsafe fn on_canvas_click(st: &mut AppState, target: HoverTarget) -> PendingPopup {
    match target {
        HoverTarget::CaptionMin => { ShowWindow(st.hwnd, SW_MINIMIZE); }
        HoverTarget::CaptionMax => {
            if IsZoomed(st.hwnd) != 0 {
                ShowWindow(st.hwnd, SW_RESTORE);
            } else {
                ShowWindow(st.hwnd, SW_MAXIMIZE);
            }
        }
        HoverTarget::CaptionClose => { DestroyWindow(st.hwnd); }
        HoverTarget::Nav(i) => switch_nav(st, i),
        HoverTarget::DriveDropdown => {
            if !st.is_scanning {
                return PendingPopup::Drive;
            }
        }
        HoverTarget::ExactToggle => {
            if !st.is_scanning {
                st.exact_winsxs = !st.exact_winsxs;
                InvalidateRect(st.hwnd, &st.rects.exact_toggle, 0);
            }
        }
        HoverTarget::VerdictDropdown => {
            return PendingPopup::Verdict;
        }
        HoverTarget::AdminBadge => {
            if !st.elevated {
                let target_path = current_target_path(st);
                let args = format!("--path \"{}\"", target_path);
                if relaunch_as_admin(&args) {
                    DestroyWindow(st.hwnd);
                } else {
                    msgbox(st.hwnd, "Elevation", "UAC elevation was cancelled or failed.", MB_OK | MB_ICONWARNING);
                }
            }
        }
        HoverTarget::ThemeCard(idx) => {
            if idx < THEME_PRESETS.len() {
                st.theme_state.preset_idx = idx;
                st.theme_state.palette = THEME_PRESETS[idx].palette;
                save_theme_state(&st.theme_state);
                rebuild_theme_resources(st);
            }
        }
        HoverTarget::Swatch(slot) => {
            let cur = st.theme_state.palette.slot_color(slot);
            if let Some(picked) = pick_color_dialog(st.hwnd, cur) {
                st.theme_state.palette.set_slot_color(slot, picked);
                save_theme_state(&st.theme_state);
                rebuild_theme_resources(st);
            }
        }
        HoverTarget::LangEn => {
            st.theme_state.lang = UiLang::En;
            save_theme_state(&st.theme_state);
            apply_language_labels(st);
            if is_list_nav(st.active_nav) {
                rebuild_table(st);
            }
            InvalidateRect(st.hwnd, ptr::null(), 0);
        }
        HoverTarget::LangFr => {
            st.theme_state.lang = UiLang::Fr;
            save_theme_state(&st.theme_state);
            apply_language_labels(st);
            if is_list_nav(st.active_nav) {
                rebuild_table(st);
            }
            InvalidateRect(st.hwnd, ptr::null(), 0);
        }
        HoverTarget::ResetTheme => {
            st.theme_state.preset_idx = 0;
            st.theme_state.palette = THEME_PRESETS[0].palette;
            save_theme_state(&st.theme_state);
            rebuild_theme_resources(st);
        }
        HoverTarget::QuickScan => on_scan_clicked(st),
        HoverTarget::QuickSafe => {
            st.verdict_filter = 1;
            switch_nav(st, NAV_FINDINGS);
        }
        HoverTarget::QuickTheme => switch_nav(st, NAV_PERSONALIZE),
        HoverTarget::AboutGitHub => {
            open_file_default("https://github.com/sxzora/WinRustCleaner");
        }
        HoverTarget::AboutLog => {
            let p = PathBuf::from("audit_actions.log");
            if p.exists() {
                open_file_default("audit_actions.log");
            } else {
                msgbox(st.hwnd, "Audit log", "No audit_actions.log yet — run a cleanup or system tool first.", MB_OK | MB_ICONINFORMATION);
            }
        }
        HoverTarget::AboutCleanMgr => {
            let _ = std::process::Command::new("cleanmgr.exe").spawn();
        }
        HoverTarget::None => {}
    }
    PendingPopup::None
}

unsafe fn show_themed_popup(hwnd: isize, st_ptr: *mut AppState, kind: PendingPopup) {
    let (hbr_back, anchor_rc, count) = {
        let st = &mut *st_ptr;
        let lang = st.theme_state.lang;
        let en = lang == UiLang::En;
        st.popup_items.clear();
        let rc = match kind {
            PendingPopup::Drive => {
                for (i, drv) in st.drives.iter().enumerate() {
                    let lbl = format_drive_combo_label_lang(drv, en);
                    let chk = st.custom_path.is_none() && st.selected_drive_idx == i;
                    st.popup_items.push((lbl, chk));
                }
                if let Some(ref cp) = st.custom_path {
                    let lbl = format!("{}: {}", tr(lang, "Folder", "Dossier"), cp);
                    let chk = st.selected_drive_idx == st.drives.len();
                    st.popup_items.push((lbl, chk));
                }
                st.rects.drive_pill
            }
            PendingPopup::Verdict => {
                for i in 0..5 {
                    st.popup_items.push((verdict_filter_label(i, lang).to_string(), st.verdict_filter == i));
                }
                st.rects.verdict_pill
            }
            PendingPopup::None => return,
        };
        (st.br_card, rc, st.popup_items.len())
    };
    if count == 0 {
        return;
    }

    let hmenu = CreatePopupMenu();
    if hmenu == 0 {
        return;
    }
    let mi = MENUINFO {
        cbSize: std::mem::size_of::<MENUINFO>() as u32,
        fMask: MIM_BACKGROUND | MIM_STYLE,
        dwStyle: MNS_NOCHECK,
        cyMax: 0,
        hbrBack: hbr_back,
        dwContextHelpID: 0,
        dwMenuData: 0,
    };
    SetMenuInfo(hmenu, &mi);
    for i in 0..count {
        AppendMenuW(hmenu, MF_OWNERDRAW, i + 1, i as *const u16);
    }

    let mut pt = POINT { x: anchor_rc.left, y: anchor_rc.bottom + 2 };
    ClientToScreen(hwnd, &mut pt);
    // Run TrackPopupMenu with zero active Rust references to AppState (re-entrant WM_MEASUREITEM / WM_DRAWITEM)
    let chosen = TrackPopupMenu(
        hmenu,
        TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
        pt.x,
        pt.y,
        0,
        hwnd,
        ptr::null(),
    );
    DestroyMenu(hmenu);

    let st = &mut *st_ptr;
    st.popup_items.clear();
    if chosen > 0 {
        let idx = (chosen - 1) as usize;
        match kind {
            PendingPopup::Drive => {
                if idx < st.drives.len() {
                    st.selected_drive_idx = idx;
                    st.custom_path = None;
                } else if st.custom_path.is_some() {
                    st.selected_drive_idx = st.drives.len();
                }
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            PendingPopup::Verdict => {
                if idx < 5 {
                    st.verdict_filter = idx;
                    if is_list_nav(st.active_nav) {
                        rebuild_table(st);
                    }
                    InvalidateRect(hwnd, &st.rects.verdict_pill, 0);
                }
            }
            PendingPopup::None => {}
        }
    }
}

unsafe fn measure_popup_menu_item(st: &AppState, mis: &mut MEASUREITEMSTRUCT) {
    let d = st.dpi;
    let idx = mis.itemData;
    let min_w = if let Some((ref s, _)) = st.popup_items.get(idx) {
        ((s.chars().count() as i32) * scale(7, d) + scale(54, d)).max(scale(200, d)).min(scale(480, d))
    } else {
        scale(200, d)
    };
    mis.itemWidth = min_w as u32;
    mis.itemHeight = scale(30, d) as u32;
}

unsafe fn draw_popup_menu_item(st: &AppState, dis: &DRAWITEMSTRUCT) {
    let d = st.dpi;
    let t = &st.theme_state.palette;
    let idx = dis.itemData;
    let selected = (dis.itemState & ODS_SELECTED) != 0;
    let rc = dis.rcItem;
    let (label, checked) = st
        .popup_items
        .get(idx)
        .map(|(s, c)| (s.as_str(), *c))
        .unwrap_or(("", false));

    if let Some(g) = GpCanvas::from_hdc(dis.hDC) {
        g.fill_rect_argb(rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, to_argb(t.solid_card(), 255));
        if selected {
            g.fill_draw_round_rect(
                rc.left + scale(4, d),
                rc.top + scale(2, d),
                (rc.right - rc.left - scale(8, d)).max(4),
                (rc.bottom - rc.top - scale(4, d)).max(4),
                scale(6, d),
                to_argb(t.accent, if t.is_light { 42 } else { 78 }),
                to_argb(t.accent, 145),
                1.0,
            );
        } else if checked {
            g.fill_round_rect(
                rc.left + scale(4, d),
                rc.top + scale(2, d),
                (rc.right - rc.left - scale(8, d)).max(4),
                (rc.bottom - rc.top - scale(4, d)).max(4),
                scale(6, d),
                to_argb(t.hover_bg, 100),
            );
        }
        if checked {
            g.draw_icon(IconKind::Check, rc.left + scale(15, d), (rc.top + rc.bottom) / 2, scale(11, d), t.accent);
        }
    }
    draw_txt(
        dis.hDC,
        label,
        RECT {
            left: rc.left + scale(28, d),
            top: rc.top,
            right: rc.right - scale(10, d),
            bottom: rc.bottom,
        },
        if checked { st.font_bold } else { st.font_ui },
        if selected || checked { t.text } else { t.text_soft },
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
}

unsafe fn apply_language_labels(st: &AppState) {
    let lang = st.theme_state.lang;
    set_text(st.ctrls.btn_browse, tr(lang, "Folder...", "Dossier..."));
    set_text(st.ctrls.btn_scan, if st.is_scanning { tr(lang, "Stop", "Arreter") } else { tr(lang, "Scan", "Scanner") });
    set_text(st.ctrls.btn_refresh_drives, tr(lang, "Refresh", "Actualiser"));
    set_text(st.ctrls.btn_select_safe, tr(lang, "Select Safe", "Cocher SUR"));
    set_text(st.ctrls.btn_uncheck_all, tr(lang, "Clear", "Decocher"));
    set_text(st.ctrls.btn_explorer, tr(lang, "Explorer", "Explorateur"));
    set_text(st.ctrls.btn_copy, tr(lang, "Copy path", "Copier"));
    let cue = to_wide_null(tr(lang, "Search...", "Rechercher..."));
    SendMessageW(st.ctrls.edit_search, EM_SETCUEBANNER, 1, cue.as_ptr() as isize);
    refresh_contextual_ui(st);
}

unsafe fn switch_nav(st: &mut AppState, nav: usize) {
    if nav >= NAV_COUNT {
        return;
    }
    st.active_nav = nav;
    st.sort_col = 0;
    st.sort_desc = true;
    st.show_result_in_preview = false;
    layout_controls(st);
    sync_page_visibility(st);
    if is_list_nav(nav) {
        rebuild_table(st);
    }
    refresh_contextual_ui(st);
    InvalidateRect(st.hwnd, ptr::null(), 0);
}

unsafe fn sync_page_visibility(st: &AppState) {
    let show_drive_bar = st.active_nav <= NAV_LOGS;
    let show_list = is_list_nav(st.active_nav);
    let show_filter = matches!(st.active_nav, NAV_FINDINGS | NAV_TOP_DIRS | NAV_DORMANT | NAV_TOP_FILES);

    for h in [
        st.ctrls.btn_browse,
        st.ctrls.btn_scan,
        st.ctrls.btn_html,
        st.ctrls.btn_refresh_drives,
    ] {
        ShowWindow(h, if show_drive_bar { SW_SHOW } else { SW_HIDE });
    }
    ShowWindow(st.ctrls.progress, if st.is_scanning && show_drive_bar { SW_SHOW } else { SW_HIDE });

    for h in [st.ctrls.btn_select_safe, st.ctrls.btn_uncheck_all] {
        ShowWindow(h, if show_list && show_filter { SW_SHOW } else { SW_HIDE });
    }
    for h in [
        st.ctrls.listview,
        st.ctrls.edit_detail,
        st.ctrls.btn_dryrun,
        st.ctrls.btn_recycle,
        st.ctrls.btn_purge_direct,
        st.ctrls.btn_explorer,
        st.ctrls.btn_copy,
        st.ctrls.btn_uninstall,
    ] {
        ShowWindow(h, if show_list { SW_SHOW } else { SW_HIDE });
    }
    // Search input stays always visible in sidebar
    ShowWindow(st.ctrls.edit_search, SW_SHOW);
}

unsafe fn layout_controls(st: &mut AppState) {
    let mut rc = RECT::default();
    GetClientRect(st.hwnd, &mut rc);
    let w = rc.w();
    let h = rc.h();
    let d = st.dpi;

    let sb_w = scale(242, d);
    st.rects.sidebar = RECT { left: 0, top: 0, right: sb_w, bottom: h };

    // Caption buttons top right
    let cap_h = scale(34, d);
    let cap_w = scale(42, d);
    st.rects.cap_close = RECT { left: w - cap_w, top: 0, right: w, bottom: cap_h };
    st.rects.cap_max = RECT { left: w - cap_w * 2, top: 0, right: w - cap_w, bottom: cap_h };
    st.rects.cap_min = RECT { left: w - cap_w * 3, top: 0, right: w - cap_w * 2, bottom: cap_h };
    st.rects.header_drag = RECT { left: 0, top: 0, right: w - cap_w * 3, bottom: scale(46, d) };

    // Sidebar internals
    let s_pad = scale(14, d);
    st.rects.brand_card = RECT {
        left: s_pad,
        top: scale(16, d),
        right: sb_w - s_pad,
        bottom: scale(74, d),
    };
    st.rects.search_pill = RECT {
        left: s_pad,
        top: scale(88, d),
        right: sb_w - s_pad,
        bottom: scale(120, d),
    };
    MoveWindow(
        st.ctrls.edit_search,
        st.rects.search_pill.left + scale(32, d),
        st.rects.search_pill.top + scale(7, d),
        (st.rects.search_pill.w() - scale(82, d)).max(40),
        scale(18, d),
        1,
    );

    let mut ny = scale(134, d);
    let nav_h = scale(34, d);
    let nav_gap = scale(3, d);
    for i in 0..NAV_COUNT {
        if i == NAV_PERSONALIZE {
            ny += scale(14, d);
        }
        st.rects.nav_items[i] = RECT {
            left: s_pad,
            top: ny,
            right: sb_w - s_pad,
            bottom: ny + nav_h,
        };
        ny += nav_h + nav_gap;
    }

    st.rects.admin_pill = RECT {
        left: s_pad,
        top: h - scale(56, d),
        right: sb_w - s_pad,
        bottom: h - scale(14, d),
    };

    // Content area
    let c_pad = scale(26, d);
    let cx = sb_w + c_pad;
    let cw = (w - sb_w - c_pad * 2).max(400);
    let header_bot = scale(88, d);
    st.rects.content = RECT { left: cx, top: header_bot, right: cx + cw, bottom: h - scale(18, d) };

    // Top drive toolbar (only visible on disk/list pages)
    let show_drive_bar = st.active_nav <= NAV_LOGS;
    let tb_y = scale(92, d);
    let tb_h = scale(30, d);
    let drive_w = scale(324, d).min((cw * 40) / 100).max(scale(230, d));
    let browse_w = scale(82, d);
    let scan_w = scale(88, d);
    let exact_w = scale(136, d);
    let html_w = scale(100, d);
    let ref_w = scale(82, d);
    let mut tx = cx;
    st.rects.drive_pill = RECT { left: tx, top: tb_y, right: tx + drive_w, bottom: tb_y + tb_h };
    tx += drive_w + scale(6, d);
    MoveWindow(st.ctrls.btn_browse, tx, tb_y, browse_w, tb_h, 1);
    tx += browse_w + scale(6, d);
    MoveWindow(st.ctrls.btn_scan, tx, tb_y, scan_w, tb_h, 1);
    tx += scan_w + scale(12, d);
    st.rects.exact_toggle = RECT { left: tx, top: tb_y, right: tx + exact_w, bottom: tb_y + tb_h };

    let mut rtx = cx + cw - ref_w;
    MoveWindow(st.ctrls.btn_refresh_drives, rtx, tb_y, ref_w, tb_h, 1);
    rtx -= html_w + scale(6, d);
    MoveWindow(st.ctrls.btn_html, rtx, tb_y, html_w, tb_h, 1);
    if st.is_scanning {
        MoveWindow(st.ctrls.progress, rtx - scale(138, d), tb_y + scale(6, d), scale(130, d), scale(18, d), 1);
    }

    update_tooltip_rect(st.ctrls.tooltip, st.hwnd, TIP_ID_DRIVE, if show_drive_bar { st.rects.drive_pill } else { RECT::default() });
    update_tooltip_rect(st.ctrls.tooltip, st.hwnd, TIP_ID_EXACT, if show_drive_bar { st.rects.exact_toggle } else { RECT::default() });

    // Overview layout
    let ov_top = tb_y + tb_h + scale(16, d);
    let hero_h = scale(126, d);
    st.rects.ov_hero = RECT { left: cx, top: ov_top, right: cx + cw, bottom: ov_top + hero_h };
    let qw = scale(152, d);
    let qh = scale(34, d);
    let qy = st.rects.ov_hero.bottom - scale(48, d);
    let qgap = scale(10, d);
    for i in 0..3 {
        let qx = cx + scale(22, d) + i as i32 * (qw + qgap);
        st.rects.ov_quick_btns[i] = RECT { left: qx, top: qy, right: qx + qw, bottom: qy + qh };
    }

    let kpi_y = st.rects.ov_hero.bottom + scale(14, d);
    let kpi_h = scale(88, d);
    let gap = scale(12, d);
    let kw = (cw - 3 * gap) / 4;
    for i in 0..4 {
        let left = cx + i as i32 * (kw + gap);
        let right = if i == 3 { cx + cw } else { left + kw };
        st.rects.ov_kpis[i] = RECT { left, top: kpi_y, right, bottom: kpi_y + kpi_h };
    }

    let panel_y = kpi_y + kpi_h + scale(14, d);
    let panel_h = (h - scale(22, d) - panel_y).max(scale(180, d));
    let pw = (cw - gap) / 2;
    st.rects.ov_cat_card = RECT { left: cx, top: panel_y, right: cx + pw, bottom: panel_y + panel_h };
    st.rects.ov_act_card = RECT { left: cx + pw + gap, top: panel_y, right: cx + cw, bottom: panel_y + panel_h };

    // List views layout
    let show_filter = matches!(st.active_nav, NAV_FINDINGS | NAV_TOP_DIRS | NAV_DORMANT | NAV_TOP_FILES);
    let filter_y = tb_y + tb_h + scale(10, d);
    let filter_h = if show_filter { scale(28, d) } else { 0 };
    if show_filter {
        st.rects.verdict_pill = RECT { left: cx, top: filter_y, right: cx + scale(158, d), bottom: filter_y + scale(26, d) };
        MoveWindow(st.ctrls.btn_select_safe, cx + scale(166, d), filter_y, scale(112, d), scale(26, d), 1);
        MoveWindow(st.ctrls.btn_uncheck_all, cx + scale(284, d), filter_y, scale(96, d), scale(26, d), 1);
        update_tooltip_rect(st.ctrls.tooltip, st.hwnd, TIP_ID_VERDICT, st.rects.verdict_pill);
    } else {
        st.rects.verdict_pill = RECT::default();
        update_tooltip_rect(st.ctrls.tooltip, st.hwnd, TIP_ID_VERDICT, RECT::default());
    }

    let action_h = scale(34, d);
    let action_y = h - scale(18, d) - action_h;
    let insp_h = scale(128, d);
    let insp_y = action_y - scale(10, d) - insp_h;
    let sb_h = scale(26, d);
    let sb_y = insp_y - scale(8, d) - sb_h;
    let lv_top = filter_y + filter_h + if show_filter { scale(10, d) } else { 0 };
    let lv_h = (sb_y - scale(8, d) - lv_top).max(scale(120, d));

    st.rects.lv_frame = RECT { left: cx, top: lv_top, right: cx + cw, bottom: lv_top + lv_h };
    MoveWindow(
        st.ctrls.listview,
        st.rects.lv_frame.left + scale(6, d),
        st.rects.lv_frame.top + scale(6, d),
        (st.rects.lv_frame.w() - scale(12, d)).max(120),
        (st.rects.lv_frame.h() - scale(12, d)).max(80),
        1,
    );

    st.rects.sel_banner = RECT { left: cx, top: sb_y, right: cx + cw, bottom: sb_y + sb_h };

    let left_w = ((cw - gap) * 55) / 100;
    st.rects.inspector_card = RECT { left: cx, top: insp_y, right: cx + left_w, bottom: insp_y + insp_h };
    st.rects.preview_frame = RECT { left: cx + left_w + gap, top: insp_y, right: cx + cw, bottom: insp_y + insp_h };
    MoveWindow(
        st.ctrls.edit_detail,
        st.rects.preview_frame.left + scale(10, d),
        st.rects.preview_frame.top + scale(24, d),
        (st.rects.preview_frame.w() - scale(20, d)).max(80),
        (st.rects.preview_frame.h() - scale(32, d)).max(40),
        1,
    );

    let b_widths = [scale(132, d), scale(172, d), scale(178, d), scale(104, d), scale(96, d), scale(140, d)];
    let btns = [
        st.ctrls.btn_dryrun,
        st.ctrls.btn_recycle,
        st.ctrls.btn_purge_direct,
        st.ctrls.btn_explorer,
        st.ctrls.btn_copy,
        st.ctrls.btn_uninstall,
    ];
    let mut bx = cx;
    for (btn, bw) in btns.iter().zip(b_widths.iter()) {
        MoveWindow(*btn, bx, action_y, *bw, action_h, 1);
        bx += *bw + scale(8, d);
    }

    // Personalization layout (faithful to reference screenshot!)
    let p_top = scale(94, d);
    let style_h = scale(390, d);
    st.rects.style_card = RECT { left: cx, top: p_top, right: cx + cw, bottom: p_top + style_h };
    let sp = scale(20, d);
    let cols = 4;
    let tgap = scale(14, d);
    let inner_w = (cw - sp * 2 - tgap * (cols - 1)).max(240);
    let card_w = inner_w / cols;
    let card_h = scale(82, d);
    let row_step = card_h + scale(28, d);
    for i in 0..THEME_PRESETS.len() {
        let col = (i % cols as usize) as i32;
        let row = (i / cols as usize) as i32;
        let x0 = cx + sp + col * (card_w + tgap);
        let y0 = p_top + scale(46, d) + row * row_step;
        st.rects.theme_cards[i] = RECT { left: x0, top: y0, right: x0 + card_w, bottom: y0 + card_h };
    }

    let col_y = st.rects.style_card.bottom + scale(14, d);
    let col_h = scale(128, d);
    st.rects.colors_card = RECT { left: cx, top: col_y, right: cx + cw, bottom: col_y + col_h };
    let sw_sz = scale(44, d);
    let sw_gap = ((cw - sp * 2 - SWATCH_COUNT as i32 * sw_sz) / (SWATCH_COUNT as i32 - 1)).max(scale(12, d));
    for i in 0..SWATCH_COUNT {
        let sx = cx + sp + i as i32 * (sw_sz + sw_gap);
        let sy = col_y + scale(48, d);
        st.rects.swatch_rects[i] = RECT { left: sx, top: sy, right: sx + sw_sz, bottom: sy + sw_sz };
    }

    let lc_y = st.rects.colors_card.bottom + scale(14, d);
    let lc_h = scale(68, d);
    st.rects.lang_card = RECT { left: cx, top: lc_y, right: cx + cw, bottom: lc_y + lc_h };
    st.rects.lang_en_btn = RECT { left: cx + scale(140, d), top: lc_y + scale(18, d), right: cx + scale(240, d), bottom: lc_y + scale(50, d) };
    st.rects.lang_fr_btn = RECT { left: cx + scale(250, d), top: lc_y + scale(18, d), right: cx + scale(350, d), bottom: lc_y + scale(50, d) };
    st.rects.reset_theme_btn = RECT { left: cx + cw - scale(168, d), top: lc_y + scale(18, d), right: cx + cw - sp, bottom: lc_y + scale(50, d) };

    // About layout
    st.rects.about_card = RECT { left: cx, top: scale(96, d), right: cx + cw, bottom: scale(456, d) };
    for i in 0..3 {
        let ax = cx + scale(26, d) + i as i32 * scale(172, d);
        st.rects.about_btns[i] = RECT {
            left: ax,
            top: st.rects.about_card.bottom - scale(62, d),
            right: ax + scale(158, d),
            bottom: st.rects.about_card.bottom - scale(26, d),
        };
    }
}

unsafe fn paint_window(st: &AppState, hdc_screen: isize) {
    let mut rc = RECT::default();
    GetClientRect(st.hwnd, &mut rc);
    let w = rc.w().max(1);
    let h = rc.h().max(1);
    let d = st.dpi;
    let t = &st.theme_state.palette;
    let lang = st.theme_state.lang;

    let mem_dc = CreateCompatibleDC(hdc_screen);
    let bmp = CreateCompatibleBitmap(hdc_screen, w, h);
    let old_bmp = SelectObject(mem_dc, bmp);

    // Blit cached dithered ambient backdrop first (zero gradient banding, fast repaints)
    let has_bg_cache = st.bg_dc != 0 && st.bg_w >= w && st.bg_h >= h;
    if has_bg_cache {
        BitBlt(mem_dc, 0, 0, w, h, st.bg_dc, 0, 0, 0x00CC_0020);
    }

    let gp = GpCanvas::from_hdc(mem_dc);
    if let Some(ref g) = gp {
        if !has_bg_cache {
            g.draw_ambient_backdrop(w, h, t);
        }

        // 2. Left translucent glass sidebar + vertical hairline
        let sb_w = st.rects.sidebar.right;
        g.fill_rect_argb(0, 0, sb_w, h, to_argb(t.sidebar_bg, t.sidebar_alpha));
        g.draw_line(sb_w, 0, sb_w, h, to_argb(t.border, t.border_alpha.saturating_add(16)), 1.0);

        // 3. Top brand card
        let bc = &st.rects.brand_card;
        g.fill_draw_round_rect(
            bc.left,
            bc.top,
            bc.w(),
            bc.h(),
            scale(12, d),
            to_argb(t.card_bg, t.card_alpha.saturating_sub(15)),
            to_argb(t.border, t.border_alpha.saturating_add(12)),
            1.0,
        );
        g.draw_brand_mark(bc.left + scale(12, d), bc.top + scale(11, d), scale(36, d), t.accent, false);

        // 4. Ctrl+K search pill (solid input fill so inner EDIT control has zero seam)
        let sp = &st.rects.search_pill;
        g.fill_draw_round_rect(
            sp.left,
            sp.top,
            sp.w(),
            sp.h(),
            scale(10, d),
            to_argb(t.input_bg, 255),
            to_argb(t.border, t.border_alpha),
            1.0,
        );
        g.draw_icon(IconKind::Search, sp.left + scale(16, d), sp.top + sp.h() / 2, scale(14, d), t.muted);
        // Ctrl+K hint badge
        let k_rc = RECT {
            left: sp.right - scale(48, d),
            top: sp.top + scale(6, d),
            right: sp.right - scale(6, d),
            bottom: sp.bottom - scale(6, d),
        };
        g.fill_draw_round_rect(
            k_rc.left,
            k_rc.top,
            k_rc.w(),
            k_rc.h(),
            scale(5, d),
            to_argb(t.hover_bg, 110),
            to_argb(t.border, 70),
            1.0,
        );
    }

    // Brand card text
    let en = lang == UiLang::En;
    let bc = &st.rects.brand_card;
    draw_txt(
        mem_dc,
        "WinRustCleaner",
        RECT { left: bc.left + scale(58, d), top: bc.top + scale(12, d), right: bc.right - scale(8, d), bottom: bc.top + scale(32, d) },
        st.font_bold,
        t.text,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    let drive_sub = st
        .drives
        .iter()
        .find(|drv| drv.root.eq_ignore_ascii_case(&current_target_path(st)))
        .and_then(|drv| {
            drv.space.as_ref().map(|s| {
                format!(
                    "{} · {} {}",
                    drv.root,
                    format_bytes_lang(s.free_bytes, en),
                    if en { "free" } else { "libres" }
                )
            })
        })
        .unwrap_or_else(|| tr(lang, "System overview", "Apercu systeme").to_string());
    draw_txt(
        mem_dc,
        &drive_sub,
        RECT { left: bc.left + scale(58, d), top: bc.top + scale(31, d), right: bc.right - scale(8, d), bottom: bc.top + scale(48, d) },
        st.font_small,
        t.muted,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    let sp = &st.rects.search_pill;
    draw_txt(
        mem_dc,
        "Ctrl+K",
        RECT { left: sp.right - scale(48, d), top: sp.top, right: sp.right - scale(6, d), bottom: sp.bottom },
        st.font_small,
        t.muted,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    // 5. Sidebar Navigation Items
    let safe_badge = st.report.as_ref().filter(|r| r.safe_reclaim_bytes > 0).map(|r| format_bytes_lang(r.safe_reclaim_bytes, en));
    for i in 0..NAV_COUNT {
        let nr = &st.rects.nav_items[i];
        let active = st.active_nav == i;
        let hovered = st.hover == HoverTarget::Nav(i);
        if let Some(ref g) = gp {
            if active {
                g.fill_round_grad_h(
                    nr.left,
                    nr.top,
                    nr.w(),
                    nr.h(),
                    scale(9, d),
                    to_argb(t.accent, if t.is_light { 50 } else { 90 }),
                    to_argb(t.accent, if t.is_light { 24 } else { 42 }),
                    Some(to_argb(lighten(t.accent, 0.35), 195)),
                );
            } else if hovered {
                g.fill_round_rect(
                    nr.left,
                    nr.top,
                    nr.w(),
                    nr.h(),
                    scale(9, d),
                    to_argb(t.hover_bg, 125),
                );
            }
            if i == NAV_PERSONALIZE {
                g.draw_line(
                    nr.left + scale(6, d),
                    nr.top - scale(8, d),
                    nr.right - scale(6, d),
                    nr.top - scale(8, d),
                    to_argb(t.border, 55),
                    1.0,
                );
            }
            let ic_col = if active {
                if t.is_light { t.accent } else { lighten(t.accent, 0.45) }
            } else {
                t.accent_soft
            };
            g.draw_icon(nav_icon(i), nr.left + scale(18, d), nr.top + nr.h() / 2, scale(15, d), ic_col);

            // Inline status badge / green checkmark (matches reference screenshot!)
            if i == NAV_FINDINGS {
                if let Some(ref btxt) = safe_badge {
                    let bw = scale(62, d);
                    let br = RECT {
                        left: nr.right - bw - scale(6, d),
                        top: nr.top + scale(7, d),
                        right: nr.right - scale(6, d),
                        bottom: nr.bottom - scale(7, d),
                    };
                    g.fill_round_rect(
                        br.left,
                        br.top,
                        br.w(),
                        br.h(),
                        scale(10, d),
                        to_argb(t.safe, if t.is_light { 42 } else { 52 }),
                    );
                    draw_txt(mem_dc, btxt, br, st.font_small, t.safe, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }
            } else if i == NAV_TOOLS && st.elevated {
                g.draw_icon(IconKind::Check, nr.right - scale(16, d), nr.top + nr.h() / 2, scale(12, d), t.safe);
            }
        }
        let text_col = if active || hovered { t.text } else { t.text_soft };
        let right_reserve = if i == NAV_FINDINGS && safe_badge.is_some() {
            scale(74, d)
        } else if i == NAV_TOOLS && st.elevated {
            scale(28, d)
        } else {
            scale(10, d)
        };
        draw_txt(
            mem_dc,
            nav_label(i, lang),
            RECT { left: nr.left + scale(36, d), top: nr.top, right: nr.right - right_reserve, bottom: nr.bottom },
            if active { st.font_bold } else { st.font_ui },
            text_col,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    // 6. Bottom Sidebar Brand/Admin Pill
    let ap = &st.rects.admin_pill;
    let ap_hov = st.hover == HoverTarget::AdminBadge;
    if let Some(ref g) = gp {
        g.fill_draw_round_rect(
            ap.left,
            ap.top,
            ap.w(),
            ap.h(),
            scale(10, d),
            to_argb(if ap_hov { t.hover_bg } else { t.card_bg }, if ap_hov { 170 } else { 130 }),
            to_argb(if st.elevated { t.border } else { t.cond }, if st.elevated { t.border_alpha } else { 165 }),
            1.0,
        );
        g.draw_brand_mark(ap.left + scale(10, d), ap.top + scale(8, d), scale(26, d), t.accent, true);
    }
    draw_txt(
        mem_dc,
        if st.elevated { "WinRust  •  Admin" } else { "WinRust  •  Elevate" },
        RECT { left: ap.left + scale(44, d), top: ap.top, right: ap.right - scale(10, d), bottom: ap.bottom },
        st.font_bold,
        if st.elevated { t.text } else { t.cond },
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // 7. Caption buttons (-, square, X)
    draw_caption_buttons(st, mem_dc, gp.as_ref());

    // 8. Page header title & breadcrumb subtitle
    let cx = st.rects.content.left;
    let cw = st.rects.content.w();
    draw_txt(
        mem_dc,
        nav_label(st.active_nav, lang),
        RECT { left: cx, top: scale(20, d), right: cx + cw - scale(140, d), bottom: scale(56, d) },
        st.font_h1,
        t.text,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_txt(
        mem_dc,
        page_subtitle(st.active_nav, lang),
        RECT { left: cx, top: scale(58, d), right: cx + cw, bottom: scale(78, d) },
        st.font_ui,
        t.muted,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // 9. Active Page Body (plus glass toolbar widgets replacing classic Win32 ComboBox/CheckBox)
    if st.active_nav <= NAV_LOGS {
        paint_toolbar_glass_controls(st, mem_dc, gp.as_ref());
    }
    match st.active_nav {
        NAV_OVERVIEW => paint_overview_page(st, mem_dc, gp.as_ref()),
        NAV_PERSONALIZE => paint_personalization_page(st, mem_dc, gp.as_ref()),
        NAV_ABOUT => paint_about_page(st, mem_dc, gp.as_ref()),
        _ => paint_list_chrome(st, mem_dc, gp.as_ref()),
    }

    // Subtle outer border hairline around frameless window
    if IsZoomed(st.hwnd) == 0 {
        if let Some(ref g) = gp {
            g.draw_rect_stroke(0, 0, w - 1, h - 1, to_argb(t.border, 100), 1.0);
        }
    }

    drop(gp);
    BitBlt(hdc_screen, 0, 0, w, h, mem_dc, 0, 0, 0x00CC_0020);
    SelectObject(mem_dc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem_dc);
}

unsafe fn draw_caption_buttons(st: &AppState, _hdc: isize, gp: Option<&GpCanvas>) {
    let Some(g) = gp else { return };
    let t = &st.theme_state.palette;
    let d = st.dpi;
    let btns = [
        (&st.rects.cap_min, HoverTarget::CaptionMin, 0),
        (&st.rects.cap_max, HoverTarget::CaptionMax, 1),
        (&st.rects.cap_close, HoverTarget::CaptionClose, 2),
    ];
    for (rc, target, kind) in btns {
        let hovered = st.hover == target;
        if hovered {
            let bg = if kind == 2 { to_argb(0x002B_2BE0, 220) } else { to_argb(t.hover_bg, 140) };
            g.fill_rect_argb(rc.left, rc.top, rc.w(), rc.h(), bg);
        }
        let col = if hovered && kind == 2 { to_argb(0x00FF_FFFF, 250) } else { to_argb(t.text_soft, 235) };
        let cx = (rc.left + rc.right) / 2;
        let cy = (rc.top + rc.bottom) / 2;
        let sz = scale(5, d);
        match kind {
            0 => g.draw_line(cx - sz, cy + 1, cx + sz, cy + 1, col, 1.3),
            1 => g.draw_rect_stroke(cx - sz, cy - sz + 1, sz * 2, sz * 2 - 1, col, 1.2),
            _ => {
                g.draw_line(cx - sz, cy - sz, cx + sz, cy + sz, col, 1.3);
                g.draw_line(cx + sz, cy - sz, cx - sz, cy + sz, col, 1.3);
            }
        }
    }
}

unsafe fn paint_toolbar_glass_controls(st: &AppState, hdc: isize, gp: Option<&GpCanvas>) {
    let d = st.dpi;
    let t = &st.theme_state.palette;
    let lang = st.theme_state.lang;
    let en = lang == UiLang::En;

    // 1. Custom glass drive dropdown pill
    let dp = &st.rects.drive_pill;
    let dp_hov = st.hover == HoverTarget::DriveDropdown && !st.is_scanning;
    let drive_label = if let Some(ref cp) = st.custom_path {
        if st.selected_drive_idx >= st.drives.len() {
            format!("{}: {}", tr(lang, "Folder", "Dossier"), cp)
        } else {
            st.drives
                .get(st.selected_drive_idx)
                .map(|drv| format_drive_combo_label_lang(drv, en))
                .unwrap_or_else(|| cp.clone())
        }
    } else {
        st.drives
            .get(st.selected_drive_idx)
            .map(|drv| format_drive_combo_label_lang(drv, en))
            .unwrap_or_else(|| tr(lang, "No drive detected", "Aucun disque").to_string())
    };
    if let Some(g) = gp {
        g.fill_draw_round_rect(
            dp.left,
            dp.top,
            dp.w(),
            dp.h(),
            scale(7, d),
            to_argb(
                if dp_hov { t.hover_bg } else { t.input_bg },
                if st.is_scanning { 140 } else if dp_hov { 225 } else { 205 },
            ),
            to_argb(
                if dp_hov { t.accent } else { t.border },
                if st.is_scanning { 60 } else if dp_hov { 210 } else { 135 },
            ),
            1.0,
        );
        g.draw_chevron_down(
            dp.right - scale(14, d),
            (dp.top + dp.bottom) / 2,
            scale(4, d),
            if st.is_scanning { t.muted } else { t.text_soft },
        );
    }
    draw_txt(
        hdc,
        &drive_label,
        RECT {
            left: dp.left + scale(11, d),
            top: dp.top,
            right: dp.right - scale(26, d),
            bottom: dp.bottom,
        },
        st.font_ui,
        if st.is_scanning { t.muted } else { t.text },
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // 2. Custom glass pill toggle switch for Exact WinSxS
    let et = &st.rects.exact_toggle;
    let et_hov = st.hover == HoverTarget::ExactToggle && !st.is_scanning;
    let sw_w = scale(34, d);
    let sw_h = scale(18, d);
    let sw_y = et.top + (et.h() - sw_h) / 2;
    if let Some(g) = gp {
        g.draw_toggle_switch(et.left, sw_y, sw_w, sw_h, st.exact_winsxs, et_hov, st.is_scanning, t);
    }
    draw_txt(
        hdc,
        tr(lang, "Exact WinSxS", "WinSxS exact"),
        RECT {
            left: et.left + sw_w + scale(8, d),
            top: et.top,
            right: et.right,
            bottom: et.bottom,
        },
        if st.exact_winsxs { st.font_bold } else { st.font_ui },
        if st.is_scanning { t.muted } else if st.exact_winsxs || et_hov { t.text } else { t.text_soft },
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // 3. Verdict filter glass dropdown pill (on filterable list pages)
    let vp = &st.rects.verdict_pill;
    if vp.w() > 0 {
        let vp_hov = st.hover == HoverTarget::VerdictDropdown;
        let v_acc = match st.verdict_filter {
            1 => t.safe,
            2 => t.cond,
            3 => t.user,
            4 => t.crit,
            _ => t.border,
        };
        if let Some(g) = gp {
            g.fill_draw_round_rect(
                vp.left,
                vp.top,
                vp.w(),
                vp.h(),
                scale(7, d),
                to_argb(if vp_hov { t.hover_bg } else { t.input_bg }, if vp_hov { 225 } else { 205 }),
                to_argb(if vp_hov { t.accent } else { v_acc }, if vp_hov { 215 } else { 150 }),
                1.0,
            );
            if st.verdict_filter > 0 {
                g.fill_circle(vp.left + scale(11, d), (vp.top + vp.bottom) / 2, scale(3, d), to_argb(v_acc, 240));
            }
            g.draw_chevron_down(vp.right - scale(12, d), (vp.top + vp.bottom) / 2, scale(4, d), t.text_soft);
        }
        draw_txt(
            hdc,
            verdict_filter_label(st.verdict_filter, lang),
            RECT {
                left: vp.left + scale(if st.verdict_filter > 0 { 20 } else { 11 }, d),
                top: vp.top,
                right: vp.right - scale(24, d),
                bottom: vp.bottom,
            },
            st.font_ui,
            t.text,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }
}

unsafe fn paint_overview_page(st: &AppState, hdc: isize, gp: Option<&GpCanvas>) {
    let d = st.dpi;
    let t = &st.theme_state.palette;
    let lang = st.theme_state.lang;
    let en = lang == UiLang::En;

    // Hero drive card
    let hr = &st.rects.ov_hero;
    if let Some(g) = gp {
        g.fill_draw_round_rect(
            hr.left, hr.top, hr.w(), hr.h(), scale(12, d),
            to_argb(t.card_bg, t.card_alpha),
            to_argb(t.border, t.border_alpha),
            1.0,
        );
    }

    let target_drive = current_target_path(st);
    let ds_opt = st
        .report
        .as_ref()
        .and_then(|r| r.scan.disk_space.clone())
        .or_else(|| {
            st.drives
                .iter()
                .find(|drv| drv.root.eq_ignore_ascii_case(&target_drive))
                .and_then(|drv| drv.space.clone())
        });

    let (title_txt, pct_opt, sub_txt, gauge_col) = if let Some(ds) = ds_opt {
        let ratio = if ds.total_bytes > 0 { ds.used_bytes as f64 / ds.total_bytes as f64 } else { 0.0 };
        let col = if ratio >= 0.90 { t.crit } else if ratio >= 0.78 { t.cond } else { t.safe };
        (
            format!("{}  —  {:.1}% {}", target_drive, ratio * 100.0, tr(lang, "used", "utilise")),
            Some(ratio),
            format!("{} {}  •  {} {}  •  {} {}", format_bytes_lang(ds.used_bytes, en), tr(lang, "used", "utilise"), format_bytes_lang(ds.free_bytes, en), tr(lang, "free", "libre"), format_bytes_lang(ds.total_bytes, en), tr(lang, "total", "total")),
            col,
        )
    } else {
        (format!("{}  —  {}", target_drive, tr(lang, "Ready", "Pret")), None, tr(lang, "Click Scan to analyze files, caches, and activity.", "Cliquez Scanner pour analyser fichiers, caches et activite.").to_string(), t.accent)
    };

    draw_txt(
        hdc,
        &title_txt,
        RECT { left: hr.left + scale(22, d), top: hr.top + scale(16, d), right: hr.right - scale(22, d), bottom: hr.top + scale(42, d) },
        st.font_h2,
        t.text,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    draw_txt(
        hdc,
        &sub_txt,
        RECT { left: hr.left + scale(22, d), top: hr.top + scale(40, d), right: hr.right - scale(22, d), bottom: hr.top + scale(58, d) },
        st.font_small,
        t.muted,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    if let Some(g) = gp {
        let gx = hr.left + scale(22, d);
        let gy = hr.top + scale(62, d);
        let gw = hr.w() - scale(44, d);
        let gh = scale(10, d);
        g.fill_draw_round_rect(gx, gy, gw, gh, gh / 2, to_argb(t.list_bg, 195), to_argb(t.border, 65), 1.0);
        if let Some(ratio) = pct_opt {
            let fw = ((gw - 2) as f64 * ratio.clamp(0.0, 1.0)) as i32;
            if fw > 4 {
                g.fill_round_grad_h(gx + 1, gy + 1, fw, gh - 2, (gh - 2) / 2, to_argb(gauge_col, 235), to_argb(lighten(gauge_col, 0.25), 250), None);
            }
        }
    }

    let quick_defs = [
        (HoverTarget::QuickScan, tr(lang, "Scan drive", "Scanner le disque"), t.accent),
        (HoverTarget::QuickSafe, tr(lang, "Review Safe items", "Voir les SUR"), t.safe),
        (HoverTarget::QuickTheme, tr(lang, "Personalize style", "Themes & style"), t.user),
    ];
    for (i, (ht, lbl, acc)) in quick_defs.iter().enumerate() {
        let qr = &st.rects.ov_quick_btns[i];
        let hov = st.hover == *ht;
        if let Some(g) = gp {
            g.fill_draw_round_rect(
                qr.left, qr.top, qr.w(), qr.h(), scale(8, d),
                to_argb(*acc, if hov { 86 } else { 46 }),
                to_argb(*acc, if hov { 240 } else { 150 }),
                1.1,
            );
        }
        draw_txt(hdc, lbl, *qr, st.font_bold, t.text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // 4 KPI Cards
    let (safe_v, safe_s, cond_v, cond_s, crit_v, crit_s, file_v, file_s) = if let Some(ref rep) = st.report {
        let root = &rep.scan.dirs[0];
        (
            format_bytes_lang(rep.safe_reclaim_bytes, en),
            format!("{} {}", rep.findings.iter().filter(|f| f.verdict == Verdict::SafeToDelete).count(), tr(lang, "safe targets", "cibles sures")),
            format_bytes_lang(rep.conditional_reclaim_bytes, en),
            format!("{} {}", rep.findings.iter().filter(|f| f.verdict == Verdict::ConditionalReview).count(), tr(lang, "items to check", "a verifier")),
            format_bytes_lang(rep.critical_bytes, en),
            tr(lang, "OS / Drivers / MSI", "OS / Pilotes / MSI").to_string(),
            format!("{}", root.total_files),
            format!("{} {} · {:.1}s", root.total_dirs + 1, tr(lang, "dirs", "dossiers"), rep.scan.elapsed_ms as f64 / 1000.0),
        )
    } else {
        (
            "—".into(), tr(lang, "Run a scan first", "Lancer un scan").into(),
            "—".into(), tr(lang, "Downloads, VM, dev", "Telech., VM, dev").into(),
            "—".into(), tr(lang, "Protected paths", "Zones protegees").into(),
            "—".into(), tr(lang, "No scan loaded", "Aucun scan").into(),
        )
    };
    let kpis = [
        (tr(lang, "SAFE TO CLEAN", "SUR / INUTILE"), safe_v, safe_s, t.safe),
        (tr(lang, "REVIEW", "A VERIFIER"), cond_v, cond_s, t.cond),
        (tr(lang, "CRITICAL (OS)", "CRITIQUE (OS)"), crit_v, crit_s, t.crit),
        (tr(lang, "FILES SCANNED", "FICHIERS SCANNES"), file_v, file_s, t.accent),
    ];
    for (i, (lbl, val, sub, acc)) in kpis.iter().enumerate() {
        let kr = &st.rects.ov_kpis[i];
        if let Some(g) = gp {
            g.fill_draw_round_rect(
                kr.left, kr.top, kr.w(), kr.h(), scale(11, d),
                to_argb(t.card_bg, t.card_alpha),
                to_argb(t.border, t.border_alpha),
                1.0,
            );
            g.fill_round_rect(kr.left + scale(14, d), kr.top + 1, kr.w() - scale(28, d), scale(3, d), 2, to_argb(*acc, 225));
        }
        let p = scale(16, d);
        draw_txt(hdc, lbl, RECT { left: kr.left + p, top: kr.top + scale(12, d), right: kr.right - p, bottom: kr.top + scale(28, d) }, st.font_small, t.muted, DT_LEFT | DT_SINGLELINE);
        draw_txt(hdc, val, RECT { left: kr.left + p, top: kr.top + scale(29, d), right: kr.right - p, bottom: kr.top + scale(58, d) }, st.font_kpi, *acc, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
        draw_txt(hdc, sub, RECT { left: kr.left + p, top: kr.top + scale(60, d), right: kr.right - p, bottom: kr.bottom - scale(8, d) }, st.font_small, t.text_soft, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    // Bottom Left: Category Breakdown
    let cc = &st.rects.ov_cat_card;
    if let Some(g) = gp {
        g.fill_draw_round_rect(cc.left, cc.top, cc.w(), cc.h(), scale(12, d), to_argb(t.card_bg, t.card_alpha), to_argb(t.border, t.border_alpha), 1.0);
    }
    draw_txt(hdc, tr(lang, "Storage by category", "Repartition par categorie"), RECT { left: cc.left + scale(18, d), top: cc.top + scale(14, d), right: cc.right - scale(18, d), bottom: cc.top + scale(36, d) }, st.font_h2, t.text, DT_LEFT | DT_SINGLELINE);

    if let Some(ref rep) = st.report {
        let mut y = cc.top + scale(46, d);
        let max_b = rep.categories.first().map(|c| c.bytes).unwrap_or(1).max(1);
        for cat in rep.categories.iter().take(6) {
            if y + scale(30, d) > cc.bottom - scale(10, d) { break; }
            draw_txt(hdc, &cat.name, RECT { left: cc.left + scale(18, d), top: y, right: cc.right - scale(130, d), bottom: y + scale(18, d) }, st.font_small, t.text_soft, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
            draw_txt(hdc, &format!("{} ({:.1}%)", format_bytes_lang(cat.bytes, en), cat.pct_of_scanned), RECT { left: cc.right - scale(140, d), top: y, right: cc.right - scale(18, d), bottom: y + scale(18, d) }, st.font_small, t.muted, DT_RIGHT | DT_SINGLELINE);
            if let Some(g) = gp {
                let bx = cc.left + scale(18, d);
                let bw = cc.w() - scale(36, d);
                let fw = ((bw as f64) * (cat.bytes as f64 / max_b as f64)).round() as i32;
                g.fill_round_rect(bx, y + scale(19, d), bw, scale(6, d), 3, to_argb(t.list_bg, 180));
                if fw > 3 {
                    g.fill_round_grad_h(bx, y + scale(19, d), fw.min(bw), scale(6, d), 3, to_argb(t.accent, 220), to_argb(lighten(t.accent, 0.25), 240), None);
                }
            }
            y += scale(34, d);
        }
    } else {
        draw_txt(
            hdc,
            tr(lang, "No scan data yet.", "Aucune donnee de scan."),
            RECT { left: cc.left + scale(18, d), top: cc.top + scale(54, d), right: cc.right - scale(18, d), bottom: cc.top + scale(76, d) },
            st.font_bold,
            t.text_soft,
            DT_LEFT | DT_SINGLELINE,
        );
        draw_txt(
            hdc,
            tr(lang, "Click Scan above to map caches, temp folders, developer packages, media, and protected OS files.", "Cliquez Scanner pour cartographier caches, temporaires, paquets dev, medias et fichiers OS proteges."),
            RECT { left: cc.left + scale(18, d), top: cc.top + scale(78, d), right: cc.right - scale(18, d), bottom: cc.top + scale(122, d) },
            st.font_small,
            t.muted,
            DT_LEFT | DT_WORDBREAK,
        );
        if let Some(g) = gp {
            let mut py = cc.top + scale(134, d);
            for frac in [0.78f32, 0.56, 0.41, 0.27] {
                if py + scale(22, d) > cc.bottom - scale(16, d) { break; }
                let bw = cc.w() - scale(36, d);
                let fw = (bw as f32 * frac) as i32;
                g.fill_round_rect(cc.left + scale(18, d), py, bw, scale(6, d), 3, to_argb(t.list_bg, 110));
                g.fill_round_rect(cc.left + scale(18, d), py, fw, scale(6, d), 3, to_argb(t.border, 46));
                py += scale(28, d);
            }
        }
    }

    // Bottom Right: Activity Age Breakdown
    let ac = &st.rects.ov_act_card;
    if let Some(g) = gp {
        g.fill_draw_round_rect(ac.left, ac.top, ac.w(), ac.h(), scale(12, d), to_argb(t.card_bg, t.card_alpha), to_argb(t.border, t.border_alpha), 1.0);
    }
    draw_txt(hdc, tr(lang, "Activity & staleness", "Activite et anciennete"), RECT { left: ac.left + scale(18, d), top: ac.top + scale(14, d), right: ac.right - scale(18, d), bottom: ac.top + scale(36, d) }, st.font_h2, t.text, DT_LEFT | DT_SINGLELINE);

    if let Some(ref rep) = st.report {
        let tot = rep.scan.dirs[0].total_bytes.max(1);
        let buckets = [
            (tr(lang, "Active (<= 30 days)", "Actif (<= 30 jours)"), rep.scan.activity.active_30d_bytes, t.safe),
            (tr(lang, "Recent (31 - 90 days)", "Recent (31 - 90 jours)"), rep.scan.activity.recent_90d_bytes, t.user),
            (tr(lang, "Dormant (91 - 365 days)", "Dormant (91 - 365 jours)"), rep.scan.activity.dormant_180_365d_bytes, t.cond),
            (tr(lang, "Stale (> 1 year)", "Inactif (> 1 an)"), rep.scan.activity.stale_over_1y_bytes, t.crit),
        ];
        let mut y = ac.top + scale(48, d);
        for (lbl, bytes, col) in buckets {
            let pct = (bytes as f64 / tot as f64) * 100.0;
            draw_txt(hdc, lbl, RECT { left: ac.left + scale(18, d), top: y, right: ac.right - scale(130, d), bottom: y + scale(18, d) }, st.font_small, t.text_soft, DT_LEFT | DT_SINGLELINE);
            draw_txt(hdc, &format!("{} ({:.1}%)", format_bytes_lang(bytes, en), pct), RECT { left: ac.right - scale(140, d), top: y, right: ac.right - scale(18, d), bottom: y + scale(18, d) }, st.font_small, t.muted, DT_RIGHT | DT_SINGLELINE);
            if let Some(g) = gp {
                let bx = ac.left + scale(18, d);
                let bw = ac.w() - scale(36, d);
                let fw = ((bw as f64) * (bytes as f64 / tot as f64)).round() as i32;
                g.fill_round_rect(bx, y + scale(20, d), bw, scale(8, d), 4, to_argb(t.list_bg, 180));
                if fw > 3 {
                    g.fill_round_rect(bx, y + scale(20, d), fw.min(bw), scale(8, d), 4, to_argb(col, 235));
                }
            }
            y += scale(42, d);
        }
        let policy = if rep.scan.last_access_policy.is_active() {
            tr(lang, "NTFS LastAccess: enabled", "NTFS LastAccess : actif")
        } else {
            tr(lang, "NTFS LastAccess disabled — using LastWrite + Prefetch", "LastAccess desactive — base sur LastWrite + Prefetch")
        };
        draw_txt(hdc, policy, RECT { left: ac.left + scale(18, d), top: ac.bottom - scale(30, d), right: ac.right - scale(18, d), bottom: ac.bottom - scale(10, d) }, st.font_small, t.muted, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
    } else {
        draw_txt(
            hdc,
            tr(lang, "Scan a drive to inspect usage age.", "Scannez un disque pour voir l'anciennete."),
            RECT { left: ac.left + scale(18, d), top: ac.top + scale(54, d), right: ac.right - scale(18, d), bottom: ac.top + scale(76, d) },
            st.font_bold,
            t.text_soft,
            DT_LEFT | DT_SINGLELINE,
        );
        draw_txt(
            hdc,
            tr(lang, "Buckets group files into <= 30d, 31-90d, 91-365d, and > 1 year using NTFS LastAccess or LastWrite + Prefetch.", "Repartit les fichiers en <= 30j, 31-90j, 91-365j et > 1 an via NTFS LastAccess ou LastWrite + Prefetch."),
            RECT { left: ac.left + scale(18, d), top: ac.top + scale(78, d), right: ac.right - scale(18, d), bottom: ac.top + scale(122, d) },
            st.font_small,
            t.muted,
            DT_LEFT | DT_WORDBREAK,
        );
        if let Some(g) = gp {
            let mut py = ac.top + scale(134, d);
            for (frac, col) in [(0.62f32, t.safe), (0.44, t.user), (0.31, t.cond), (0.19, t.crit)] {
                if py + scale(22, d) > ac.bottom - scale(16, d) { break; }
                let bw = ac.w() - scale(36, d);
                let fw = (bw as f32 * frac) as i32;
                g.fill_round_rect(ac.left + scale(18, d), py, bw, scale(7, d), 4, to_argb(t.list_bg, 110));
                g.fill_round_rect(ac.left + scale(18, d), py, fw, scale(7, d), 4, to_argb(col, 52));
                py += scale(28, d);
            }
        }
    }
}

unsafe fn paint_personalization_page(st: &AppState, hdc: isize, gp: Option<&GpCanvas>) {
    let d = st.dpi;
    let t = &st.theme_state.palette;
    let lang = st.theme_state.lang;

    // Style card (4-col mini preview grid — matches reference screenshot!)
    let sc = &st.rects.style_card;
    if let Some(g) = gp {
        g.fill_draw_round_rect(sc.left, sc.top, sc.w(), sc.h(), scale(14, d), to_argb(t.card_bg, t.card_alpha), to_argb(t.border, t.border_alpha), 1.0);
    }
    draw_txt(hdc, tr(lang, "WinRust style", "Style WinRust"), RECT { left: sc.left + scale(20, d), top: sc.top + scale(14, d), right: sc.right - scale(20, d), bottom: sc.top + scale(36, d) }, st.font_h2, t.text, DT_LEFT | DT_SINGLELINE);

    for (i, preset) in THEME_PRESETS.iter().enumerate() {
        let cr = &st.rects.theme_cards[i];
        let active = st.theme_state.preset_idx == i;
        let hov = st.hover == HoverTarget::ThemeCard(i);
        if let Some(g) = gp {
            // Outer glow ring when selected
            if active {
                g.draw_round_rect(cr.left - 2, cr.top - 2, cr.w() + 4, cr.h() + 4, scale(10, d), to_argb(t.accent, 115), 2.5);
            }
            g.fill_draw_round_rect(
                cr.left, cr.top, cr.w(), cr.h(), scale(9, d),
                to_argb(preset.preview_window, 255),
                to_argb(if active { t.accent } else if hov { t.text_soft } else { t.border }, if active { 255 } else { 110 }),
                if active { 2.0 } else { 1.0 },
            );
            // Miniature UI lines inside the card
            let px = cr.left + scale(10, d);
            g.fill_round_rect(px, cr.top + scale(12, d), (cr.w() * 52) / 100, scale(7, d), 3, to_argb(preset.preview_bar, 240));
            g.fill_round_rect(px, cr.top + scale(25, d), (cr.w() * 38) / 100, scale(5, d), 2, to_argb(preset.preview_line, 210));
            g.fill_round_rect(px, cr.top + scale(38, d), cr.w() - scale(20, d), scale(14, d), 4, to_argb(preset.preview_line, 58));
            // 3 preview dots bottom center
            let dy = cr.bottom - scale(14, d);
            let cx = (cr.left + cr.right) / 2;
            for (di, dc) in preset.preview_dots.iter().enumerate() {
                let dx = cx + (di as i32 - 1) * scale(13, d);
                g.fill_circle(dx, dy, scale(4, d), to_argb(*dc, 255));
            }
        }
        draw_txt(
            hdc,
            preset.name,
            RECT { left: cr.left, top: cr.bottom + scale(4, d), right: cr.right, bottom: cr.bottom + scale(22, d) },
            if active { st.font_bold } else { st.font_small },
            if active { t.text } else { t.muted },
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    // "Your colors" circular swatch card
    let cc = &st.rects.colors_card;
    if let Some(g) = gp {
        g.fill_draw_round_rect(cc.left, cc.top, cc.w(), cc.h(), scale(14, d), to_argb(t.card_bg, t.card_alpha), to_argb(t.border, t.border_alpha), 1.0);
    }
    draw_txt(hdc, tr(lang, "Your colors  (click a circle to customize)", "Vos couleurs  (cliquez un cercle pour modifier)"), RECT { left: cc.left + scale(20, d), top: cc.top + scale(14, d), right: cc.right - scale(20, d), bottom: cc.top + scale(36, d) }, st.font_h2, t.text, DT_LEFT | DT_SINGLELINE);

    let names_en = ["Background", "Lines", "Hover", "Pressed", "Accent", "Text", "Captions"];
    let names_fr = ["Fond", "Bordures", "Survol", "Presse", "Accent", "Texte", "Legende"];
    for i in 0..SWATCH_COUNT {
        let sr = &st.rects.swatch_rects[i];
        let col = t.slot_color(i);
        let hov = st.hover == HoverTarget::Swatch(i);
        let cx = (sr.left + sr.right) / 2;
        let cy = (sr.top + sr.bottom) / 2;
        let rad = sr.w() / 2;
        if let Some(g) = gp {
            g.fill_circle(cx, cy, rad + scale(3, d), to_argb(if hov { t.accent } else { t.border }, if hov { 180 } else { 70 }));
            g.fill_circle(cx, cy, rad, to_argb(col, 255));
            g.draw_circle(cx, cy, rad, to_argb(0x00FF_FFFF, if i == 4 || hov { 200 } else { 65 }), if hov { 2.0 } else { 1.2 });
        }
        let lbl = if lang == UiLang::En { names_en[i] } else { names_fr[i] };
        draw_txt(hdc, lbl, RECT { left: sr.left - scale(14, d), top: sr.bottom + scale(6, d), right: sr.right + scale(14, d), bottom: sr.bottom + scale(24, d) }, st.font_small, t.muted, DT_CENTER | DT_SINGLELINE);
    }

    // Language & Reset card
    let lc = &st.rects.lang_card;
    if let Some(g) = gp {
        g.fill_draw_round_rect(lc.left, lc.top, lc.w(), lc.h(), scale(14, d), to_argb(t.card_bg, t.card_alpha), to_argb(t.border, t.border_alpha), 1.0);
    }
    draw_txt(hdc, tr(lang, "Language", "Langue"), RECT { left: lc.left + scale(20, d), top: lc.top, right: lc.left + scale(125, d), bottom: lc.bottom }, st.font_h2, t.text, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    let lbtns = [
        (&st.rects.lang_en_btn, HoverTarget::LangEn, "English", lang == UiLang::En),
        (&st.rects.lang_fr_btn, HoverTarget::LangFr, "Francais", lang == UiLang::Fr),
    ];
    for (r, ht, txt, active) in lbtns {
        if let Some(g) = gp {
            let hov = st.hover == ht;
            g.fill_draw_round_rect(
                r.left, r.top, r.w(), r.h(), scale(8, d),
                to_argb(if active { t.accent } else { t.hover_bg }, if active { 115 } else if hov { 150 } else { 60 }),
                to_argb(if active { t.accent } else { t.border }, if active { 245 } else { 110 }),
                1.2,
            );
        }
        draw_txt(hdc, txt, *r, if active { st.font_bold } else { st.font_ui }, t.text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    let rr = &st.rects.reset_theme_btn;
    if let Some(g) = gp {
        let hov = st.hover == HoverTarget::ResetTheme;
        g.fill_draw_round_rect(
            rr.left, rr.top, rr.w(), rr.h(), scale(8, d),
            to_argb(t.hover_bg, if hov { 185 } else { 95 }),
            to_argb(t.border, 130),
            1.0,
        );
    }
    draw_txt(hdc, tr(lang, "Reset default", "Reinitialiser"), *rr, st.font_ui, t.text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

unsafe fn paint_about_page(st: &AppState, hdc: isize, gp: Option<&GpCanvas>) {
    let d = st.dpi;
    let t = &st.theme_state.palette;
    let lang = st.theme_state.lang;
    let ac = &st.rects.about_card;

    if let Some(g) = gp {
        g.fill_draw_round_rect(ac.left, ac.top, ac.w(), ac.h(), scale(14, d), to_argb(t.card_bg, t.card_alpha), to_argb(t.border, t.border_alpha), 1.0);
        g.draw_brand_mark(ac.left + scale(26, d), ac.top + scale(26, d), scale(56, d), t.accent, false);
    }
    draw_txt(hdc, "WinRustCleaner  v0.2.0", RECT { left: ac.left + scale(98, d), top: ac.top + scale(28, d), right: ac.right - scale(26, d), bottom: ac.top + scale(58, d) }, st.font_h1, t.text, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    draw_txt(hdc, tr(lang, "Zero external Rust crates • Pure Win32 + GDI+ • MIT License", "Zero dependance externe • Pur Win32 + GDI+ • Licence MIT"), RECT { left: ac.left + scale(98, d), top: ac.top + scale(58, d), right: ac.right - scale(26, d), bottom: ac.top + scale(80, d) }, st.font_ui, t.muted, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    let body = tr(
        lang,
        "Built for safe, high-speed analysis and cleanup of any Windows drive (C:\\, D:\\, USB, network).\r\n\r\nHard-coded protections:\r\n• Blocks deletion of Windows\\System32, SysWOW64, DriverStore, WinSxS, Windows\\Installer, Boot, servicing, Fonts, System Volume Information, pagefile.sys, swapfile.sys, hiberfil.sys, Program Files, and personal user folders.\r\n• Recycle Bin by default for non-safe items; direct permanent deletion unlocked only for SAFE / UNUSED caches and temps.\r\n• Shared caches are emptied contents-only while preserving parent folders.\r\n• Theme & language preferences are saved locally in %APPDATA%\\WinRustCleaner\\theme.ini.\r\n• All actions are logged to audit_actions.log.",
        "Concu pour analyser et nettoyer rapidement et sans risque n'importe quel disque Windows (C:\\, D:\\, USB, reseau).\r\n\r\nProtections integrees :\r\n• Bloque la suppression de System32, SysWOW64, DriverStore, WinSxS, Windows\\Installer, Boot, servicing, Fonts, System Volume Information, pagefile.sys, swapfile.sys, hiberfil.sys, Program Files et dossiers personnels.\r\n• Corbeille par defaut ; suppression directe uniquement sur les elements SUR / INUTILE.\r\n• Les caches partages sont vides en conservant leur dossier parent.\r\n• Le theme et la langue sont sauvegardes dans %APPDATA%\\WinRustCleaner\\theme.ini.\r\n• Toutes les operations sont journalisees dans audit_actions.log.",
    );
    draw_txt(hdc, body, RECT { left: ac.left + scale(26, d), top: ac.top + scale(104, d), right: ac.right - scale(26, d), bottom: ac.bottom - scale(76, d) }, st.font_ui, t.text_soft, DT_LEFT | DT_WORDBREAK);

    let ab = [
        (HoverTarget::AboutGitHub, "GitHub Repository", t.accent),
        (HoverTarget::AboutLog, tr(lang, "Open audit log", "Ouvrir journal"), t.safe),
        (HoverTarget::AboutCleanMgr, "cleanmgr.exe", t.cond),
    ];
    for (i, (ht, lbl, acc)) in ab.iter().enumerate() {
        let br = &st.rects.about_btns[i];
        let hov = st.hover == *ht;
        if let Some(g) = gp {
            g.fill_draw_round_rect(br.left, br.top, br.w(), br.h(), scale(8, d), to_argb(*acc, if hov { 92 } else { 48 }), to_argb(*acc, if hov { 245 } else { 155 }), 1.1);
        }
        draw_txt(hdc, lbl, *br, st.font_bold, t.text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
}

unsafe fn paint_list_chrome(st: &AppState, hdc: isize, gp: Option<&GpCanvas>) {
    let d = st.dpi;
    let t = &st.theme_state.palette;
    let lang = st.theme_state.lang;

    let en = lang == UiLang::En;

    // Glass frame around ListView (solid list_bg inside so child ListView has zero seam)
    let lf = &st.rects.lv_frame;
    if let Some(g) = gp {
        g.fill_draw_round_rect(lf.left, lf.top, lf.w(), lf.h(), scale(11, d), to_argb(t.list_bg, 255), to_argb(t.border, t.border_alpha), 1.0);
    }

    // Live selection summary banner
    let sel = compute_selection_stats(st);
    let sb = &st.rects.sel_banner;
    let (sb_acc, sb_text) = if st.is_scanning {
        (t.accent, if st.scan_progress_text.is_empty() { tr(lang, "Scanning...", "Scan en cours...").to_string() } else { st.scan_progress_text.clone() })
    } else if sel.checked_count > 0 {
        let advice = if sel.blocked_count > 0 || sel.crit_count > 0 {
            tr(lang, "Contains protected items (auto-blocked).", "Contient des elements proteges (bloques).")
        } else if sel.all_safe {
            tr(lang, "100% SAFE — click Delete Safe or Recycle Bin.", "100% SUR — utilisez Suppr. def. (SUR) ou Corbeille.")
        } else {
            tr(lang, "Mixed/Review selection — use Simulate or Recycle Bin.", "Choix mixte — utilisez Simuler ou Corbeille.")
        };
        let acc = if sel.blocked_count > 0 || sel.crit_count > 0 { t.crit } else if sel.all_safe { t.safe } else { t.accent };
        (acc, format!("{} {}  •  {}  —  {}", sel.checked_count, tr(lang, "checked", "coche(s)"), format_bytes_lang(sel.checked_bytes, en), advice))
    } else if let Some(idx) = st.selected_idx {
        if let Some(row) = st.visible_rows.get(idx) {
            if !row.path.is_empty() {
                let bh = describe_cleanup_behavior(&row.path, row.verdict);
                (verdict_accent(t, row.verdict), format!("{}  •  {}", row.title, bh.mode_label))
            } else {
                (verdict_accent(t, row.verdict), row.title.clone())
            }
        } else {
            (t.accent, tr(lang, "Click a row to inspect details and preview real contents.", "Cliquez une ligne pour voir les details et l'apercu.").to_string())
        }
    } else {
        (t.accent, tr(lang, "Click a row to inspect details and preview real contents.", "Cliquez une ligne pour voir les details et l'apercu.").to_string())
    };
    if let Some(g) = gp {
        g.fill_draw_round_rect(sb.left, sb.top, sb.w(), sb.h(), scale(7, d), to_argb(sb_acc, if t.is_light { 30 } else { 36 }), to_argb(sb_acc, 130), 1.0);
    }
    draw_txt(hdc, &sb_text, RECT { left: sb.left + scale(12, d), top: sb.top, right: sb.right - scale(10, d), bottom: sb.bottom }, st.font_bold, t.text, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // Inspector left card
    let ic = &st.rects.inspector_card;
    if let Some(g) = gp {
        g.fill_draw_round_rect(ic.left, ic.top, ic.w(), ic.h(), scale(11, d), to_argb(t.card_bg, t.card_alpha), to_argb(t.border, t.border_alpha), 1.0);
    }
    paint_inspector_card(st, hdc, gp, ic);

    // Preview right card (solid list_bg inside so child EDIT has zero seam)
    let pf = &st.rects.preview_frame;
    if let Some(g) = gp {
        g.fill_draw_round_rect(pf.left, pf.top, pf.w(), pf.h(), scale(11, d), to_argb(t.list_bg, 255), to_argb(t.border, t.border_alpha), 1.0);
    }
    let hdr_txt = if st.show_result_in_preview {
        tr(lang, "OPERATION RESULT / LOG", "RESULTAT / SORTIE OUTIL")
    } else {
        tr(lang, "LIVE FOLDER CONTENT PREVIEW", "APERCU DU CONTENU REEL")
    };
    draw_txt(hdc, hdr_txt, RECT { left: pf.left + scale(12, d), top: pf.top + scale(5, d), right: pf.right - scale(12, d), bottom: pf.top + scale(21, d) }, st.font_small, t.muted, DT_LEFT | DT_SINGLELINE);
}

unsafe fn paint_inspector_card(st: &AppState, hdc: isize, gp: Option<&GpCanvas>, rc: &RECT) {
    let d = st.dpi;
    let t = &st.theme_state.palette;
    let lang = st.theme_state.lang;
    let pad = scale(14, d);

    let Some(row) = st.selected_idx.and_then(|i| st.visible_rows.get(i)) else {
        draw_txt(hdc, tr(lang, "INSPECTOR", "INSPECTEUR"), RECT { left: rc.left + pad, top: rc.top + scale(10, d), right: rc.right - pad, bottom: rc.top + scale(26, d) }, st.font_small, t.muted, DT_LEFT | DT_SINGLELINE);
        draw_txt(hdc, tr(lang, "Select any item to view its role, safety verdict, exact cleanup mode, and live contents.", "Selectionnez une ligne pour voir son role, son verdict, son mode d'action et son contenu."), RECT { left: rc.left + pad, top: rc.top + scale(34, d), right: rc.right - pad, bottom: rc.bottom - scale(10, d) }, st.font_ui, t.text_soft, DT_LEFT | DT_WORDBREAK);
        return;
    };

    let en = lang == UiLang::En;
    let acc = verdict_accent(t, row.verdict);
    let badge_w = scale(136, d);
    let br = RECT { left: rc.left + pad, top: rc.top + scale(10, d), right: rc.left + pad + badge_w, bottom: rc.top + scale(30, d) };
    if let Some(g) = gp {
        g.fill_draw_round_rect(br.left, br.top, br.w(), br.h(), scale(10, d), to_argb(acc, 40), to_argb(acc, 200), 1.1);
    }
    draw_txt(hdc, row.verdict.label_lang(en), br, st.font_small, acc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    let size_txt = if row.size_bytes > 0 && st.active_nav <= NAV_APPS {
        format_bytes_lang(row.size_bytes, en)
    } else {
        String::new()
    };
    let size_w = scale(90, d);
    draw_txt(hdc, &row.title, RECT { left: br.right + scale(10, d), top: rc.top + scale(10, d), right: rc.right - pad - size_w, bottom: rc.top + scale(30, d) }, st.font_bold, t.text, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    if !size_txt.is_empty() {
        draw_txt(hdc, &size_txt, RECT { left: rc.right - pad - size_w, top: rc.top + scale(10, d), right: rc.right - pad, bottom: rc.top + scale(30, d) }, st.font_bold, acc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    }

    let meta = if !row.path.is_empty() {
        if row.file_count > 0 {
            format!("{}  •  {} {}  •  {}  •  {}", row.category, row.file_count, tr(lang, "files", "fich."), row.age_label, row.path)
        } else {
            format!("{}  •  {}  •  {}", row.category, row.age_label, row.path)
        }
    } else {
        format!("{}  •  {}", row.category, row.age_label)
    };
    draw_txt(hdc, &meta, RECT { left: rc.left + pad, top: rc.top + scale(34, d), right: rc.right - pad, bottom: rc.top + scale(50, d) }, st.font_small, t.muted, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

    let (mode_line, impact_line) = if !row.path.is_empty() {
        let bh = describe_cleanup_behavior(&row.path, row.verdict);
        (format!("{} ({})", bh.mode_label, bh.risk_label), format!("{} {}", bh.impact_note, row.action_hint))
    } else {
        (row.action_hint.clone(), row.why.clone())
    };
    draw_txt(hdc, &mode_line, RECT { left: rc.left + pad, top: rc.top + scale(56, d), right: rc.right - pad, bottom: rc.top + scale(74, d) }, st.font_bold, acc, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
    draw_txt(hdc, &impact_line, RECT { left: rc.left + pad, top: rc.top + scale(76, d), right: rc.right - pad, bottom: rc.bottom - scale(8, d) }, st.font_small, t.text_soft, DT_LEFT | DT_WORDBREAK | DT_END_ELLIPSIS);
}

unsafe fn draw_owner_button(st: &AppState, dis: &DRAWITEMSTRUCT) {
    let d = st.dpi;
    let t = &st.theme_state.palette;
    let id = dis.CtlID as u16;
    let disabled = (dis.itemState & ODS_DISABLED) != 0;
    let pressed = (dis.itemState & ODS_SELECTED) != 0;
    let rc = dis.rcItem;
    let bw = (rc.right - rc.left).max(1);
    let bh = (rc.bottom - rc.top).max(1);

    let (base, brd, fg) = match id {
        IDC_BTN_SCAN => {
            if st.is_scanning { (t.crit, t.crit, 0x00FF_FFFF) } else { (t.accent, lighten(t.accent, 0.25), 0x00FF_FFFF) }
        }
        IDC_BTN_PURGE_DIRECT => (blend_color(t.bg_bot, t.safe, 0.42), t.safe, if t.is_light { t.text } else { 0x00FF_FFFF }),
        IDC_BTN_RECYCLE => (blend_color(t.bg_bot, t.cond, 0.42), t.cond, if t.is_light { t.text } else { 0x00FF_FFFF }),
        IDC_BTN_DRYRUN | IDC_BTN_UNINSTALL => (blend_color(t.bg_bot, t.accent, 0.35), t.accent, t.text),
        IDC_BTN_SELECT_SAFE => (blend_color(t.bg_bot, t.safe, 0.25), t.safe, t.safe),
        _ => (t.card_alt, t.border, t.text),
    };

    let bg = if disabled {
        t.solid_card()
    } else if pressed {
        darken(base, 0.18)
    } else {
        base
    };
    let fill_a: u8 = if disabled { 165 } else if id == IDC_BTN_SCAN { 242 } else { 218 };
    let bcol = if disabled { to_argb(t.border, 70) } else { to_argb(brd, 195) };
    let tcol = if disabled { t.muted } else { fg };

    // Copy the exact ambient backdrop pixels behind this button so rounded corners have ZERO halo
    let mut blitted_bg = false;
    if st.bg_dc != 0 && st.bg_w > 0 && st.bg_h > 0 {
        let mut wr = RECT::default();
        GetWindowRect(dis.hwndItem, &mut wr);
        let mut pt = POINT { x: wr.left, y: wr.top };
        ScreenToClient(st.hwnd, &mut pt);
        BitBlt(dis.hDC, rc.left, rc.top, bw, bh, st.bg_dc, pt.x + rc.left, pt.y + rc.top, 0x00CC_0020);
        blitted_bg = true;
    }

    if let Some(g) = GpCanvas::from_hdc(dis.hDC) {
        if !blitted_bg {
            g.fill_rect_argb(rc.left, rc.top, bw, bh, to_argb(t.bg_mid, 255));
        }
        let rad = scale(7, d);
        g.fill_draw_round_rect(
            rc.left,
            rc.top,
            (bw - 1).max(2),
            (bh - 1).max(2),
            rad,
            to_argb(bg, fill_a),
            bcol,
            1.0,
        );
        if !disabled && !t.is_light && !pressed {
            g.draw_line(
                rc.left + rad,
                rc.top + 1,
                rc.right - rad - 1,
                rc.top + 1,
                to_argb(0x00FF_FFFF, 30),
                1.0,
            );
        }
    }
    let label = get_text(dis.hwndItem);
    draw_txt(
        dis.hDC,
        &label,
        rc,
        if matches!(id, IDC_BTN_SCAN | IDC_BTN_PURGE_DIRECT | IDC_BTN_RECYCLE | IDC_BTN_DRYRUN | IDC_BTN_UNINSTALL) { st.font_bold } else { st.font_ui },
        tcol,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
}

unsafe extern "system" fn listview_header_subclass_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
    _uid: usize,
    ref_data: usize,
) -> isize {
    if msg == WM_NOTIFY && lparam != 0 {
        let nm = &*(lparam as *const NMHDR);
        let hdr_hwnd = SendMessageW(hwnd, LVM_GETHEADER, 0, 0);
        if nm.hwndFrom == hdr_hwnd && nm.code == NM_CUSTOMDRAW {
            let st_ptr = GetWindowLongPtrW(ref_data as isize, GWLP_USERDATA) as *const AppState;
            if !st_ptr.is_null() {
                let st = &*st_ptr;
                let t = &st.theme_state.palette;
                let cd = &*(lparam as *const NMCUSTOMDRAW);
                let hdr_bg = blend_color(t.list_bg, t.card_alt, if t.is_light { 0.85 } else { 0.90 });
                let div_col = blend_color(t.list_bg, t.border, 0.45);
                if cd.dwDrawStage == CDDS_PREPAINT {
                    let br = CreateSolidBrush(hdr_bg);
                    if br != 0 {
                        FillRect(cd.hdc, &cd.rc, br);
                        DeleteObject(br);
                    }
                    let line_rc = RECT { left: cd.rc.left, top: cd.rc.bottom - 1, right: cd.rc.right, bottom: cd.rc.bottom };
                    let br_line = CreateSolidBrush(div_col);
                    if br_line != 0 {
                        FillRect(cd.hdc, &line_rc, br_line);
                        DeleteObject(br_line);
                    }
                    return CDRF_NOTIFYITEMDRAW;
                }
                if cd.dwDrawStage == CDDS_ITEMPREPAINT {
                    let br = CreateSolidBrush(hdr_bg);
                    if br != 0 {
                        FillRect(cd.hdc, &cd.rc, br);
                        DeleteObject(br);
                    }
                    let line_rc = RECT { left: cd.rc.left, top: cd.rc.bottom - 1, right: cd.rc.right, bottom: cd.rc.bottom };
                    let br_line = CreateSolidBrush(div_col);
                    if br_line != 0 {
                        FillRect(cd.hdc, &line_rc, br_line);
                        DeleteObject(br_line);
                    }
                    let sep_rc = RECT { left: cd.rc.right - 1, top: cd.rc.top + 5, right: cd.rc.right, bottom: cd.rc.bottom - 5 };
                    let br_sep = CreateSolidBrush(div_col);
                    if br_sep != 0 {
                        FillRect(cd.hdc, &sep_rc, br_sep);
                        DeleteObject(br_sep);
                    }
                    let mut text_buf = [0u16; 128];
                    let mut hdi = HDITEMW {
                        mask: HDI_TEXT | HDI_FORMAT,
                        cxy: 0,
                        pszText: text_buf.as_mut_ptr(),
                        hbm: 0,
                        cchTextMax: text_buf.len() as i32,
                        fmt: 0,
                        lParam: 0,
                        iImage: 0,
                        iOrder: 0,
                        type_: 0,
                        pvFilter: ptr::null_mut(),
                        state: 0,
                    };
                    if SendMessageW(hdr_hwnd, HDM_GETITEMW, cd.dwItemSpec, (&mut hdi as *mut HDITEMW) as isize) != 0 {
                        let n = text_buf.iter().position(|&c| c == 0).unwrap_or(0);
                        let label = String::from_utf16_lossy(&text_buf[..n]);
                        let align = if (hdi.fmt & HDF_RIGHT) != 0 { DT_RIGHT } else { DT_LEFT };
                        let pad = scale(8, st.dpi);
                        let trc = RECT {
                            left: cd.rc.left + pad,
                            top: cd.rc.top,
                            right: cd.rc.right - pad,
                            bottom: cd.rc.bottom - 1,
                        };
                        draw_txt(cd.hdc, &label, trc, st.font_bold, t.text_soft, align | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                    }
                    return CDRF_SKIPDEFAULT;
                }
            }
        }
    }
    DefSubclassProc(hwnd, msg, wparam, lparam)
}

unsafe fn fit_listview_columns(st: &AppState) {
    let mut rc = RECT::default();
    GetClientRect(st.ctrls.listview, &mut rc);
    let total_w = (rc.w() - scale(4, st.dpi)).max(380);
    let d = st.dpi;
    let tab = nav_to_tab(st.active_nav);
    let fixed: Vec<i32> = match tab {
        0 => vec![scale(98, d), scale(136, d), scale(130, d), scale(90, d), scale(220, d)],
        1 | 2 => vec![scale(98, d), scale(136, d), scale(130, d), scale(90, d), scale(82, d)],
        3 => vec![scale(98, d), scale(136, d), scale(130, d), scale(90, d), scale(110, d)],
        4 => vec![scale(98, d), scale(110, d), scale(155, d), scale(130, d), scale(210, d)],
        5 => vec![scale(148, d), scale(140, d), scale(310, d)],
        _ => vec![scale(130, d)],
    };
    let mut used = 0;
    for (i, cw) in fixed.iter().enumerate() {
        SendMessageW(st.ctrls.listview, LVM_SETCOLUMNWIDTH, i, *cw as isize);
        used += *cw;
    }
    SendMessageW(st.ctrls.listview, LVM_SETCOLUMNWIDTH, fixed.len(), (total_w - used).max(scale(180, d)) as isize);
}

unsafe fn refresh_contextual_ui(st: &AppState) {
    let sel = compute_selection_stats(st);
    let busy = st.is_busy_action || st.is_scanning;
    let lang = st.theme_state.lang;
    let en = lang == UiLang::En;

    if sel.checked_count > 0 {
        let size_s = format_bytes_lang(sel.checked_bytes, en);
        set_text(st.ctrls.btn_recycle, &format!("{} ({} · {})", tr(lang, "Recycle", "Corbeille"), sel.checked_count, size_s));
        if sel.all_safe {
            set_text(st.ctrls.btn_purge_direct, &format!("{} ({} · {})", tr(lang, "Delete", "Suppr."), sel.checked_count, size_s));
            EnableWindow(st.ctrls.btn_purge_direct, if busy { 0 } else { 1 });
        } else {
            set_text(st.ctrls.btn_purge_direct, tr(lang, "Delete Safe (non-safe)", "Suppr. (non SUR)"));
            EnableWindow(st.ctrls.btn_purge_direct, 0);
        }
        EnableWindow(st.ctrls.btn_recycle, if busy || sel.blocked_count == sel.checked_count { 0 } else { 1 });
        EnableWindow(st.ctrls.btn_dryrun, if busy { 0 } else { 1 });
    } else if let Some(row) = st.selected_idx.and_then(|i| st.visible_rows.get(i)) {
        let has_path = !row.path.is_empty();
        let blocked = has_path && is_hard_blocked_path(&row.path).is_some();
        set_text(st.ctrls.btn_recycle, tr(lang, "Recycle Bin", "Corbeille"));
        set_text(st.ctrls.btn_purge_direct, tr(lang, "Delete Safe", "Suppr. def. (SUR)"));
        EnableWindow(st.ctrls.btn_dryrun, if !busy && has_path { 1 } else { 0 });
        EnableWindow(st.ctrls.btn_recycle, if !busy && has_path && !blocked { 1 } else { 0 });
        EnableWindow(st.ctrls.btn_purge_direct, if !busy && has_path && !blocked && row.verdict == Verdict::SafeToDelete { 1 } else { 0 });
    } else {
        set_text(st.ctrls.btn_recycle, tr(lang, "Recycle Bin", "Corbeille"));
        set_text(st.ctrls.btn_purge_direct, tr(lang, "Delete Safe", "Suppr. def. (SUR)"));
        EnableWindow(st.ctrls.btn_dryrun, 0);
        EnableWindow(st.ctrls.btn_recycle, 0);
        EnableWindow(st.ctrls.btn_purge_direct, 0);
    }

    if let Some(row) = st.selected_idx.and_then(|i| st.visible_rows.get(i)) {
        EnableWindow(st.ctrls.btn_explorer, if !row.path.is_empty() { 1 } else { 0 });
        EnableWindow(st.ctrls.btn_copy, 1);
        if row.preset.is_some() {
            set_text(st.ctrls.btn_uninstall, tr(lang, "Run tool", "Executer outil"));
            EnableWindow(st.ctrls.btn_uninstall, if busy { 0 } else { 1 });
        } else if !row.uninstall_cmd.is_empty() {
            set_text(st.ctrls.btn_uninstall, tr(lang, "Uninstall app", "Desinstaller"));
            EnableWindow(st.ctrls.btn_uninstall, if busy { 0 } else { 1 });
        } else {
            set_text(st.ctrls.btn_uninstall, tr(lang, "Run / Uninstall", "Executer"));
            EnableWindow(st.ctrls.btn_uninstall, 0);
        }
    } else {
        EnableWindow(st.ctrls.btn_explorer, 0);
        EnableWindow(st.ctrls.btn_copy, 0);
        set_text(st.ctrls.btn_uninstall, tr(lang, "Run / Uninstall", "Executer"));
        EnableWindow(st.ctrls.btn_uninstall, 0);
    }

    InvalidateRect(st.hwnd, &st.rects.sel_banner, 0);
    InvalidateRect(st.hwnd, &st.rects.inspector_card, 0);
    InvalidateRect(st.hwnd, &st.rects.preview_frame, 0);
    for b in [
        st.ctrls.btn_dryrun,
        st.ctrls.btn_recycle,
        st.ctrls.btn_purge_direct,
        st.ctrls.btn_explorer,
        st.ctrls.btn_copy,
        st.ctrls.btn_uninstall,
    ] {
        InvalidateRect(b, ptr::null(), 0);
    }
}

unsafe fn trigger_preview_for_row(st: &mut AppState, row_idx: usize) {
    let Some(row) = st.visible_rows.get(row_idx) else { return };
    if row.path.is_empty() {
        st.last_preview_path.clear();
        set_text(st.ctrls.edit_detail, &row.detail_plain);
        return;
    }
    if row.path == st.last_preview_path {
        return;
    }
    st.last_preview_path = row.path.clone();
    let seq = st.preview_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let seq_ref = Arc::clone(&st.preview_seq);
    let path = row.path.clone();
    let hwnd = st.hwnd;
    set_text(st.ctrls.edit_detail, "Inspecting folder contents...");
    thread::spawn(move || {
        let preview = inspect_path_preview(&path, 14);
        if seq_ref.load(Ordering::Relaxed) == seq {
            PostMessageW(hwnd, WM_APP_PREVIEW_DONE, 0, Box::into_raw(Box::new((seq, preview))) as isize);
        }
    });
}

unsafe fn populate_drives_combo(st: &mut AppState) {
    let prev = current_target_path(st);
    st.drives = enumerate_drives();
    let mut sel_idx: usize = 0;

    if let Some(ref cp) = st.custom_path {
        if st.drives.iter().any(|d| d.root.eq_ignore_ascii_case(cp)) {
            st.custom_path = None;
        }
    }
    for (i, drv) in st.drives.iter().enumerate() {
        if st.custom_path.is_none() && drv.root.eq_ignore_ascii_case(&prev) {
            sel_idx = i;
        }
    }
    if st.custom_path.is_some() {
        sel_idx = st.drives.len();
    }
    st.selected_drive_idx = sel_idx;
}

unsafe fn current_target_path(st: &AppState) -> String {
    if st.selected_drive_idx < st.drives.len() {
        return st.drives[st.selected_drive_idx].root.clone();
    }
    st.custom_path.clone().unwrap_or_else(|| "C:\\".to_string())
}

unsafe fn on_browse_clicked(st: &mut AppState) {
    if let Some(folder) = browse_for_folder(st.hwnd, "Select a drive or folder to scan") {
        st.custom_path = Some(folder);
        populate_drives_combo(st);
        InvalidateRect(st.hwnd, ptr::null(), 0);
    }
}

unsafe fn on_scan_clicked(st: &mut AppState) {
    if st.is_scanning {
        if let Some(ref c) = st.cancel_flag {
            c.store(true, Ordering::Relaxed);
        }
        st.scan_progress_text = "Stopping scan...".to_string();
        InvalidateRect(st.hwnd, ptr::null(), 0);
        return;
    }

    let root = current_target_path(st);
    let exact = st.exact_winsxs;
    let threads = thread::available_parallelism().map(|n| n.get().clamp(4, 16)).unwrap_or(8);

    let cancel = Arc::new(AtomicBool::new(false));
    st.cancel_flag = Some(Arc::clone(&cancel));
    st.is_scanning = true;
    st.scan_progress_text = format!("Starting scan on {}...", root);

    set_text(st.ctrls.btn_scan, tr(st.theme_state.lang, "Stop", "Arreter"));
    EnableWindow(st.ctrls.btn_browse, 0);
    ShowWindow(st.ctrls.progress, SW_SHOW);
    SendMessageW(st.ctrls.progress, PBM_SETMARQUEE, 1, 30);
    layout_controls(st);
    refresh_contextual_ui(st);
    InvalidateRect(st.hwnd, ptr::null(), 0);
    log_gui(st, &format!("Scan started on {} (threads={}, exact={})", root, threads, exact));

    let hwnd = st.hwnd;
    thread::spawn(move || {
        let cb: Arc<dyn Fn(ScanProgress) + Send + Sync> = Arc::new(move |p| {
            PostMessageW(hwnd, WM_APP_PROGRESS, 0, Box::into_raw(Box::new(p)) as isize);
        });
        let scan = run_scan(&ScanConfig {
            root_path: root,
            threads,
            top_files_limit: 200,
            dedup_hardlinks: exact,
            show_progress: false,
            cancel_flag: Some(cancel),
            progress_cb: Some(cb),
        });
        PostMessageW(hwnd, WM_APP_SCAN_DONE, 0, Box::into_raw(Box::new(build_audit_report(scan, 180, 150))) as isize);
    });
}

unsafe fn on_export_html(st: &mut AppState) {
    let Some(ref rep) = st.report else {
        msgbox(st.hwnd, "Export HTML", "Run a scan first.", MB_OK | MB_ICONINFORMATION);
        return;
    };
    let tag = rep.scan.root_path.chars().find(|c| c.is_ascii_alphanumeric()).unwrap_or('c').to_ascii_lowercase();
    let out = PathBuf::from(format!("rapport_disque_{}.html", tag));
    match write_html_report(rep, &out) {
        Ok(()) => {
            let abs = std::fs::canonicalize(&out).unwrap_or(out);
            let s = abs.to_string_lossy();
            let clean = s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string();
            log_gui(st, &format!("HTML exported: {}", clean));
            open_file_default(&clean);
        }
        Err(e) => {
            msgbox(st.hwnd, "Export HTML error", &format!("{}", e), MB_OK | MB_ICONERROR);
        }
    }
}

fn verdict_matches(filter: usize, v: Verdict) -> bool {
    match filter {
        1 => v == Verdict::SafeToDelete,
        2 => v == Verdict::ConditionalReview,
        3 => v == Verdict::UserData,
        4 => v == Verdict::CriticalDoNotTouch,
        _ => true,
    }
}

fn row_matches_search(row: &RowEntry, q: &str) -> bool {
    if q.is_empty() { return true; }
    row.cols.iter().any(|c| c.to_ascii_lowercase().contains(q))
        || row.why.to_ascii_lowercase().contains(q)
        || row.installed_match.to_ascii_lowercase().contains(q)
}

unsafe fn rebuild_table(st: &mut AppState) {
    st.visible_rows.clear();
    st.selected_idx = None;
    st.last_preview_path.clear();
    let tab = nav_to_tab(st.active_nav);
    let lang = st.theme_state.lang;
    let en = lang == UiLang::En;
    let use_chk = tab <= 3;
    SendMessageW(
        st.ctrls.listview,
        LVM_SETEXTENDEDLISTVIEWSTYLE,
        LVS_EX_CHECKBOXES as usize,
        if use_chk { LVS_EX_CHECKBOXES as isize } else { 0 },
    );

    let columns: Vec<(&str, i32)> = match tab {
        0 => vec![
            (tr(lang, "Size", "Taille"), LVCFMT_RIGHT),
            (tr(lang, "Verdict", "Verdict"), LVCFMT_LEFT),
            (tr(lang, "Category", "Categorie"), LVCFMT_LEFT),
            (tr(lang, "Age", "Activite"), LVCFMT_LEFT),
            (tr(lang, "Title", "Titre"), LVCFMT_LEFT),
            (tr(lang, "Path", "Chemin"), LVCFMT_LEFT),
        ],
        1 | 2 => vec![
            (tr(lang, "Size", "Taille"), LVCFMT_RIGHT),
            (tr(lang, "Verdict", "Verdict"), LVCFMT_LEFT),
            (tr(lang, "Category", "Categorie"), LVCFMT_LEFT),
            (tr(lang, "Age", "Activite"), LVCFMT_LEFT),
            (tr(lang, "Dormant", "Inactif"), LVCFMT_RIGHT),
            (tr(lang, "Path", "Chemin"), LVCFMT_LEFT),
        ],
        3 => vec![
            (tr(lang, "Size", "Taille"), LVCFMT_RIGHT),
            (tr(lang, "Verdict", "Verdict"), LVCFMT_LEFT),
            (tr(lang, "Category", "Categorie"), LVCFMT_LEFT),
            (tr(lang, "Age", "Activite"), LVCFMT_LEFT),
            (tr(lang, "Flags", "Attributs"), LVCFMT_LEFT),
            (tr(lang, "Path", "Chemin"), LVCFMT_LEFT),
        ],
        4 => vec![
            (tr(lang, "Size / Var.", "Taille / Var."), LVCFMT_RIGHT),
            (tr(lang, "Source", "Source"), LVCFMT_LEFT),
            (tr(lang, "Publisher", "Editeur"), LVCFMT_LEFT),
            (tr(lang, "Last used", "Dernier usage"), LVCFMT_LEFT),
            (tr(lang, "Program / Exe", "Programme / Exe"), LVCFMT_LEFT),
            (tr(lang, "Location / Cmd", "Emplacement / Cmd"), LVCFMT_LEFT),
        ],
        5 => vec![
            (tr(lang, "Risk", "Risque"), LVCFMT_LEFT),
            (tr(lang, "Type", "Type"), LVCFMT_LEFT),
            (tr(lang, "Tool / Preset", "Outil / Preset"), LVCFMT_LEFT),
            (tr(lang, "Command", "Commande"), LVCFMT_LEFT),
        ],
        _ => vec![(tr(lang, "Type", "Type"), LVCFMT_LEFT), (tr(lang, "Details", "Details"), LVCFMT_LEFT)],
    };

    SendMessageW(st.ctrls.listview, LVM_DELETEALLITEMS, 0, 0);
    while SendMessageW(st.ctrls.listview, LVM_DELETECOLUMN, 0, 0) != 0 {}

    for (i, (title, fmt)) in columns.iter().enumerate() {
        let mut wt = to_wide_null(title);
        let lvc = LVCOLUMNW {
            mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT,
            fmt: *fmt,
            cx: scale(120, st.dpi),
            pszText: wt.as_mut_ptr(),
            cchTextMax: 0,
            iSubItem: i as i32,
            iImage: 0,
            iOrder: 0,
            cxMin: 0,
            cxDefault: 0,
            cxIdeal: 0,
        };
        SendMessageW(st.ctrls.listview, LVM_INSERTCOLUMNW, i, (&lvc as *const LVCOLUMNW) as isize);
    }

    let q = st.search_text.clone();
    let vf = st.verdict_filter;

    match tab {
        0 => if let Some(ref rep) = st.report {
            for f in &rep.findings {
                if !verdict_matches(vf, f.verdict) { continue; }
                let age = format_age_lang(rep.scan.scan_ts, f.last_activity_ts, en);
                let row = RowEntry {
                    checked: false,
                    cols: vec![format_bytes_lang(f.bytes, en), f.verdict.label_lang(en).into(), f.category.clone(), age.clone(), f.title.clone(), f.path.clone()],
                    verdict: f.verdict,
                    title: f.title.clone(),
                    category: f.category.clone(),
                    age_label: age,
                    file_count: f.file_count,
                    path: f.path.clone(),
                    why: f.why.clone(),
                    action_hint: f.action.clone(),
                    installed_match: f.installed_match.clone().unwrap_or_default(),
                    detail_plain: format!("{}\r\n{}", f.why, f.action),
                    size_bytes: f.bytes,
                    age_ts: f.last_activity_ts,
                    uninstall_cmd: String::new(),
                    preset: None,
                };
                if row_matches_search(&row, &q) { st.visible_rows.push(row); }
            }
        },
        1 | 2 => if let Some(ref rep) = st.report {
            let src = if tab == 1 { &rep.top_dirs } else { &rep.dormant_heavy_dirs };
            for d_item in src {
                if !verdict_matches(vf, d_item.verdict) { continue; }
                let age = format_age_lang(rep.scan.scan_ts, d_item.last_activity_ts, en);
                let folder_name = d_item.path.rsplit('\\').next().unwrap_or(&d_item.path).to_string();
                let row = RowEntry {
                    checked: false,
                    cols: vec![format_bytes_lang(d_item.bytes, en), d_item.verdict.label_lang(en).into(), d_item.category.clone(), age.clone(), format!("{:.0}%", d_item.dormant_ratio * 100.0), d_item.path.clone()],
                    verdict: d_item.verdict,
                    title: folder_name,
                    category: d_item.category.clone(),
                    age_label: format!("{} ({:.0}% dormant)", age, d_item.dormant_ratio * 100.0),
                    file_count: d_item.file_count,
                    path: d_item.path.clone(),
                    why: d_item.note.clone(),
                    action_hint: format!("Inspect content preview before deleting ({:.0}% dormant).", d_item.dormant_ratio * 100.0),
                    installed_match: d_item.installed_program.clone().unwrap_or_default(),
                    detail_plain: d_item.note.clone(),
                    size_bytes: d_item.bytes,
                    age_ts: d_item.last_activity_ts,
                    uninstall_cmd: String::new(),
                    preset: None,
                };
                if row_matches_search(&row, &q) { st.visible_rows.push(row); }
            }
        },
        3 => if let Some(ref rep) = st.report {
            for f in &rep.top_files {
                if !verdict_matches(vf, f.verdict) { continue; }
                let age = format_age_lang(rep.scan.scan_ts, f.last_activity_ts, en);
                let fname = f.path.rsplit('\\').next().unwrap_or(&f.path).to_string();
                let row = RowEntry {
                    checked: false,
                    cols: vec![format_bytes_lang(f.bytes, en), f.verdict.label_lang(en).into(), f.category.clone(), age.clone(), f.flags.clone(), f.path.clone()],
                    verdict: f.verdict,
                    title: fname,
                    category: f.category.clone(),
                    age_label: age,
                    file_count: 1,
                    path: f.path.clone(),
                    why: f.note.clone(),
                    action_hint: format!("Flags: {} | Logical: {}", f.flags, format_bytes_lang(f.logical_bytes, en)),
                    installed_match: String::new(),
                    detail_plain: f.note.clone(),
                    size_bytes: f.bytes,
                    age_ts: f.last_activity_ts,
                    uninstall_cmd: String::new(),
                    preset: None,
                };
                if row_matches_search(&row, &q) { st.visible_rows.push(row); }
            }
        },
        4 => if let Some(ref rep) = st.report {
            for a in &rep.prefetch_apps {
                let age = format_age_lang(rep.scan.scan_ts, a.last_run_ts, en);
                let row = RowEntry {
                    checked: false,
                    cols: vec![format!("{} var.", a.pf_count), "Prefetch".into(), "Windows trace".into(), format!("{} ({})", format_unix_date(a.last_run_ts), age), a.exe_name.clone(), "Windows\\Prefetch".into()],
                    verdict: Verdict::UserData,
                    title: a.exe_name.clone(),
                    category: "Recent execution".into(),
                    age_label: age.clone(),
                    file_count: a.pf_count as u64,
                    path: String::new(),
                    why: "Last recorded launch timestamp from Windows Prefetch.".into(),
                    action_hint: "Informational only — helps identify unused apps.".into(),
                    installed_match: String::new(),
                    detail_plain: format!("Prefetch: {}\r\nLast run: {} ({})\r\nFirst seen: {}\r\nVariants: {}", a.exe_name, format_unix_date(a.last_run_ts), age, format_unix_date(a.first_seen_ts), a.pf_count),
                    size_bytes: a.pf_count as u64,
                    age_ts: a.last_run_ts,
                    uninstall_cmd: String::new(),
                    preset: None,
                };
                if row_matches_search(&row, &q) { st.visible_rows.push(row); }
            }
            for p in &rep.installed_programs {
                let est = if p.estimated_kb > 0 { format_bytes_lang(p.estimated_kb * 1024, en) } else { "-".into() };
                let ucmd = if !p.uninstall_string.is_empty() { p.uninstall_string.clone() } else { p.quiet_uninstall_string.clone() };
                let row = RowEntry {
                    checked: false,
                    cols: vec![est.clone(), "Registry App".into(), p.publisher.clone(), p.install_date.clone(), p.name.clone(), if p.install_location.is_empty() { ucmd.clone() } else { p.install_location.clone() }],
                    verdict: Verdict::ConditionalReview,
                    title: p.name.clone(),
                    category: format!("App ({})", p.publisher),
                    age_label: if p.install_date.is_empty() { "Unknown date".into() } else { p.install_date.clone() },
                    file_count: 0,
                    path: p.install_location.clone(),
                    why: "Always remove installed software via its official uninstaller.".into(),
                    action_hint: "Click Uninstall app at bottom right.".into(),
                    installed_match: p.name.clone(),
                    detail_plain: format!("Program: {}\r\nPublisher: {}\r\nSize est.: {}\r\nLocation: {}\r\nUninstall: {}", p.name, p.publisher, est, p.install_location, ucmd),
                    size_bytes: p.estimated_kb * 1024,
                    age_ts: p.last_registry_write,
                    uninstall_cmd: ucmd,
                    preset: None,
                };
                if row_matches_search(&row, &q) { st.visible_rows.push(row); }
            }
        },
        5 => {
            let presets = [
                (Verdict::SafeToDelete, "1-Click Clean", "Purge Windows\\Temp & %TEMP%", "Safe unlocked temp cleanup", PresetTool::CleanTempAll, "Removes unlocked temporary files in Windows\\Temp and %LOCALAPPDATA%\\Temp."),
                (Verdict::SafeToDelete, "1-Click Clean", "Purge GPU & browser caches", "From latest scan findings", PresetTool::CleanGpuAndBrowserCaches, "Empties DXCache/GLCache and browser/Electron caches. Close browsers first."),
                (Verdict::SafeToDelete, "1-Click Clean", "Clean Windows Update cache", "net stop wuauserv -> purge -> start", PresetTool::CleanWindowsUpdateCache, "Temporarily stops wuauserv, removes downloaded updates, guarantees restart."),
                (Verdict::SafeToDelete, "1-Click Clean", "Empty Recycle Bin (selected drive)", "SHEmptyRecycleBinW", PresetTool::EmptyRecycleBin, "Empties the Recycle Bin on the selected drive."),
                (Verdict::CriticalDoNotTouch, "OS Maintenance", "Analyze WinSxS store (read-only)", "Dism.exe /Online /Cleanup-Image /AnalyzeComponentStore", PresetTool::DismAnalyze, "Reports actual reclaimable space inside WinSxS without modifying anything."),
                (Verdict::CriticalDoNotTouch, "OS Maintenance", "Clean obsolete WinSxS components", "Dism.exe /Online /Cleanup-Image /StartComponentCleanup", PresetTool::DismCleanup, "Official Microsoft WinSxS cleanup command (Admin required)."),
                (Verdict::CriticalDoNotTouch, "OS Drivers", "List third-party DriverStore packages", "pnputil.exe /enum-drivers", PresetTool::EnumDriversPnp, "Lists all oemXX.inf driver packages, providers, and versions."),
                (Verdict::ConditionalReview, "Hibernation", "Disable hibernation (remove hiberfil.sys)", "powercfg.exe -h off", PresetTool::HiberOff, "Immediately reclaims several GB if you don't use Hibernate (Admin required)."),
                (Verdict::ConditionalReview, "Hibernation", "Reduce hiberfil.sys (Fast Startup only)", "powercfg.exe /h /type reduced", PresetTool::HiberReduced, "Shrinks hiberfil.sys while keeping Windows Fast Startup."),
                (Verdict::ConditionalReview, "Hibernation", "Re-enable hibernation", "powercfg.exe -h on", PresetTool::HiberOn, "Restores default hibernation mode."),
                (Verdict::ConditionalReview, "WSL2", "List WSL2 distributions", "wsl.exe --list --verbose", PresetTool::WslList, "Shows installed WSL2 distributions and running state."),
                (Verdict::ConditionalReview, "WSL2", "Shutdown all WSL2 instances", "wsl.exe --shutdown", PresetTool::WslShutdown, "Cleanly stops all WSL2 VMs before compacting VHDX files."),
                (Verdict::SafeToDelete, "Windows Tool", "Open Disk Cleanup (cleanmgr.exe)", "cleanmgr.exe", PresetTool::OpenCleanMgr, "Opens official Windows Disk Cleanup utility."),
            ];
            for (v, kind, title, cmd, preset, desc) in presets {
                let row = RowEntry {
                    checked: false,
                    cols: vec![v.label_lang(en).into(), kind.into(), title.into(), cmd.into()],
                    verdict: v,
                    title: title.into(),
                    category: kind.into(),
                    age_label: "Official tool".into(),
                    file_count: 0,
                    path: String::new(),
                    why: desc.into(),
                    action_hint: format!("Command: {}", cmd),
                    installed_match: String::new(),
                    detail_plain: format!("TOOL: {}\r\nCommand: {}\r\n\r\n{}", title, cmd, desc),
                    size_bytes: 0,
                    age_ts: 0,
                    uninstall_cmd: String::new(),
                    preset: Some(preset),
                };
                if row_matches_search(&row, &q) { st.visible_rows.push(row); }
            }
        }
        _ => {
            for log_line in st.action_logs.iter().rev() {
                let row = RowEntry {
                    checked: false,
                    cols: vec!["Log".into(), log_line.clone()],
                    verdict: Verdict::UserData,
                    title: "Log entry".into(),
                    category: "Session".into(),
                    age_label: "Current session".into(),
                    file_count: 0,
                    path: String::new(),
                    why: log_line.clone(),
                    action_hint: "Also recorded in audit_actions.log".into(),
                    installed_match: String::new(),
                    detail_plain: if st.last_tool_output.is_empty() { log_line.clone() } else { st.last_tool_output.clone() },
                    size_bytes: 0,
                    age_ts: 0,
                    uninstall_cmd: String::new(),
                    preset: None,
                };
                if row_matches_search(&row, &q) { st.visible_rows.push(row); }
            }
            if let Some(ref rep) = st.report {
                for rp in &rep.scan.reparse_skipped {
                    let row = RowEntry {
                        checked: false,
                        cols: vec!["Junction skipped".into(), rp.path.clone()],
                        verdict: Verdict::UserData,
                        title: "Reparse point skipped".into(),
                        category: "Loop guard".into(),
                        age_label: format!("Tag 0x{:08X}", rp.tag),
                        file_count: 0,
                        path: rp.path.clone(),
                        why: "Skipped to avoid infinite loops and double-counting.".into(),
                        action_hint: "No action needed.".into(),
                        installed_match: String::new(),
                        detail_plain: format!("Junction skipped: {}", rp.path),
                        size_bytes: 0,
                        age_ts: 0,
                        uninstall_cmd: String::new(),
                        preset: None,
                    };
                    if row_matches_search(&row, &q) { st.visible_rows.push(row); }
                }
                for err in &rep.scan.access_errors {
                    let row = RowEntry {
                        checked: false,
                        cols: vec![format!("Access denied ({})", err.code), err.path.clone()],
                        verdict: Verdict::CriticalDoNotTouch,
                        title: "Protected directory".into(),
                        category: format!("Win32 {}", err.code),
                        age_label: "-".into(),
                        file_count: 0,
                        path: err.path.clone(),
                        why: "Locked by Windows ACL / TrustedInstaller / SYSTEM.".into(),
                        action_hint: "Expected for System Volume Information or Defender folders.".into(),
                        installed_match: String::new(),
                        detail_plain: format!("Access denied ({}): {}", err.code, err.path),
                        size_bytes: 0,
                        age_ts: 0,
                        uninstall_cmd: String::new(),
                        preset: None,
                    };
                    if row_matches_search(&row, &q) { st.visible_rows.push(row); }
                }
            }
        }
    }

    fit_listview_columns(st);
    repopulate_listview_items(st);
    refresh_contextual_ui(st);
}

unsafe fn sort_and_repopulate(st: &mut AppState) {
    let col = st.sort_col;
    let desc = st.sort_desc;
    let tab = nav_to_tab(st.active_nav);
    st.visible_rows.sort_by(|a, b| {
        let ord = if col == 0 && tab <= 4 {
            a.size_bytes.cmp(&b.size_bytes)
        } else if col == 3 && tab <= 3 {
            a.age_ts.cmp(&b.age_ts)
        } else if col == 1 && tab <= 3 {
            (a.verdict as u8).cmp(&(b.verdict as u8))
        } else {
            let sa = a.cols.get(col).map(|s| s.as_str()).unwrap_or("");
            let sb = b.cols.get(col).map(|s| s.as_str()).unwrap_or("");
            sa.to_ascii_lowercase().cmp(&sb.to_ascii_lowercase())
        };
        if desc { ord.reverse() } else { ord }
    });
    repopulate_listview_items(st);
}

unsafe fn repopulate_listview_items(st: &mut AppState) {
    st.is_populating = true;
    SendMessageW(st.ctrls.listview, LVM_DELETEALLITEMS, 0, 0);

    for (idx, row) in st.visible_rows.iter().enumerate() {
        let mut c0 = to_wide_null(row.cols.first().map(|s| s.as_str()).unwrap_or(""));
        let item = LVITEMW {
            mask: LVIF_TEXT | LVIF_PARAM,
            iItem: idx as i32,
            iSubItem: 0,
            state: 0,
            stateMask: 0,
            pszText: c0.as_mut_ptr(),
            cchTextMax: 0,
            iImage: 0,
            lParam: idx as isize,
            iIndent: 0,
            iGroupId: 0,
            cColumns: 0,
            puColumns: ptr::null_mut(),
            piColFmt: ptr::null_mut(),
            iGroup: 0,
        };
        let inserted = SendMessageW(st.ctrls.listview, LVM_INSERTITEMW, 0, (&item as *const LVITEMW) as isize);
        if inserted >= 0 {
            for (sub_i, txt) in row.cols.iter().enumerate().skip(1) {
                let mut wt = to_wide_null(txt);
                let sub = LVITEMW {
                    mask: LVIF_TEXT,
                    iItem: inserted as i32,
                    iSubItem: sub_i as i32,
                    state: 0,
                    stateMask: 0,
                    pszText: wt.as_mut_ptr(),
                    cchTextMax: 0,
                    iImage: 0,
                    lParam: 0,
                    iIndent: 0,
                    iGroupId: 0,
                    cColumns: 0,
                    puColumns: ptr::null_mut(),
                    piColFmt: ptr::null_mut(),
                    iGroup: 0,
                };
                SendMessageW(st.ctrls.listview, LVM_SETITEMTEXTW, inserted as usize, (&sub as *const LVITEMW) as isize);
            }
            if row.checked {
                let chk = LVITEMW {
                    mask: LVIF_STATE,
                    iItem: inserted as i32,
                    iSubItem: 0,
                    state: 2 << 12,
                    stateMask: LVIS_STATEIMAGEMASK,
                    pszText: ptr::null_mut(),
                    cchTextMax: 0,
                    iImage: 0,
                    lParam: 0,
                    iIndent: 0,
                    iGroupId: 0,
                    cColumns: 0,
                    puColumns: ptr::null_mut(),
                    piColFmt: ptr::null_mut(),
                    iGroup: 0,
                };
                SendMessageW(st.ctrls.listview, LVM_SETITEMSTATE, inserted as usize, (&chk as *const LVITEMW) as isize);
            }
        }
    }

    st.is_populating = false;
    if !st.visible_rows.is_empty() {
        st.selected_idx = Some(0);
        if !st.show_result_in_preview {
            trigger_preview_for_row(st, 0);
        }
    } else if st.report.is_none() && nav_to_tab(st.active_nav) < 5 {
        st.selected_idx = None;
        set_text(st.ctrls.edit_detail, "No scan loaded yet.\r\nPick a drive at the top and click Scan.");
    } else {
        st.selected_idx = None;
        set_text(st.ctrls.edit_detail, "No items match the active filter.");
    }
    refresh_contextual_ui(st);
}

unsafe fn handle_listview_custom_draw(st: &AppState, cd: *mut NMLVCUSTOMDRAW) -> isize {
    let stage = (*cd).nmcd.dwDrawStage;
    if stage == CDDS_PREPAINT { return CDRF_NOTIFYITEMDRAW; }
    if stage == CDDS_ITEMPREPAINT { return CDRF_NOTIFYSUBITEMDRAW; }
    if stage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM) {
        let idx = (*cd).nmcd.dwItemSpec;
        if idx < st.visible_rows.len() {
            let t = &st.theme_state.palette;
            let row = &st.visible_rows[idx];
            let odd = (idx & 1) == 1;
            let tab = nav_to_tab(st.active_nav);
            let (bg, fg_acc) = if tab == 4 || tab == 6 {
                (if odd { blend_color(t.list_bg, t.text, 0.03) } else { t.list_bg }, t.accent)
            } else {
                verdict_row_colors(t, row.verdict, odd)
            };
            (*cd).clrTextBk = if st.selected_idx == Some(idx) { t.selected_row() } else { bg };
            let badge_col = if tab == 5 { 0 } else { 1 };
            if ((*cd).iSubItem == badge_col && tab != 4 && tab != 6) || ((*cd).iSubItem == 0 && tab <= 4) {
                (*cd).clrText = if tab == 4 || tab == 6 { t.text } else { fg_acc };
            } else if row.checked {
                (*cd).clrText = t.text;
            } else {
                (*cd).clrText = t.text_soft;
            }
            return CDRF_NEWFONT;
        }
    }
    CDRF_DODEFAULT
}

unsafe fn set_checks_for_safe(st: &mut AppState, check_safe_only: bool) {
    st.is_populating = true;
    for (i, row) in st.visible_rows.iter_mut().enumerate() {
        let want = check_safe_only
            && row.verdict == Verdict::SafeToDelete
            && !row.path.is_empty()
            && is_hard_blocked_path(&row.path).is_none();
        row.checked = want;
        let chk = LVITEMW {
            mask: LVIF_STATE,
            iItem: i as i32,
            iSubItem: 0,
            state: if want { 2 << 12 } else { 1 << 12 },
            stateMask: LVIS_STATEIMAGEMASK,
            pszText: ptr::null_mut(),
            cchTextMax: 0,
            iImage: 0,
            lParam: 0,
            iIndent: 0,
            iGroupId: 0,
            cColumns: 0,
            puColumns: ptr::null_mut(),
            piColFmt: ptr::null_mut(),
            iGroup: 0,
        };
        SendMessageW(st.ctrls.listview, LVM_SETITEMSTATE, i, (&chk as *const LVITEMW) as isize);
    }
    st.is_populating = false;
    refresh_contextual_ui(st);
}

unsafe fn selected_row_index(st: &AppState) -> Option<usize> {
    let idx = SendMessageW(st.ctrls.listview, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as isize);
    if idx >= 0 && (idx as usize) < st.visible_rows.len() {
        Some(idx as usize)
    } else {
        st.selected_idx.filter(|&i| i < st.visible_rows.len())
    }
}

unsafe fn collect_target_rows(st: &AppState) -> Vec<RowEntry> {
    let checked: Vec<RowEntry> = st.visible_rows.iter().filter(|r| r.checked && !r.path.is_empty()).cloned().collect();
    if !checked.is_empty() { return checked; }
    if let Some(idx) = selected_row_index(st) {
        if !st.visible_rows[idx].path.is_empty() { return vec![st.visible_rows[idx].clone()]; }
    }
    Vec::new()
}

unsafe fn on_dry_run_clicked(st: &mut AppState) {
    let targets = collect_target_rows(st);
    if targets.is_empty() {
        msgbox(st.hwnd, "Simulate", "Check one or more items first.", MB_OK | MB_ICONINFORMATION);
        return;
    }
    let en = st.theme_state.lang == UiLang::En;
    let paths: Vec<String> = targets.iter().map(|r| r.path.clone()).collect();
    let dr = dry_run_targets(&paths);
    let mut lines = vec![format!(
        "DRY-RUN SIMULATION (0 deletions)\r\nReclaimable: {} ({} files)  |  Blocked: {}\r\n",
        format_bytes_lang(dr.total_cleanable_bytes, en),
        dr.total_cleanable_files,
        dr.blocked_count
    )];
    for item in dr.items.iter().take(30) {
        if let Some(reason) = item.blocked_reason {
            lines.push(format!("[BLOCKED] {} -> {}", item.path, reason));
        } else {
            lines.push(format!(
                "[{}] {} -> {} ({} files)",
                if item.contents_only { "EMPTY CONTENTS" } else { "DELETE/BIN" },
                item.path,
                format_bytes_lang(item.bytes, en),
                item.files
            ));
        }
    }
    st.show_result_in_preview = true;
    set_text(st.ctrls.edit_detail, &lines.join("\r\n"));
    InvalidateRect(st.hwnd, &st.rects.preview_frame, 0);
}

unsafe fn apply_cleanup_result(st: &mut AppState, res: ActionExecutionResult, request_rescan: bool) {
    st.is_busy_action = false;
    st.show_result_in_preview = true;
    log_gui(st, &res.summary_text);
    let mut msg_txt = format!("CLEANUP RESULT\r\n{}\r\n", res.summary_text);
    if !res.blocked.is_empty() {
        msg_txt.push_str("\r\nBlocked by safety guard:\r\n- ");
        msg_txt.push_str(&res.blocked.join("\r\n- "));
    }
    if !res.errors.is_empty() {
        msg_txt.push_str("\r\n\r\nErrors / locked:\r\n- ");
        msg_txt.push_str(&res.errors.iter().take(12).cloned().collect::<Vec<_>>().join("\r\n- "));
    }
    set_text(st.ctrls.edit_detail, &msg_txt);
    populate_drives_combo(st);
    refresh_contextual_ui(st);
    if request_rescan {
        on_scan_clicked(st);
    }
}

unsafe fn apply_tool_result(st: &mut AppState, title: String, res: Result<String, String>) {
    st.is_busy_action = false;
    st.show_result_in_preview = true;
    match res {
        Ok(out) => {
            st.last_tool_output = format!("=== {} ===\r\n{}", title, out.replace('\n', "\r\n").replace("\r\r\n", "\r\n"));
            log_gui(st, &format!("Tool done: {}", title));
            set_text(st.ctrls.edit_detail, &st.last_tool_output);
            if st.active_nav == NAV_LOGS { rebuild_table(st); }
            populate_drives_combo(st);
            refresh_contextual_ui(st);
        }
        Err(err) => {
            st.last_tool_output = format!("=== FAILED: {} ===\r\n{}", title, err.replace('\n', "\r\n").replace("\r\r\n", "\r\n"));
            log_gui(st, &format!("Tool failed: {}", title));
            set_text(st.ctrls.edit_detail, &st.last_tool_output);
            refresh_contextual_ui(st);
        }
    }
}

unsafe fn run_cleanup_with_modal(st: &mut AppState, title: String, paths: Vec<String>, use_recycle_bin: bool, total_bytes_hint: u64) {
    st.is_busy_action = true;
    refresh_contextual_ui(st);
    let outcome = run_progress_modal(
        st.hwnd,
        st.theme_state.palette,
        ProgressJob::Cleanup { title, paths, use_recycle_bin, total_bytes_hint },
    );
    match outcome {
        Some(ProgressOutcome::Cleanup { result, request_rescan }) => apply_cleanup_result(st, result, request_rescan),
        _ => {
            st.is_busy_action = false;
            refresh_contextual_ui(st);
        }
    }
}

unsafe fn on_execute_cleanup_clicked(st: &mut AppState, use_recycle_bin: bool) {
    if st.is_busy_action || st.is_scanning { return; }
    let targets = collect_target_rows(st);
    if targets.is_empty() {
        msgbox(st.hwnd, "Cleanup", "Check at least one valid item.", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if !use_recycle_bin && targets.iter().any(|r| r.verdict != Verdict::SafeToDelete) {
        msgbox(st.hwnd, "Safety lock", "Permanent deletion is allowed only for SAFE / UNUSED items.\r\nUse Recycle Bin for reviewable items.", MB_OK | MB_ICONWARNING);
        return;
    }
    let paths: Vec<String> = targets.iter().map(|r| r.path.clone()).collect();
    let dr = dry_run_targets(&paths);
    if dr.total_cleanable_files == 0 && dr.total_cleanable_bytes == 0 {
        msgbox(st.hwnd, "Cleanup", if dr.blocked_count > 0 { "All selected paths are protected." } else { "Nothing to clean (empty or inaccessible)." }, MB_OK | MB_ICONWARNING);
        return;
    }
    let en = st.theme_state.lang == UiLang::En;
    let mode_lbl = if use_recycle_bin { "move to Recycle Bin (recoverable)" } else { "PERMANENTLY DELETE (bypasses Recycle Bin)" };
    let prompt = format!(
        "{}:\r\n\r\n- Allowed targets: {}\r\n- Estimated files: {}\r\n- Estimated space: {}\r\n- Blocked by safety guard: {}",
        mode_lbl,
        dr.items.len() - dr.blocked_count,
        dr.total_cleanable_files,
        format_bytes_lang(dr.total_cleanable_bytes, en),
        dr.blocked_count
    );
    if msgbox(st.hwnd, "Confirm cleanup", &prompt, MB_YESNO | if use_recycle_bin { MB_ICONQUESTION } else { MB_ICONWARNING }) != IDYES {
        return;
    }
    let title = format!("{} ({} · {})", if use_recycle_bin { "Recycle Bin" } else { "Permanent delete" }, dr.items.len().saturating_sub(dr.blocked_count), format_bytes_lang(dr.total_cleanable_bytes, en));
    run_cleanup_with_modal(st, title, paths, use_recycle_bin, dr.total_cleanable_bytes);
}

unsafe fn on_open_explorer(st: &AppState) {
    let Some(idx) = selected_row_index(st) else { return };
    if !st.visible_rows[idx].path.is_empty() {
        shell_open_in_explorer(&st.visible_rows[idx].path);
    }
}

unsafe fn on_copy_path(st: &mut AppState) {
    let Some(idx) = selected_row_index(st) else { return };
    let txt = if st.visible_rows[idx].path.is_empty() { &st.visible_rows[idx].detail_plain } else { &st.visible_rows[idx].path };
    if set_clipboard_text(st.hwnd, txt) {
        log_gui(st, &format!("Copied: {}", txt));
    }
}

unsafe fn on_run_tool_or_uninstall(st: &mut AppState) {
    if st.is_busy_action { return; }
    let Some(idx) = selected_row_index(st) else { return };
    let row = st.visible_rows[idx].clone();

    if !row.uninstall_cmd.is_empty() {
        if msgbox(st.hwnd, "Uninstall", &format!("Run official uninstaller for:\r\n{}\r\n\r\n{}", row.title, row.uninstall_cmd), MB_YESNO | MB_ICONQUESTION) == IDYES {
            match launch_uninstaller(&row.uninstall_cmd) {
                Ok(()) => log_gui(st, &format!("Uninstaller launched: {}", row.title)),
                Err(e) => { msgbox(st.hwnd, "Error", &e, MB_OK | MB_ICONERROR); }
            }
        }
        return;
    }

    let Some(preset) = row.preset else { return };
    let drive = current_target_path(st);
    let hwnd = st.hwnd;

    match preset {
        PresetTool::OpenCleanMgr => {
            let _ = std::process::Command::new("cleanmgr.exe").spawn();
            log_gui(st, "Launched cleanmgr.exe");
        }
        PresetTool::EmptyRecycleBin => {
            if msgbox(hwnd, "Recycle Bin", &format!("Empty Recycle Bin on {}?", drive), MB_YESNO | MB_ICONQUESTION) == IDYES {
                match shell_empty_recycle_bin(hwnd, Some(&drive)) {
                    Ok(()) => {
                        append_audit_log(&format!("CORBEILLE VIDEE: {}", drive));
                        log_gui(st, &format!("Emptied Recycle Bin on {}", drive));
                        populate_drives_combo(st);
                        InvalidateRect(hwnd, ptr::null(), 0);
                    }
                    Err(e) => { msgbox(hwnd, "Error", &e, MB_OK | MB_ICONERROR); }
                }
            }
        }
        PresetTool::CleanTempAll => {
            let mut paths = vec![format!("{}\\Temp", std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()))];
            if let Ok(local_tmp) = std::env::var("TEMP") { paths.push(local_tmp); }
            if msgbox(hwnd, "Purge Temp", &format!("Delete unlocked temp files in:\r\n{}", paths.join("\r\n")), MB_YESNO | MB_ICONQUESTION) == IDYES {
                let dr = dry_run_targets(&paths);
                run_cleanup_with_modal(st, "Purge temp files".into(), paths, false, dr.total_cleanable_bytes);
            }
        }
        PresetTool::CleanGpuAndBrowserCaches => {
            let Some(ref rep) = st.report else {
                msgbox(hwnd, "Scan required", "Run a scan first to detect GPU and browser caches.", MB_OK | MB_ICONINFORMATION);
                return;
            };
            let paths: Vec<String> = rep.findings.iter().filter(|f| f.rule_id == "gpu_cache" || f.rule_id == "browser_cache").map(|f| f.path.clone()).collect();
            if paths.is_empty() {
                msgbox(hwnd, "Caches", "No GPU or browser caches >= 25 MB detected.", MB_OK | MB_ICONINFORMATION);
                return;
            }
            let dr = dry_run_targets(&paths);
            let en = st.theme_state.lang == UiLang::En;
            if msgbox(hwnd, "Purge caches", &format!("Empty {} cache folders ({}, {} files)?", paths.len(), format_bytes_lang(dr.total_cleanable_bytes, en), dr.total_cleanable_files), MB_YESNO | MB_ICONQUESTION) == IDYES {
                run_cleanup_with_modal(st, "Purge GPU & browser caches".into(), paths, false, dr.total_cleanable_bytes);
            }
        }
        PresetTool::CleanWindowsUpdateCache => {
            let wu = format!("{}\\SoftwareDistribution\\Download", std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()));
            if msgbox(hwnd, "Windows Update cache", &format!("Stop wuauserv, clean {} and restart wuauserv?", wu), MB_YESNO | MB_ICONQUESTION) == IDYES {
                let paths = vec![wu];
                let dr = dry_run_targets(&paths);
                run_cleanup_with_modal(st, "Windows Update cache".into(), paths, false, dr.total_cleanable_bytes);
            }
        }
        PresetTool::DismAnalyze
        | PresetTool::DismCleanup
        | PresetTool::EnumDriversPnp
        | PresetTool::HiberOff
        | PresetTool::HiberReduced
        | PresetTool::HiberOn
        | PresetTool::WslList
        | PresetTool::WslShutdown => {
            let (title, exe, args, confirm): (&str, &str, Vec<&str>, bool) = match preset {
                PresetTool::DismAnalyze => ("DISM AnalyzeComponentStore", "Dism.exe", vec!["/Online", "/Cleanup-Image", "/AnalyzeComponentStore"], false),
                PresetTool::DismCleanup => ("DISM StartComponentCleanup", "Dism.exe", vec!["/Online", "/Cleanup-Image", "/StartComponentCleanup"], true),
                PresetTool::EnumDriversPnp => ("DriverStore list (pnputil)", "pnputil.exe", vec!["/enum-drivers"], false),
                PresetTool::HiberOff => ("Disable Hibernation", "powercfg.exe", vec!["-h", "off"], true),
                PresetTool::HiberReduced => ("Reduce Hibernation", "powercfg.exe", vec!["/h", "/type", "reduced"], true),
                PresetTool::HiberOn => ("Enable Hibernation", "powercfg.exe", vec!["-h", "on"], true),
                PresetTool::WslList => ("WSL2 list", "wsl.exe", vec!["--list", "--verbose"], false),
                PresetTool::WslShutdown => ("WSL2 shutdown", "wsl.exe", vec!["--shutdown"], true),
                _ => return,
            };
            if confirm && msgbox(hwnd, title, &format!("Run: {} {} ?", exe, args.join(" ")), MB_YESNO | MB_ICONQUESTION) != IDYES {
                return;
            }
            st.is_busy_action = true;
            refresh_contextual_ui(st);
            let outcome = run_progress_modal(
                hwnd,
                st.theme_state.palette,
                ProgressJob::Tool { title: title.into(), program: exe.into(), args: args.into_iter().map(String::from).collect() },
            );
            match outcome {
                Some(ProgressOutcome::Tool { title, result }) => apply_tool_result(st, title, result),
                _ => {
                    st.is_busy_action = false;
                    refresh_contextual_ui(st);
                }
            }
        }
    }
}

fn log_gui(st: &mut AppState, msg: &str) {
    st.action_logs.push(msg.to_string());
    if st.active_nav == NAV_LOGS {
        unsafe { rebuild_table(st); }
    }
}
