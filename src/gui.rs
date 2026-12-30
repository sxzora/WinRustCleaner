#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use crate::actions::{
    append_audit_log, describe_cleanup_behavior, dry_run_targets, inspect_path_preview,
    is_hard_blocked_path, launch_uninstaller, ActionExecutionResult,
};
use crate::activity::build_audit_report;
use crate::progress_modal::{run_progress_modal, ProgressJob, ProgressOutcome};
use crate::report::write_html_report;
use crate::scanner::{run_scan, ScanConfig};
use crate::types::{
    format_age_fr, format_bytes, format_unix_date, AuditReport, DriveInfo, ScanProgress, Verdict,
};
use crate::win32::{
    browse_for_folder, enumerate_drives, format_drive_combo_label, is_process_elevated,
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
const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_POPUP: u32 = 0x8000_0000;
const WS_BORDER: u32 = 0x0080_0000;
const WS_TABSTOP: u32 = 0x0001_0000;
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;

const CBS_DROPDOWNLIST: u32 = 0x0003;
const BS_OWNERDRAW: u32 = 0x0000_000B;
const BS_AUTOCHECKBOX: u32 = 0x0000_0003;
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

const TCS_FIXEDWIDTH: u32 = 0x0400;
const TCS_OWNERDRAWFIXED: u32 = 0x2000;
const TCM_FIRST: u32 = 0x1300;
const TCM_GETCURSEL: u32 = TCM_FIRST + 11;
const TCM_INSERTITEMW: u32 = TCM_FIRST + 62;
const TCM_SETITEMSIZE: u32 = TCM_FIRST + 41;
const TCN_SELCHANGE: u32 = 0u32.wrapping_sub(550) - 1;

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

const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_GETMINMAXINFO: u32 = 0x0024;
const WM_DRAWITEM: u32 = 0x002B;
const WM_SETFONT: u32 = 0x0030;
const WM_NOTIFY: u32 = 0x004E;
const WM_COMMAND: u32 = 0x0111;
const WM_CTLCOLOREDIT: u32 = 0x0133;
const WM_CTLCOLORLISTBOX: u32 = 0x0134;
const WM_CTLCOLORBTN: u32 = 0x0135;
const WM_CTLCOLORSTATIC: u32 = 0x0138;
const WM_DPICHANGED: u32 = 0x02E0;
const WM_APP: u32 = 0x8000;
const WM_APP_PROGRESS: u32 = WM_APP + 1;
const WM_APP_SCAN_DONE: u32 = WM_APP + 2;
const WM_APP_PREVIEW_DONE: u32 = WM_APP + 5;

const CB_ADDSTRING: u32 = 0x0143;
const CB_RESETCONTENT: u32 = 0x014B;
const CB_GETCURSEL: u32 = 0x0147;
const CB_SETCURSEL: u32 = 0x014E;
const CBN_SELCHANGE: u16 = 1;
const EN_CHANGE: u16 = 0x0300;
const BN_CLICKED: u16 = 0;

const BM_GETCHECK: u32 = 0x00F0;
const BST_CHECKED: usize = 1;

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
const CDRF_NOTIFYITEMDRAW: isize = 0x0000_0020;
const CDRF_NOTIFYSUBITEMDRAW: isize = 0x0000_0020;

const LVCF_FMT: u32 = 0x0001;
const LVCF_WIDTH: u32 = 0x0002;
const LVCF_TEXT: u32 = 0x0004;
const LVCFMT_LEFT: i32 = 0;
const LVCFMT_RIGHT: i32 = 1;
const LVIF_TEXT: u32 = 0x0001;
const LVIF_PARAM: u32 = 0x0004;
const LVIF_STATE: u32 = 0x0008;
const TCIF_TEXT: u32 = 0x0001;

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
const SWP_NOZORDER: u32 = 0x0004;
const GWLP_USERDATA: i32 = -21;
const IDC_ARROW: usize = 32512;
const DEFAULT_GUI_FONT: i32 = 17;
const TRANSPARENT_BK: i32 = 1;
const PS_SOLID: i32 = 0;
const ODS_SELECTED: u32 = 0x0001;
const ODS_DISABLED: u32 = 0x0004;

const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_NOPREFIX: u32 = 0x0800;
const DT_WORDBREAK: u32 = 0x0010;
const DT_END_ELLIPSIS: u32 = 0x8000;

const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWA_CAPTION_COLOR: u32 = 35;
const DWMWA_TEXT_COLOR: u32 = 36;
const DWMWCP_ROUND: u32 = 2;

const IDC_COMBO_DRIVE: u16 = 101;
const IDC_BTN_BROWSE: u16 = 102;
const IDC_BTN_SCAN: u16 = 103;
const IDC_CHK_EXACT: u16 = 104;
const IDC_BTN_ADMIN: u16 = 105;
const IDC_BTN_HTML: u16 = 106;
const IDC_BTN_REFRESH_DRIVES: u16 = 107;
const IDC_PROGRESS: u16 = 109;
const IDC_COMBO_VERDICT: u16 = 110;
const IDC_EDIT_SEARCH: u16 = 111;
const IDC_BTN_SELECT_SAFE: u16 = 112;
const IDC_BTN_UNCHECK_ALL: u16 = 113;
const IDC_TAB: u16 = 114;
const IDC_LISTVIEW: u16 = 115;
const IDC_EDIT_DETAIL: u16 = 116;
const IDC_BTN_DRYRUN: u16 = 117;
const IDC_BTN_RECYCLE: u16 = 118;
const IDC_BTN_PURGE_DIRECT: u16 = 119;
const IDC_BTN_EXPLORER: u16 = 120;
const IDC_BTN_COPY: u16 = 121;
const IDC_BTN_UNINSTALL: u16 = 122;

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    ((b as u32) << 16) | ((g as u32) << 8) | (r as u32)
}

// Modern Slate Dark palette
const C_BG: u32 = rgb(15, 20, 28);
const C_CARD: u32 = rgb(24, 31, 43);
const C_CARD_ALT: u32 = rgb(29, 38, 52);
const C_INPUT: u32 = rgb(26, 34, 48);
const C_LIST_BG: u32 = rgb(20, 26, 36);
const C_BORDER: u32 = rgb(44, 55, 74);
const C_TEXT: u32 = rgb(235, 240, 247);
const C_TEXT_SOFT: u32 = rgb(196, 207, 224);
const C_MUTED: u32 = rgb(142, 158, 181);
const C_ACCENT: u32 = rgb(59, 130, 246);
const C_ACCENT_BTN: u32 = rgb(37, 99, 235);
const C_ACCENT_BG: u32 = rgb(22, 38, 66);
const C_SAFE: u32 = rgb(74, 222, 128);
const C_SAFE_BTN: u32 = rgb(21, 128, 61);
const C_SAFE_ROW: u32 = rgb(19, 35, 27);
const C_SAFE_ROW_ALT: u32 = rgb(16, 30, 23);
const C_COND: u32 = rgb(251, 191, 36);
const C_COND_BTN: u32 = rgb(146, 64, 14);
const C_COND_ROW: u32 = rgb(37, 30, 18);
const C_COND_ROW_ALT: u32 = rgb(32, 26, 15);
const C_USER: u32 = rgb(125, 211, 252);
const C_USER_ROW: u32 = rgb(19, 32, 46);
const C_USER_ROW_ALT: u32 = rgb(16, 27, 40);
const C_CRIT: u32 = rgb(248, 113, 113);
const C_CRIT_ROW: u32 = rgb(41, 22, 24);
const C_CRIT_ROW_ALT: u32 = rgb(35, 19, 21);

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
struct TCITEMW {
    mask: u32,
    dwState: u32,
    dwStateMask: u32,
    pszText: *mut u16,
    cchTextMax: i32,
    iImage: i32,
    lParam: isize,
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
    fn LoadCursorW(hInstance: isize, lpCursorName: *const u16) -> isize;
    fn GetWindowLongPtrW(hWnd: isize, nIndex: i32) -> isize;
    fn SetWindowLongPtrW(hWnd: isize, nIndex: i32, dwNewLong: isize) -> isize;
    fn MessageBoxW(hWnd: isize, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
    fn DestroyWindow(hWnd: isize) -> i32;
    fn BeginPaint(hWnd: isize, lpPaint: *mut PAINTSTRUCT) -> isize;
    fn EndPaint(hWnd: isize, lpPaint: *const PAINTSTRUCT) -> i32;
    fn InvalidateRect(hWnd: isize, lpRect: *const RECT, bErase: i32) -> i32;
    fn FillRect(hDC: isize, lprc: *const RECT, hbr: isize) -> i32;
    fn DrawTextW(hdc: isize, lpchText: *const u16, cchText: i32, lprc: *mut RECT, format: u32) -> i32;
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
    fn CreatePen(iStyle: i32, cWidth: i32, color: u32) -> isize;
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn GetStockObject(i: i32) -> isize;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetBkColor(hdc: isize, color: u32) -> u32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn RoundRect(hdc: isize, left: i32, top: i32, right: i32, bottom: i32, width: i32, height: i32) -> i32;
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

#[link(name = "comctl32")]
extern "system" {
    fn InitCommonControlsEx(picce: *const INITCOMMONCONTROLSEX) -> i32;
    fn ImageList_Create(cx: i32, cy: i32, flags: u32, cInitial: i32, cGrow: i32) -> isize;
    fn ImageList_Destroy(himl: isize) -> i32;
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

struct Controls {
    combo_drive: isize,
    btn_browse: isize,
    btn_scan: isize,
    chk_exact: isize,
    btn_admin: isize,
    btn_html: isize,
    btn_refresh_drives: isize,
    progress: isize,
    combo_verdict: isize,
    edit_search: isize,
    btn_select_safe: isize,
    btn_uncheck_all: isize,
    tab: isize,
    listview: isize,
    edit_detail: isize,
    btn_dryrun: isize,
    btn_recycle: isize,
    btn_purge_direct: isize,
    btn_explorer: isize,
    btn_copy: isize,
    btn_uninstall: isize,
    #[allow(dead_code)]
    tooltip: isize,
}

struct LayoutRects {
    kpi_cards: [RECT; 5],
    sel_banner: RECT,
    inspector_card: RECT,
    preview_frame: RECT,
}

impl Default for LayoutRects {
    fn default() -> Self {
        Self {
            kpi_cards: [RECT::default(); 5],
            sel_banner: RECT::default(),
            inspector_card: RECT::default(),
            preview_frame: RECT::default(),
        }
    }
}

struct AppState {
    hwnd: isize,
    dpi: u32,
    font_ui: isize,
    font_bold: isize,
    font_title: isize,
    font_kpi: isize,
    font_small: isize,
    font_mono: isize,
    br_bg: isize,
    br_input: isize,
    br_card: isize,
    row_imagelist: isize,
    ctrls: Controls,
    rects: LayoutRects,
    drives: Vec<DriveInfo>,
    custom_path: Option<String>,
    report: Option<AuditReport>,
    is_scanning: bool,
    is_busy_action: bool,
    scan_progress_text: String,
    cancel_flag: Option<Arc<AtomicBool>>,
    active_tab: usize,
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

const TAB_LABELS: [&str; 7] = [
    "Recommandations",
    "Gros dossiers",
    "Dormants",
    "Gros fichiers",
    "Programmes / Prefetch",
    "Outils Windows",
    "Journal / Diag",
];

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
    let f = unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            wface.as_ptr(),
        )
    };
    if f == 0 {
        unsafe { GetStockObject(DEFAULT_GUI_FONT) }
    } else {
        f
    }
}

unsafe fn enable_dark_window_chrome(hwnd: isize) {
    let dark: i32 = 1;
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
    let cap_col: u32 = C_BG;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_CAPTION_COLOR,
        (&cap_col as *const u32).cast(),
        4,
    );
    let txt_col: u32 = C_TEXT;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_TEXT_COLOR,
        (&txt_col as *const u32).cast(),
        4,
    );
    let brd_col: u32 = C_BORDER;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_BORDER_COLOR,
        (&brd_col as *const u32).cast(),
        4,
    );
}

unsafe fn fill_round_rect(hdc: isize, rc: &RECT, radius: i32, fill: u32, border: u32) {
    let br = CreateSolidBrush(fill);
    let pen = CreatePen(PS_SOLID, 1, border);
    let old_br = SelectObject(hdc, br);
    let old_pen = SelectObject(hdc, pen);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius, radius);
    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);
    DeleteObject(br);
    DeleteObject(pen);
}

unsafe fn fill_solid_rect(hdc: isize, rc: &RECT, color: u32) {
    let br = CreateSolidBrush(color);
    FillRect(hdc, rc, br);
    DeleteObject(br);
}

unsafe fn draw_text_line(hdc: isize, text: &str, rc: RECT, font: isize, color: u32, flags: u32) {
    let old_f = SelectObject(hdc, font);
    SetTextColor(hdc, color);
    SetBkMode(hdc, TRANSPARENT_BK);
    let mut r = rc;
    let w = to_wide_null(text);
    DrawTextW(hdc, w.as_ptr(), -1, &mut r, flags | DT_NOPREFIX);
    SelectObject(hdc, old_f);
}

fn verdict_accent(v: Verdict) -> u32 {
    match v {
        Verdict::SafeToDelete => C_SAFE,
        Verdict::ConditionalReview => C_COND,
        Verdict::UserData => C_USER,
        Verdict::CriticalDoNotTouch => C_CRIT,
    }
}

fn verdict_row_colors(v: Verdict, odd: bool) -> (u32, u32) {
    match v {
        Verdict::SafeToDelete => (if odd { C_SAFE_ROW_ALT } else { C_SAFE_ROW }, C_SAFE),
        Verdict::ConditionalReview => (if odd { C_COND_ROW_ALT } else { C_COND_ROW }, C_COND),
        Verdict::UserData => (if odd { C_USER_ROW_ALT } else { C_USER_ROW }, C_USER),
        Verdict::CriticalDoNotTouch => (if odd { C_CRIT_ROW_ALT } else { C_CRIT_ROW }, C_CRIT),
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
    let cls_name = to_wide_null("WinRustCleanerMainWnd");
    let wnd_title = to_wide_null("WinRustCleaner — Analyse & Nettoyage Securise Windows");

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
    let init_ptr = Box::into_raw(initial_boxed) as *const c_void;

    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls_name.as_ptr(),
            wnd_title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1360,
            860,
            0,
            0,
            hinst,
            init_ptr,
        )
    };

    if hwnd == 0 {
        return;
    }

    unsafe {
        enable_dark_window_chrome(hwnd);
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

pub fn run_gui_self_test() -> Result<(usize, usize), String> {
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
    let cls_name = to_wide_null("WinRustCleanerSelfTest");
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
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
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
        enable_dark_window_chrome(hwnd);
        let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
        if st_ptr.is_null() {
            DestroyWindow(hwnd);
            return Err("AppState null".to_string());
        }
        let st = &mut *st_ptr;
        let drive_count = st.drives.len();
        st.active_tab = 5;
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

unsafe fn try_dark_theme(hwnd: isize) {
    let w_dark = to_wide_null("DarkMode_Explorer");
    let _ = SetWindowTheme(hwnd, w_dark.as_ptr(), ptr::null());
}

unsafe fn create_tooltip_control(parent: isize, hinst: isize) -> isize {
    let cls = to_wide_null("tooltips_class32");
    let tip = CreateWindowExW(
        0x0000_0008, // WS_EX_TOPMOST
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
        try_dark_theme(tip);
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

unsafe extern "system" fn wnd_proc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_CREATE => {
            let cs = &*(lparam as *const CREATESTRUCTW);
            let init_path: Option<String> = if !cs.lpCreateParams.is_null() {
                *Box::from_raw(cs.lpCreateParams as *mut Option<String>)
            } else {
                None
            };

            let dpi = GetDpiForWindow(hwnd).max(96);
            let font_ui = create_font(dpi, "Segoe UI", 9, 400);
            let font_bold = create_font(dpi, "Segoe UI", 9, 600);
            let font_title = create_font(dpi, "Segoe UI", 10, 700);
            let font_kpi = create_font(dpi, "Segoe UI", 15, 700);
            let font_small = create_font(dpi, "Segoe UI", 8, 400);
            let font_mono = create_font(dpi, "Consolas", 9, 400);

            let br_bg = CreateSolidBrush(C_BG);
            let br_input = CreateSolidBrush(C_INPUT);
            let br_card = CreateSolidBrush(C_CARD);
            let row_imagelist = ImageList_Create(1, scale(26, dpi), ILC_COLOR32, 1, 1);

            let hinst = GetModuleHandleW(ptr::null());

            let combo_drive = create_child(
                hwnd,
                hinst,
                "COMBOBOX",
                "",
                CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL,
                IDC_COMBO_DRIVE,
                font_ui,
            );
            try_dark_theme(combo_drive);
            let btn_browse = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Dossier...",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_BROWSE,
                font_ui,
            );
            let btn_scan = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Scanner",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_SCAN,
                font_bold,
            );
            let chk_exact = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Taille reelle WinSxS (lent)",
                BS_AUTOCHECKBOX | WS_TABSTOP,
                IDC_CHK_EXACT,
                font_ui,
            );
            let elevated = is_process_elevated();
            let btn_admin = create_child(
                hwnd,
                hinst,
                "BUTTON",
                if elevated { "Mode Admin" } else { "Passer en Admin" },
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_ADMIN,
                font_ui,
            );
            if elevated {
                EnableWindow(btn_admin, 0);
            }
            let btn_html = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Exporter HTML",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_HTML,
                font_ui,
            );
            EnableWindow(btn_html, 0);
            let btn_refresh_drives = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Actualiser",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_REFRESH_DRIVES,
                font_ui,
            );

            let progress = create_child(
                hwnd,
                hinst,
                "msctls_progress32",
                "",
                PBS_MARQUEE,
                IDC_PROGRESS,
                0,
            );
            ShowWindow(progress, SW_HIDE);

            let combo_verdict = create_child(
                hwnd,
                hinst,
                "COMBOBOX",
                "",
                CBS_DROPDOWNLIST | WS_TABSTOP,
                IDC_COMBO_VERDICT,
                font_ui,
            );
            try_dark_theme(combo_verdict);
            for opt in [
                "Tous les verdicts",
                "SUR / INUTILE",
                "A VERIFIER",
                "DONNEES PERSO",
                "CRITIQUE",
            ] {
                let w = to_wide_null(opt);
                SendMessageW(combo_verdict, CB_ADDSTRING, 0, w.as_ptr() as isize);
            }
            SendMessageW(combo_verdict, CB_SETCURSEL, 0, 0);

            let edit_search = create_child(
                hwnd,
                hinst,
                "EDIT",
                "",
                WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
                IDC_EDIT_SEARCH,
                font_ui,
            );
            let cue = to_wide_null("Rechercher chemin, dossier, logiciel, extension...");
            SendMessageW(edit_search, EM_SETCUEBANNER, 1, cue.as_ptr() as isize);

            let btn_select_safe = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Cocher tous les SUR",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_SELECT_SAFE,
                font_bold,
            );
            let btn_uncheck_all = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Tout decocher",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_UNCHECK_ALL,
                font_ui,
            );

            let tab = create_child(
                hwnd,
                hinst,
                "SysTabControl32",
                "",
                WS_TABSTOP | TCS_OWNERDRAWFIXED | TCS_FIXEDWIDTH,
                IDC_TAB,
                font_bold,
            );
            SendMessageW(
                tab,
                TCM_SETITEMSIZE,
                0,
                ((scale(28, dpi) as isize) << 16) | (scale(148, dpi) as isize),
            );
            for (idx, name) in TAB_LABELS.iter().enumerate() {
                let mut w = to_wide_null(name);
                let ti = TCITEMW {
                    mask: TCIF_TEXT,
                    dwState: 0,
                    dwStateMask: 0,
                    pszText: w.as_mut_ptr(),
                    cchTextMax: 0,
                    iImage: -1,
                    lParam: 0,
                };
                SendMessageW(tab, TCM_INSERTITEMW, idx, (&ti as *const TCITEMW) as isize);
            }

            let listview = create_child(
                hwnd,
                hinst,
                "SysListView32",
                "",
                LVS_REPORT | LVS_SHOWSELALWAYS | WS_BORDER | WS_TABSTOP,
                IDC_LISTVIEW,
                font_ui,
            );
            let ex_style = LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_CHECKBOXES;
            SendMessageW(listview, LVM_SETEXTENDEDLISTVIEWSTYLE, ex_style as usize, ex_style as isize);
            SendMessageW(listview, LVM_SETBKCOLOR, 0, C_LIST_BG as isize);
            SendMessageW(listview, LVM_SETTEXTBKCOLOR, 0, C_LIST_BG as isize);
            SendMessageW(listview, LVM_SETTEXTCOLOR, 0, C_TEXT as isize);
            if row_imagelist != 0 {
                SendMessageW(listview, LVM_SETIMAGELIST, LVSIL_SMALL as usize, row_imagelist);
            }
            try_dark_theme(listview);
            let hdr = SendMessageW(listview, LVM_GETHEADER, 0, 0);
            if hdr != 0 {
                let w_items = to_wide_null("DarkMode_ItemsView");
                let _ = SetWindowTheme(hdr, w_items.as_ptr(), ptr::null());
            }

            let edit_detail = create_child(
                hwnd,
                hinst,
                "EDIT",
                "",
                WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                IDC_EDIT_DETAIL,
                font_mono,
            );
            try_dark_theme(edit_detail);

            let btn_dryrun = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Simuler (0 suppr.)",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_DRYRUN,
                font_bold,
            );
            let btn_recycle = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Mettre a la corbeille",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_RECYCLE,
                font_bold,
            );
            let btn_purge_direct = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Supprimer def. (SUR)",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_PURGE_DIRECT,
                font_bold,
            );
            let btn_explorer = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Ouvrir Explorateur",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_EXPLORER,
                font_ui,
            );
            let btn_copy = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Copier chemin",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_COPY,
                font_ui,
            );
            let btn_uninstall = create_child(
                hwnd,
                hinst,
                "BUTTON",
                "Executer / Desinstaller",
                BS_OWNERDRAW | WS_TABSTOP,
                IDC_BTN_UNINSTALL,
                font_bold,
            );

            let tooltip = create_tooltip_control(hwnd, hinst);
            add_tooltip(
                tooltip,
                hwnd,
                combo_drive,
                "Choisissez le disque ou lecteur a analyser (C:, D:, cle USB, etc.).",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_browse,
                "Selectionner un dossier precis au lieu d'un disque entier.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_scan,
                "Lance (ou arrete) l'analyse complete en lecture seule — ne supprime rien.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                chk_exact,
                "WinSxS partage des fichiers avec System32 via liens physiques (hardlinks).\nDecoche = scan rapide (taille Windows parfois gonflee).\nCoche = ne compte chaque fichier physique qu'une seule fois (vrai poids SSD, plus lent).",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_admin,
                "Relance l'application en Administrateur pour lire Windows\\Prefetch, System Volume Information et utiliser DISM / powercfg.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_html,
                "Exporte un rapport HTML interactif consultable dans le navigateur.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_refresh_drives,
                "Met a jour la liste des disques et l'espace libre affiche.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                combo_verdict,
                "Filtre le tableau par niveau de risque (SUR, A VERIFIER, DONNEES PERSO, CRITIQUE).",
            );
            add_tooltip(
                tooltip,
                hwnd,
                edit_search,
                "Filtre instantanement par nom, chemin, categorie ou logiciel.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_select_safe,
                "Coche automatiquement tous les elements classes SUR / INUTILE actuellement affiches.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_uncheck_all,
                "Retire toutes les coches de la liste.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_dryrun,
                "Simulation sans aucun risque : ne supprime rien, recalcule les Go recuperables et verifie quels chemins seront vides, mis a la corbeille ou bloques.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_recycle,
                "Suppression recuperable : envoie les elements coches vers la Corbeille Windows (restaurables si besoin). Espace libere apres vidage de la Corbeille.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_purge_direct,
                "Suppression definitive directe (sans Corbeille) : libere l'espace immediatement.\nAutorise uniquement si TOUTES les lignes cochees sont classees SUR / INUTILE (caches, temp, dumps...).",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_explorer,
                "Ouvre le dossier ou selectionne le fichier dans l'Explorateur Windows.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_copy,
                "Copie le chemin complet (ou la description) dans le presse-papiers.",
            );
            add_tooltip(
                tooltip,
                hwnd,
                btn_uninstall,
                "Dans Outils Windows : lance la commande officielle selectionnee (DISM, pnputil, powercfg, etc.).\nDans Programmes : lance le desinstalleur officiel du logiciel.",
            );

            let mut state = Box::new(AppState {
                hwnd,
                dpi,
                font_ui,
                font_bold,
                font_title,
                font_kpi,
                font_small,
                font_mono,
                br_bg,
                br_input,
                br_card,
                row_imagelist,
                ctrls: Controls {
                    combo_drive,
                    btn_browse,
                    btn_scan,
                    chk_exact,
                    btn_admin,
                    btn_html,
                    btn_refresh_drives,
                    progress,
                    combo_verdict,
                    edit_search,
                    btn_select_safe,
                    btn_uncheck_all,
                    tab,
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
                custom_path: init_path,
                report: None,
                is_scanning: false,
                is_busy_action: false,
                scan_progress_text: String::new(),
                cancel_flag: None,
                active_tab: 0,
                verdict_filter: 0,
                search_text: String::new(),
                visible_rows: Vec::new(),
                selected_idx: None,
                sort_col: 0,
                sort_desc: true,
                is_populating: false,
                action_logs: vec![format!(
                    "Application demarree en mode {}.",
                    if elevated { "Administrateur" } else { "Utilisateur standard" }
                )],
                last_tool_output: String::new(),
                show_result_in_preview: false,
                preview_seq: Arc::new(AtomicU64::new(0)),
                last_preview_path: String::new(),
            });

            populate_drives_combo(&mut state);
            layout_controls(&mut state);
            rebuild_table(&mut state);
            refresh_contextual_ui(&state);

            let ptr = Box::into_raw(state) as isize;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr);
            0
        }

        WM_ERASEBKGND => 1,

        WM_PAINT => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if !st_ptr.is_null() {
                paint_dashboard(&*st_ptr, hdc);
            }
            EndPaint(hwnd, &ps);
            0
        }

        WM_DRAWITEM => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let dis = &*(lparam as *const DRAWITEMSTRUCT);
                draw_owner_control(&*st_ptr, dis);
                return 1;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let st = &*st_ptr;
                let hdc = wparam as isize;
                SetBkMode(hdc, TRANSPARENT_BK);
                SetTextColor(hdc, C_TEXT);
                if (lparam) == st.ctrls.edit_detail {
                    SetBkColor(hdc, C_CARD);
                    SetTextColor(hdc, C_TEXT_SOFT);
                    return st.br_card;
                }
                return st.br_bg;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                let st = &*st_ptr;
                let hdc = wparam as isize;
                if lparam == st.ctrls.edit_detail {
                    SetBkColor(hdc, C_CARD);
                    SetTextColor(hdc, C_TEXT_SOFT);
                    return st.br_card;
                }
                SetBkColor(hdc, C_INPUT);
                SetTextColor(hdc, C_TEXT);
                return st.br_input;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        WM_GETMINMAXINFO => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            let dpi = if !st_ptr.is_null() { (*st_ptr).dpi } else { 96 };
            let mmi = &mut *(lparam as *mut MINMAXINFO);
            mmi.ptMinTrackSize.x = scale(1100, dpi);
            mmi.ptMinTrackSize.y = scale(650, dpi);
            0
        }

        WM_SIZE => {
            let st_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !st_ptr.is_null() {
                layout_controls(&mut *st_ptr);
                fit_listview_columns(&*st_ptr);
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
                    log_gui(st, "Liste des disques actualisee.");
                    InvalidateRect(hwnd, ptr::null(), 0);
                }
                (IDC_BTN_ADMIN, BN_CLICKED) => {
                    let target = current_target_path(st);
                    let args = format!("--path \"{}\"", target);
                    if relaunch_as_admin(&args) {
                        DestroyWindow(hwnd);
                    } else {
                        msgbox(
                            hwnd,
                            "Elevation Admin",
                            "L'elevation UAC a ete refusee ou a echoue.",
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                }
                (IDC_BTN_HTML, BN_CLICKED) => on_export_html(st),
                (IDC_COMBO_DRIVE, CBN_SELCHANGE) => {
                    let idx = SendMessageW(st.ctrls.combo_drive, CB_GETCURSEL, 0, 0);
                    if idx >= 0 && (idx as usize) < st.drives.len() {
                        st.custom_path = None;
                    }
                    InvalidateRect(hwnd, ptr::null(), 0);
                }
                (IDC_COMBO_VERDICT, CBN_SELCHANGE) => {
                    let idx = SendMessageW(st.ctrls.combo_verdict, CB_GETCURSEL, 0, 0);
                    st.verdict_filter = idx.max(0) as usize;
                    rebuild_table(st);
                }
                (IDC_EDIT_SEARCH, EN_CHANGE) => {
                    st.search_text = get_text(st.ctrls.edit_search).trim().to_ascii_lowercase();
                    rebuild_table(st);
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

            if hdr.hwndFrom == st.ctrls.tab && hdr.code == TCN_SELCHANGE {
                let idx = SendMessageW(st.ctrls.tab, TCM_GETCURSEL, 0, 0);
                st.active_tab = idx.max(0) as usize;
                st.sort_col = 0;
                st.sort_desc = true;
                st.show_result_in_preview = false;
                rebuild_table(st);
                return 0;
            }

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

                                let sel_became_on = (nmlv.uNewState & LVIS_SELECTED) != 0
                                    && (nmlv.uOldState & LVIS_SELECTED) == 0;
                                if sel_became_on {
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
                        if st.active_tab == 5 {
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
                st.scan_progress_text = format!(
                    "Scan en cours : {} dossiers  |  {} fichiers  |  {}",
                    prog.dirs,
                    prog.files,
                    format_bytes(prog.bytes)
                );
                InvalidateRect(hwnd, &st.rects.sel_banner, 0);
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
                set_text(st.ctrls.btn_scan, "Scanner");
                EnableWindow(st.ctrls.combo_drive, 1);
                EnableWindow(st.ctrls.btn_browse, 1);
                EnableWindow(st.ctrls.btn_html, 1);

                let root = &rep.scan.dirs[0];
                let summary = format!(
                    "Scan termine en {:.2}s sur {} : {} | {} dossiers | {} fichiers | SUR: {} | A VERIFIER: {} | CRITIQUE: {}",
                    rep.scan.elapsed_ms as f64 / 1000.0,
                    rep.scan.root_path,
                    format_bytes(root.total_bytes),
                    root.total_dirs + 1,
                    root.total_files,
                    format_bytes(rep.safe_reclaim_bytes),
                    format_bytes(rep.conditional_reclaim_bytes),
                    format_bytes(rep.critical_bytes),
                );
                log_gui(st, &summary);
                st.report = Some(*rep);
                rebuild_table(st);
                refresh_contextual_ui(st);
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
                    st.font_title,
                    st.font_kpi,
                    st.font_small,
                    st.font_mono,
                ] {
                    if f != 0 {
                        DeleteObject(f);
                    }
                }
                for b in [st.br_bg, st.br_input, st.br_card] {
                    if b != 0 {
                        DeleteObject(b);
                    }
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

unsafe fn paint_dashboard(st: &AppState, hdc_screen: isize) {
    let mut client = RECT::default();
    GetClientRect(st.hwnd, &mut client);
    let w = (client.right - client.left).max(1);
    let h = (client.bottom - client.top).max(1);

    let mem_dc = CreateCompatibleDC(hdc_screen);
    let bmp = CreateCompatibleBitmap(hdc_screen, w, h);
    let old_bmp = SelectObject(mem_dc, bmp);

    // 1. Background
    fill_solid_rect(mem_dc, &client, C_BG);
    let d = st.dpi;

    // 2. Five KPI Cards
    let sel = compute_selection_stats(st);
    let active_drive = st
        .drives
        .iter()
        .find(|drv| {
            let target = current_target_path(st);
            drv.root.eq_ignore_ascii_case(&target)
        })
        .cloned();

    let (disk_val, disk_sub, disk_ratio, disk_accent) = if let Some(ref rep) = st.report {
        if let Some(ref ds) = rep.scan.disk_space {
            let ratio = if ds.total_bytes > 0 {
                ds.used_bytes as f64 / ds.total_bytes as f64
            } else {
                0.0
            };
            let accent = if ratio >= 0.90 {
                C_CRIT
            } else if ratio >= 0.78 {
                C_COND
            } else {
                C_SAFE
            };
            (
                format!("{:.1}% utilise", ratio * 100.0),
                format!("{} libres sur {}", format_bytes(ds.free_bytes), format_bytes(ds.total_bytes)),
                Some(ratio),
                accent,
            )
        } else {
            (
                format_bytes(rep.scan.dirs[0].total_bytes),
                format!("{} fichiers scannes", rep.scan.dirs[0].total_files),
                None,
                C_ACCENT,
            )
        }
    } else if let Some(ref drv) = active_drive {
        if let Some(ref ds) = drv.space {
            let ratio = if ds.total_bytes > 0 {
                ds.used_bytes as f64 / ds.total_bytes as f64
            } else {
                0.0
            };
            let accent = if ratio >= 0.90 {
                C_CRIT
            } else if ratio >= 0.78 {
                C_COND
            } else {
                C_SAFE
            };
            (
                format!("{:.1}% utilise", ratio * 100.0),
                format!("{} libres sur {}", format_bytes(ds.free_bytes), format_bytes(ds.total_bytes)),
                Some(ratio),
                accent,
            )
        } else {
            (drv.root.clone(), "Pret a scanner".to_string(), None, C_ACCENT)
        }
    } else {
        ("Pret".to_string(), "Choisissez un disque".to_string(), None, C_ACCENT)
    };

    let (safe_val, safe_sub, cond_val, cond_sub, crit_val, crit_sub) = if let Some(ref rep) = st.report {
        let sc = rep.findings.iter().filter(|f| f.verdict == Verdict::SafeToDelete).count();
        let cc = rep.findings.iter().filter(|f| f.verdict == Verdict::ConditionalReview).count();
        let crc = rep.findings.iter().filter(|f| f.verdict == Verdict::CriticalDoNotTouch).count();
        (
            format_bytes(rep.safe_reclaim_bytes),
            format!("{} elements sans risque", sc),
            format_bytes(rep.conditional_reclaim_bytes),
            format!("{} elements a inspecter", cc),
            format_bytes(rep.critical_bytes),
            format!("{} zones OS protegees", crc),
        )
    } else {
        (
            "—".to_string(),
            "En attente d'analyse".to_string(),
            "—".to_string(),
            "En attente d'analyse".to_string(),
            "—".to_string(),
            "OS / Pilotes / MSI".to_string(),
        )
    };

    let (sel_val, sel_sub, sel_accent) = if sel.checked_count > 0 {
        (
            format_bytes(sel.checked_bytes),
            format!(
                "{} coche(s) · {} SUR · {} verif.",
                sel.checked_count, sel.safe_count, sel.cond_count + sel.user_count
            ),
            if sel.blocked_count > 0 || sel.crit_count > 0 {
                C_CRIT
            } else if sel.all_safe {
                C_SAFE
            } else {
                C_ACCENT
            },
        )
    } else if let Some(idx) = st.selected_idx {
        if let Some(row) = st.visible_rows.get(idx) {
            (
                if row.size_bytes > 0 && st.active_tab <= 4 {
                    format_bytes(row.size_bytes)
                } else {
                    "1 choix".to_string()
                },
                format!("Ligne active ({})", row.verdict.label_fr()),
                verdict_accent(row.verdict),
            )
        } else {
            ("0 coche".to_string(), "Cochez des cases pour agir".to_string(), C_ACCENT)
        }
    } else {
        ("0 coche".to_string(), "Cochez des cases pour agir".to_string(), C_ACCENT)
    };

    let cards = [
        ("ETAT DU DISQUE", disk_val, disk_sub, disk_accent, disk_ratio),
        ("SUR / INUTILE", safe_val, safe_sub, C_SAFE, None),
        ("A VERIFIER", cond_val, cond_sub, C_COND, None),
        ("CRITIQUE (OS)", crit_val, crit_sub, C_CRIT, None),
        ("VOTRE SELECTION", sel_val, sel_sub, sel_accent, None),
    ];

    for (i, (label, value, sub, accent, gauge)) in cards.iter().enumerate() {
        let rc = st.rects.kpi_cards[i];
        let border = if i == 4 && sel.checked_count > 0 { *accent } else { C_BORDER };
        fill_round_rect(mem_dc, &rc, scale(8, d), C_CARD, border);

        // Thin colored top bar indicator
        let bar = RECT {
            left: rc.left + scale(10, d),
            top: rc.top + 1,
            right: rc.right - scale(10, d),
            bottom: rc.top + scale(3, d),
        };
        fill_solid_rect(mem_dc, &bar, *accent);

        let pad = scale(12, d);
        draw_text_line(
            mem_dc,
            label,
            RECT {
                left: rc.left + pad,
                top: rc.top + scale(7, d),
                right: rc.right - pad,
                bottom: rc.top + scale(22, d),
            },
            st.font_small,
            C_MUTED,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_text_line(
            mem_dc,
            value,
            RECT {
                left: rc.left + pad,
                top: rc.top + scale(21, d),
                right: rc.right - pad,
                bottom: rc.top + scale(46, d),
            },
            st.font_kpi,
            if i == 0 { C_TEXT } else { *accent },
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        if let Some(ratio) = gauge {
            let gy = rc.top + scale(47, d);
            let track = RECT {
                left: rc.left + pad,
                top: gy,
                right: rc.right - pad,
                bottom: gy + scale(6, d),
            };
            fill_round_rect(mem_dc, &track, scale(3, d), rgb(12, 16, 23), C_BORDER);
            let fill_w = ((track.right - track.left) as f64 * ratio.clamp(0.0, 1.0)) as i32;
            if fill_w > 2 {
                let fill_rc = RECT {
                    left: track.left,
                    top: track.top,
                    right: (track.left + fill_w).min(track.right),
                    bottom: track.bottom,
                };
                fill_round_rect(mem_dc, &fill_rc, scale(3, d), *accent, *accent);
            }
            draw_text_line(
                mem_dc,
                sub,
                RECT {
                    left: rc.left + pad,
                    top: gy + scale(8, d),
                    right: rc.right - pad,
                    bottom: rc.bottom - scale(4, d),
                },
                st.font_small,
                C_TEXT_SOFT,
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        } else {
            draw_text_line(
                mem_dc,
                sub,
                RECT {
                    left: rc.left + pad,
                    top: rc.top + scale(49, d),
                    right: rc.right - pad,
                    bottom: rc.bottom - scale(5, d),
                },
                st.font_small,
                C_TEXT_SOFT,
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }

    // 3. Live Selection Summary Banner (above Inspector)
    let sb = st.rects.sel_banner;
    let (sb_bg, sb_border, sb_accent, sb_text) = if st.is_scanning {
        (
            C_ACCENT_BG,
            C_ACCENT,
            C_ACCENT,
            if st.scan_progress_text.is_empty() {
                "Scan en cours...".to_string()
            } else {
                st.scan_progress_text.clone()
            },
        )
    } else if sel.checked_count > 0 {
        let advice = if sel.blocked_count > 0 || sel.crit_count > 0 {
            "Attention : contient des elements proteges (ils seront bloques automatiquement)."
        } else if sel.all_safe {
            "100% SUR : cliquez « Supprimer def. (SUR) » pour liberer l'espace tout de suite (sans Corbeille) ou « Mettre a la corbeille »."
        } else {
            "Choix mixte ou A VERIFIER : utilisez « Simuler (0 suppr.) » ou « Mettre a la corbeille » (recuperable)."
        };
        (
            if sel.all_safe { rgb(17, 37, 27) } else { C_ACCENT_BG },
            if sel.all_safe { C_SAFE } else { C_ACCENT },
            if sel.all_safe { C_SAFE } else { C_ACCENT },
            format!(
                "SELECTION ACTIVE : {} element(s) coche(s)  |  {} au total  —  {}",
                sel.checked_count,
                format_bytes(sel.checked_bytes),
                advice
            ),
        )
    } else if let Some(idx) = st.selected_idx {
        if let Some(row) = st.visible_rows.get(idx) {
            let txt = if !row.path.is_empty() {
                let bh = describe_cleanup_behavior(&row.path, row.verdict);
                format!(
                    "FICHE ACTIVE : {}  |  Action prevue : {}  |  Cochez la case a gauche pour selectionner plusieurs elements.",
                    row.title, bh.mode_label
                )
            } else {
                format!("ELEMENT ACTIF : {}  —  Double-cliquez ou utilisez « Executer / Desinstaller ».", row.title)
            };
            (C_CARD, C_BORDER, verdict_accent(row.verdict), txt)
        } else {
            (C_CARD, C_BORDER, C_MUTED, "Cliquez sur une ligne pour voir son explication detaillee et son contenu.".to_string())
        }
    } else {
        let policy_note = st
            .report
            .as_ref()
            .map(|r| {
                if r.scan.last_access_policy.is_active() {
                    "Suivi LastAccess NTFS actif."
                } else {
                    "LastAccess NTFS desactive : anciennete estimee via date de modification + Prefetch."
                }
            })
            .unwrap_or("Selectionnez un disque en haut a gauche puis cliquez sur « Scanner ».");
        (C_CARD, C_BORDER, C_ACCENT, policy_note.to_string())
    };

    fill_round_rect(mem_dc, &sb, scale(6, d), sb_bg, sb_border);
    let sb_dot = RECT {
        left: sb.left,
        top: sb.top,
        right: sb.left + scale(4, d),
        bottom: sb.bottom,
    };
    fill_solid_rect(mem_dc, &sb_dot, sb_accent);
    draw_text_line(
        mem_dc,
        &sb_text,
        RECT {
            left: sb.left + scale(12, d),
            top: sb.top,
            right: sb.right - scale(10, d),
            bottom: sb.bottom,
        },
        st.font_bold,
        C_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // 4. Left Inspector Card (Structured details about user's current choice)
    let ic = st.rects.inspector_card;
    fill_round_rect(mem_dc, &ic, scale(8, d), C_CARD, C_BORDER);
    paint_inspector_card(st, mem_dc, &ic);

    // 5. Right Preview Card Frame (surrounds dark EDIT control)
    let pf = st.rects.preview_frame;
    fill_round_rect(mem_dc, &pf, scale(8, d), C_CARD, C_BORDER);
    let hdr_txt = if st.show_result_in_preview {
        "RESULTAT / SORTIE OUTIL"
    } else {
        "APERCU DU CONTENU REEL SUR LE DISQUE"
    };
    draw_text_line(
        mem_dc,
        hdr_txt,
        RECT {
            left: pf.left + scale(12, d),
            top: pf.top + scale(6, d),
            right: pf.right - scale(12, d),
            bottom: pf.top + scale(22, d),
        },
        st.font_small,
        C_MUTED,
        DT_LEFT | DT_SINGLELINE,
    );

    BitBlt(hdc_screen, 0, 0, w, h, mem_dc, 0, 0, 0x00CC_0020);
    SelectObject(mem_dc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem_dc);
}

unsafe fn paint_inspector_card(st: &AppState, hdc: isize, rc: &RECT) {
    let d = st.dpi;
    let pad = scale(12, d);
    let inner_w = rc.right - rc.left - pad * 2;
    if inner_w < 100 {
        return;
    }

    let row_opt = st.selected_idx.and_then(|i| st.visible_rows.get(i));
    let Some(row) = row_opt else {
        draw_text_line(
            hdc,
            "FICHE D'INSPECTION",
            RECT {
                left: rc.left + pad,
                top: rc.top + scale(10, d),
                right: rc.right - pad,
                bottom: rc.top + scale(26, d),
            },
            st.font_small,
            C_MUTED,
            DT_LEFT | DT_SINGLELINE,
        );
        draw_text_line(
            hdc,
            "Cliquez sur n'importe quel dossier, fichier, programme ou outil pour voir son role exact, son impact en cas de suppression et l'apercu de son contenu.",
            RECT {
                left: rc.left + pad,
                top: rc.top + scale(34, d),
                right: rc.right - pad,
                bottom: rc.bottom - scale(10, d),
            },
            st.font_ui,
            C_TEXT_SOFT,
            DT_LEFT | DT_WORDBREAK,
        );
        return;
    };

    let accent = verdict_accent(row.verdict);
    let badge_w = scale(140, d);
    let badge_rc = RECT {
        left: rc.left + pad,
        top: rc.top + scale(10, d),
        right: rc.left + pad + badge_w,
        bottom: rc.top + scale(30, d),
    };
    let badge_bg = match row.verdict {
        Verdict::SafeToDelete => rgb(18, 52, 34),
        Verdict::ConditionalReview => rgb(58, 42, 16),
        Verdict::UserData => rgb(18, 45, 68),
        Verdict::CriticalDoNotTouch => rgb(64, 24, 26),
    };
    fill_round_rect(hdc, &badge_rc, scale(10, d), badge_bg, accent);
    draw_text_line(
        hdc,
        row.verdict.label_fr(),
        badge_rc,
        st.font_small,
        accent,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    // Title + size right-aligned
    let size_txt = if row.size_bytes > 0 && st.active_tab <= 4 {
        let pct = st
            .report
            .as_ref()
            .and_then(|r| r.scan.disk_space.as_ref())
            .filter(|ds| ds.used_bytes > 0)
            .map(|ds| format!(" ({:.1}%)", (row.size_bytes as f64 / ds.used_bytes as f64) * 100.0))
            .unwrap_or_default();
        format!("{}{}", format_bytes(row.size_bytes), pct)
    } else {
        String::new()
    };
    let size_w = scale(125, d);
    draw_text_line(
        hdc,
        &row.title,
        RECT {
            left: badge_rc.right + scale(10, d),
            top: rc.top + scale(10, d),
            right: rc.right - pad - size_w,
            bottom: rc.top + scale(30, d),
        },
        st.font_title,
        C_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    if !size_txt.is_empty() {
        draw_text_line(
            hdc,
            &size_txt,
            RECT {
                left: rc.right - pad - size_w,
                top: rc.top + scale(10, d),
                right: rc.right - pad,
                bottom: rc.top + scale(30, d),
            },
            st.font_title,
            accent,
            DT_RIGHT_ALIGN | DT_VCENTER | DT_SINGLELINE,
        );
    }

    // Metadata line: category | files | age | path
    let meta = if !row.path.is_empty() {
        let fc_txt = if row.file_count > 0 {
            format!("{} fich.  ·  ", row.file_count)
        } else {
            String::new()
        };
        format!(
            "{}  ·  {}Activite : {}  ·  {}",
            row.category, fc_txt, row.age_label, row.path
        )
    } else {
        format!("{}  ·  {}", row.category, row.age_label)
    };
    draw_text_line(
        hdc,
        &meta,
        RECT {
            left: rc.left + pad,
            top: rc.top + scale(35, d),
            right: rc.right - pad,
            bottom: rc.top + scale(52, d),
        },
        st.font_small,
        C_MUTED,
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // Subtle divider
    fill_solid_rect(
        hdc,
        &RECT {
            left: rc.left + pad,
            top: rc.top + scale(55, d),
            right: rc.right - pad,
            bottom: rc.top + scale(56, d),
        },
        C_BORDER,
    );

    // Two structured explanation rows
    let (mode_line, impact_line) = if !row.path.is_empty() {
        let bh = describe_cleanup_behavior(&row.path, row.verdict);
        let extra = if !row.installed_match.is_empty() {
            format!(" [Logiciel: {}]", row.installed_match)
        } else {
            String::new()
        };
        (
            format!("Mode d'action : {}  ({})", bh.mode_label, bh.risk_label),
            format!("Impact : {}{}\r\n{}", bh.impact_note, extra, row.action_hint),
        )
    } else {
        (
            format!("Action : {}", row.action_hint),
            row.why.clone(),
        )
    };

    draw_text_line(
        hdc,
        &mode_line,
        RECT {
            left: rc.left + pad,
            top: rc.top + scale(62, d),
            right: rc.right - pad,
            bottom: rc.top + scale(80, d),
        },
        st.font_bold,
        accent,
        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    draw_text_line(
        hdc,
        &impact_line.replace("\r\n", "  "),
        RECT {
            left: rc.left + pad,
            top: rc.top + scale(82, d),
            right: rc.right - pad,
            bottom: rc.bottom - scale(8, d),
        },
        st.font_ui,
        C_TEXT_SOFT,
        DT_LEFT | DT_WORDBREAK | DT_END_ELLIPSIS,
    );
}

const DT_RIGHT_ALIGN: u32 = 0x0002;

unsafe fn draw_owner_control(st: &AppState, dis: &DRAWITEMSTRUCT) {
    let d = st.dpi;
    let hdc = dis.hDC;
    let rc = dis.rcItem;

    // Owner-drawn Tabs
    if dis.hwndItem == st.ctrls.tab {
        let idx = dis.itemID as usize;
        let selected = (dis.itemState & ODS_SELECTED) != 0;
        let bg = if selected { C_CARD } else { C_BG };
        fill_solid_rect(hdc, &rc, bg);
        if selected {
            let line = RECT {
                left: rc.left + scale(6, d),
                top: rc.bottom - scale(3, d),
                right: rc.right - scale(6, d),
                bottom: rc.bottom,
            };
            fill_solid_rect(hdc, &line, C_ACCENT);
        }
        let label = TAB_LABELS.get(idx).copied().unwrap_or("");
        draw_text_line(
            hdc,
            label,
            rc,
            if selected { st.font_bold } else { st.font_ui },
            if selected { C_TEXT } else { C_MUTED },
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        return;
    }

    // Owner-drawn Buttons
    let id = dis.CtlID as u16;
    let disabled = (dis.itemState & ODS_DISABLED) != 0;
    let pressed = (dis.itemState & ODS_SELECTED) != 0;

    let (base_bg, border, text_col) = match id {
        IDC_BTN_SCAN => {
            if st.is_scanning {
                (rgb(153, 27, 27), C_CRIT, C_TEXT)
            } else {
                (C_ACCENT_BTN, C_ACCENT, C_TEXT)
            }
        }
        IDC_BTN_PURGE_DIRECT => (C_SAFE_BTN, C_SAFE, C_TEXT),
        IDC_BTN_RECYCLE => (C_COND_BTN, C_COND, C_TEXT),
        IDC_BTN_DRYRUN | IDC_BTN_UNINSTALL => (C_ACCENT_BG, C_ACCENT, rgb(191, 219, 254)),
        IDC_BTN_SELECT_SAFE => (rgb(20, 52, 36), C_SAFE, C_SAFE),
        _ => (C_CARD_ALT, C_BORDER, C_TEXT),
    };

    let bg = if disabled {
        rgb(23, 28, 38)
    } else if pressed {
        rgb(
            ((base_bg & 0xFF) * 3 / 4) as u8,
            (((base_bg >> 8) & 0xFF) * 3 / 4) as u8,
            (((base_bg >> 16) & 0xFF) * 3 / 4) as u8,
        )
    } else {
        base_bg
    };
    let brd = if disabled { C_BORDER } else { border };
    let fg = if disabled { rgb(100, 116, 139) } else { text_col };

    fill_solid_rect(hdc, &rc, C_BG);
    fill_round_rect(hdc, &rc, scale(6, d), bg, brd);
    let label = get_text(dis.hwndItem);
    draw_text_line(
        hdc,
        &label,
        rc,
        if matches!(
            id,
            IDC_BTN_SCAN | IDC_BTN_PURGE_DIRECT | IDC_BTN_RECYCLE | IDC_BTN_DRYRUN | IDC_BTN_UNINSTALL
        ) {
            st.font_bold
        } else {
            st.font_ui
        },
        fg,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
}

unsafe fn layout_controls(st: &mut AppState) {
    let mut rc = RECT::default();
    GetClientRect(st.hwnd, &mut rc);
    let w = rc.right - rc.left;
    let h = rc.bottom - rc.top;
    let d = st.dpi;
    let m = scale(12, d);

    // Row 1: Top Toolbar
    let r1_y = m;
    let r1_h = scale(28, d);
    let drive_w = scale(310, d);
    let browse_w = scale(86, d);
    let scan_w = scale(92, d);
    let exact_w = scale(195, d);

    let ref_w = scale(88, d);
    let html_w = scale(112, d);
    let admin_w = scale(120, d);

    let mut x = m;
    MoveWindow(st.ctrls.combo_drive, x, r1_y + scale(1, d), drive_w, scale(240, d), 1);
    x += drive_w + scale(6, d);
    MoveWindow(st.ctrls.btn_browse, x, r1_y, browse_w, r1_h, 1);
    x += browse_w + scale(6, d);
    MoveWindow(st.ctrls.btn_scan, x, r1_y, scan_w, r1_h, 1);
    x += scan_w + scale(12, d);
    MoveWindow(st.ctrls.chk_exact, x, r1_y + scale(3, d), exact_w, scale(22, d), 1);

    let mut rx = w - m - ref_w;
    MoveWindow(st.ctrls.btn_refresh_drives, rx, r1_y, ref_w, r1_h, 1);
    rx -= html_w + scale(6, d);
    MoveWindow(st.ctrls.btn_html, rx, r1_y, html_w, r1_h, 1);
    rx -= admin_w + scale(6, d);
    MoveWindow(st.ctrls.btn_admin, rx, r1_y, admin_w, r1_h, 1);

    // Row 2: 5 KPI Cards (custom-painted in WM_PAINT)
    let kpi_y = r1_y + r1_h + scale(10, d);
    let kpi_h = scale(72, d);
    let gap = scale(8, d);
    let avail_w = (w - 2 * m - 4 * gap).max(400);
    let card_w = avail_w / 5;
    for i in 0..5 {
        let left = m + i as i32 * (card_w + gap);
        let right = if i == 4 { w - m } else { left + card_w };
        st.rects.kpi_cards[i] = RECT {
            left,
            top: kpi_y,
            right,
            bottom: kpi_y + kpi_h,
        };
    }

    // Row 3: Verdict filter + search + quick select + progress
    let r3_y = kpi_y + kpi_h + scale(10, d);
    let r3_h = scale(26, d);
    let vd_w = scale(155, d);
    let chk_safe_w = scale(146, d);
    let unchk_w = scale(110, d);
    let prog_w = if st.is_scanning { scale(150, d) + scale(8, d) } else { 0 };
    let search_w = (w - 2 * m - vd_w - chk_safe_w - unchk_w - prog_w - scale(24, d)).max(150);

    let mut fx = m;
    MoveWindow(st.ctrls.combo_verdict, fx, r3_y + scale(1, d), vd_w, scale(180, d), 1);
    fx += vd_w + scale(8, d);
    MoveWindow(st.ctrls.edit_search, fx, r3_y, search_w, r3_h, 1);
    fx += search_w + scale(8, d);
    if st.is_scanning {
        MoveWindow(st.ctrls.progress, fx, r3_y + scale(4, d), scale(150, d), scale(18, d), 1);
        fx += scale(158, d);
    }
    MoveWindow(st.ctrls.btn_select_safe, fx, r3_y, chk_safe_w, r3_h, 1);
    fx += chk_safe_w + scale(6, d);
    MoveWindow(st.ctrls.btn_uncheck_all, fx, r3_y, unchk_w, r3_h, 1);

    // Row 4: Tabs (owner-drawn)
    let tab_y = r3_y + r3_h + scale(10, d);
    let tab_h = scale(30, d);
    let tab_item_w = ((w - 2 * m) / TAB_LABELS.len() as i32).max(scale(110, d)).min(scale(185, d));
    SendMessageW(
        st.ctrls.tab,
        TCM_SETITEMSIZE,
        0,
        ((scale(28, d) as isize) << 16) | (tab_item_w as isize),
    );
    MoveWindow(st.ctrls.tab, m, tab_y, (w - 2 * m).max(200), tab_h, 1);

    // Bottom sections
    let action_h = scale(34, d);
    let action_y = h - m - action_h;
    let insp_h = scale(140, d);
    let insp_y = action_y - scale(10, d) - insp_h;
    let sb_h = scale(26, d);
    let sb_y = insp_y - scale(6, d) - sb_h;

    let lv_y = tab_y + tab_h;
    let lv_h = (sb_y - scale(8, d) - lv_y).max(scale(160, d));
    MoveWindow(st.ctrls.listview, m, lv_y, (w - 2 * m).max(200), lv_h, 1);

    st.rects.sel_banner = RECT {
        left: m,
        top: sb_y,
        right: w - m,
        bottom: sb_y + sb_h,
    };

    let split_gap = scale(10, d);
    let left_w = ((w - 2 * m - split_gap) * 56) / 100;
    st.rects.inspector_card = RECT {
        left: m,
        top: insp_y,
        right: m + left_w,
        bottom: insp_y + insp_h,
    };
    st.rects.preview_frame = RECT {
        left: m + left_w + split_gap,
        top: insp_y,
        right: w - m,
        bottom: insp_y + insp_h,
    };
    MoveWindow(
        st.ctrls.edit_detail,
        st.rects.preview_frame.left + scale(10, d),
        st.rects.preview_frame.top + scale(24, d),
        (st.rects.preview_frame.right - st.rects.preview_frame.left - scale(20, d)).max(80),
        (st.rects.preview_frame.bottom - st.rects.preview_frame.top - scale(32, d)).max(40),
        1,
    );

    // Bottom Action Buttons
    let b_widths = [
        scale(152, d),
        scale(205, d),
        scale(215, d),
        scale(138, d),
        scale(112, d),
        scale(180, d),
    ];
    let btns = [
        st.ctrls.btn_dryrun,
        st.ctrls.btn_recycle,
        st.ctrls.btn_purge_direct,
        st.ctrls.btn_explorer,
        st.ctrls.btn_copy,
        st.ctrls.btn_uninstall,
    ];
    let mut bx = m;
    for (btn, bw) in btns.iter().zip(b_widths.iter()) {
        MoveWindow(*btn, bx, action_y, *bw, action_h, 1);
        bx += *bw + scale(8, d);
    }
}

unsafe fn fit_listview_columns(st: &AppState) {
    let mut rc = RECT::default();
    GetClientRect(st.ctrls.listview, &mut rc);
    let total_w = (rc.right - rc.left - scale(22, st.dpi)).max(400);
    let d = st.dpi;
    let fixed: Vec<i32> = match st.active_tab {
        0 => vec![scale(105, d), scale(140, d), scale(135, d), scale(95, d), scale(250, d)],
        1 | 2 => vec![scale(105, d), scale(140, d), scale(135, d), scale(95, d), scale(85, d)],
        3 => vec![scale(105, d), scale(140, d), scale(135, d), scale(95, d), scale(120, d)],
        4 => vec![scale(105, d), scale(115, d), scale(165, d), scale(140, d), scale(230, d)],
        5 => vec![scale(155, d), scale(145, d), scale(340, d)],
        _ => vec![scale(135, d)],
    };
    let mut used = 0;
    for (i, w) in fixed.iter().enumerate() {
        SendMessageW(st.ctrls.listview, LVM_SETCOLUMNWIDTH, i, *w as isize);
        used += *w;
    }
    let last_idx = fixed.len();
    let rem = (total_w - used).max(scale(220, d));
    SendMessageW(st.ctrls.listview, LVM_SETCOLUMNWIDTH, last_idx, rem as isize);
}

unsafe fn refresh_contextual_ui(st: &AppState) {
    let sel = compute_selection_stats(st);
    let busy = st.is_busy_action || st.is_scanning;

    if sel.checked_count > 0 {
        let size_s = format_bytes(sel.checked_bytes);
        set_text(
            st.ctrls.btn_recycle,
            &format!("Corbeille ({} · {})", sel.checked_count, size_s),
        );
        if sel.all_safe {
            set_text(
                st.ctrls.btn_purge_direct,
                &format!("Suppr. def. ({} · {})", sel.checked_count, size_s),
            );
            EnableWindow(st.ctrls.btn_purge_direct, if busy { 0 } else { 1 });
        } else {
            set_text(st.ctrls.btn_purge_direct, "Suppr. def. (non SUR)");
            EnableWindow(st.ctrls.btn_purge_direct, 0);
        }
        EnableWindow(st.ctrls.btn_recycle, if busy || sel.blocked_count == sel.checked_count { 0 } else { 1 });
        EnableWindow(st.ctrls.btn_dryrun, if busy { 0 } else { 1 });
    } else if let Some(idx) = st.selected_idx {
        let row = &st.visible_rows[idx];
        let has_path = !row.path.is_empty();
        let blocked = has_path && is_hard_blocked_path(&row.path).is_some();
        set_text(st.ctrls.btn_recycle, "Mettre a la corbeille");
        set_text(st.ctrls.btn_purge_direct, "Supprimer def. (SUR)");
        EnableWindow(st.ctrls.btn_dryrun, if !busy && has_path { 1 } else { 0 });
        EnableWindow(st.ctrls.btn_recycle, if !busy && has_path && !blocked { 1 } else { 0 });
        EnableWindow(
            st.ctrls.btn_purge_direct,
            if !busy && has_path && !blocked && row.verdict == Verdict::SafeToDelete {
                1
            } else {
                0
            },
        );
    } else {
        set_text(st.ctrls.btn_recycle, "Mettre a la corbeille");
        set_text(st.ctrls.btn_purge_direct, "Supprimer def. (SUR)");
        EnableWindow(st.ctrls.btn_dryrun, 0);
        EnableWindow(st.ctrls.btn_recycle, 0);
        EnableWindow(st.ctrls.btn_purge_direct, 0);
    }

    if let Some(idx) = st.selected_idx {
        let row = &st.visible_rows[idx];
        let has_path = !row.path.is_empty();
        EnableWindow(st.ctrls.btn_explorer, if has_path { 1 } else { 0 });
        EnableWindow(st.ctrls.btn_copy, 1);
        if row.preset.is_some() {
            set_text(st.ctrls.btn_uninstall, "Executer cet outil");
            EnableWindow(st.ctrls.btn_uninstall, if busy { 0 } else { 1 });
        } else if !row.uninstall_cmd.is_empty() {
            set_text(st.ctrls.btn_uninstall, "Desinstaller ce logiciel");
            EnableWindow(st.ctrls.btn_uninstall, if busy { 0 } else { 1 });
        } else {
            set_text(st.ctrls.btn_uninstall, "Executer / Desinstaller");
            EnableWindow(st.ctrls.btn_uninstall, 0);
        }
    } else {
        EnableWindow(st.ctrls.btn_explorer, 0);
        EnableWindow(st.ctrls.btn_copy, 0);
        set_text(st.ctrls.btn_uninstall, "Executer / Desinstaller");
        EnableWindow(st.ctrls.btn_uninstall, 0);
    }

    // Force owner-drawn buttons + KPI cards + banner + inspector card to repaint cleanly
    for i in 0..5 {
        InvalidateRect(st.hwnd, &st.rects.kpi_cards[i], 0);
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
    let Some(row) = st.visible_rows.get(row_idx) else {
        return;
    };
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
    set_text(st.ctrls.edit_detail, "Lecture de l'apercu du dossier...");
    thread::spawn(move || {
        let preview = inspect_path_preview(&path, 14);
        if seq_ref.load(Ordering::Relaxed) == seq {
            let boxed = Box::new((seq, preview));
            PostMessageW(hwnd, WM_APP_PREVIEW_DONE, 0, Box::into_raw(boxed) as isize);
        }
    });
}

unsafe fn populate_drives_combo(st: &mut AppState) {
    let prev = current_target_path(st);
    SendMessageW(st.ctrls.combo_drive, CB_RESETCONTENT, 0, 0);
    st.drives = enumerate_drives();
    let mut sel_idx: usize = 0;

    if let Some(ref cp) = st.custom_path {
        if st.drives.iter().any(|d| d.root.eq_ignore_ascii_case(cp)) {
            st.custom_path = None;
        }
    }

    for (i, drv) in st.drives.iter().enumerate() {
        let lbl = format_drive_combo_label(drv);
        let w = to_wide_null(&lbl);
        SendMessageW(st.ctrls.combo_drive, CB_ADDSTRING, 0, w.as_ptr() as isize);
        if st.custom_path.is_none() && drv.root.eq_ignore_ascii_case(&prev) {
            sel_idx = i;
        }
    }

    if let Some(ref cp) = st.custom_path {
        let lbl = format!("Dossier : {}", cp);
        let w = to_wide_null(&lbl);
        SendMessageW(st.ctrls.combo_drive, CB_ADDSTRING, 0, w.as_ptr() as isize);
        sel_idx = st.drives.len();
    }

    if !st.drives.is_empty() || st.custom_path.is_some() {
        SendMessageW(st.ctrls.combo_drive, CB_SETCURSEL, sel_idx, 0);
    }
}

unsafe fn current_target_path(st: &AppState) -> String {
    let idx = SendMessageW(st.ctrls.combo_drive, CB_GETCURSEL, 0, 0);
    if idx >= 0 && (idx as usize) < st.drives.len() {
        return st.drives[idx as usize].root.clone();
    }
    if let Some(ref cp) = st.custom_path {
        return cp.clone();
    }
    "C:\\".to_string()
}

unsafe fn on_browse_clicked(st: &mut AppState) {
    if let Some(folder) = browse_for_folder(st.hwnd, "Choisir un dossier ou disque a analyser") {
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
        st.scan_progress_text = "Arret du scan en cours...".to_string();
        InvalidateRect(st.hwnd, &st.rects.sel_banner, 0);
        return;
    }

    let root = current_target_path(st);
    let exact = SendMessageW(st.ctrls.chk_exact, BM_GETCHECK, 0, 0) as usize == BST_CHECKED;
    let threads = thread::available_parallelism()
        .map(|n| n.get().clamp(4, 16))
        .unwrap_or(8);

    let cancel = Arc::new(AtomicBool::new(false));
    st.cancel_flag = Some(Arc::clone(&cancel));
    st.is_scanning = true;
    st.scan_progress_text = format!("Demarrage du scan sur {}...", root);

    set_text(st.ctrls.btn_scan, "Arreter");
    EnableWindow(st.ctrls.combo_drive, 0);
    EnableWindow(st.ctrls.btn_browse, 0);
    ShowWindow(st.ctrls.progress, SW_SHOW);
    SendMessageW(st.ctrls.progress, PBM_SETMARQUEE, 1, 30);
    layout_controls(st);
    refresh_contextual_ui(st);
    log_gui(st, &format!("Scan lance sur {} (threads={}, exact={})", root, threads, exact));

    let hwnd = st.hwnd;
    thread::spawn(move || {
        let cb: Arc<dyn Fn(ScanProgress) + Send + Sync> = Arc::new(move |p| {
            let boxed = Box::new(p);
            PostMessageW(hwnd, WM_APP_PROGRESS, 0, Box::into_raw(boxed) as isize);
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
        let rep = Box::new(build_audit_report(scan, 180, 150));
        PostMessageW(hwnd, WM_APP_SCAN_DONE, 0, Box::into_raw(rep) as isize);
    });
}

unsafe fn on_export_html(st: &mut AppState) {
    let Some(ref rep) = st.report else {
        msgbox(st.hwnd, "Export HTML", "Lancez d'abord un scan.", MB_OK | MB_ICONINFORMATION);
        return;
    };
    let tag = rep
        .scan
        .root_path
        .chars()
        .find(|c| c.is_ascii_alphanumeric())
        .unwrap_or('c')
        .to_ascii_lowercase();
    let out = PathBuf::from(format!("rapport_disque_{}.html", tag));
    match write_html_report(rep, &out) {
        Ok(()) => {
            let abs = std::fs::canonicalize(&out).unwrap_or(out);
            let s = abs.to_string_lossy();
            let clean = s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string();
            log_gui(st, &format!("Rapport HTML exporte: {}", clean));
            open_file_default(&clean);
        }
        Err(e) => {
            msgbox(st.hwnd, "Erreur Export HTML", &format!("{}", e), MB_OK | MB_ICONERROR);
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
    if q.is_empty() {
        return true;
    }
    row.cols.iter().any(|c| c.to_ascii_lowercase().contains(q))
        || row.why.to_ascii_lowercase().contains(q)
        || row.installed_match.to_ascii_lowercase().contains(q)
}

unsafe fn rebuild_table(st: &mut AppState) {
    st.visible_rows.clear();
    st.selected_idx = None;
    st.last_preview_path.clear();

    let columns: Vec<(&str, i32)> = match st.active_tab {
        0 => vec![
            ("Taille", LVCFMT_RIGHT),
            ("Verdict", LVCFMT_LEFT),
            ("Categorie", LVCFMT_LEFT),
            ("Activite", LVCFMT_LEFT),
            ("Titre", LVCFMT_LEFT),
            ("Chemin", LVCFMT_LEFT),
        ],
        1 | 2 => vec![
            ("Taille", LVCFMT_RIGHT),
            ("Verdict", LVCFMT_LEFT),
            ("Categorie", LVCFMT_LEFT),
            ("Activite", LVCFMT_LEFT),
            ("% Dormant", LVCFMT_RIGHT),
            ("Chemin", LVCFMT_LEFT),
        ],
        3 => vec![
            ("Taille", LVCFMT_RIGHT),
            ("Verdict", LVCFMT_LEFT),
            ("Categorie", LVCFMT_LEFT),
            ("Activite", LVCFMT_LEFT),
            ("Attributs", LVCFMT_LEFT),
            ("Chemin", LVCFMT_LEFT),
        ],
        4 => vec![
            ("Taille / Var.", LVCFMT_RIGHT),
            ("Source", LVCFMT_LEFT),
            ("Editeur", LVCFMT_LEFT),
            ("Dernier usage", LVCFMT_LEFT),
            ("Programme / Executable", LVCFMT_LEFT),
            ("Dossier / Commande", LVCFMT_LEFT),
        ],
        5 => vec![
            ("Risque", LVCFMT_LEFT),
            ("Type", LVCFMT_LEFT),
            ("Outil / Preset", LVCFMT_LEFT),
            ("Commande / Action", LVCFMT_LEFT),
        ],
        _ => vec![("Type", LVCFMT_LEFT), ("Details", LVCFMT_LEFT)],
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

    match st.active_tab {
        0 => {
            if let Some(ref rep) = st.report {
                for f in &rep.findings {
                    if !verdict_matches(vf, f.verdict) {
                        continue;
                    }
                    let age = format_age_fr(rep.scan.scan_ts, f.last_activity_ts);
                    let row = RowEntry {
                        checked: false,
                        cols: vec![
                            format_bytes(f.bytes),
                            f.verdict.label_fr().to_string(),
                            f.category.clone(),
                            age.clone(),
                            f.title.clone(),
                            f.path.clone(),
                        ],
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
                    if row_matches_search(&row, &q) {
                        st.visible_rows.push(row);
                    }
                }
            }
        }
        1 | 2 => {
            if let Some(ref rep) = st.report {
                let src = if st.active_tab == 1 {
                    &rep.top_dirs
                } else {
                    &rep.dormant_heavy_dirs
                };
                for d_item in src {
                    if !verdict_matches(vf, d_item.verdict) {
                        continue;
                    }
                    let age = format_age_fr(rep.scan.scan_ts, d_item.last_activity_ts);
                    let folder_name = d_item.path.rsplit('\\').next().unwrap_or(&d_item.path).to_string();
                    let row = RowEntry {
                        checked: false,
                        cols: vec![
                            format_bytes(d_item.bytes),
                            d_item.verdict.label_fr().to_string(),
                            d_item.category.clone(),
                            age.clone(),
                            format!("{:.0}%", d_item.dormant_ratio * 100.0),
                            d_item.path.clone(),
                        ],
                        verdict: d_item.verdict,
                        title: folder_name,
                        category: d_item.category.clone(),
                        age_label: format!("{} ({:.0}% dormant)", age, d_item.dormant_ratio * 100.0),
                        file_count: d_item.file_count,
                        path: d_item.path.clone(),
                        why: d_item.note.clone(),
                        action_hint: format!("Verifiez l'apercu du contenu avant toute suppression ({:.0}% inactif).", d_item.dormant_ratio * 100.0),
                        installed_match: d_item.installed_program.clone().unwrap_or_default(),
                        detail_plain: d_item.note.clone(),
                        size_bytes: d_item.bytes,
                        age_ts: d_item.last_activity_ts,
                        uninstall_cmd: String::new(),
                        preset: None,
                    };
                    if row_matches_search(&row, &q) {
                        st.visible_rows.push(row);
                    }
                }
            }
        }
        3 => {
            if let Some(ref rep) = st.report {
                for f in &rep.top_files {
                    if !verdict_matches(vf, f.verdict) {
                        continue;
                    }
                    let age = format_age_fr(rep.scan.scan_ts, f.last_activity_ts);
                    let fname = f.path.rsplit('\\').next().unwrap_or(&f.path).to_string();
                    let row = RowEntry {
                        checked: false,
                        cols: vec![
                            format_bytes(f.bytes),
                            f.verdict.label_fr().to_string(),
                            f.category.clone(),
                            age.clone(),
                            f.flags.clone(),
                            f.path.clone(),
                        ],
                        verdict: f.verdict,
                        title: fname,
                        category: f.category.clone(),
                        age_label: age,
                        file_count: 1,
                        path: f.path.clone(),
                        why: f.note.clone(),
                        action_hint: format!("Attributs : {} | Logique : {}", f.flags, format_bytes(f.logical_bytes)),
                        installed_match: String::new(),
                        detail_plain: f.note.clone(),
                        size_bytes: f.bytes,
                        age_ts: f.last_activity_ts,
                        uninstall_cmd: String::new(),
                        preset: None,
                    };
                    if row_matches_search(&row, &q) {
                        st.visible_rows.push(row);
                    }
                }
            }
        }
        4 => {
            if let Some(ref rep) = st.report {
                for a in &rep.prefetch_apps {
                    let age = format_age_fr(rep.scan.scan_ts, a.last_run_ts);
                    let plain = format!(
                        "Trace d'execution Windows Prefetch\r\nExecutable : {}\r\nDernier lancement : {} ({})\r\nPremier suivi : {}\r\nVariantes Prefetch : {}",
                        a.exe_name,
                        format_unix_date(a.last_run_ts),
                        age,
                        format_unix_date(a.first_seen_ts),
                        a.pf_count
                    );
                    let row = RowEntry {
                        checked: false,
                        cols: vec![
                            format!("{} var.", a.pf_count),
                            "Prefetch".to_string(),
                            "Trace Windows".to_string(),
                            format!("{} ({})", format_unix_date(a.last_run_ts), age),
                            a.exe_name.clone(),
                            "Windows\\Prefetch".to_string(),
                        ],
                        verdict: Verdict::UserData,
                        title: a.exe_name.clone(),
                        category: "Execution recente".to_string(),
                        age_label: age,
                        file_count: a.pf_count as u64,
                        path: String::new(),
                        why: "Indique quand Windows a execute ce programme pour la derniere fois.".to_string(),
                        action_hint: "Informatif uniquement — sert a reperer les apps que vous utilisez encore.".to_string(),
                        installed_match: String::new(),
                        detail_plain: plain,
                        size_bytes: a.pf_count as u64,
                        age_ts: a.last_run_ts,
                        uninstall_cmd: String::new(),
                        preset: None,
                    };
                    if row_matches_search(&row, &q) {
                        st.visible_rows.push(row);
                    }
                }
                for p in &rep.installed_programs {
                    let est = if p.estimated_kb > 0 {
                        format_bytes(p.estimated_kb * 1024)
                    } else {
                        "-".to_string()
                    };
                    let ucmd = if !p.uninstall_string.is_empty() {
                        p.uninstall_string.clone()
                    } else {
                        p.quiet_uninstall_string.clone()
                    };
                    let plain = format!(
                        "Programme installe (Registre Windows)\r\nNom : {}\r\nEditeur : {}\r\nDate installation : {}\r\nTaille estimee : {}\r\nDossier : {}\r\nCommande desinstallation : {}",
                        p.name,
                        p.publisher,
                        if p.install_date.is_empty() { "-" } else { &p.install_date },
                        est,
                        if p.install_location.is_empty() { "-" } else { &p.install_location },
                        if ucmd.is_empty() { "(non declaree)" } else { &ucmd }
                    );
                    let row = RowEntry {
                        checked: false,
                        cols: vec![
                            est,
                            "Registre App".to_string(),
                            p.publisher.clone(),
                            p.install_date.clone(),
                            p.name.clone(),
                            if p.install_location.is_empty() {
                                ucmd.clone()
                            } else {
                                p.install_location.clone()
                            },
                        ],
                        verdict: Verdict::ConditionalReview,
                        title: p.name.clone(),
                        category: format!("Logiciel ({})", p.publisher),
                        age_label: if p.install_date.is_empty() { "Date inconnue".to_string() } else { p.install_date.clone() },
                        file_count: 0,
                        path: p.install_location.clone(),
                        why: "Pour retirer un programme sans casser Windows, utilisez toujours son desinstalleur officiel.".to_string(),
                        action_hint: "Cliquez sur « Desinstaller ce logiciel » en bas a droite.".to_string(),
                        installed_match: p.name.clone(),
                        detail_plain: plain,
                        size_bytes: p.estimated_kb * 1024,
                        age_ts: p.last_registry_write,
                        uninstall_cmd: ucmd,
                        preset: None,
                    };
                    if row_matches_search(&row, &q) {
                        st.visible_rows.push(row);
                    }
                }
            }
        }
        5 => {
            let presets = [
                (
                    Verdict::SafeToDelete,
                    "Nettoyage 1-Clic",
                    "Vider fichiers temporaires Windows\\Temp et %TEMP%",
                    "Purge sure des fichiers non verrouilles",
                    PresetTool::CleanTempAll,
                    "Supprime uniquement les fichiers temporaires non verrouilles dans Windows\\Temp et %LOCALAPPDATA%\\Temp.",
                ),
                (
                    Verdict::SafeToDelete,
                    "Nettoyage 1-Clic",
                    "Vider caches GPU (DXCache/GLCache) et navigateurs",
                    "Base sur les resultats du scan actif",
                    PresetTool::CleanGpuAndBrowserCaches,
                    "Vide le contenu de tous les caches shaders GPU et caches navigateurs/Electron detectes. Fermez les navigateurs avant.",
                ),
                (
                    Verdict::SafeToDelete,
                    "Nettoyage 1-Clic",
                    "Nettoyer cache Windows Update (SoftwareDistribution)",
                    "net stop wuauserv -> purge -> net start wuauserv",
                    PresetTool::CleanWindowsUpdateCache,
                    "Arrete proprement Windows Update, vide les paquets deja telecharges, puis redemarre le service.",
                ),
                (
                    Verdict::SafeToDelete,
                    "Nettoyage 1-Clic",
                    "Vider la Corbeille du disque selectionne",
                    "SHEmptyRecycleBinW",
                    PresetTool::EmptyRecycleBin,
                    "Vide definitivement la corbeille Windows sur le volume selectionne.",
                ),
                (
                    Verdict::CriticalDoNotTouch,
                    "Maintenance OS",
                    "Analyser le magasin de composants WinSxS (lecture seule)",
                    "Dism.exe /Online /Cleanup-Image /AnalyzeComponentStore",
                    PresetTool::DismAnalyze,
                    "Mesure exactement l'espace reellement recuperable dans WinSxS sans rien modifier.",
                ),
                (
                    Verdict::CriticalDoNotTouch,
                    "Maintenance OS",
                    "Nettoyer composants obsoletes Windows (WinSxS)",
                    "Dism.exe /Online /Cleanup-Image /StartComponentCleanup",
                    PresetTool::DismCleanup,
                    "Methode officielle Microsoft pour nettoyer WinSxS en toute securite (Admin requis).",
                ),
                (
                    Verdict::CriticalDoNotTouch,
                    "Pilotes OS",
                    "Lister tous les pilotes tiers dans DriverStore",
                    "pnputil.exe /enum-drivers",
                    PresetTool::EnumDriversPnp,
                    "Affiche tous les paquets oemXX.inf, fournisseurs et versions pour verifier les doublons.",
                ),
                (
                    Verdict::ConditionalReview,
                    "Hibernation OS",
                    "Desactiver hibernation et supprimer hiberfil.sys",
                    "powercfg.exe -h off",
                    PresetTool::HiberOff,
                    "Libere plusieurs Go instantanement si vous n'utilisez pas la mise en veille prolongee (Admin requis).",
                ),
                (
                    Verdict::ConditionalReview,
                    "Hibernation OS",
                    "Reduire hiberfil.sys (Demarrage rapide seul)",
                    "powercfg.exe /h /type reduced",
                    PresetTool::HiberReduced,
                    "Conserve le demarrage rapide tout en reduisant fortement hiberfil.sys.",
                ),
                (
                    Verdict::ConditionalReview,
                    "Hibernation OS",
                    "Reactiver l'hibernation par defaut",
                    "powercfg.exe -h on",
                    PresetTool::HiberOn,
                    "Reactive la mise en veille prolongee standard.",
                ),
                (
                    Verdict::ConditionalReview,
                    "WSL2 / Conteneurs",
                    "Lister les distributions WSL2 actives",
                    "wsl.exe --list --verbose",
                    PresetTool::WslList,
                    "Affiche vos distributions Linux WSL2 et leur etat.",
                ),
                (
                    Verdict::ConditionalReview,
                    "WSL2 / Conteneurs",
                    "Arreter les instances WSL2 (libere RAM / compactage VHDX)",
                    "wsl.exe --shutdown",
                    PresetTool::WslShutdown,
                    "Ferme proprement toutes les VM WSL2 pour permettre la maintenance du disque virtuel.",
                ),
                (
                    Verdict::SafeToDelete,
                    "Outil Windows",
                    "Ouvrir Nettoyage de disque Windows (cleanmgr.exe)",
                    "cleanmgr.exe",
                    PresetTool::OpenCleanMgr,
                    "Lance l'assistant Windows officiel (utile pour Windows.old et anciens pilotes).",
                ),
            ];

            for (v, kind, title, cmd, preset, desc) in presets {
                let row = RowEntry {
                    checked: false,
                    cols: vec![
                        v.label_fr().to_string(),
                        kind.to_string(),
                        title.to_string(),
                        cmd.to_string(),
                    ],
                    verdict: v,
                    title: title.to_string(),
                    category: kind.to_string(),
                    age_label: "Outil officiel".to_string(),
                    file_count: 0,
                    path: String::new(),
                    why: desc.to_string(),
                    action_hint: format!("Commande : {}", cmd),
                    installed_match: String::new(),
                    detail_plain: format!("OUTIL SYSTEME : {}\r\nCommande : {}\r\n\r\n{}\r\n\r\nDouble-cliquez ou cliquez sur « Executer cet outil ».", title, cmd, desc),
                    size_bytes: 0,
                    age_ts: 0,
                    uninstall_cmd: String::new(),
                    preset: Some(preset),
                };
                if row_matches_search(&row, &q) {
                    st.visible_rows.push(row);
                }
            }
        }
        _ => {
            for log_line in st.action_logs.iter().rev() {
                let plain = if st.last_tool_output.is_empty() {
                    log_line.clone()
                } else {
                    st.last_tool_output.clone()
                };
                let row = RowEntry {
                    checked: false,
                    cols: vec!["Journal".to_string(), log_line.clone()],
                    verdict: Verdict::UserData,
                    title: "Entree du journal".to_string(),
                    category: "Historique".to_string(),
                    age_label: "Session actuelle".to_string(),
                    file_count: 0,
                    path: String::new(),
                    why: log_line.clone(),
                    action_hint: "Journal complet egalement sauvegarde dans audit_actions.log".to_string(),
                    installed_match: String::new(),
                    detail_plain: plain,
                    size_bytes: 0,
                    age_ts: 0,
                    uninstall_cmd: String::new(),
                    preset: None,
                };
                if row_matches_search(&row, &q) {
                    st.visible_rows.push(row);
                }
            }
            if let Some(ref rep) = st.report {
                for rp in &rep.scan.reparse_skipped {
                    let row = RowEntry {
                        checked: false,
                        cols: vec!["Jonction ignoree".to_string(), rp.path.clone()],
                        verdict: Verdict::UserData,
                        title: "Jonction / Symlink ignore".to_string(),
                        category: "Anti-boucle".to_string(),
                        age_label: format!("Tag 0x{:08X}", rp.tag),
                        file_count: 0,
                        path: rp.path.clone(),
                        why: "Reparse point ignore volontairement pour eviter le double comptage et les boucles infinies.".to_string(),
                        action_hint: "Aucune action requise.".to_string(),
                        installed_match: String::new(),
                        detail_plain: format!("Jonction ignoree : {}", rp.path),
                        size_bytes: 0,
                        age_ts: 0,
                        uninstall_cmd: String::new(),
                        preset: None,
                    };
                    if row_matches_search(&row, &q) {
                        st.visible_rows.push(row);
                    }
                }
                for err in &rep.scan.access_errors {
                    let row = RowEntry {
                        checked: false,
                        cols: vec![format!("Acces refuse ({})", err.code), err.path.clone()],
                        verdict: Verdict::CriticalDoNotTouch,
                        title: "Dossier protege inaccessible".to_string(),
                        category: format!("Erreur Win32 {}", err.code),
                        age_label: "-".to_string(),
                        file_count: 0,
                        path: err.path.clone(),
                        why: "Dossier systeme verrouille par Windows ACL / TrustedInstaller / SYSTEM.".to_string(),
                        action_hint: "Normal sur System Volume Information ou certains dossiers Windows Defender.".to_string(),
                        installed_match: String::new(),
                        detail_plain: format!("Acces refuse ({}) : {}", err.code, err.path),
                        size_bytes: 0,
                        age_ts: 0,
                        uninstall_cmd: String::new(),
                        preset: None,
                    };
                    if row_matches_search(&row, &q) {
                        st.visible_rows.push(row);
                    }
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
    let tab = st.active_tab;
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
        let inserted = SendMessageW(
            st.ctrls.listview,
            LVM_INSERTITEMW,
            0,
            (&item as *const LVITEMW) as isize,
        );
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
                SendMessageW(
                    st.ctrls.listview,
                    LVM_SETITEMTEXTW,
                    inserted as usize,
                    (&sub as *const LVITEMW) as isize,
                );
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
                SendMessageW(
                    st.ctrls.listview,
                    LVM_SETITEMSTATE,
                    inserted as usize,
                    (&chk as *const LVITEMW) as isize,
                );
            }
        }
    }

    st.is_populating = false;
    if !st.visible_rows.is_empty() {
        st.selected_idx = Some(0);
        if !st.show_result_in_preview {
            trigger_preview_for_row(st, 0);
        }
    } else if st.report.is_none() && st.active_tab < 5 {
        st.selected_idx = None;
        set_text(
            st.ctrls.edit_detail,
            "Aucun scan lance pour le moment.\r\n\r\n1. Choisissez un disque (C:\\, D:\\, ...) en haut a gauche.\r\n2. Cliquez sur « Scanner ».\r\n3. Cochez ou cliquez une ligne pour voir son impact et son contenu reel.",
        );
    } else {
        st.selected_idx = None;
        set_text(st.ctrls.edit_detail, "Aucun element ne correspond au filtre actuel.");
    }
    refresh_contextual_ui(st);
}

unsafe fn handle_listview_custom_draw(st: &AppState, cd: *mut NMLVCUSTOMDRAW) -> isize {
    let stage = (*cd).nmcd.dwDrawStage;
    if stage == CDDS_PREPAINT {
        return CDRF_NOTIFYITEMDRAW;
    }
    if stage == CDDS_ITEMPREPAINT {
        return CDRF_NOTIFYSUBITEMDRAW;
    }
    if stage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM) {
        let idx = (*cd).nmcd.dwItemSpec;
        if idx < st.visible_rows.len() {
            let row = &st.visible_rows[idx];
            let odd = (idx & 1) == 1;
            let (bg, fg_accent) = if st.active_tab == 4 || st.active_tab == 6 {
                (if odd { rgb(22, 29, 40) } else { C_LIST_BG }, C_ACCENT)
            } else {
                verdict_row_colors(row.verdict, odd)
            };

            let is_selected = st.selected_idx == Some(idx);
            (*cd).clrTextBk = if is_selected { rgb(36, 56, 86) } else { bg };

            let badge_col = if st.active_tab == 5 { 0 } else { 1 };
            let is_size_col = (*cd).iSubItem == 0 && st.active_tab <= 4;
            if ((*cd).iSubItem == badge_col && st.active_tab != 4 && st.active_tab != 6) || is_size_col {
                (*cd).clrText = if st.active_tab == 4 || st.active_tab == 6 {
                    C_TEXT
                } else {
                    fg_accent
                };
            } else if row.checked {
                (*cd).clrText = C_TEXT;
            } else {
                (*cd).clrText = C_TEXT_SOFT;
            }
            return CDRF_NEWFONT;
        }
    }
    CDRF_DODEFAULT
}

unsafe fn set_checks_for_safe(st: &mut AppState, check_safe_only: bool) {
    st.is_populating = true;
    for (i, row) in st.visible_rows.iter_mut().enumerate() {
        let want = if check_safe_only {
            row.verdict == Verdict::SafeToDelete
                && !row.path.is_empty()
                && is_hard_blocked_path(&row.path).is_none()
        } else {
            false
        };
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
        SendMessageW(
            st.ctrls.listview,
            LVM_SETITEMSTATE,
            i,
            (&chk as *const LVITEMW) as isize,
        );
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
    let checked: Vec<RowEntry> = st
        .visible_rows
        .iter()
        .filter(|r| r.checked && !r.path.is_empty())
        .cloned()
        .collect();
    if !checked.is_empty() {
        return checked;
    }
    if let Some(idx) = selected_row_index(st) {
        if !st.visible_rows[idx].path.is_empty() {
            return vec![st.visible_rows[idx].clone()];
        }
    }
    Vec::new()
}

unsafe fn on_dry_run_clicked(st: &mut AppState) {
    let targets = collect_target_rows(st);
    if targets.is_empty() {
        msgbox(
            st.hwnd,
            "Apercu (Dry-Run)",
            "Cochez une ou plusieurs lignes (ou selectionnez un chemin) avant de lancer l'apercu.",
            MB_OK | MB_ICONINFORMATION,
        );
        return;
    }
    let paths: Vec<String> = targets.iter().map(|r| r.path.clone()).collect();
    let dr = dry_run_targets(&paths);
    let mut lines = vec![format!(
        "APERCU DRY-RUN (aucune suppression effectuee)\r\nTotal recuperable : {} ({} fichiers)  |  Bloques : {}\r\n",
        format_bytes(dr.total_cleanable_bytes),
        dr.total_cleanable_files,
        dr.blocked_count
    )];
    for item in dr.items.iter().take(30) {
        if let Some(reason) = item.blocked_reason {
            lines.push(format!("[BLOQUE] {} -> {}", item.path, reason));
        } else {
            lines.push(format!(
                "[{}] {} -> {} ({} fich.)",
                if item.contents_only { "VIDER CONTENU" } else { "SUPPR/CORB" },
                item.path,
                format_bytes(item.bytes),
                item.files
            ));
        }
    }
    let txt = lines.join("\r\n");
    st.show_result_in_preview = true;
    set_text(st.ctrls.edit_detail, &txt);
    InvalidateRect(st.hwnd, &st.rects.preview_frame, 0);
}

unsafe fn apply_cleanup_result(st: &mut AppState, res: ActionExecutionResult, request_rescan: bool) {
    st.is_busy_action = false;
    st.show_result_in_preview = true;
    log_gui(st, &res.summary_text);

    let mut msg_txt = format!("RESULTAT DU NETTOYAGE\r\n{}\r\n", res.summary_text);
    if !res.blocked.is_empty() {
        msg_txt.push_str("\r\nBloques par securite :\r\n- ");
        msg_txt.push_str(&res.blocked.join("\r\n- "));
    }
    if !res.errors.is_empty() {
        msg_txt.push_str("\r\n\r\nDetails erreurs / verrouilles :\r\n- ");
        msg_txt.push_str(
            &res.errors
                .iter()
                .take(12)
                .cloned()
                .collect::<Vec<_>>()
                .join("\r\n- "),
        );
        msg_txt.push_str(
            "\r\n\r\nAstuce : fermez les navigateurs/terminaux utilisant ces caches ou utilisez « Supprimer def. (SUR) » pour contourner la limite Corbeille.",
        );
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
            let clean_out = out.replace('\n', "\r\n").replace("\r\r\n", "\r\n");
            st.last_tool_output = format!("=== {} ===\r\n{}", title, clean_out);
            log_gui(st, &format!("Outil termine: {}", title));
            set_text(st.ctrls.edit_detail, &st.last_tool_output);
            if st.active_tab == 6 {
                rebuild_table(st);
            }
            populate_drives_combo(st);
            refresh_contextual_ui(st);
        }
        Err(err) => {
            let clean_err = err.replace('\n', "\r\n").replace("\r\r\n", "\r\n");
            st.last_tool_output = format!("=== ECHEC: {} ===\r\n{}", title, clean_err);
            log_gui(
                st,
                &format!(
                    "Echec outil {}: {}",
                    title,
                    clean_err.lines().next().unwrap_or("")
                ),
            );
            set_text(st.ctrls.edit_detail, &st.last_tool_output);
            refresh_contextual_ui(st);
        }
    }
}

unsafe fn run_cleanup_with_modal(
    st: &mut AppState,
    title: String,
    paths: Vec<String>,
    use_recycle_bin: bool,
    total_bytes_hint: u64,
) {
    st.is_busy_action = true;
    refresh_contextual_ui(st);
    let outcome = run_progress_modal(
        st.hwnd,
        ProgressJob::Cleanup {
            title,
            paths,
            use_recycle_bin,
            total_bytes_hint,
        },
    );
    match outcome {
        Some(ProgressOutcome::Cleanup {
            result,
            request_rescan,
        }) => apply_cleanup_result(st, result, request_rescan),
        _ => {
            st.is_busy_action = false;
            refresh_contextual_ui(st);
        }
    }
}

unsafe fn on_execute_cleanup_clicked(st: &mut AppState, use_recycle_bin: bool) {
    if st.is_busy_action || st.is_scanning {
        return;
    }
    let targets = collect_target_rows(st);
    if targets.is_empty() {
        msgbox(
            st.hwnd,
            "Nettoyage",
            "Cochez au moins un element avec un chemin valide.",
            MB_OK | MB_ICONINFORMATION,
        );
        return;
    }

    if !use_recycle_bin {
        let has_non_safe = targets.iter().any(|r| r.verdict != Verdict::SafeToDelete);
        if has_non_safe {
            msgbox(
                st.hwnd,
                "Securite : Suppression definitive refusee",
                "La suppression directe hors corbeille est autorisee uniquement sur les elements [SUR / INUTILE].\r\nPour les elements [A VERIFIER], utilisez « Mettre a la corbeille ».",
                MB_OK | MB_ICONWARNING,
            );
            return;
        }
    }

    let paths: Vec<String> = targets.iter().map(|r| r.path.clone()).collect();
    let dr = dry_run_targets(&paths);
    if dr.total_cleanable_files == 0 && dr.total_cleanable_bytes == 0 {
        let reason = if dr.blocked_count > 0 {
            "Tous les elements selectionnes sont proteges par la liste de securite."
        } else {
            "Rien a nettoyer sur ces chemins (deja vide ou inaccessible)."
        };
        msgbox(st.hwnd, "Nettoyage", reason, MB_OK | MB_ICONWARNING);
        return;
    }

    let has_cond = targets
        .iter()
        .any(|r| r.verdict == Verdict::ConditionalReview || r.verdict == Verdict::UserData);
    let warn_note = if has_cond {
        "\r\nATTENTION : Vous avez inclus des elements [A VERIFIER / DONNEES PERSO]."
    } else {
        ""
    };
    let mode_lbl = if use_recycle_bin {
        "envoyer vers la Corbeille Windows (recuperable)"
    } else {
        "SUPPRIMER DEFINITIVEMENT (hors corbeille — ideal pour caches/temp)"
    };
    let prompt = format!(
        "Voulez-vous {} :\r\n\r\n- Cibles autorisees : {}\r\n- Fichiers estimes : {}\r\n- Espace estime : {}\r\n- Elements bloques par securite : {}{}",
        mode_lbl,
        dr.items.len() - dr.blocked_count,
        dr.total_cleanable_files,
        format_bytes(dr.total_cleanable_bytes),
        dr.blocked_count,
        warn_note
    );

    let confirm = msgbox(
        st.hwnd,
        "Confirmation de nettoyage",
        &prompt,
        MB_YESNO | if use_recycle_bin { MB_ICONQUESTION } else { MB_ICONWARNING },
    );
    if confirm != IDYES {
        return;
    }

    let title = format!(
        "{} ({} cible(s) · {})",
        if use_recycle_bin {
            "Mise a la corbeille"
        } else {
            "Suppression definitive"
        },
        dr.items.len().saturating_sub(dr.blocked_count),
        format_bytes(dr.total_cleanable_bytes)
    );
    run_cleanup_with_modal(st, title, paths, use_recycle_bin, dr.total_cleanable_bytes);
}

unsafe fn on_open_explorer(st: &AppState) {
    let Some(idx) = selected_row_index(st) else {
        return;
    };
    let p = &st.visible_rows[idx].path;
    if p.is_empty() {
        return;
    }
    shell_open_in_explorer(p);
}

unsafe fn on_copy_path(st: &mut AppState) {
    let Some(idx) = selected_row_index(st) else {
        return;
    };
    let p = &st.visible_rows[idx].path;
    let txt = if p.is_empty() {
        &st.visible_rows[idx].detail_plain
    } else {
        p
    };
    if set_clipboard_text(st.hwnd, txt) {
        log_gui(st, &format!("Copie dans le presse-papiers: {}", txt));
    }
}

unsafe fn on_run_tool_or_uninstall(st: &mut AppState) {
    if st.is_busy_action {
        return;
    }
    let Some(idx) = selected_row_index(st) else {
        return;
    };
    let row = st.visible_rows[idx].clone();

    if !row.uninstall_cmd.is_empty() {
        let c = msgbox(
            st.hwnd,
            "Desinstaller programme",
            &format!(
                "Lancer le desinstalleur officiel pour :\r\n{}\r\n\r\nCommande : {}",
                row.title, row.uninstall_cmd
            ),
            MB_YESNO | MB_ICONQUESTION,
        );
        if c == IDYES {
            match launch_uninstaller(&row.uninstall_cmd) {
                Ok(()) => log_gui(st, &format!("Desinstalleur lance: {}", row.title)),
                Err(e) => {
                    msgbox(st.hwnd, "Erreur desinstallation", &e, MB_OK | MB_ICONERROR);
                }
            }
        }
        return;
    }

    let Some(preset) = row.preset else {
        return;
    };

    let drive = current_target_path(st);
    let hwnd = st.hwnd;

    match preset {
        PresetTool::OpenCleanMgr => {
            let _ = std::process::Command::new("cleanmgr.exe").spawn();
            log_gui(st, "Nettoyage de disque Windows (cleanmgr.exe) lance.");
        }
        PresetTool::EmptyRecycleBin => {
            if msgbox(
                hwnd,
                "Corbeille",
                &format!("Vider la corbeille sur {} ?", drive),
                MB_YESNO | MB_ICONQUESTION,
            ) == IDYES
            {
                match shell_empty_recycle_bin(hwnd, Some(&drive)) {
                    Ok(()) => {
                        append_audit_log(&format!("CORBEILLE VIDEE: {}", drive));
                        log_gui(st, &format!("Corbeille videe sur {}", drive));
                        populate_drives_combo(st);
                        InvalidateRect(hwnd, ptr::null(), 0);
                    }
                    Err(e) => {
                        msgbox(hwnd, "Erreur", &e, MB_OK | MB_ICONERROR);
                    }
                }
            }
        }
        PresetTool::CleanTempAll => {
            let mut paths = Vec::new();
            let win_temp = format!(
                "{}\\Temp",
                std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string())
            );
            paths.push(win_temp);
            if let Ok(local_tmp) = std::env::var("TEMP") {
                paths.push(local_tmp);
            }
            if msgbox(
                hwnd,
                "Purge Temp 1-clic",
                &format!(
                    "Purger les fichiers temporaires non verrouilles dans :\r\n{}",
                    paths.join("\r\n")
                ),
                MB_YESNO | MB_ICONQUESTION,
            ) == IDYES
            {
                let dr = dry_run_targets(&paths);
                run_cleanup_with_modal(
                    st,
                    "Purge fichiers temporaires".to_string(),
                    paths,
                    false,
                    dr.total_cleanable_bytes,
                );
            }
        }
        PresetTool::CleanGpuAndBrowserCaches => {
            let Some(ref rep) = st.report else {
                msgbox(
                    hwnd,
                    "Scan requis",
                    "Lancez d'abord un scan pour detecter vos caches GPU et navigateurs.",
                    MB_OK | MB_ICONINFORMATION,
                );
                return;
            };
            let paths: Vec<String> = rep
                .findings
                .iter()
                .filter(|f| f.rule_id == "gpu_cache" || f.rule_id == "browser_cache")
                .map(|f| f.path.clone())
                .collect();
            if paths.is_empty() {
                msgbox(
                    hwnd,
                    "Caches",
                    "Aucun cache GPU ou navigateur >= 25 Mo detecte sur ce scan.",
                    MB_OK | MB_ICONINFORMATION,
                );
                return;
            }
            let dr = dry_run_targets(&paths);
            if msgbox(
                hwnd,
                "Purge caches GPU et Navigateurs",
                &format!(
                    "Purger {} dossiers de caches ({}, {} fichiers) ?\r\nFermez vos navigateurs/Discord pour liberer un maximum de fichiers.",
                    paths.len(),
                    format_bytes(dr.total_cleanable_bytes),
                    dr.total_cleanable_files
                ),
                MB_YESNO | MB_ICONQUESTION,
            ) == IDYES
            {
                run_cleanup_with_modal(
                    st,
                    "Purge caches GPU & navigateurs".to_string(),
                    paths,
                    false,
                    dr.total_cleanable_bytes,
                );
            }
        }
        PresetTool::CleanWindowsUpdateCache => {
            let wu_path = format!(
                "{}\\SoftwareDistribution\\Download",
                std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string())
            );
            if msgbox(
                hwnd,
                "Cache Windows Update",
                &format!("Arreter wuauserv, nettoyer {} puis redemarrer wuauserv ?", wu_path),
                MB_YESNO | MB_ICONQUESTION,
            ) == IDYES
            {
                let paths = vec![wu_path];
                let dr = dry_run_targets(&paths);
                run_cleanup_with_modal(
                    st,
                    "Nettoyage cache Windows Update".to_string(),
                    paths,
                    false,
                    dr.total_cleanable_bytes,
                );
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
            let (title, exe, args, needs_confirm): (&str, &str, Vec<&str>, bool) = match preset {
                PresetTool::DismAnalyze => (
                    "DISM AnalyzeComponentStore",
                    "Dism.exe",
                    vec!["/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
                    false,
                ),
                PresetTool::DismCleanup => (
                    "DISM StartComponentCleanup",
                    "Dism.exe",
                    vec!["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                    true,
                ),
                PresetTool::EnumDriversPnp => (
                    "Pilotes tiers (pnputil)",
                    "pnputil.exe",
                    vec!["/enum-drivers"],
                    false,
                ),
                PresetTool::HiberOff => ("Desactiver Hibernation", "powercfg.exe", vec!["-h", "off"], true),
                PresetTool::HiberReduced => (
                    "Hibernation Reduite",
                    "powercfg.exe",
                    vec!["/h", "/type", "reduced"],
                    true,
                ),
                PresetTool::HiberOn => ("Activer Hibernation", "powercfg.exe", vec!["-h", "on"], true),
                PresetTool::WslList => ("Distributions WSL2", "wsl.exe", vec!["--list", "--verbose"], false),
                PresetTool::WslShutdown => ("Arret WSL2", "wsl.exe", vec!["--shutdown"], true),
                _ => return,
            };

            if needs_confirm
                && msgbox(
                    hwnd,
                    title,
                    &format!("Executer : {} {} ?", exe, args.join(" ")),
                    MB_YESNO | MB_ICONQUESTION,
                ) != IDYES
            {
                return;
            }

            st.is_busy_action = true;
            refresh_contextual_ui(st);
            let args_s: Vec<String> = args.into_iter().map(|s| s.to_string()).collect();
            let outcome = run_progress_modal(
                hwnd,
                ProgressJob::Tool {
                    title: title.to_string(),
                    program: exe.to_string(),
                    args: args_s,
                },
            );
            match outcome {
                Some(ProgressOutcome::Tool { title, result }) => {
                    apply_tool_result(st, title, result);
                }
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
    if st.active_tab == 6 {
        unsafe {
            rebuild_table(st);
        }
    }
}
