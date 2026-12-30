#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use crate::types::{format_bytes_lang, DiskSpace, DriveInfo, InstalledProgram, LastAccessPolicy};
use std::ffi::c_void;
use std::ptr;

pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
pub const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x0000_0800;
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
pub const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0000_0200;
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

const INVALID_HANDLE_VALUE: isize = -1;
const INVALID_FILE_SIZE: u32 = 0xFFFF_FFFF;
const ERROR_NO_MORE_FILES: u32 = 18;
const FIND_EX_INFO_BASIC: i32 = 1;
const FIND_EX_SEARCH_NAME_MATCH: i32 = 0;
const FIND_FIRST_EX_LARGE_FETCH: u32 = 2;

const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
const CP_UTF8: u32 = 65001;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: i32 = 20;

const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
const KEY_READ: u32 = 0x0002_0019;
const KEY_WOW64_64KEY: u32 = 0x0100;
const KEY_WOW64_32KEY: u32 = 0x0200;
const REG_DWORD: u32 = 4;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;

const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;

const FO_DELETE: u32 = 3;
const FOF_SILENT: u16 = 0x0004;
const FOF_NOCONFIRMATION: u16 = 0x0010;
const FOF_ALLOWUNDO: u16 = 0x0040;
const FOF_NOERRORUI: u16 = 0x0400;

const BIF_RETURNONLYFSDIRS: u32 = 0x0001;
const BIF_EDITBOX: u32 = 0x0010;
const BIF_NEWDIALOGSTYLE: u32 = 0x0040;
const COINIT_APARTMENTTHREADED: u32 = 0x2;

const SW_SHOWNORMAL: i32 = 1;
const GMEM_MOVEABLE: u32 = 0x0002;
const CF_UNICODETEXT: u32 = 13;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILETIME {
    pub dwLowDateTime: u32,
    pub dwHighDateTime: u32,
}

#[repr(C)]
struct WIN32_FIND_DATAW {
    dwFileAttributes: u32,
    ftCreationTime: FILETIME,
    ftLastAccessTime: FILETIME,
    ftLastWriteTime: FILETIME,
    nFileSizeHigh: u32,
    nFileSizeLow: u32,
    dwReserved0: u32,
    dwReserved1: u32,
    cFileName: [u16; 260],
    cAlternateFileName: [u16; 14],
}

#[repr(C)]
struct TOKEN_ELEVATION {
    TokenIsElevated: u32,
}

#[repr(C)]
struct BY_HANDLE_FILE_INFORMATION {
    dwFileAttributes: u32,
    ftCreationTime: FILETIME,
    ftLastAccessTime: FILETIME,
    ftLastWriteTime: FILETIME,
    dwVolumeSerialNumber: u32,
    nFileSizeHigh: u32,
    nFileSizeLow: u32,
    nNumberOfLinks: u32,
    nFileIndexHigh: u32,
    nFileIndexLow: u32,
}

#[repr(C)]
struct STARTUPINFOW {
    cb: u32,
    lpReserved: *mut u16,
    lpDesktop: *mut u16,
    lpTitle: *mut u16,
    dwX: u32,
    dwY: u32,
    dwXSize: u32,
    dwYSize: u32,
    dwXCountChars: u32,
    dwYCountChars: u32,
    dwFillAttribute: u32,
    dwFlags: u32,
    wShowWindow: u16,
    cbReserved2: u16,
    lpReserved2: *mut u8,
    hStdInput: isize,
    hStdOutput: isize,
    hStdError: isize,
}

#[repr(C)]
struct PROCESS_INFORMATION {
    hProcess: isize,
    hThread: isize,
    dwProcessId: u32,
    dwThreadId: u32,
}

#[repr(C)]
struct SHFILEOPSTRUCTW {
    hwnd: isize,
    wFunc: u32,
    pFrom: *const u16,
    pTo: *const u16,
    fFlags: u16,
    fAnyOperationsAborted: i32,
    hNameMappings: *mut c_void,
    lpszProgressTitle: *const u16,
}

#[repr(C)]
struct BROWSEINFOW {
    hwndOwner: isize,
    pidlRoot: *const c_void,
    pszDisplayName: *mut u16,
    lpszTitle: *const u16,
    ulFlags: u32,
    lpfn: *const c_void,
    lParam: isize,
    iImage: i32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLogicalDriveStringsW(nBufferLength: u32, lpBuffer: *mut u16) -> u32;
    fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
    fn GetVolumeInformationW(
        lpRootPathName: *const u16,
        lpVolumeNameBuffer: *mut u16,
        nVolumeNameSize: u32,
        lpVolumeSerialNumber: *mut u32,
        lpMaximumComponentLength: *mut u32,
        lpFileSystemFlags: *mut u32,
        lpFileSystemNameBuffer: *mut u16,
        nFileSystemNameSize: u32,
    ) -> i32;
    fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> isize;
    fn GlobalLock(hMem: isize) -> *mut c_void;
    fn GlobalUnlock(hMem: isize) -> i32;
    fn GlobalFree(hMem: isize) -> isize;
    fn FindFirstFileExW(
        lpFileName: *const u16,
        fInfoLevelId: i32,
        lpFindFileData: *mut WIN32_FIND_DATAW,
        fSearchOp: i32,
        lpSearchFilter: *const c_void,
        dwAdditionalFlags: u32,
    ) -> isize;
    fn FindNextFileW(hFindFile: isize, lpFindFileData: *mut WIN32_FIND_DATAW) -> i32;
    fn FindClose(hFindFile: isize) -> i32;
    fn GetCompressedFileSizeW(lpFileName: *const u16, lpFileSizeHigh: *mut u32) -> u32;
    fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut u64,
        lpTotalNumberOfBytes: *mut u64,
        lpTotalNumberOfFreeBytes: *mut u64,
    ) -> i32;
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> isize;
    fn CloseHandle(hObject: isize) -> i32;
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: isize,
    ) -> isize;
    fn GetFileInformationByHandle(
        hFile: isize,
        lpFileInformation: *mut BY_HANDLE_FILE_INFORMATION,
    ) -> i32;
    fn GetStdHandle(nStdHandle: u32) -> isize;
    fn GetConsoleMode(hConsoleHandle: isize, lpMode: *mut u32) -> i32;
    fn SetConsoleMode(hConsoleHandle: isize, dwMode: u32) -> i32;
    fn SetConsoleOutputCP(wCodePageID: u32) -> i32;
    fn CreateProcessW(
        lpApplicationName: *const u16,
        lpCommandLine: *mut u16,
        lpProcessAttributes: *const c_void,
        lpThreadAttributes: *const c_void,
        bInheritHandles: i32,
        dwCreationFlags: u32,
        lpEnvironment: *const c_void,
        lpCurrentDirectory: *const u16,
        lpStartupInfo: *const STARTUPINFOW,
        lpProcessInformation: *mut PROCESS_INFORMATION,
    ) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(
        ProcessHandle: isize,
        DesiredAccess: u32,
        TokenHandle: *mut isize,
    ) -> i32;
    fn GetTokenInformation(
        TokenHandle: isize,
        TokenInformationClass: i32,
        TokenInformation: *mut c_void,
        TokenInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> i32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *mut u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> i32;
    fn RegEnumKeyExW(
        hKey: isize,
        dwIndex: u32,
        lpName: *mut u16,
        lpcchName: *mut u32,
        lpReserved: *mut u32,
        lpClass: *mut u16,
        lpcchClass: *mut u32,
        lpftLastWriteTime: *mut FILETIME,
    ) -> i32;
    fn RegCloseKey(hKey: isize) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn SHFileOperationW(lpFileOp: *mut SHFILEOPSTRUCTW) -> i32;
    fn SHEmptyRecycleBinW(hwnd: isize, pszRootPath: *const u16, dwFlags: u32) -> i32;
    fn ShellExecuteW(
        hwnd: isize,
        lpOperation: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShowCmd: i32,
    ) -> isize;
    fn SHBrowseForFolderW(lpbi: *mut BROWSEINFOW) -> *mut c_void;
    fn SHGetPathFromIDListW(pidl: *const c_void, pszPath: *mut u16) -> i32;
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> i32;
    fn CoTaskMemFree(pv: *mut c_void);
}

#[link(name = "user32")]
extern "system" {
    fn OpenClipboard(hWndNewOwner: isize) -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(uFormat: u32, hMem: isize) -> isize;
    fn CloseClipboard() -> i32;
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn to_extended_win_path(path: &str) -> String {
    let normalized = path.replace('/', "\\");
    if normalized.starts_with("\\\\?\\") {
        normalized
    } else if let Some(rest) = normalized.strip_prefix("\\\\") {
        format!("\\\\?\\UNC\\{}", rest)
    } else {
        format!("\\\\?\\{}", normalized)
    }
}

pub fn filetime_to_unix_secs(ft: FILETIME) -> u64 {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u32 as u64);
    const WINDOWS_TO_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
    if ticks <= WINDOWS_TO_UNIX_EPOCH_TICKS {
        0
    } else {
        (ticks - WINDOWS_TO_UNIX_EPOCH_TICKS) / 10_000_000
    }
}

pub fn init_console_utf8_and_ansi() -> bool {
    unsafe {
        SetConsoleOutputCP(CP_UTF8);
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h == 0 || h == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut mode: u32 = 0;
        if GetConsoleMode(h, &mut mode) == 0 {
            return false;
        }
        if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0 {
            SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
        } else {
            true
        }
    }
}

pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            (&mut elev as *mut TOKEN_ELEVATION).cast::<c_void>(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

pub fn get_disk_space(root: &str) -> Option<DiskSpace> {
    let wide = to_wide_null(root);
    let mut avail: u64 = 0;
    let mut total: u64 = 0;
    let mut free: u64 = 0;
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) };
    if ok == 0 {
        None
    } else {
        Some(DiskSpace {
            total_bytes: total,
            free_bytes: free,
            used_bytes: total.saturating_sub(free),
        })
    }
}

pub fn query_ntfs_last_access_policy() -> LastAccessPolicy {
    let subkey = to_wide_null("SYSTEM\\CurrentControlSet\\Control\\FileSystem");
    let value_name = to_wide_null("NtfsDisableLastAccessUpdate");
    unsafe {
        let mut hkey: isize = 0;
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        ) != 0
        {
            return LastAccessPolicy::Unknown(0);
        }
        let mut reg_type: u32 = 0;
        let mut data: u32 = 0;
        let mut data_len: u32 = 4;
        let rc = RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            ptr::null_mut(),
            &mut reg_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut data_len,
        );
        RegCloseKey(hkey);
        if rc != 0 || reg_type != REG_DWORD {
            return LastAccessPolicy::Unknown(0);
        }
        match data & 0x0000_000F {
            0 => LastAccessPolicy::UserEnabled,
            1 => LastAccessPolicy::Disabled,
            2 => LastAccessPolicy::SystemManagedEnabled,
            3 => LastAccessPolicy::SystemManagedDisabled,
            other => LastAccessPolicy::Unknown(other),
        }
    }
}

pub struct RawDirEntry {
    pub name: String,
    pub attrs: u32,
    pub reparse_tag: u32,
    pub size_logical: u64,
    pub size_on_disk: u64,
    pub is_cloud_only: bool,
    pub create_ts: u64,
    pub access_ts: u64,
    pub write_ts: u64,
}

pub fn read_directory_win32(dir_display_path: &str) -> Result<Vec<RawDirEntry>, u32> {
    let mut pattern = to_extended_win_path(dir_display_path);
    if !pattern.ends_with('\\') {
        pattern.push('\\');
    }
    pattern.push('*');

    let wide_pattern = to_wide_null(&pattern);
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let handle = unsafe {
        FindFirstFileExW(
            wide_pattern.as_ptr(),
            FIND_EX_INFO_BASIC,
            &mut data,
            FIND_EX_SEARCH_NAME_MATCH,
            ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        if err == ERROR_NO_MORE_FILES {
            return Ok(Vec::new());
        }
        return Err(err);
    }

    let mut entries = Vec::with_capacity(64);
    loop {
        let name_len = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        let name = String::from_utf16_lossy(&data.cFileName[..name_len]);

        if name != "." && name != ".." {
            let attrs = data.dwFileAttributes;
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let is_cloud_only = !is_dir
                && ((attrs
                    & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
                        | FILE_ATTRIBUTE_RECALL_ON_OPEN
                        | FILE_ATTRIBUTE_OFFLINE))
                    != 0);
            let size_logical =
                ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u32 as u64);

            let size_on_disk = if is_dir {
                0
            } else if is_cloud_only {
                0
            } else if (attrs & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED)) != 0 {
                let mut child_ext = to_extended_win_path(dir_display_path);
                if !child_ext.ends_with('\\') {
                    child_ext.push('\\');
                }
                child_ext.push_str(&name);
                query_compressed_size(&child_ext).unwrap_or(size_logical)
            } else {
                size_logical
            };

            entries.push(RawDirEntry {
                name,
                attrs,
                reparse_tag: if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    data.dwReserved0
                } else {
                    0
                },
                size_logical,
                size_on_disk,
                is_cloud_only,
                create_ts: filetime_to_unix_secs(data.ftCreationTime),
                access_ts: filetime_to_unix_secs(data.ftLastAccessTime),
                write_ts: filetime_to_unix_secs(data.ftLastWriteTime),
            });
        }

        let next = unsafe { FindNextFileW(handle, &mut data) };
        if next == 0 {
            break;
        }
    }

    unsafe {
        FindClose(handle);
    }
    Ok(entries)
}

fn query_compressed_size(extended_path: &str) -> Option<u64> {
    let wide = to_wide_null(extended_path);
    let mut high: u32 = 0;
    let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
    if low == INVALID_FILE_SIZE {
        let err = unsafe { GetLastError() };
        if err != 0 {
            return None;
        }
    }
    Some(((high as u64) << 32) | (low as u64))
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct FileIdKey {
    pub volume_serial: u32,
    pub file_index: u64,
}

pub fn query_file_hardlink_info(display_path: &str) -> Option<(FileIdKey, u32)> {
    let ext = to_extended_win_path(display_path);
    let wide = to_wide_null(&ext);
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_ALL,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            0,
        );
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        let ok = GetFileInformationByHandle(handle, &mut info);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        let key = FileIdKey {
            volume_serial: info.dwVolumeSerialNumber,
            file_index: ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64),
        };
        Some((key, info.nNumberOfLinks))
    }
}

pub fn enum_installed_programs() -> Vec<InstalledProgram> {
    let roots = [
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            KEY_READ | KEY_WOW64_32KEY,
        ),
        (
            HKEY_CURRENT_USER,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            KEY_READ,
        ),
    ];

    let mut result = Vec::new();
    for (hive, subkey_str, sam) in roots {
        let subkey = to_wide_null(subkey_str);
        let mut root_hkey: isize = 0;
        if unsafe { RegOpenKeyExW(hive, subkey.as_ptr(), 0, sam, &mut root_hkey) } != 0 {
            continue;
        }
        let mut idx: u32 = 0;
        let mut name_buf = [0u16; 512];
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut last_write = FILETIME::default();
            let rc = unsafe {
                RegEnumKeyExW(
                    root_hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut last_write,
                )
            };
            if rc != 0 {
                break;
            }
            idx += 1;

            let mut item_hkey: isize = 0;
            if unsafe { RegOpenKeyExW(root_hkey, name_buf.as_ptr(), 0, sam, &mut item_hkey) } != 0
            {
                continue;
            }
            let display_name = reg_read_string(item_hkey, "DisplayName");
            if let Some(name) = display_name {
                let name = name.trim().to_string();
                if !name.is_empty() {
                    let publisher = reg_read_string(item_hkey, "Publisher")
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let install_location = reg_read_string(item_hkey, "InstallLocation")
                        .unwrap_or_default()
                        .trim()
                        .trim_matches('"')
                        .to_string();
                    let install_date = reg_read_string(item_hkey, "InstallDate")
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let estimated_kb = reg_read_dword(item_hkey, "EstimatedSize").unwrap_or(0) as u64;
                    let uninstall_string = reg_read_string(item_hkey, "UninstallString")
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let quiet_uninstall_string = reg_read_string(item_hkey, "QuietUninstallString")
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    result.push(InstalledProgram {
                        name,
                        publisher,
                        install_location,
                        install_date,
                        estimated_kb,
                        last_registry_write: filetime_to_unix_secs(last_write),
                        uninstall_string,
                        quiet_uninstall_string,
                    });
                }
            }
            unsafe {
                RegCloseKey(item_hkey);
            }
        }
        unsafe {
            RegCloseKey(root_hkey);
        }
    }
    result
}

fn reg_read_string(hkey: isize, value_name: &str) -> Option<String> {
    let wname = to_wide_null(value_name);
    let mut reg_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            ptr::null_mut(),
            &mut reg_type,
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if rc != 0 || byte_len < 2 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return None;
    }
    let mut buf = vec![0u8; byte_len as usize];
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr(),
            &mut byte_len,
        )
    };
    if rc2 != 0 {
        return None;
    }
    let u16_slice: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&v| v != 0)
        .collect();
    Some(String::from_utf16_lossy(&u16_slice))
}

fn reg_read_dword(hkey: isize, value_name: &str) -> Option<u32> {
    let wname = to_wide_null(value_name);
    let mut reg_type: u32 = 0;
    let mut val: u32 = 0;
    let mut len: u32 = 4;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            ptr::null_mut(),
            &mut reg_type,
            (&mut val as *mut u32).cast::<u8>(),
            &mut len,
        )
    };
    if rc == 0 && reg_type == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

pub fn enumerate_drives() -> Vec<DriveInfo> {
    let mut buf = [0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    let mut drives = Vec::new();
    if len == 0 {
        return drives;
    }
    let slice = &buf[..len.min(buf.len())];
    for part in slice.split(|&c| c == 0) {
        if part.is_empty() {
            continue;
        }
        let root = String::from_utf16_lossy(part);
        let wide = to_wide_null(&root);
        let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
        let kind_label = match dtype {
            DRIVE_FIXED => "Disque local",
            DRIVE_REMOVABLE => "Amovible / USB",
            DRIVE_REMOTE => "Reseau",
            DRIVE_CDROM => "Lecteur optique",
            DRIVE_RAMDISK => "RAM Disk",
            _ => continue,
        };
        if dtype == DRIVE_CDROM {
            continue;
        }
        let mut vol_name = [0u16; 128];
        let mut fs_name = [0u16; 32];
        let ok = unsafe {
            GetVolumeInformationW(
                wide.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
        let label = if ok != 0 {
            let n = vol_name.iter().position(|&c| c == 0).unwrap_or(0);
            String::from_utf16_lossy(&vol_name[..n])
        } else {
            String::new()
        };
        let space = get_disk_space(&root);
        drives.push(DriveInfo {
            root,
            label,
            kind_label,
            space,
        });
    }
    drives
}

pub fn format_drive_combo_label_lang(d: &DriveInfo, en: bool) -> String {
    let kind = if en {
        match d.kind_label {
            "Disque local" => "Local Disk",
            "Amovible / USB" => "Removable / USB",
            "Reseau" => "Network",
            "Lecteur optique" => "Optical",
            other => other,
        }
    } else {
        d.kind_label
    };
    let lbl = if d.label.is_empty() {
        kind.to_string()
    } else {
        d.label.clone()
    };
    if let Some(ref s) = d.space {
        format!(
            "{} [{}]  ·  {} {} / {}",
            d.root,
            lbl,
            format_bytes_lang(s.free_bytes, en),
            if en { "free" } else { "libres" },
            format_bytes_lang(s.total_bytes, en)
        )
    } else {
        format!("{} [{}]", d.root, lbl)
    }
}

pub fn translate_shell_op_error(code: i32) -> &'static str {
    match code {
        0x71 => "Deplacement/suppression entre volumes differents impossible",
        0x73 => "Echec interne d'operation fichier",
        0x74 => "Nom de fichier source non valide",
        0x75 => "Operation interrompue par le systeme ou l'utilisateur",
        0x76 => "Destination invalide",
        0x78 => "Acces refuse ou fichier verrouille par un programme (mode Corbeille impossible)",
        0x79 => "Chemin depassant la limite Windows (MAX_PATH)",
        0x7A => "Plusieurs fichiers non pris en charge par cette operation",
        0x7C => "Chemin invalide, introuvable ou trop long",
        0x80 => "Nom de fichier trop long",
        0x81 => "Chemin source/destination invalide",
        0xB7 => "Nom de fichier deja existant",
        0x402 => "Fichier source introuvable ou deja supprime",
        5 => "Acces refuse (droits insuffisants ou fichier en cours d'utilisation)",
        32 => "Fichier verrouille par un processus actif",
        _ => "Echec d'operation Shell Windows",
    }
}

pub fn shell_recycle_path(hwnd: isize, path: &str) -> Result<(), String> {
    let clean = path.strip_prefix("\\\\?\\").unwrap_or(path).trim_end_matches('\\');
    let mut from_w: Vec<u16> = clean.encode_utf16().collect();
    from_w.push(0);
    from_w.push(0);
    let mut op = SHFILEOPSTRUCTW {
        hwnd,
        wFunc: FO_DELETE,
        pFrom: from_w.as_ptr(),
        pTo: ptr::null(),
        fFlags: FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI,
        fAnyOperationsAborted: 0,
        hNameMappings: ptr::null_mut(),
        lpszProgressTitle: ptr::null(),
    };
    let rc = unsafe { SHFileOperationW(&mut op) };
    if rc == 0 && op.fAnyOperationsAborted == 0 {
        Ok(())
    } else if op.fAnyOperationsAborted != 0 {
        Err("Operation annulee".to_string())
    } else {
        Err(format!("{} (code {})", translate_shell_op_error(rc), rc))
    }
}

pub fn shell_empty_recycle_bin(hwnd: isize, root: Option<&str>) -> Result<(), String> {
    const E_UNEXPECTED: i32 = 0x8000_FFFFu32 as i32;
    const E_ACCESSDENIED: i32 = 0x8007_0005u32 as i32;
    const E_FILE_NOT_FOUND: i32 = 0x8007_0002u32 as i32;
    const E_PATH_NOT_FOUND: i32 = 0x8007_0003u32 as i32;

    let wroot = root.map(to_wide_null);
    let p = wroot.as_ref().map(|v| v.as_ptr()).unwrap_or(ptr::null());
    let hr = unsafe { SHEmptyRecycleBinW(hwnd, p, 0x0001 | 0x0002 | 0x0004) };
    // S_OK (0), S_FALSE (1), or E_UNEXPECTED (0x8000FFFF) when already empty for the calling user SID
    if hr >= 0 || hr == E_UNEXPECTED {
        Ok(())
    } else {
        let msg = match hr {
            E_ACCESSDENIED => "Acces refuse (droits Admin requis)",
            E_FILE_NOT_FOUND | E_PATH_NOT_FOUND => "Corbeille introuvable sur ce volume",
            _ => "Echec vidage Corbeille Shell",
        };
        Err(format!("{} (HRESULT 0x{:08X})", msg, hr as u32))
    }
}

pub fn shell_open_in_explorer(path: &str) {
    let clean = path.strip_prefix("\\\\?\\").unwrap_or(path);
    let param = if std::path::Path::new(clean).is_dir() {
        format!("\"{}\"", clean)
    } else {
        format!("/select,\"{}\"", clean)
    };
    let verb = to_wide_null("open");
    let exe = to_wide_null("explorer.exe");
    let wparam = to_wide_null(&param);
    unsafe {
        ShellExecuteW(0, verb.as_ptr(), exe.as_ptr(), wparam.as_ptr(), ptr::null(), SW_SHOWNORMAL);
    }
}

pub fn open_file_default(path: &str) {
    let clean = path.strip_prefix("\\\\?\\").unwrap_or(path);
    let verb = to_wide_null("open");
    let wpath = to_wide_null(clean);
    unsafe {
        ShellExecuteW(0, verb.as_ptr(), wpath.as_ptr(), ptr::null(), ptr::null(), SW_SHOWNORMAL);
    }
}

pub fn relaunch_as_admin(args: &str) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let verb = to_wide_null("runas");
    let wexe = to_wide_null(&exe.to_string_lossy());
    let wargs = to_wide_null(args);
    let rc = unsafe {
        ShellExecuteW(
            0,
            verb.as_ptr(),
            wexe.as_ptr(),
            if args.is_empty() { ptr::null() } else { wargs.as_ptr() },
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    rc > 32
}

pub fn init_com_sta() {
    unsafe {
        let _ = CoInitializeEx(ptr::null_mut(), COINIT_APARTMENTTHREADED);
    }
}

pub fn browse_for_folder(hwnd: isize, title: &str) -> Option<String> {
    unsafe {
        let _ = CoInitializeEx(ptr::null_mut(), COINIT_APARTMENTTHREADED);
        let mut display = [0u16; 260];
        let wtitle = to_wide_null(title);
        let mut bi = BROWSEINFOW {
            hwndOwner: hwnd,
            pidlRoot: ptr::null(),
            pszDisplayName: display.as_mut_ptr(),
            lpszTitle: wtitle.as_ptr(),
            ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX,
            lpfn: ptr::null(),
            lParam: 0,
            iImage: 0,
        };
        let pidl = SHBrowseForFolderW(&mut bi);
        if pidl.is_null() {
            return None;
        }
        let mut path_buf = [0u16; 520];
        let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
        CoTaskMemFree(pidl);
        if ok == 0 {
            return None;
        }
        let end = path_buf.iter().position(|&c| c == 0).unwrap_or(0);
        Some(String::from_utf16_lossy(&path_buf[..end]))
    }
}

pub fn set_clipboard_text(hwnd: isize, text: &str) -> bool {
    let w = to_wide_null(text);
    let byte_len = w.len() * 2;
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return false;
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem == 0 {
            CloseClipboard();
            return false;
        }
        let ptr_dst = GlobalLock(hmem) as *mut u16;
        if ptr_dst.is_null() {
            GlobalFree(hmem);
            CloseClipboard();
            return false;
        }
        ptr::copy_nonoverlapping(w.as_ptr(), ptr_dst, w.len());
        GlobalUnlock(hmem);
        let res = SetClipboardData(CF_UNICODETEXT, hmem);
        CloseClipboard();
        if res == 0 {
            GlobalFree(hmem);
            false
        } else {
            true
        }
    }
}

pub fn create_process_cmdline(cmdline: &str) -> Result<(), String> {
    let mut wcmd = to_wide_null(cmdline);
    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessW(
            ptr::null(),
            wcmd.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            0,
            ptr::null(),
            ptr::null(),
            &si,
            &mut pi,
        );
        if ok == 0 {
            let err = GetLastError();
            Err(format!("CreateProcessW a echoue (erreur Win32 {})", err))
        } else {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            Ok(())
        }
    }
}
