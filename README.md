# WinRustCleaner

[![Windows CI](https://github.com/sxzora/WinRustCleaner/actions/workflows/ci.yml/badge.svg)](https://github.com/sxzora/WinRustCleaner/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-orange?logo=rust)](https://www.rust-lang.org/)
[![Dependencies](https://img.shields.io/badge/Crates-0%20external-brightgreen)](#architecture)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-blue?logo=windows)](#requirements)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A fast, standalone, **zero-dependency** native Windows disk analyzer and safe cleanup utility written in pure Rust and direct Win32/GDI+ FFI.

WinRustCleaner compiles to a single compact `.exe` (~1 MB), launches a frameless glassmorphic native Win32/GDI+ desktop interface (no Electron, no WebView, no runtime dependencies), scans **any local/removable/network drive or folder**, identifies what is actually safe to remove vs. critical to the OS, and lets you clean up with real-time progress tracking and hard-coded OS safeguards.

> **Localization note:** The GUI supports **English** (default) and **French** via the **Personalization** page (persisted locally). Generated HTML reports and some rule classification notes remain in French.

---

## Screenshots

![WinRustCleaner Overview](assets/screenshots/overview.png)

| Windows Tools | Personalization |
| --- | --- |
| ![Windows Tools](assets/screenshots/windows-tools.png) | ![Personalization](assets/screenshots/personalization.png) |

---

## Key Features

- **Multi-drive & folder scanner** — Auto-detects all mounted drives (`C:\`, `D:\`, USB, network) with free/total space, or pick any custom directory.
- **High-speed multithreaded Win32 traversal** — Uses `FindFirstFileExW` (`FindExInfoBasic` + `FIND_FIRST_EX_LARGE_FETCH`) and extended `\\?\` paths (> 260 chars).
- **Accurate physical disk accounting**:
  - Skips junctions and symlinks (`FILE_ATTRIBUTE_REPARSE_POINT`) to prevent infinite loops and double-counting.
  - Excludes cloud-only OneDrive/offline placeholders from local SSD usage.
  - Measures true allocated size on sparse/compressed NTFS files (`GetCompressedFileSizeW`), such as WSL2/Docker `.vhdx` disks.
  - Optional **NTFS hardlink deduplication** (`--exact`) via `GetFileInformationByHandle` to compute the true SSD footprint of `C:\Windows\WinSxS`.
- **Usage & staleness analysis**:
  - Automatically checks `NtfsDisableLastAccessUpdate` and falls back to `LastWriteTime` + `%SystemRoot%\Prefetch\*.pf` when NTFS last-access tracking is disabled.
  - Cross-references `Program Files`, `AppData\Local\Programs`, `AppData`, and `ProgramData` against Windows `Uninstall` registry keys.
  - Buckets disk consumption by activity age (`<= 30d`, `31-90d`, `91-365d`, `> 1y`) and highlights dormant heavy folders.
- **Safety-first classification engine** (`4` risk tiers):
  - **Safe (`SUR / INUTILE`)**: `Windows\Temp`, `AppData\Local\Temp`, `SoftwareDistribution\Download`, `$Recycle.Bin`, `Windows.old`, `Minidump` / `CrashDumps` / `MEMORY.DMP` / `WER`, GPU shader caches (`DXCache`, `GLCache`, `VKCache`, `D3DSCache`), browser/Electron caches, package manager caches (`npm`, `pip`, `uv`, `cargo`, `nuget`, `gradle`, `go-build`, `ms-playwright`, `huggingface/hub`), extracted driver installers (`C:\NVIDIA`, `C:\AMD`, `C:\Intel\Downloads`), Explorer `thumbcache`, large `CBS` logs.
  - **Review (`A VERIFIER`)**: `hiberfil.sys`, `Downloads`, Docker/WSL2/VM virtual disks, game libraries, `MobileSync` backups, dormant `node_modules` / `target` / `.venv`, installed apps.
  - **Personal Data (`DONNEES PERSO`)**: `Documents`, `Desktop`, `Pictures`, `Videos`, `Music`, `OneDrive`, `.ssh`, `.gnupg`.
  - **Critical (`CRITIQUE / NE PAS TOUCHER`)**: `DriverStore\FileRepository`, `Windows\WinSxS`, `Windows\Installer`, `System32` / `SysWOW64`, `pagefile.sys` / `swapfile.sys`, `System Volume Information`, `Package Cache`.
- **Glassmorphic native Win32/GDI+ desktop GUI**:
  - Frameless translucent sidebar shell with cached Bayer-dithered diagonal ambient backdrop (zero banding, zero button-corner halos), vector icons, `PerMonitorV2` DPI awareness, `Ctrl+K` search focus, and custom caption buttons.
  - Custom GDI+ glass dropdown pills with owner-drawn popup menus (drive selector & verdict filter), custom pill toggle switch for **Exact WinSxS**, custom-drawn `ListView` headers, and hover tooltips on all controls.
  - Dedicated **Overview** page with hero drive usage gauge, quick actions, 4 KPI cards, category breakdown, and activity/staleness buckets.
  - Dedicated **Personalization** page with **10 theme presets** (`Ocean Glass`, `Normal`, `Terminal`, `Floating Dock`, `Ruby`, `Lagoon`, `Windows 11 Dark`, `Oxid`, `Windows 11 Light`, `Sakura`), **7 customizable color swatches** (`ChooseColorW`), and an **English / Français** language toggle saved in `%APPDATA%\WinRustCleaner\theme.ini`.
  - Split bottom **Inspector** on list pages: structured role/action/impact card + background real-time preview of the top 14 files/subfolders inside the selected path.
  - Live selection banner and dynamic action buttons showing exact item count and byte total.
  - **10 sidebar pages**: Overview, Recommendations, Largest folders, Dormant folders, Largest files, Apps & Prefetch (with official uninstaller launcher), Windows Tools, Logs & Diag, Personalization, and About.
- **Real-time progress modal**:
  - Theme-aware modal with live animated progress bar, elapsed timer, ETA, throughput (`MB/s` or `GB/s`), freed space, treated/locked/blocked/error counters, current active path, and auto-scrolling log.
  - Graceful **Stop** button (cancels cleanly between files or terminates streaming tool processes).
  - Works for both cleanup operations and streaming Windows maintenance commands (`DISM`, `pnputil`, `powercfg`, `wsl`).
- **Standalone HTML & JSON export** — Export a self-contained offline interactive HTML dashboard or full JSON report.

---

## Safety Architecture

Cleanup actions pass through multiple hard safeguards in `src/actions.rs`:

1. **Hard-coded blocklist (`is_hard_blocked_path`)** — Refuses deletion on drive roots, `Windows\System32`, `SysWOW64`, `DriverStore`, `WinSxS`, `Windows\Installer`, `Boot`, `servicing`, `Fonts`, `Microsoft.NET`, `System Volume Information`, `Program Files`, `Package Cache`, `pagefile.sys`, `swapfile.sys`, `hiberfil.sys`, and personal user directories.
2. **Dry-run preview before action** — Simulates targets and reports file counts, reclaimable bytes, and blocked paths without touching the disk.
3. **Recycle Bin by default** — Sends reviewable items to the Windows Recycle Bin (`SHFileOperationW` with `FOF_ALLOWUNDO`). Direct permanent deletion is strictly locked to items classified as `SUR / INUTILE`.
4. **Contents-only cleaning for shared cache/temp folders** — Empties files inside `Temp`, `SoftwareDistribution\Download`, GPU caches, browser caches, and dev package caches while preserving the parent folder and gracefully skipping locked files.
5. **Service safety guard** — Temporarily stops `wuauserv` when clearing `SoftwareDistribution\Download` and guarantees restart via RAII `Drop`.
6. **Audit trail** — Appends timestamped records of all cleanup operations, uninstalls, and system commands to `audit_actions.log`.

---

## What is `WinSxS`? (And why `--exact` matters)

`C:\Windows\WinSxS` (Windows Side-by-Side) stores OS component versions, servicing payloads, and update rollback data. Most files inside it are **NTFS hardlinks** shared with `C:\Windows\System32`—they appear in multiple directories while occupying disk blocks **only once**.

- Never delete `WinSxS` manually (hard-blocked by WinRustCleaner).
- Check **"Exact WinSxS"** (or pass `--exact`) to deduplicate hardlinks by NTFS file index for true SSD size.
- Use the **Windows Tools** page to run Microsoft's official commands:
  1. `Dism.exe /Online /Cleanup-Image /AnalyzeComponentStore`
  2. `Dism.exe /Online /Cleanup-Image /StartComponentCleanup`

---

## Architecture

Zero external crates in `Cargo.toml`—built purely on Rust `std` and direct Win32/Shell/GDI/GDI+/ComCtl/ComDlg/DWM/UxTheme/Advapi32 FFI:

```text
src/
├── main.rs            # Entry point (GUI default + --cli / --self-test-gui modes)
├── types.rs           # Shared domain models and EN/FR byte/date/verdict formatters
├── win32.rs           # Direct FFI: FindFirstFileExW, registry, drives, Shell, clipboard
├── scanner.rs         # Multithreaded BFS NTFS scanner with hardlink deduplication
├── rules.rs           # Path classification rules, program matching, non-overlapping totals
├── activity.rs        # Prefetch reader, dormant analysis, category & extension aggregation
├── actions.rs         # Safety blocklist, dry-run, contents-only cleanup, streaming runner
├── report.rs          # Terminal summary, JSON export, standalone HTML report generator
├── theme.rs           # 10 theme presets, palette helpers, EN/FR config persistence
├── gfx.rs             # Direct GDI+ flat API wrapper, vector icons, ChooseColorW picker
├── gui.rs             # Frameless glassmorphic Win32/GDI+ desktop UI and live inspector
└── progress_modal.rs  # Double-buffered theme-aware progress modal with ETA & cancel
```

---

## Requirements

- Windows 10 or Windows 11 (x64)
- Administrator privileges recommended (required to read `Windows\Prefetch`, `System Volume Information`, and run `DISM` / `powercfg`)

### Build from source

Requires Rust stable (`x86_64-pc-windows-msvc`), Visual Studio Build Tools (C++ workload), and the Windows 10/11 SDK.

```powershell
cargo test
cargo build --release
```

The standalone executable is generated at:

```text
target\release\WinRustCleaner.exe
```

---

## Usage

### Desktop GUI (default)

Double-click `WinRustCleaner.exe` (or run it with no arguments).

1. Select any drive (`C:\`, `D:\`, USB...) or click **Folder...** to scan a specific folder.
2. Click **WinRust • Elevate** in the bottom-left sidebar if you need Prefetch activity data or Windows maintenance tools.
3. Click **Scan** (optionally toggle **Exact WinSxS** for hardlink-deduplicated sizing).
4. Filter by verdict or search query (`Ctrl+K`), click any row to inspect its role and real folder contents, and check items to clean.
5. Use **Simulate (0 del.)** to preview, **Recycle Bin** for recoverable deletion, or **Delete Safe** for immediate purge of safe caches/temp folders.
6. Switch themes, customize colors, or toggle **English / Français** under **Personalization**.

### CLI mode

```powershell
# Scan C:\ and export standalone HTML + JSON reports
.\WinRustCleaner.exe --cli --path C:\ --html rapport_c.html --json rapport_c.json

# Scan another drive with exact NTFS hardlink deduplication
.\WinRustCleaner.exe --cli --path D:\ --exact --dormant-days 120 --html rapport_d.html
```

| Flag | Description |
| --- | --- |
| `--cli` | Run in CLI mode without opening the GUI |
| `--path <PATH>` | Target drive or folder (default: `C:\`) |
| `--html <FILE>` | Export standalone interactive HTML report |
| `--json <FILE>` | Export full scan data in JSON format |
| `--top <N>` | Number of rows in console top lists (default: `20`) |
| `--dormant-days <DAYS>` | Inactivity threshold in days (default: `180`) |
| `--threads <N>` | Scanner worker threads (default: auto `4..16`) |
| `--exact` | Deduplicate NTFS hardlinks (slower, accurate WinSxS footprint) |
| `--self-test-gui` | Headless smoke check for GUI window, drives, presets, and progress modal |

> Note: Because the release binary uses `windows_subsystem = "windows"` to launch without a console flash, pass `--html` or `--json` when invoking `--cli` from a shell.

---

## Built-in Windows Maintenance Presets

Available from the **Windows Tools** page with live streaming output:

- One-click `%TEMP%` & `Windows\Temp` purge
- One-click GPU shader & browser/Electron cache purge (from latest scan)
- Windows Update cache cleanup (`net stop wuauserv` -> purge -> `net start wuauserv`)
- Recycle Bin empty for the selected drive
- `Dism.exe /Online /Cleanup-Image /AnalyzeComponentStore`
- `Dism.exe /Online /Cleanup-Image /StartComponentCleanup`
- `pnputil.exe /enum-drivers`
- `powercfg.exe` hibernation controls (`off` / `reduced` / `on`)
- `wsl.exe --list --verbose` & `wsl.exe --shutdown`
- Launch Windows Disk Cleanup (`cleanmgr.exe`)

---

## Contributing

Contributions (especially full English rule/report localization, additional cache rules, or icon resources) are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under the [MIT License](LICENSE).
