#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod activity;
mod gfx;
mod gui;
mod progress_modal;
mod report;
mod rules;
mod scanner;
mod theme;
mod types;
mod win32;

use activity::build_audit_report;
use gui::{run_gui, run_gui_self_test};
use report::{print_terminal_report, write_html_report, write_json_report};
use scanner::{run_scan, ScanConfig};
use std::path::PathBuf;
use win32::init_console_utf8_and_ansi;

struct CliArgs {
    cli_mode: bool,
    self_test_gui: bool,
    root_path: Option<String>,
    html_out: Option<PathBuf>,
    json_out: Option<PathBuf>,
    threads: usize,
    top_n: usize,
    dormant_days: u64,
    dedup_hardlinks: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let default_threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(4, 16))
        .unwrap_or(8);

    let mut args = CliArgs {
        cli_mode: false,
        self_test_gui: false,
        root_path: None,
        html_out: None,
        json_out: None,
        threads: default_threads,
        top_n: 20,
        dormant_days: 180,
        dedup_hardlinks: false,
    };

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty() {
        return Ok(args);
    }

    let mut it = raw_args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                args.cli_mode = true;
                print_help();
                std::process::exit(0);
            }
            "--cli" | "--no-gui" => {
                args.cli_mode = true;
            }
            "--self-test-gui" => {
                args.self_test_gui = true;
            }
            "--path" | "-p" => {
                args.root_path = Some(it.next().ok_or("--path attend un chemin")?);
            }
            "--html" => {
                args.cli_mode = true;
                args.html_out = Some(PathBuf::from(
                    it.next().ok_or("--html attend un chemin de fichier")?,
                ));
            }
            "--json" => {
                args.cli_mode = true;
                args.json_out = Some(PathBuf::from(
                    it.next().ok_or("--json attend un chemin de fichier")?,
                ));
            }
            "--threads" | "-t" => {
                let v = it.next().ok_or("--threads attend un entier")?;
                args.threads = v
                    .parse::<usize>()
                    .map_err(|_| "--threads invalide")?
                    .clamp(1, 64);
            }
            "--top" => {
                let v = it.next().ok_or("--top attend un entier")?;
                args.top_n = v
                    .parse::<usize>()
                    .map_err(|_| "--top invalide")?
                    .clamp(5, 200);
            }
            "--dormant-days" => {
                let v = it.next().ok_or("--dormant-days attend un entier")?;
                args.dormant_days = v
                    .parse::<u64>()
                    .map_err(|_| "--dormant-days invalide")?
                    .max(1);
            }
            "--exact" | "--dedup-hardlinks" => {
                args.dedup_hardlinks = true;
            }
            "--no-pause" => {}
            other => {
                if !other.starts_with('-') && args.root_path.is_none() {
                    args.root_path = Some(other.to_string());
                } else {
                    return Err(format!("Argument inconnu: {}", other));
                }
            }
        }
    }

    Ok(args)
}

fn print_help() {
    println!("WinRustCleaner - Native Windows Disk Analyzer & Safe Cleanup Utility");
    println!("Double-click / no arguments: opens the native Win32 desktop GUI.");
    println!("CLI options:");
    println!("  --cli                   Run in command-line mode without opening the GUI");
    println!("  --path <PATH>           Drive or folder to scan (e.g. C:\\, D:\\)");
    println!("  --html <FILE>           Export an interactive standalone HTML report");
    println!("  --json <FILE>           Export full scan data as JSON");
    println!("  --top <N>               Number of items shown in console tables (default: 20)");
    println!("  --dormant-days <DAYS>   Inactivity threshold in days (default: 180)");
    println!("  --threads <N>           Scanner worker threads (default: auto 4..16)");
    println!("  --exact                 Deduplicate NTFS hardlinks (accurate WinSxS size)");
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Erreur: {}", e);
            std::process::exit(2);
        }
    };

    if args.self_test_gui {
        match run_gui_self_test() {
            Ok((drives, presets)) => {
                if let Err(e) = progress_modal::run_modal_self_test() {
                    std::fs::write("gui_selftest.err", &e).ok();
                    std::process::exit(1);
                }
                std::fs::write(
                    "gui_selftest.ok",
                    format!("GUI_SELFTEST_OK drives={} presets={} modal=OK", drives, presets),
                )
                .ok();
                return;
            }
            Err(e) => {
                std::fs::write("gui_selftest.err", &e).ok();
                std::process::exit(1);
            }
        }
    }

    if !args.cli_mode {
        run_gui(args.root_path);
        return;
    }

    let ansi = init_console_utf8_and_ansi();
    let root = args.root_path.unwrap_or_else(|| "C:\\".to_string());
    let scan = run_scan(&ScanConfig {
        root_path: root,
        threads: args.threads,
        top_files_limit: 200,
        dedup_hardlinks: args.dedup_hardlinks,
        show_progress: true,
        cancel_flag: None,
        progress_cb: None,
    });

    let report = build_audit_report(scan, args.dormant_days, 150);
    print_terminal_report(&report, args.top_n, ansi);

    if let Some(ref html_path) = args.html_out {
        if let Err(e) = write_html_report(&report, html_path) {
            eprintln!("Echec ecriture HTML ({}): {}", html_path.display(), e);
        }
    }

    if let Some(ref json_path) = args.json_out {
        if let Err(e) = write_json_report(&report, json_path) {
            eprintln!("Echec ecriture JSON ({}): {}", json_path.display(), e);
        }
    }
}
