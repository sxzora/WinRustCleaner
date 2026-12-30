use crate::rules::{
    classify_directory_general, classify_top_files, evaluate_rules, match_installed_program,
};
use crate::types::{
    AuditReport, CategoryBreakdown, DirInsight, ExtStats, InstalledProgram, PrefetchApp,
    ScanResult, Verdict,
};
use crate::win32::{enum_installed_programs, read_directory_win32};
use std::collections::HashMap;

const MB: u64 = 1024 * 1024;

pub fn collect_prefetch_apps(root_path: &str) -> (Vec<PrefetchApp>, bool) {
    let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| {
        let drive_prefix = if root_path.len() >= 2 && root_path.as_bytes()[1] == b':' {
            &root_path[..2]
        } else {
            "C:"
        };
        format!("{}\\Windows", drive_prefix)
    });
    let pf_dir = format!("{}\\Prefetch", win_dir.trim_end_matches('\\'));
    let Ok(entries) = read_directory_win32(&pf_dir) else {
        return (Vec::new(), false);
    };

    let mut grouped: HashMap<String, PrefetchApp> = HashMap::new();
    for entry in entries {
        let lower = entry.name.to_ascii_lowercase();
        if !lower.ends_with(".pf") {
            continue;
        }
        let stem = &entry.name[..entry.name.len() - 3];
        let exe_name = if let Some(pos) = stem.rfind('-') {
            let hash_part = &stem[pos + 1..];
            if hash_part.len() == 8 && hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                stem[..pos].to_string()
            } else {
                stem.to_string()
            }
        } else {
            stem.to_string()
        };

        let key = exe_name.to_ascii_lowercase();
        let rec = grouped.entry(key).or_insert_with(|| PrefetchApp {
            exe_name,
            last_run_ts: 0,
            first_seen_ts: u64::MAX,
            pf_count: 0,
        });
        if entry.write_ts > rec.last_run_ts {
            rec.last_run_ts = entry.write_ts;
        }
        if entry.create_ts > 0 && entry.create_ts < rec.first_seen_ts {
            rec.first_seen_ts = entry.create_ts;
        }
        rec.pf_count += 1;
    }

    let mut apps: Vec<PrefetchApp> = grouped
        .into_values()
        .map(|mut a| {
            if a.first_seen_ts == u64::MAX {
                a.first_seen_ts = 0;
            }
            a
        })
        .collect();
    apps.sort_by(|a, b| b.last_run_ts.cmp(&a.last_run_ts));
    (apps, true)
}

pub fn build_audit_report(
    scan: ScanResult,
    dormant_days: u64,
    top_dirs_limit: usize,
) -> AuditReport {
    let mut programs: Vec<InstalledProgram> = enum_installed_programs();
    programs.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));

    let (prefetch_apps, prefetch_accessible) = collect_prefetch_apps(&scan.root_path);
    let rule_summary = evaluate_rules(&scan, &programs);
    let top_files = classify_top_files(&scan);
    let use_access = scan.last_access_policy.is_active();
    let dormant_cutoff = scan.scan_ts.saturating_sub(dormant_days * 86400);

    // Exact non-overlapping category breakdown via directory self_bytes
    let mut cat_map: HashMap<&'static str, u64> = HashMap::new();
    let mut total_scanned_bytes = 0u64;
    for d in &scan.dirs {
        if d.self_bytes == 0 {
            continue;
        }
        let c = classify_directory_general(&d.path_lower);
        *cat_map.entry(c.category).or_insert(0) += d.self_bytes;
        total_scanned_bytes += d.self_bytes;
    }

    let mut categories: Vec<CategoryBreakdown> = cat_map
        .into_iter()
        .map(|(name, bytes)| CategoryBreakdown {
            name: name.to_string(),
            bytes,
            pct_of_scanned: if total_scanned_bytes > 0 {
                (bytes as f64 / total_scanned_bytes as f64) * 100.0
            } else {
                0.0
            },
        })
        .collect();
    categories.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    // Top directories (depth 1..=4, meaningful weight)
    let mut dir_candidates: Vec<&crate::types::DirNode> = scan
        .dirs
        .iter()
        .filter(|d| d.depth >= 1 && d.depth <= 4 && d.total_bytes >= 10 * MB)
        .collect();
    dir_candidates.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));

    let top_dirs: Vec<DirInsight> = dir_candidates
        .iter()
        .take(top_dirs_limit)
        .map(|d| make_dir_insight(d, use_access, &programs))
        .collect();

    // Dormant heavy directories (>= 50 MB, non-critical, older than dormant_days or >= 85% dormant bytes)
    let mut dormant_candidates: Vec<&crate::types::DirNode> = scan
        .dirs
        .iter()
        .filter(|d| {
            if d.depth < 1 || d.depth > 5 || d.total_bytes < 50 * MB {
                return false;
            }
            let c = classify_directory_general(&d.path_lower);
            if c.verdict == Verdict::CriticalDoNotTouch {
                return false;
            }
            let act = if use_access {
                d.newest_write_ts.max(d.newest_access_ts)
            } else {
                d.newest_write_ts
            };
            let dormant_ratio = if d.total_bytes > 0 {
                d.total_dormant_bytes as f64 / d.total_bytes as f64
            } else {
                0.0
            };
            (act > 0 && act < dormant_cutoff) || dormant_ratio >= 0.85
        })
        .collect();
    dormant_candidates.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));

    // Deduplicate nested parent/child in dormant list when parent doesn't add significant extra weight
    let mut dormant_heavy_dirs: Vec<DirInsight> = Vec::new();
    let mut kept_paths: Vec<String> = Vec::new();
    for d in dormant_candidates {
        let is_child_of_kept = kept_paths
            .iter()
            .any(|kp| d.path_lower.starts_with(&(kp.clone() + "\\")));
        if is_child_of_kept {
            continue;
        }
        kept_paths.push(d.path_lower.clone());
        dormant_heavy_dirs.push(make_dir_insight(d, use_access, &programs));
        if dormant_heavy_dirs.len() >= 60 {
            break;
        }
    }

    let mut top_extensions: Vec<(String, ExtStats)> = scan
        .extensions
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    top_extensions.sort_by(|a, b| b.1.bytes.cmp(&a.1.bytes));
    top_extensions.truncate(50);

    AuditReport {
        scan,
        installed_programs: programs,
        prefetch_apps,
        prefetch_accessible,
        findings: rule_summary.findings,
        safe_reclaim_bytes: rule_summary.safe_reclaim_bytes,
        conditional_reclaim_bytes: rule_summary.conditional_reclaim_bytes,
        critical_bytes: rule_summary.critical_bytes,
        top_dirs,
        dormant_heavy_dirs,
        top_files,
        categories,
        top_extensions,
    }
}

fn make_dir_insight(
    d: &crate::types::DirNode,
    use_access: bool,
    programs: &[InstalledProgram],
) -> DirInsight {
    let c = classify_directory_general(&d.path_lower);
    let act = if use_access {
        d.newest_write_ts.max(d.newest_access_ts)
    } else {
        d.newest_write_ts
    };
    let dormant_ratio = if d.total_bytes > 0 {
        d.total_dormant_bytes as f64 / d.total_bytes as f64
    } else {
        0.0
    };
    DirInsight {
        path: d.path.clone(),
        bytes: d.total_bytes,
        logical_bytes: d.total_logical_bytes,
        cloud_bytes: d.total_cloud_bytes,
        file_count: d.total_files,
        last_activity_ts: act,
        dormant_ratio,
        verdict: c.verdict,
        category: c.category.to_string(),
        note: c.note.to_string(),
        installed_program: match_installed_program(&d.path_lower, programs),
        depth: d.depth,
    }
}
