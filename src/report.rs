use crate::types::{
    format_age_fr, format_bytes, format_unix_date, AuditReport, Verdict,
};
use crate::win32::{IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

fn verdict_ansi(v: Verdict, ansi: bool) -> &'static str {
    if !ansi {
        return v.label_fr();
    }
    match v {
        Verdict::SafeToDelete => "\x1b[92m[SUR / INUTILE]\x1b[0m",
        Verdict::ConditionalReview => "\x1b[93m[A VERIFIER]\x1b[0m",
        Verdict::UserData => "\x1b[96m[DONNEES PERSO]\x1b[0m",
        Verdict::CriticalDoNotTouch => "\x1b[91m[CRITIQUE / NE PAS TOUCHER]\x1b[0m",
    }
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    if max_chars <= 5 {
        return chars.into_iter().take(max_chars).collect();
    }
    let head = (max_chars - 3) / 2;
    let tail = max_chars - 3 - head;
    let left: String = chars[..head].iter().collect();
    let right: String = chars[chars.len() - tail..].iter().collect();
    format!("{}...{}", left, right)
}

pub fn print_terminal_report(report: &AuditReport, top_n: usize, ansi: bool) {
    let bold = if ansi { "\x1b[1m" } else { "" };
    let dim = if ansi { "\x1b[2m" } else { "" };
    let reset = if ansi { "\x1b[0m" } else { "" };
    let cyan = if ansi { "\x1b[96m" } else { "" };
    let green = if ansi { "\x1b[92m" } else { "" };
    let yellow = if ansi { "\x1b[93m" } else { "" };
    let red = if ansi { "\x1b[91m" } else { "" };

    let root_node = &report.scan.dirs[0];
    println!();
    println!(
        "{}=== AUDIT LECTURE SEULE DISQUE {} ==={}",
        bold, report.scan.root_path, reset
    );
    println!(
        "Duree scan: {:.2} s | Mode: {} | Dossiers: {} | Fichiers locaux: {}",
        report.scan.elapsed_ms as f64 / 1000.0,
        if report.scan.is_elevated {
            "Administrateur (complet)"
        } else {
            "Utilisateur standard (lancer en Admin pour acces Windows\\Prefetch/System)"
        },
        root_node.total_dirs + 1,
        root_node.total_files
    );

    if let Some(ref ds) = report.scan.disk_space {
        let pct = if ds.total_bytes > 0 {
            (ds.used_bytes as f64 / ds.total_bytes as f64) * 100.0
        } else {
            0.0
        };
        println!(
            "Capacite volume: {} | Utilise: {} ({:.1}%) | Libre: {}",
            format_bytes(ds.total_bytes),
            format_bytes(ds.used_bytes),
            pct,
            format_bytes(ds.free_bytes)
        );
    }
    println!(
        "Total local scanne: {} (logique: {}) | Cloud-only (OneDrive/hors-ligne): {} ({} fichiers)",
        format_bytes(root_node.total_bytes),
        format_bytes(root_node.total_logical_bytes),
        format_bytes(root_node.total_cloud_bytes),
        root_node.total_cloud_files
    );
    if report.scan.hardlink_dedup_enabled {
        println!(
            "Deduplication hardlinks (--exact): {} ignores en double",
            format_bytes(report.scan.hardlink_dedup_saved_bytes)
        );
    }
    println!(
        "Politique LastAccess NTFS: {}",
        report.scan.last_access_policy.description_fr()
    );
    if report.scan.access_error_count > 0 || report.scan.reparse_skipped_count > 0 {
        println!(
            "{}Acces refuses: {} dossiers | Jonctions/Symlinks ignores (anti-boucle): {}{}",
            dim,
            report.scan.access_error_count,
            report.scan.reparse_skipped_count,
            reset
        );
    }

    println!();
    println!("{}--- 1. SYNTHESE DES GAINS POTENTIELS ---{}", bold, reset);
    println!(
        "  {}SUR / INUTILE (nettoyage sans risque){} : {}",
        green,
        reset,
        format_bytes(report.safe_reclaim_bytes)
    );
    println!(
        "  {}A VERIFIER (hibernation, telechargements, VM/WSL, jeux, builds dormants){} : {}",
        yellow,
        reset,
        format_bytes(report.conditional_reclaim_bytes)
    );
    println!(
        "  {}CRITIQUE / NE PAS TOUCHER (OS, pilotes, WinSxS, MSI, pagefile){} : {}",
        red,
        reset,
        format_bytes(report.critical_bytes)
    );

    println!();
    println!("{}--- 2. ACTIVITE ET FREQUENCE D'USAGE ---{}", bold, reset);
    let act = &report.scan.activity;
    println!(
        "  Actif (<= 30 jours)      : {:>10} ({} fichiers)",
        format_bytes(act.active_30d_bytes),
        act.active_30d_files
    );
    println!(
        "  Recent (31 - 90 jours)   : {:>10} ({} fichiers)",
        format_bytes(act.recent_90d_bytes),
        act.recent_90d_files
    );
    println!(
        "  Dormant (91 - 365 jours) : {:>10} ({} fichiers)",
        format_bytes(act.dormant_180_365d_bytes),
        act.dormant_180_365d_files
    );
    println!(
        "  Inactif (> 1 an)         : {:>10} ({} fichiers)",
        format_bytes(act.stale_over_1y_bytes),
        act.stale_over_1y_files
    );

    if report.prefetch_accessible && !report.prefetch_apps.is_empty() {
        println!();
        println!(
            "{}  Programmes executes recemment (Windows Prefetch, top 12):{}",
            cyan, reset
        );
        for app in report.prefetch_apps.iter().take(12) {
            println!(
                "    - {:<32} | Dernier lancement: {} ({}) | Variantes: {}",
                truncate_middle(&app.exe_name, 32),
                format_unix_date(app.last_run_ts),
                format_age_fr(report.scan.scan_ts, app.last_run_ts),
                app.pf_count
            );
        }
    } else if !report.scan.is_elevated {
        println!(
            "  {}Note: Windows\\Prefetch inaccessible sans droits Administrateur.{}",
            dim, reset
        );
    } else {
        println!(
            "  {}Note: Aucune trace Windows\\Prefetch exploitable (service desactive ou acces restreint).{}",
            dim, reset
        );
    }

    println!();
    println!(
        "{}--- 3. RECOMMANDATIONS PRINCIPALES (TOP {}) ---{}",
        bold,
        top_n.min(report.findings.len()),
        reset
    );
    for f in report.findings.iter().take(top_n) {
        println!(
            "  {} {:>10} | {} | Age: {}",
            verdict_ansi(f.verdict, ansi),
            format_bytes(f.bytes),
            f.path,
            format_age_fr(report.scan.scan_ts, f.last_activity_ts)
        );
        println!("     {}Raison:{} {}", dim, reset, f.why);
        println!("     {}Action:{} {}", dim, reset, f.action);
    }

    println!();
    println!(
        "{}--- 4. PLUS GROS DOSSIERS DORMANTS (> 180j ou >= 85% inactifs, top 15) ---{}",
        bold, reset
    );
    if report.dormant_heavy_dirs.is_empty() {
        println!("  Aucun gros dossier dormant non-critique detecte.");
    } else {
        for d in report.dormant_heavy_dirs.iter().take(15) {
            println!(
                "  {:>10} ({:>3.0}% inactif) | {:<18} | {} | {}",
                format_bytes(d.bytes),
                d.dormant_ratio * 100.0,
                d.category,
                format_age_fr(report.scan.scan_ts, d.last_activity_ts),
                d.path
            );
        }
    }

    println!();
    println!(
        "{}--- 5. TOP {} DOSSIERS LES PLUS LOURDS ---{}",
        bold,
        top_n.min(report.top_dirs.len()),
        reset
    );
    for d in report.top_dirs.iter().take(top_n) {
        println!(
            "  {:>10} | {} | {:<18} | {}",
            format_bytes(d.bytes),
            verdict_ansi(d.verdict, ansi),
            d.category,
            d.path
        );
    }

    println!();
    println!(
        "{}--- 6. TOP {} FICHIERS INDIVIDUELS LES PLUS LOURDS ---{}",
        bold,
        top_n.min(report.top_files.len()),
        reset
    );
    for f in report.top_files.iter().take(top_n) {
        println!(
            "  {:>10} | {} | {} | {}",
            format_bytes(f.bytes),
            verdict_ansi(f.verdict, ansi),
            format_age_fr(report.scan.scan_ts, f.last_activity_ts),
            f.path
        );
    }

    println!();
    println!("{}--- 7. TOP 15 EXTENSIONS PAR ESPACE OCCUPE ---{}", bold, reset);
    for (ext, stats) in report.top_extensions.iter().take(15) {
        println!(
            "  {:<14} : {:>10} | {:>8} fichiers | Dormant: {}",
            ext,
            format_bytes(stats.bytes),
            stats.count,
            format_bytes(stats.dormant_bytes)
        );
    }
    println!();
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn build_report_json(report: &AuditReport) -> String {
    let mut s = String::with_capacity(128 * 1024);
    let root = &report.scan.dirs[0];
    s.push_str("{\n");
    s.push_str(&format!("  \"root\": {},\n", escape_json(&report.scan.root_path)));
    s.push_str(&format!("  \"scan_ts\": {},\n", report.scan.scan_ts));
    s.push_str(&format!("  \"elapsed_ms\": {},\n", report.scan.elapsed_ms));
    s.push_str(&format!("  \"is_elevated\": {},\n", report.scan.is_elevated));
    s.push_str(&format!(
        "  \"last_access_policy\": {},\n",
        escape_json(report.scan.last_access_policy.description_fr())
    ));
    s.push_str(&format!(
        "  \"last_access_active\": {},\n",
        report.scan.last_access_policy.is_active()
    ));
    if let Some(ref ds) = report.scan.disk_space {
        s.push_str(&format!(
            "  \"disk\": {{\"total\": {}, \"used\": {}, \"free\": {}}},\n",
            ds.total_bytes, ds.used_bytes, ds.free_bytes
        ));
    } else {
        s.push_str("  \"disk\": null,\n");
    }
    s.push_str(&format!(
        "  \"scanned\": {{\"local_bytes\": {}, \"logical_bytes\": {}, \"cloud_bytes\": {}, \"files\": {}, \"cloud_files\": {}, \"dirs\": {}, \"access_errors\": {}, \"reparses_skipped\": {}, \"hardlink_dedup_enabled\": {}, \"hardlink_saved\": {}}},\n",
        root.total_bytes,
        root.total_logical_bytes,
        root.total_cloud_bytes,
        root.total_files,
        root.total_cloud_files,
        root.total_dirs + 1,
        report.scan.access_error_count,
        report.scan.reparse_skipped_count,
        report.scan.hardlink_dedup_enabled,
        report.scan.hardlink_dedup_saved_bytes
    ));
    s.push_str(&format!(
        "  \"totals\": {{\"safe\": {}, \"conditional\": {}, \"critical\": {}}},\n",
        report.safe_reclaim_bytes, report.conditional_reclaim_bytes, report.critical_bytes
    ));
    let a = &report.scan.activity;
    s.push_str(&format!(
        "  \"activity\": {{\"active_30d_bytes\": {}, \"active_30d_files\": {}, \"recent_90d_bytes\": {}, \"recent_90d_files\": {}, \"dormant_bytes\": {}, \"dormant_files\": {}, \"stale_1y_bytes\": {}, \"stale_1y_files\": {}}},\n",
        a.active_30d_bytes,
        a.active_30d_files,
        a.recent_90d_bytes,
        a.recent_90d_files,
        a.dormant_180_365d_bytes,
        a.dormant_180_365d_files,
        a.stale_over_1y_bytes,
        a.stale_over_1y_files
    ));

    // Findings
    s.push_str("  \"findings\": [\n");
    for (i, f) in report.findings.iter().enumerate() {
        let comma = if i + 1 < report.findings.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"rule_id\": {}, \"verdict\": {}, \"verdict_label\": {}, \"category\": {}, \"title\": {}, \"path\": {}, \"bytes\": {}, \"logical_bytes\": {}, \"files\": {}, \"last_activity_ts\": {}, \"age\": {}, \"why\": {}, \"action\": {}, \"installed_match\": {}}}{}\n",
            escape_json(f.rule_id),
            escape_json(f.verdict.code()),
            escape_json(f.verdict.label_fr()),
            escape_json(&f.category),
            escape_json(&f.title),
            escape_json(&f.path),
            f.bytes,
            f.logical_bytes,
            f.file_count,
            f.last_activity_ts,
            escape_json(&format_age_fr(report.scan.scan_ts, f.last_activity_ts)),
            escape_json(&f.why),
            escape_json(&f.action),
            f.installed_match.as_ref().map(|m| escape_json(m)).unwrap_or_else(|| "null".to_string()),
            comma
        ));
    }
    s.push_str("  ],\n");

    // Top dirs
    s.push_str("  \"top_dirs\": [\n");
    for (i, d) in report.top_dirs.iter().enumerate() {
        let comma = if i + 1 < report.top_dirs.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"path\": {}, \"bytes\": {}, \"logical_bytes\": {}, \"cloud_bytes\": {}, \"depth\": {}, \"files\": {}, \"last_activity_ts\": {}, \"age\": {}, \"dormant_pct\": {:.1}, \"verdict\": {}, \"verdict_label\": {}, \"category\": {}, \"note\": {}, \"installed\": {}}}{}\n",
            escape_json(&d.path),
            d.bytes,
            d.logical_bytes,
            d.cloud_bytes,
            d.depth,
            d.file_count,
            d.last_activity_ts,
            escape_json(&format_age_fr(report.scan.scan_ts, d.last_activity_ts)),
            d.dormant_ratio * 100.0,
            escape_json(d.verdict.code()),
            escape_json(d.verdict.label_fr()),
            escape_json(&d.category),
            escape_json(&d.note),
            d.installed_program.as_ref().map(|m| escape_json(m)).unwrap_or_else(|| "null".to_string()),
            comma
        ));
    }
    s.push_str("  ],\n");

    // Dormant heavy dirs
    s.push_str("  \"dormant_dirs\": [\n");
    for (i, d) in report.dormant_heavy_dirs.iter().enumerate() {
        let comma = if i + 1 < report.dormant_heavy_dirs.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"path\": {}, \"bytes\": {}, \"logical_bytes\": {}, \"depth\": {}, \"files\": {}, \"last_activity_ts\": {}, \"age\": {}, \"dormant_pct\": {:.1}, \"verdict\": {}, \"verdict_label\": {}, \"category\": {}, \"note\": {}, \"installed\": {}}}{}\n",
            escape_json(&d.path),
            d.bytes,
            d.logical_bytes,
            d.depth,
            d.file_count,
            d.last_activity_ts,
            escape_json(&format_age_fr(report.scan.scan_ts, d.last_activity_ts)),
            d.dormant_ratio * 100.0,
            escape_json(d.verdict.code()),
            escape_json(d.verdict.label_fr()),
            escape_json(&d.category),
            escape_json(&d.note),
            d.installed_program.as_ref().map(|m| escape_json(m)).unwrap_or_else(|| "null".to_string()),
            comma
        ));
    }
    s.push_str("  ],\n");

    // Top files
    s.push_str("  \"top_files\": [\n");
    for (i, f) in report.top_files.iter().enumerate() {
        let comma = if i + 1 < report.top_files.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"path\": {}, \"bytes\": {}, \"logical_bytes\": {}, \"last_activity_ts\": {}, \"age\": {}, \"verdict\": {}, \"verdict_label\": {}, \"category\": {}, \"note\": {}, \"flags\": {}}}{}\n",
            escape_json(&f.path),
            f.bytes,
            f.logical_bytes,
            f.last_activity_ts,
            escape_json(&format_age_fr(report.scan.scan_ts, f.last_activity_ts)),
            escape_json(f.verdict.code()),
            escape_json(f.verdict.label_fr()),
            escape_json(&f.category),
            escape_json(&f.note),
            escape_json(&f.flags),
            comma
        ));
    }
    s.push_str("  ],\n");

    // Prefetch apps
    s.push_str(&format!("  \"prefetch_accessible\": {},\n", report.prefetch_accessible));
    s.push_str("  \"prefetch_apps\": [\n");
    let pf_limit = report.prefetch_apps.len().min(120);
    for (i, a) in report.prefetch_apps.iter().take(pf_limit).enumerate() {
        let comma = if i + 1 < pf_limit { "," } else { "" };
        s.push_str(&format!(
            "    {{\"exe\": {}, \"last_run\": {}, \"age\": {}, \"first_seen\": {}, \"variants\": {}}}{}\n",
            escape_json(&a.exe_name),
            escape_json(&format_unix_date(a.last_run_ts)),
            escape_json(&format_age_fr(report.scan.scan_ts, a.last_run_ts)),
            escape_json(&format_unix_date(a.first_seen_ts)),
            a.pf_count,
            comma
        ));
    }
    s.push_str("  ],\n");

    // Categories
    s.push_str("  \"categories\": [\n");
    for (i, c) in report.categories.iter().enumerate() {
        let comma = if i + 1 < report.categories.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"name\": {}, \"bytes\": {}, \"pct\": {:.2}}}{}\n",
            escape_json(&c.name),
            c.bytes,
            c.pct_of_scanned,
            comma
        ));
    }
    s.push_str("  ],\n");

    // Extensions
    s.push_str("  \"extensions\": [\n");
    for (i, (ext, st)) in report.top_extensions.iter().enumerate() {
        let comma = if i + 1 < report.top_extensions.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"ext\": {}, \"bytes\": {}, \"count\": {}, \"dormant_bytes\": {}}}{}\n",
            escape_json(ext),
            st.bytes,
            st.count,
            st.dormant_bytes,
            comma
        ));
    }
    s.push_str("  ],\n");

    // Installed programs
    s.push_str("  \"installed_programs\": [\n");
    let prog_limit = report.installed_programs.len().min(1000);
    for (i, p) in report.installed_programs.iter().take(prog_limit).enumerate() {
        let comma = if i + 1 < prog_limit { "," } else { "" };
        s.push_str(&format!(
            "    {{\"name\": {}, \"publisher\": {}, \"location\": {}, \"install_date\": {}, \"reg_updated\": {}, \"est_bytes\": {}}}{}\n",
            escape_json(&p.name),
            escape_json(&p.publisher),
            escape_json(&p.install_location),
            escape_json(&p.install_date),
            escape_json(&format_unix_date(p.last_registry_write)),
            p.estimated_kb * 1024,
            comma
        ));
    }
    s.push_str("  ],\n");

    // Reparse points skipped
    s.push_str("  \"reparses\": [\n");
    for (i, r) in report.scan.reparse_skipped.iter().enumerate() {
        let comma = if i + 1 < report.scan.reparse_skipped.len() { "," } else { "" };
        let kind = match r.tag {
            IO_REPARSE_TAG_MOUNT_POINT => "Jonction (Mount Point)",
            IO_REPARSE_TAG_SYMLINK => "Lien symbolique (Symlink)",
            _ => "Reparse point",
        };
        s.push_str(&format!(
            "    {{\"path\": {}, \"kind\": {}, \"tag\": {}}}{}\n",
            escape_json(&r.path),
            escape_json(kind),
            r.tag,
            comma
        ));
    }
    s.push_str("  ],\n");

    // Access errors & reparses
    s.push_str("  \"access_errors\": [\n");
    for (i, e) in report.scan.access_errors.iter().enumerate() {
        let comma = if i + 1 < report.scan.access_errors.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"path\": {}, \"code\": {}}}{}\n",
            escape_json(&e.path),
            e.code,
            comma
        ));
    }
    s.push_str("  ]\n}\n");
    s
}

pub fn write_json_report(report: &AuditReport, path: &Path) -> std::io::Result<()> {
    let json = build_report_json(report);
    let file = File::create(path)?;
    let mut w = BufWriter::new(file);
    w.write_all(json.as_bytes())?;
    w.flush()
}

pub fn write_html_report(report: &AuditReport, path: &Path) -> std::io::Result<()> {
    let json_data = build_report_json(report).replace("</script>", "<\\/script>");
    let html = HTML_TEMPLATE.replace("__REPORT_JSON__", &json_data);
    let file = File::create(path)?;
    let mut w = BufWriter::new(file);
    w.write_all(html.as_bytes())?;
    w.flush()
}

const HTML_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Audit Disque Windows - Analyse Lecture Seule</title>
<style>
  :root {
    --bg: #0f131a;
    --card: #171c26;
    --card2: #1e2533;
    --border: #2a3345;
    --text: #e6ecf5;
    --muted: #93a1b8;
    --safe: #22c55e;
    --safe-bg: rgba(34,197,94,.14);
    --cond: #f59e0b;
    --cond-bg: rgba(245,158,11,.14);
    --crit: #ef4444;
    --crit-bg: rgba(239,68,68,.14);
    --user: #38bdf8;
    --user-bg: rgba(56,189,248,.14);
    --accent: #60a5fa;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.45;
  }
  .wrap { max-width: 1400px; margin: 0 auto; padding: 20px; }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 18px;
  }
  h1 { margin: 0; font-size: 22px; font-weight: 700; }
  .meta { color: var(--muted); font-size: 13px; }
  .kpis {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 12px; margin-bottom: 18px;
  }
  .kpi {
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px;
  }
  .kpi .lbl { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .kpi .val { font-size: 22px; font-weight: 700; margin-top: 4px; }
  .kpi .sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .kpi.safe .val { color: var(--safe); }
  .kpi.cond .val { color: var(--cond); }
  .kpi.crit .val { color: var(--crit); }
  .bars-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr));
    gap: 14px; margin-bottom: 20px;
  }
  .panel {
    background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
  }
  .panel h2 { margin: 0 0 10px; font-size: 15px; font-weight: 600; }
  .tabs {
    display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px;
    border-bottom: 1px solid var(--border); padding-bottom: 10px;
  }
  .tab {
    background: var(--card); color: var(--muted); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 14px; cursor: pointer; font-size: 13px; font-weight: 600;
  }
  .tab.active { background: var(--accent); color: #08101c; border-color: var(--accent); }
  .controls {
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 14px;
  }
  input[type="search"] {
    background: var(--card); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 12px; min-width: 280px; font-size: 13px;
  }
  .pill {
    background: var(--card); color: var(--muted); border: 1px solid var(--border);
    border-radius: 999px; padding: 6px 12px; cursor: pointer; font-size: 12px; font-weight: 600;
  }
  .pill.active { border-color: var(--accent); color: var(--text); background: var(--card2); }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 11px; font-weight: 700; white-space: nowrap;
  }
  .badge.safe { background: var(--safe-bg); color: var(--safe); }
  .badge.conditional { background: var(--cond-bg); color: var(--cond); }
  .badge.critical { background: var(--crit-bg); color: var(--crit); }
  .badge.userdata { background: var(--user-bg); color: var(--user); }
  .finding-card {
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px; margin-bottom: 10px;
  }
  .finding-top {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px;
  }
  .finding-title { font-weight: 700; font-size: 15px; }
  .finding-size { font-weight: 700; font-size: 16px; }
  .path-row {
    display: flex; align-items: center; gap: 8px; margin: 6px 0;
    font-family: Consolas, "Cascadia Mono", monospace; font-size: 12px; color: #cbd5e1;
    word-break: break-all;
  }
  .copy-btn {
    background: var(--card2); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 3px 8px; font-size: 11px; cursor: pointer; flex-shrink: 0;
  }
  .copy-btn:hover { border-color: var(--accent); }
  .why { font-size: 13px; color: #d5deeb; margin-top: 6px; }
  .act { font-size: 12px; color: var(--accent); margin-top: 4px; font-weight: 600; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-size: 12px; text-transform: uppercase; position: sticky; top: 0; background: var(--card); }
  tr:hover td { background: rgba(255,255,255,.02); }
  .mono { font-family: Consolas, "Cascadia Mono", monospace; font-size: 12px; word-break: break-all; }
  .bar-bg { width: 100%; height: 8px; background: #0b0e14; border-radius: 999px; overflow: hidden; margin-top: 4px; }
  .bar-fill { height: 100%; background: var(--accent); }
  .row-flex { display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 6px; }
  .banner {
    background: rgba(245,158,11,.12); border: 1px solid rgba(245,158,11,.4);
    color: #fde68a; border-radius: 8px; padding: 10px 14px; font-size: 13px; margin-bottom: 16px;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1 id="hdr-title">Audit Disque</h1>
      <div class="meta" id="hdr-meta"></div>
    </div>
    <div class="meta">Mode 100% lecture seule - Aucune modification effectuee sur le disque</div>
  </header>

  <div id="admin-banner"></div>
  <div class="kpis" id="kpis"></div>

  <div class="bars-grid">
    <div class="panel">
      <h2>Repartition par activite (dernier usage/modification)</h2>
      <div id="activity-bars"></div>
    </div>
    <div class="panel">
      <h2>Repartition par categorie</h2>
      <div id="category-bars"></div>
    </div>
  </div>

  <div class="tabs">
    <button class="tab active" data-tab="findings">Recommandations de Tri</button>
    <button class="tab" data-tab="dirs">Gros Dossiers</button>
    <button class="tab" data-tab="dormant">Dossiers Dormants</button>
    <button class="tab" data-tab="files">Gros Fichiers</button>
    <button class="tab" data-tab="usage">Programmes & Prefetch</button>
    <button class="tab" data-tab="exts">Extensions</button>
    <button class="tab" data-tab="diag">Diagnostic & Acces</button>
  </div>

  <div class="controls" id="controls">
    <input type="search" id="search" placeholder="Filtrer par chemin, nom, logiciel, explication...">
    <button class="pill active" data-verdict="all">Tous</button>
    <button class="pill" data-verdict="safe">SUR / INUTILE</button>
    <button class="pill" data-verdict="conditional">A VERIFIER</button>
    <button class="pill" data-verdict="critical">CRITIQUE</button>
    <button class="pill" data-verdict="userdata">DONNEES PERSO</button>
  </div>

  <div id="content"></div>
</div>

<script>
const DATA = __REPORT_JSON__;

function fmtBytes(b) {
  if (b >= 1099511627776) return (b / 1099511627776).toFixed(2) + " To";
  if (b >= 1073741824) return (b / 1073741824).toFixed(2) + " Go";
  if (b >= 1048576) return (b / 1048576).toFixed(1) + " Mo";
  if (b >= 1024) return (b / 1024).toFixed(0) + " Ko";
  return b + " o";
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function copyPath(p, btn) {
  navigator.clipboard.writeText(p).then(() => {
    const old = btn.textContent;
    btn.textContent = "Copie";
    setTimeout(() => btn.textContent = old, 1000);
  });
}

let currentTab = "findings";
let currentVerdict = "all";
let searchQuery = "";

function renderHeader() {
  document.getElementById("hdr-title").textContent = "Audit Disque " + DATA.root;
  document.getElementById("hdr-meta").textContent =
    `Scan en ${(DATA.elapsed_ms / 1000).toFixed(2)}s | ${DATA.scanned.dirs} dossiers | ${DATA.scanned.files.toLocaleString("fr-FR")} fichiers locaux | Mode: ${DATA.is_elevated ? "Administrateur" : "Standard"}`;

  const warnings = [];
  if (!DATA.is_elevated) {
    warnings.push("Lance sans droits Administrateur : C:\\Windows\\Prefetch et certains dossiers systeme proteges n'ont pas pu etre inspectes (" + DATA.scanned.access_errors + " dossiers refuses).");
  }
  if (!DATA.last_access_active) {
    warnings.push("Suivi NTFS LastAccess desactive par Windows : l'anciennete s'appuie sur la date de modification (LastWrite) et Prefetch.");
  }
  if (DATA.scanned.cloud_bytes > 0) {
    warnings.push(`${fmtBytes(DATA.scanned.cloud_bytes)} (${DATA.scanned.cloud_files} fichiers) sont uniquement dans le Cloud (OneDrive/hors-ligne) et ne consomment pas votre SSD C:.`);
  }
  document.getElementById("admin-banner").innerHTML = warnings.length
    ? `<div class="banner">${warnings.map(esc).join("<br>")}</div>` : "";

  const diskUsed = DATA.disk ? `${fmtBytes(DATA.disk.used)} / ${fmtBytes(DATA.disk.total)}` : fmtBytes(DATA.scanned.local_bytes);
  const diskFree = DATA.disk ? `Libre : ${fmtBytes(DATA.disk.free)}` : "";
  document.getElementById("kpis").innerHTML = `
    <div class="kpi"><div class="lbl">Espace Disque Utilise</div><div class="val">${esc(diskUsed)}</div><div class="sub">${esc(diskFree)}</div></div>
    <div class="kpi"><div class="lbl">Total Scanne Local</div><div class="val">${fmtBytes(DATA.scanned.local_bytes)}</div><div class="sub">Logique: ${fmtBytes(DATA.scanned.logical_bytes)}</div></div>
    <div class="kpi safe"><div class="lbl">Recuperable Sur</div><div class="val">${fmtBytes(DATA.totals.safe)}</div><div class="sub">Caches, temps, dumps, pilotes extraits</div></div>
    <div class="kpi cond"><div class="lbl">A Verifier (Conditionnel)</div><div class="val">${fmtBytes(DATA.totals.conditional)}</div><div class="sub">Hibernation, Telechargements, VM, Jeux, Builds</div></div>
    <div class="kpi crit"><div class="lbl">Critique (OS / Pilotes / MSI)</div><div class="val">${fmtBytes(DATA.totals.critical)}</div><div class="sub">Ne pas supprimer manuellement</div></div>
  `;

  const tot = Math.max(1, DATA.scanned.local_bytes);
  const acts = [
    ["Actif (<= 30j)", DATA.activity.active_30d_bytes, "#22c55e"],
    ["Recent (31 - 90j)", DATA.activity.recent_90d_bytes, "#38bdf8"],
    ["Dormant (91 - 365j)", DATA.activity.dormant_bytes, "#f59e0b"],
    ["Inactif (> 1 an)", DATA.activity.stale_1y_bytes, "#ef4444"],
  ];
  document.getElementById("activity-bars").innerHTML = acts.map(([lbl, b, col]) => {
    const pct = (b / tot) * 100;
    return `<div style="margin-bottom:8px">
      <div class="row-flex"><span>${lbl}</span><span>${fmtBytes(b)} (${pct.toFixed(1)}%)</span></div>
      <div class="bar-bg"><div class="bar-fill" style="width:${Math.min(100, pct).toFixed(1)}%;background:${col}"></div></div>
    </div>`;
  }).join("");

  document.getElementById("category-bars").innerHTML = DATA.categories.slice(0, 8).map(c => `
    <div style="margin-bottom:8px">
      <div class="row-flex"><span>${esc(c.name)}</span><span>${fmtBytes(c.bytes)} (${c.pct.toFixed(1)}%)</span></div>
      <div class="bar-bg"><div class="bar-fill" style="width:${Math.min(100, c.pct).toFixed(1)}%"></div></div>
    </div>`).join("");
}

function matchesFilter(verdict, text) {
  if (currentVerdict !== "all" && verdict !== currentVerdict) return false;
  if (!searchQuery) return true;
  return text.toLowerCase().includes(searchQuery);
}

function renderContent() {
  const el = document.getElementById("content");
  const showFilters = ["findings", "dirs", "dormant", "files"].includes(currentTab);
  document.getElementById("controls").style.display = showFilters ? "flex" : "none";

  if (currentTab === "findings") {
    const list = DATA.findings.filter(f =>
      matchesFilter(f.verdict, `${f.title} ${f.path} ${f.category} ${f.why} ${f.action} ${f.installed_match || ""}`)
    );
    el.innerHTML = list.map(f => `
      <div class="finding-card">
        <div class="finding-top">
          <div>
            <span class="badge ${esc(f.verdict)}">${esc(f.verdict_label)}</span>
            <span class="finding-title" style="margin-left:8px">${esc(f.title)}</span>
            <span class="meta" style="margin-left:8px">(${esc(f.category)} | Activite: ${esc(f.age)})</span>
          </div>
          <div class="finding-size">${fmtBytes(f.bytes)}</div>
        </div>
        <div class="path-row">
          <span>${esc(f.path)}</span>
          <button class="copy-btn" onclick='copyPath(${JSON.stringify(f.path)}, this)'>Copier</button>
        </div>
        <div class="why">${esc(f.why)}${f.installed_match ? ` <strong>[Logiciel: ${esc(f.installed_match)}]</strong>` : ""}</div>
        <div class="act">Action recommandee : ${esc(f.action)}</div>
      </div>`).join("") || `<div class="panel">Aucun element correspondant au filtre.</div>`;
    return;
  }

  if (currentTab === "dirs" || currentTab === "dormant") {
    const src = currentTab === "dirs" ? DATA.top_dirs : DATA.dormant_dirs;
    const list = src.filter(d => matchesFilter(d.verdict, `${d.path} ${d.category} ${d.note} ${d.installed || ""}`));
    const maxB = Math.max(1, list[0]?.bytes || 1);
    el.innerHTML = `<div class="panel" style="overflow:auto"><table>
      <thead><tr><th>Taille</th><th>Verdict</th><th>Categorie</th><th>Derniere activite</th><th>% Dormant</th><th>Chemin & Info</th></tr></thead>
      <tbody>${list.map(d => `<tr>
        <td><strong>${fmtBytes(d.bytes)}</strong><div class="bar-bg"><div class="bar-fill" style="width:${(d.bytes/maxB*100).toFixed(1)}%"></div></div></td>
        <td><span class="badge ${esc(d.verdict)}">${esc(d.verdict_label)}</span></td>
        <td>${esc(d.category)}</td>
        <td>${esc(d.age)}</td>
        <td>${d.dormant_pct.toFixed(0)}%</td>
        <td><div class="mono">${esc(d.path)}</div><div class="meta">${esc(d.note)}${d.installed ? " | App: " + esc(d.installed) : ""}</div></td>
      </tr>`).join("")}</tbody></table></div>`;
    return;
  }

  if (currentTab === "files") {
    const list = DATA.top_files.filter(f => matchesFilter(f.verdict, `${f.path} ${f.category} ${f.note}`));
    el.innerHTML = `<div class="panel" style="overflow:auto"><table>
      <thead><tr><th>Sur disque</th><th>Verdict</th><th>Categorie</th><th>Derniere activite</th><th>Attributs</th><th>Chemin</th></tr></thead>
      <tbody>${list.map(f => `<tr>
        <td><strong>${fmtBytes(f.bytes)}</strong>${f.logical_bytes !== f.bytes ? `<div class="meta">Logique: ${fmtBytes(f.logical_bytes)}</div>` : ""}</td>
        <td><span class="badge ${esc(f.verdict)}">${esc(f.verdict_label)}</span></td>
        <td>${esc(f.category)}</td>
        <td>${esc(f.age)}</td>
        <td>${esc(f.flags)}</td>
        <td><div class="mono">${esc(f.path)}</div><div class="meta">${esc(f.note)}</div></td>
      </tr>`).join("")}</tbody></table></div>`;
    return;
  }

  if (currentTab === "usage") {
    const pfHtml = DATA.prefetch_accessible
      ? `<table><thead><tr><th>Executable</th><th>Dernier lancement</th><th>Age</th><th>Premier suivi</th><th>Variantes</th></tr></thead><tbody>` +
        DATA.prefetch_apps.map(a => `<tr><td><strong>${esc(a.exe)}</strong></td><td>${esc(a.last_run)}</td><td>${esc(a.age)}</td><td>${esc(a.first_seen)}</td><td>${a.variants}</td></tr>`).join("") +
        `</tbody></table>`
      : `<div class="banner">Windows\\Prefetch inaccessible sans droits Administrateur. Relancez en Admin pour voir la frequence d'execution des programmes.</div>`;

    const appsHtml = `<table><thead><tr><th>Programme installe</th><th>Editeur</th><th>Dossier</th><th>Date</th><th>Taille est.</th></tr></thead><tbody>` +
      DATA.installed_programs.map(p => `<tr><td><strong>${esc(p.name)}</strong></td><td>${esc(p.publisher)}</td><td class="mono">${esc(p.location || "-")}</td><td>${esc(p.install_date || "-")}</td><td>${p.est_bytes ? fmtBytes(p.est_bytes) : "-"}</td></tr>`).join("") +
      `</tbody></table>`;

    el.innerHTML = `
      <div class="panel" style="margin-bottom:16px"><h2>Historique d'execution recent (Windows Prefetch)</h2>${pfHtml}</div>
      <div class="panel"><h2>Programmes declares dans le registre Windows (${DATA.installed_programs.length})</h2>${appsHtml}</div>`;
    return;
  }

  if (currentTab === "exts") {
    el.innerHTML = `<div class="panel"><h2>Top Extensions par taille</h2><table>
      <thead><tr><th>Extension</th><th>Taille totale</th><th>Nombre de fichiers</th><th>Espace dormant (&gt;180j)</th></tr></thead>
      <tbody>${DATA.extensions.map(e => `<tr><td><strong>${esc(e.ext)}</strong></td><td>${fmtBytes(e.bytes)}</td><td>${e.count.toLocaleString("fr-FR")}</td><td>${fmtBytes(e.dormant_bytes)}</td></tr>`).join("")}</tbody></table></div>`;
    return;
  }

  if (currentTab === "diag") {
    el.innerHTML = `<div class="panel">
      <h2>Diagnostic technique</h2>
      <p class="meta">Politique NTFS LastAccess : ${esc(DATA.last_access_policy)}</p>
      <p class="meta">Jonctions/Symlinks ignores (anti-boucle infinie) : ${DATA.scanned.reparses_skipped}</p>
      <p class="meta">Dossiers en acces refuse : ${DATA.scanned.access_errors}</p>
      <h3 style="font-size:14px;margin-top:16px">Erreurs d'acces</h3>
      <table><thead><tr><th>Dossier inaccessible</th><th>Code erreur Win32</th></tr></thead><tbody>
        ${DATA.access_errors.map(e => `<tr><td class="mono">${esc(e.path)}</td><td>${e.code}</td></tr>`).join("") || `<tr><td colspan="2">Aucune erreur d'acces enregistree.</td></tr>`}
      </tbody></table>
      <h3 style="font-size:14px;margin-top:16px">Jonctions / Liens ignores (echantillon)</h3>
      <table><thead><tr><th>Chemin</th><th>Type</th></tr></thead><tbody>
        ${(DATA.reparses || []).map(r => `<tr><td class="mono">${esc(r.path)}</td><td>${esc(r.kind)}</td></tr>`).join("") || `<tr><td colspan="2">Aucun reparse point ignore.</td></tr>`}
      </tbody></table></div>`;
  }
}

document.querySelectorAll(".tab").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    currentTab = btn.dataset.tab;
    renderContent();
  });
});
document.querySelectorAll(".pill").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".pill").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    currentVerdict = btn.dataset.verdict;
    renderContent();
  });
});
document.getElementById("search").addEventListener("input", e => {
  searchQuery = e.target.value.trim().toLowerCase();
  renderContent();
});

renderHeader();
renderContent();
</script>
</body>
</html>
"##;
