use crate::types::{format_bytes, format_unix_date};
use crate::win32::{create_process_cmdline, shell_empty_recycle_bin, shell_recycle_path};
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug)]
pub struct TargetDryRun {
    pub path: String,
    pub blocked_reason: Option<&'static str>,
    pub contents_only: bool,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug)]
pub struct DryRunSummary {
    pub items: Vec<TargetDryRun>,
    pub total_cleanable_bytes: u64,
    pub total_cleanable_files: u64,
    pub blocked_count: usize,
}

#[derive(Clone, Debug)]
pub struct CleanupProgress {
    pub phase: String,
    pub current_target: String,
    pub current_item: String,
    pub target_idx: usize,
    pub target_total: usize,
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub freed_bytes: u64,
    pub deleted_items: u64,
    pub skipped_locked: u64,
    pub error_count: u64,
    pub blocked_count: u64,
    pub log_line: Option<String>,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct ActionExecutionResult {
    pub freed_bytes: u64,
    pub deleted_items: u64,
    pub skipped_locked: u64,
    pub blocked: Vec<String>,
    pub errors: Vec<String>,
    pub cancelled: bool,
    pub summary_text: String,
}

fn strip_drive_clean(p: &str) -> String {
    let clean = p
        .strip_prefix("\\\\?\\")
        .unwrap_or(p)
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let b = clean.as_bytes();
    if b.len() >= 2 && b[1] == b':' {
        clean[2..].to_string()
    } else {
        clean
    }
}

fn slash_count(rel: &str) -> usize {
    if rel.is_empty() {
        0
    } else {
        rel.bytes().filter(|&b| b == b'\\').count()
    }
}

pub fn is_hard_blocked_path(path: &str) -> Option<&'static str> {
    let clean = path
        .strip_prefix("\\\\?\\")
        .unwrap_or(path)
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();

    if clean.is_empty() || (clean.len() == 2 && clean.as_bytes()[1] == b':') {
        return Some("Racine de disque protegee");
    }

    let rel = strip_drive_clean(&clean);
    if rel.is_empty() {
        return Some("Racine de disque protegee");
    }

    // Core Windows OS, Drivers, WinSxS, MSI Installer, Virtual Memory
    if rel == "\\windows"
        || rel == "\\windows\\system32"
        || rel.starts_with("\\windows\\system32\\")
        || rel == "\\windows\\syswow64"
        || rel.starts_with("\\windows\\syswow64\\")
        || rel == "\\windows\\winsxs"
        || rel.starts_with("\\windows\\winsxs\\")
        || rel == "\\windows\\installer"
        || rel.starts_with("\\windows\\installer\\")
        || rel == "\\windows\\boot"
        || rel.starts_with("\\windows\\boot\\")
        || rel == "\\windows\\servicing"
        || rel.starts_with("\\windows\\servicing\\")
        || rel == "\\windows\\fonts"
        || rel.starts_with("\\windows\\fonts\\")
        || rel == "\\windows\\microsoft.net"
        || rel.starts_with("\\windows\\microsoft.net\\")
        || rel == "\\windows\\assembly"
        || rel.starts_with("\\windows\\assembly\\")
        || rel == "\\windows\\inf"
        || rel.starts_with("\\windows\\inf\\")
        || rel == "\\windows\\resources"
        || rel.starts_with("\\windows\\resources\\")
        || rel == "\\windows\\systemapps"
        || rel.starts_with("\\windows\\systemapps\\")
        || rel == "\\windows\\prefetch"
        || rel.starts_with("\\windows\\prefetch\\")
        || rel == "\\system volume information"
        || rel.starts_with("\\system volume information\\")
        || rel == "\\programdata"
        || rel == "\\programdata\\microsoft"
        || rel.starts_with("\\programdata\\microsoft\\windows defender")
        || rel == "\\programdata\\package cache"
        || rel.starts_with("\\programdata\\package cache\\")
        || rel == "\\pagefile.sys"
        || rel == "\\swapfile.sys"
        || rel == "\\hiberfil.sys"
    {
        return Some("Chemin critique Windows/Pilotes/MSI protege (utiliser les outils systeme dedies)");
    }

    // Program Files root or direct application directories (must use official uninstaller)
    if rel == "\\program files"
        || rel == "\\program files (x86)"
        || rel == "\\program files\\windowsapps"
        || rel.starts_with("\\program files\\windowsapps\\")
        || ((rel.starts_with("\\program files\\") || rel.starts_with("\\program files (x86)\\"))
            && slash_count(&rel) <= 2)
    {
        return Some("Dossier Program Files protege (utiliser Desinstaller dans l'onglet Programmes)");
    }

    // User profile roots & personal directories (no mass auto-delete)
    if rel == "\\users"
        || (rel.starts_with("\\users\\") && slash_count(&rel) <= 2)
        || rel.ends_with("\\appdata")
        || rel.ends_with("\\appdata\\local")
        || rel.ends_with("\\appdata\\roaming")
        || rel.ends_with("\\appdata\\locallow")
        || rel.ends_with("\\appdata\\local\\programs")
        || rel.ends_with("\\documents")
        || rel.ends_with("\\desktop")
        || rel.ends_with("\\bureau")
        || rel.ends_with("\\pictures")
        || rel.ends_with("\\images")
        || rel.ends_with("\\videos")
        || rel.ends_with("\\music")
        || rel.ends_with("\\onedrive")
        || rel.ends_with("\\.ssh")
        || rel.ends_with("\\.gnupg")
    {
        return Some("Dossier utilisateur/personnel protege (trier manuellement dans l'Explorateur)");
    }

    None
}

pub fn should_clean_contents_only(path: &str) -> bool {
    let rel = strip_drive_clean(path);
    rel.ends_with("\\windows\\temp")
        || rel.ends_with("\\appdata\\local\\temp")
        || rel.ends_with("\\windows\\softwaredistribution\\download")
        || rel.ends_with("\\windows\\minidump")
        || rel.ends_with("\\appdata\\local\\crashdumps")
        || rel.ends_with("\\windows\\livekernelreports")
        || rel.ends_with("\\programdata\\microsoft\\windows\\wer")
        || rel.ends_with("\\windows\\logs\\cbs")
        || rel.ends_with("\\downloads")
        || rel.ends_with("\\telechargements")
        || rel.ends_with("\\appdata\\local\\microsoft\\windows\\explorer")
        || rel.ends_with("\\dxcache")
        || rel.ends_with("\\glcache")
        || rel.ends_with("\\vkcache")
        || rel.ends_with("\\d3dscache")
        || rel.ends_with("\\shadercache")
        || rel.ends_with("\\cache")
        || rel.ends_with("\\cache\\cache_data")
        || rel.ends_with("\\code cache")
        || rel.ends_with("\\gpucache")
        || rel.ends_with("\\dawnwebgpucache")
        || rel.ends_with("\\dawngraphitecache")
        || rel.ends_with("\\cache2")
        || rel.ends_with("\\service worker\\cachestorage")
        || rel.ends_with("\\spotify\\storage")
        || rel.ends_with("\\code\\cacheddata")
        || rel.ends_with("\\code\\cachedextensionvsixs")
        || rel.ends_with("\\npm-cache")
        || rel.ends_with("\\_cacache")
        || rel.ends_with("\\pip\\cache")
        || rel.ends_with("\\uv\\cache")
        || rel.ends_with("\\pnpm\\store")
        || rel.ends_with("\\yarn\\cache")
        || rel.ends_with("\\.nuget\\packages")
        || rel.ends_with("\\.gradle\\caches")
        || rel.ends_with("\\.cargo\\registry\\cache")
        || rel.ends_with("\\.cargo\\registry\\src")
        || rel.ends_with("\\go-build")
        || (rel.contains("\\jetbrains\\") && rel.ends_with("\\caches"))
        || rel.ends_with("\\ms-playwright")
        || rel.ends_with("\\huggingface\\hub")
}

#[derive(Clone, Debug)]
pub struct CleanupBehavior {
    pub mode_label: &'static str,
    pub risk_label: &'static str,
    pub impact_note: &'static str,
}

pub fn describe_cleanup_behavior(path: &str, verdict: crate::types::Verdict) -> CleanupBehavior {
    if is_hard_blocked_path(path).is_some() || verdict == crate::types::Verdict::CriticalDoNotTouch {
        return CleanupBehavior {
            mode_label: "Protege (blocage securite)",
            risk_label: "Interdit en suppression directe",
            impact_note: "Ne jamais effacer manuellement : utilisez l'outil officiel Windows (DISM, pnputil, Desinstaller).",
        };
    }
    if is_recycle_bin_dir(path) {
        return CleanupBehavior {
            mode_label: "Vider la Corbeille Windows",
            risk_label: "Suppression definitive",
            impact_note: "Ces fichiers ont deja ete supprimes par vous. Les vider libere immediatement l'espace.",
        };
    }
    if is_windows_update_download(path) {
        return CleanupBehavior {
            mode_label: "Arret wuauserv -> Vider contenu -> Relance",
            risk_label: "Sans risque",
            impact_note: "Installateurs de mises a jour deja telecharges. Windows re-telecharge uniquement si necessaire.",
        };
    }
    if is_explorer_thumbcache_dir(path) {
        return CleanupBehavior {
            mode_label: "Purge thumbcache_*.db / iconcache_*.db",
            risk_label: "Sans risque",
            impact_note: "Les miniatures de l'Explorateur se regenerent automatiquement a la navigation.",
        };
    }
    let rel = strip_drive_clean(path);
    if verdict == crate::types::Verdict::SafeToDelete {
        let impact = if rel.ends_with("\\dxcache")
            || rel.ends_with("\\glcache")
            || rel.ends_with("\\d3dscache")
            || rel.ends_with("\\vkcache")
            || rel.ends_with("\\shadercache")
        {
            "Caches de shaders GPU : aucun risque. Les jeux peuvent charger un peu plus lentement la 1re fois puis reviennent a la normale."
        } else if rel.ends_with("\\npm-cache")
            || rel.ends_with("\\_cacache")
            || rel.ends_with("\\pip\\cache")
            || rel.ends_with("\\uv\\cache")
            || rel.ends_with("\\.nuget\\packages")
            || rel.ends_with("\\.gradle\\caches")
            || rel.ends_with("\\.cargo\\registry\\cache")
            || rel.ends_with("\\.cargo\\registry\\src")
            || rel.ends_with("\\go-build")
            || rel.ends_with("\\ms-playwright")
            || rel.ends_with("\\huggingface\\hub")
        {
            "Cache de paquets/modeles dev : sans risque pour vos projets. Les dependances seront re-telechargees si vous recompilez."
        } else if rel.ends_with("\\cache")
            || rel.ends_with("\\code cache")
            || rel.ends_with("\\gpucache")
            || rel.ends_with("\\cache2")
            || rel.ends_with("\\cachedextensionvsixs")
        {
            "Cache web/application : favoris, mots de passe et comptes conserves. Fermez l'app/navigateur avant pour debloquer tous les fichiers."
        } else if rel.ends_with("\\temp") {
            "Fichiers temporaires : seuls les fichiers non verrouilles sont supprimes ; les fichiers en cours d'usage sont ignores proprement."
        } else {
            "Element classe SUR : regenerable automatiquement ou archive inutile. Les fichiers verrouilles sont ignores sans erreur bloquante."
        };
        return CleanupBehavior {
            mode_label: if should_clean_contents_only(path) {
                "Vider le contenu (garde le dossier parent)"
            } else {
                "Supprimer le dossier/fichier"
            },
            risk_label: "Sans risque (SUR)",
            impact_note: impact,
        };
    }

    if verdict == crate::types::Verdict::UserData {
        return CleanupBehavior {
            mode_label: "Corbeille uniquement (recommande : tri manuel)",
            risk_label: "Donnees personnelles",
            impact_note: "Contient potentiellement des documents, photos ou fichiers irremplacables. Ouvrez dans l'Explorateur avant action.",
        };
    }

    CleanupBehavior {
        mode_label: if should_clean_contents_only(path) {
            "Vider le contenu vers Corbeille (recuperable)"
        } else {
            "Envoi vers Corbeille (recuperable)"
        },
        risk_label: "A verifier avant suppression",
        impact_note: "Peut contenir des fichiers utiles, sauvegardes, VM/WSL ou logiciels. Inspectez l'apercu a droite avant de valider.",
    }
}

pub fn inspect_path_preview(raw_path: &str, max_items: usize) -> String {
    let clean = raw_path.strip_prefix("\\\\?\\").unwrap_or(raw_path);
    let p = Path::new(clean);
    if clean.is_empty() || !p.exists() {
        return "Chemin introuvable ou inaccessible sur le disque (peut-etre deja nettoye).".to_string();
    }
    let Ok(meta) = fs::symlink_metadata(p) else {
        return "Impossible de lire les metadonnees (acces refuse).".to_string();
    };
    if meta.is_file() {
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| format_unix_date(d.as_secs()))
            .unwrap_or_else(|| "-".to_string());
        return format!(
            "Fichier individuel\r\nTaille : {}\r\nDerniere modification : {}\r\nChemin : {}",
            format_bytes(meta.len()),
            modified,
            clean
        );
    }

    let Ok(rd) = fs::read_dir(p) else {
        return "Ouverture impossible (acces refuse ou dossier protege).".to_string();
    };

    let mut entries: Vec<(u64, u64, bool, String)> = Vec::new();
    let mut visited_files: u64 = 0;
    let max_budget = 2500u64;

    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(m) = entry.metadata() else {
            continue;
        };
        if m.file_type().is_symlink() {
            continue;
        }
        if m.is_file() {
            visited_files += 1;
            entries.push((m.len(), 1, false, name));
        } else if m.is_dir() {
            let (fc, sz, capped) = measure_path_capped(&entry.path(), 400);
            visited_files += fc;
            let suffix = if capped { "+" } else { "" };
            entries.push((sz, fc, true, format!("{}{}", name, if suffix.is_empty() { "" } else { " (partiel)" })));
        }
        if visited_files >= max_budget {
            break;
        }
    }

    if entries.is_empty() {
        return "Ce dossier est actuellement vide (ou tout son contenu est inaccessible).".to_string();
    }

    entries.sort_by(|a, b| b.0.cmp(&a.0));
    let mut out = format!(
        "APERCU DU CONTENU ({} elements inspectes{}) :\r\n",
        entries.len(),
        if visited_files >= max_budget { ", echantillon rapide" } else { "" }
    );
    for (sz, fc, is_dir, name) in entries.iter().take(max_items) {
        let kind = if *is_dir { "[DOSSIER]" } else { "[FICHIER]" };
        if *is_dir {
            out.push_str(&format!(
                "  {:>9}  {}  {} ({} fich.)\r\n",
                format_bytes(*sz),
                kind,
                name,
                fc
            ));
        } else {
            out.push_str(&format!("  {:>9}  {}  {}\r\n", format_bytes(*sz), kind, name));
        }
    }
    if entries.len() > max_items {
        out.push_str(&format!("  ... et {} autre(s) element(s)\r\n", entries.len() - max_items));
    }
    out
}

fn measure_path_capped(p: &Path, max_files: u64) -> (u64, u64, bool) {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut stack = vec![p.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(m) = entry.metadata() else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                stack.push(entry.path());
            } else if m.is_file() {
                files += 1;
                bytes += m.len();
                if files >= max_files {
                    return (files, bytes, true);
                }
            }
        }
    }
    (files, bytes, false)
}

fn is_windows_update_download(path: &str) -> bool {
    strip_drive_clean(path).ends_with("\\windows\\softwaredistribution\\download")
}

fn is_explorer_thumbcache_dir(path: &str) -> bool {
    strip_drive_clean(path).ends_with("\\appdata\\local\\microsoft\\windows\\explorer")
}

fn is_recycle_bin_dir(path: &str) -> bool {
    strip_drive_clean(path) == "\\$recycle.bin"
}

fn measure_path(p: &Path) -> (u64, u64) {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return (0, 0);
    };
    if meta.file_type().is_symlink() {
        return (0, 0);
    }
    if meta.is_file() {
        return (1, meta.len());
    }
    if !meta.is_dir() {
        return (0, 0);
    }
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut stack = vec![p.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(m) = entry.metadata() else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                stack.push(entry.path());
            } else if m.is_file() {
                files += 1;
                bytes += m.len();
            }
        }
    }
    (files, bytes)
}

pub fn dry_run_targets(paths: &[String]) -> DryRunSummary {
    let mut items = Vec::with_capacity(paths.len());
    let mut total_cleanable_bytes = 0u64;
    let mut total_cleanable_files = 0u64;
    let mut blocked_count = 0usize;

    for raw in paths {
        if let Some(reason) = is_hard_blocked_path(raw) {
            blocked_count += 1;
            items.push(TargetDryRun {
                path: raw.clone(),
                blocked_reason: Some(reason),
                contents_only: false,
                files: 0,
                bytes: 0,
            });
            continue;
        }
        let contents_only = should_clean_contents_only(raw);
        let p = Path::new(raw);
        let (files, bytes) = if is_explorer_thumbcache_dir(raw) {
            measure_thumbcaches(p)
        } else {
            measure_path(p)
        };
        total_cleanable_files += files;
        total_cleanable_bytes += bytes;
        items.push(TargetDryRun {
            path: raw.clone(),
            blocked_reason: None,
            contents_only,
            files,
            bytes,
        });
    }

    DryRunSummary {
        items,
        total_cleanable_bytes,
        total_cleanable_files,
        blocked_count,
    }
}

fn measure_thumbcaches(dir: &Path) -> (u64, u64) {
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut files = 0u64;
    let mut bytes = 0u64;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if (name.starts_with("thumbcache_") || name.starts_with("iconcache_"))
            && name.ends_with(".db")
        {
            if let Ok(m) = e.metadata() {
                if m.is_file() {
                    files += 1;
                    bytes += m.len();
                }
            }
        }
    }
    (files, bytes)
}

struct WuServiceGuard(bool);
impl Drop for WuServiceGuard {
    fn drop(&mut self) {
        if self.0 {
            let _ = Command::new("net")
                .args(["start", "wuauserv"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }
}

struct CleanupTracker<'a> {
    target_idx: usize,
    target_total: usize,
    done_bytes: u64,
    total_bytes: u64,
    freed_bytes: u64,
    deleted_items: u64,
    skipped_locked: u64,
    error_count: u64,
    blocked_count: u64,
    phase: String,
    current_target: String,
    current_item: String,
    last_emit: Instant,
    cb: &'a mut dyn FnMut(CleanupProgress),
}

impl<'a> CleanupTracker<'a> {
    fn emit(&mut self, force: bool, log_line: Option<String>) {
        if !force && log_line.is_none() && self.last_emit.elapsed() < Duration::from_millis(45) {
            return;
        }
        self.last_emit = Instant::now();
        (self.cb)(CleanupProgress {
            phase: self.phase.clone(),
            current_target: self.current_target.clone(),
            current_item: self.current_item.clone(),
            target_idx: self.target_idx,
            target_total: self.target_total,
            done_bytes: self.done_bytes.min(self.total_bytes.max(self.done_bytes)),
            total_bytes: self.total_bytes,
            freed_bytes: self.freed_bytes,
            deleted_items: self.deleted_items,
            skipped_locked: self.skipped_locked,
            error_count: self.error_count,
            blocked_count: self.blocked_count,
            log_line,
        });
    }
}

pub fn execute_cleanup_with_progress<F>(
    hwnd: isize,
    paths: &[String],
    use_recycle_bin: bool,
    total_bytes_hint: u64,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> ActionExecutionResult
where
    F: FnMut(CleanupProgress),
{
    let mut blocked = Vec::new();
    let mut errors = Vec::new();
    let mut cancelled = false;

    let mut tracker = CleanupTracker {
        target_idx: 0,
        target_total: paths.len(),
        done_bytes: 0,
        total_bytes: total_bytes_hint,
        freed_bytes: 0,
        deleted_items: 0,
        skipped_locked: 0,
        error_count: 0,
        blocked_count: 0,
        phase: if use_recycle_bin {
            "Preparation envoi vers la Corbeille...".to_string()
        } else {
            "Preparation suppression directe (SUR)...".to_string()
        },
        current_target: String::new(),
        current_item: String::new(),
        last_emit: Instant::now() - Duration::from_secs(1),
        cb: &mut on_progress,
    };

    tracker.emit(
        true,
        Some(format!(
            "Demarrage : {} cible(s) | volume estime {} | mode : {}",
            paths.len(),
            format_bytes(total_bytes_hint),
            if use_recycle_bin {
                "Corbeille Windows"
            } else {
                "Suppression definitive directe"
            }
        )),
    );

    for (idx, raw) in paths.iter().enumerate() {
        if cancel_flag.load(Ordering::Relaxed) {
            cancelled = true;
            tracker.phase = "Interrompu par l'utilisateur".to_string();
            tracker.emit(true, Some("[STOP] Arret demande par l'utilisateur.".to_string()));
            break;
        }

        tracker.target_idx = idx + 1;
        tracker.current_target = raw.clone();
        tracker.current_item.clear();

        if let Some(reason) = is_hard_blocked_path(raw) {
            tracker.blocked_count += 1;
            blocked.push(format!("{} ({})", raw, reason));
            tracker.emit(
                true,
                Some(format!("[BLOQUE] {} ({})", raw, reason)),
            );
            continue;
        }

        if is_recycle_bin_dir(raw) {
            tracker.phase = "Vidage de la Corbeille Windows...".to_string();
            tracker.emit(
                true,
                Some(format!("[{}/{}] Vidage Corbeille : {}", idx + 1, paths.len(), raw)),
            );
            let root_drive = if raw.len() >= 3 && raw.as_bytes()[1] == b':' {
                Some(&raw[..3])
            } else {
                None
            };
            let (_, before_bytes) = measure_path(Path::new(raw));
            let shell_res = shell_empty_recycle_bin(hwnd, root_drive);
            if let Err(ref e) = shell_res {
                tracker.emit(true, Some(format!("[WARN] Shell {} -> nettoyage direct des sous-dossiers SID...", e)));
            }

            // SHEmptyRecycleBinW only empties the calling user's SID; purge remaining accessible SID folders
            // (e.g., S-1-5-18 SYSTEM or other accounts) while preserving SID folders and desktop.ini.
            let (sid_freed, sid_deleted, sid_skipped) =
                purge_recycle_bin_sids(Path::new(raw), cancel_flag, &mut tracker);

            let (_, after_bytes) = measure_path(Path::new(raw));
            let freed = before_bytes.saturating_sub(after_bytes).max(sid_freed);
            let shell_freed = freed.saturating_sub(sid_freed);
            if shell_freed > 0 {
                tracker.freed_bytes += shell_freed;
                tracker.done_bytes += shell_freed;
                tracker.deleted_items += 1;
            }
            if shell_res.is_ok() && sid_deleted == 0 && freed == 0 && sid_skipped == 0 {
                tracker.done_bytes += before_bytes;
                tracker.emit(
                    true,
                    Some(format!("[OK] Corbeille deja vide : {}", raw)),
                );
            } else if shell_res.is_err() && sid_deleted == 0 && freed == 0 {
                tracker.error_count += 1;
                tracker.done_bytes += before_bytes;
                let msg = shell_res.unwrap_err();
                errors.push(format!("{}: {}", raw, msg));
                tracker.emit(true, Some(format!("[ERR] {} : {}", raw, msg)));
            } else {
                append_audit_log(&format!("CORBEILLE VIDEE: {} [{}]", raw, format_bytes(freed)));
                let extra = if sid_skipped > 0 {
                    format!(", {} element(s) verrouille(s)/protege(s) ignore(s)", sid_skipped)
                } else {
                    String::new()
                };
                tracker.emit(
                    true,
                    Some(format!("[OK] Corbeille videe : {} ({} liberes{})", raw, format_bytes(freed), extra)),
                );
            }
            continue;
        }

        let is_wu = is_windows_update_download(raw);
        let _wu_guard = if is_wu {
            tracker.phase = "Arret du service Windows Update (wuauserv)...".to_string();
            tracker.emit(true, Some("[INFO] Arret temporaire de wuauserv...".to_string()));
            let _ = Command::new("net")
                .args(["stop", "wuauserv"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            WuServiceGuard(true)
        } else {
            WuServiceGuard(false)
        };

        if is_explorer_thumbcache_dir(raw) {
            tracker.phase = "Purge du cache miniatures Explorer...".to_string();
            tracker.emit(
                true,
                Some(format!("[{}/{}] Miniatures : {}", idx + 1, paths.len(), raw)),
            );
            let mut local_freed = 0u64;
            if let Ok(rd) = fs::read_dir(raw) {
                for entry in rd.flatten() {
                    if cancel_flag.load(Ordering::Relaxed) {
                        cancelled = true;
                        break;
                    }
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if (name.starts_with("thumbcache_") || name.starts_with("iconcache_"))
                        && name.ends_with(".db")
                    {
                        let p = entry.path();
                        let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        tracker.current_item = p.to_string_lossy().to_string();
                        if remove_single_path(hwnd, &p, use_recycle_bin) {
                            tracker.freed_bytes += sz;
                            tracker.deleted_items += 1;
                            local_freed += sz;
                        } else {
                            tracker.skipped_locked += 1;
                        }
                        tracker.done_bytes += sz;
                        tracker.emit(false, None);
                    }
                }
            }
            append_audit_log(&format!("THUMBCACHE PURGE: {} [{}]", raw, format_bytes(local_freed)));
            tracker.emit(
                true,
                Some(format!("[OK] Miniatures purgees : {} liberes", format_bytes(local_freed))),
            );
            continue;
        }

        if should_clean_contents_only(raw) {
            tracker.phase = if use_recycle_bin {
                "Vidage du contenu vers la Corbeille...".to_string()
            } else {
                "Vidage du contenu (suppression directe)...".to_string()
            };
            tracker.emit(
                true,
                Some(format!("[{}/{}] Nettoyage contenu : {}", idx + 1, paths.len(), raw)),
            );
            let Ok(rd) = fs::read_dir(raw) else {
                tracker.error_count += 1;
                errors.push(format!("Ouverture impossible: {}", raw));
                tracker.emit(true, Some(format!("[ERR] Ouverture impossible : {}", raw)));
                continue;
            };
            let mut local_freed = 0u64;
            let mut local_deleted = 0u64;
            let before_locked = tracker.skipped_locked;
            for entry in rd.flatten() {
                if cancel_flag.load(Ordering::Relaxed) {
                    cancelled = true;
                    tracker.emit(true, Some("[STOP] Arret demande par l'utilisateur.".to_string()));
                    break;
                }
                let p = entry.path();
                tracker.current_item = p.to_string_lossy().to_string();
                let before_entry_bytes = if use_recycle_bin {
                    measure_path(&p).1
                } else {
                    0
                };
                if use_recycle_bin {
                    if shell_recycle_path(hwnd, &p.to_string_lossy()).is_ok() {
                        tracker.freed_bytes += before_entry_bytes;
                        tracker.done_bytes += before_entry_bytes;
                        tracker.deleted_items += 1;
                        local_freed += before_entry_bytes;
                        local_deleted += 1;
                    } else {
                        tracker.skipped_locked += 1;
                        tracker.done_bytes += before_entry_bytes;
                    }
                    tracker.emit(false, None);
                } else {
                    let ok = remove_tree_direct_tracked(&p, cancel_flag, &mut tracker);
                    let entry_freed = ok.1;
                    local_freed += entry_freed;
                    if ok.0 {
                        local_deleted += 1;
                    }
                }
            }
            let local_locked = tracker.skipped_locked - before_locked;
            append_audit_log(&format!(
                "CONTENU NETTOYE ({}): {} [{}]",
                if use_recycle_bin { "Corbeille" } else { "Direct" },
                raw,
                format_bytes(local_freed)
            ));
            let note = if local_locked > 0 {
                format!(
                    "[OK] {} : {} liberes ({} elem., {} verrouille(s) ignore(s))",
                    raw,
                    format_bytes(local_freed),
                    local_deleted,
                    local_locked
                )
            } else {
                format!(
                    "[OK] {} : {} liberes ({} elem.)",
                    raw,
                    format_bytes(local_freed),
                    local_deleted
                )
            };
            tracker.emit(true, Some(note));
            if is_wu {
                tracker.phase = "Redemarrage du service Windows Update...".to_string();
                tracker.emit(true, Some("[INFO] Relance de wuauserv...".to_string()));
            }
            if cancelled {
                break;
            }
        } else {
            let p = PathBuf::from(raw);
            let (_, sz) = measure_path(&p);
            tracker.phase = if use_recycle_bin {
                "Envoi du dossier/fichier vers la Corbeille...".to_string()
            } else {
                "Suppression directe du dossier/fichier...".to_string()
            };
            tracker.current_item = raw.clone();
            tracker.emit(
                true,
                Some(format!("[{}/{}] {} : {}", idx + 1, paths.len(), if use_recycle_bin { "Corbeille" } else { "Suppression" }, raw)),
            );
            if use_recycle_bin {
                match shell_recycle_path(hwnd, raw) {
                    Ok(()) => {
                        tracker.freed_bytes += sz;
                        tracker.done_bytes += sz;
                        tracker.deleted_items += 1;
                        append_audit_log(&format!("CORBEILLE: {} [{}]", raw, format_bytes(sz)));
                        tracker.emit(
                            true,
                            Some(format!("[OK] Envoye a la corbeille : {} ({})", raw, format_bytes(sz))),
                        );
                    }
                    Err(e) => {
                        tracker.error_count += 1;
                        tracker.done_bytes += sz;
                        errors.push(format!("{}: {}", raw, e));
                        tracker.emit(true, Some(format!("[ERR] {} : {}", raw, e)));
                    }
                }
            } else {
                let (ok, freed_here) = remove_tree_direct_tracked(&p, cancel_flag, &mut tracker);
                if ok {
                    append_audit_log(&format!("SUPPRESSION DIRECTE: {} [{}]", raw, format_bytes(freed_here)));
                    tracker.emit(
                        true,
                        Some(format!("[OK] Supprime : {} ({} liberes)", raw, format_bytes(freed_here))),
                    );
                } else if cancel_flag.load(Ordering::Relaxed) {
                    cancelled = true;
                    tracker.emit(true, Some("[STOP] Arret demande par l'utilisateur.".to_string()));
                    break;
                } else {
                    tracker.error_count += 1;
                    errors.push(format!("Echec partiel/verrouille: {}", raw));
                    tracker.emit(
                        true,
                        Some(format!("[WARN] {} : {} liberes (certains fichiers verrouilles)", raw, format_bytes(freed_here))),
                    );
                }
            }
        }
    }

    let summary_text = if cancelled {
        format!(
            "INTERROMPU | Traites: {} | Libere: {} | Verrouilles: {} | Bloques: {} | Erreurs: {}",
            tracker.deleted_items,
            format_bytes(tracker.freed_bytes),
            tracker.skipped_locked,
            blocked.len(),
            errors.len()
        )
    } else {
        format!(
            "Elements traites: {} | Espace libere estime: {} | Verrouilles ignores: {} | Bloques par securite: {} | Erreurs: {}",
            tracker.deleted_items,
            format_bytes(tracker.freed_bytes),
            tracker.skipped_locked,
            blocked.len(),
            errors.len()
        )
    };

    tracker.phase = if cancelled {
        "Nettoyage interrompu".to_string()
    } else {
        "Nettoyage termine".to_string()
    };
    tracker.current_item.clear();
    if !cancelled {
        tracker.done_bytes = tracker.total_bytes.max(tracker.done_bytes);
    }
    tracker.emit(true, Some(format!("=== {} ===", summary_text)));

    ActionExecutionResult {
        freed_bytes: tracker.freed_bytes,
        deleted_items: tracker.deleted_items,
        skipped_locked: tracker.skipped_locked,
        blocked,
        errors,
        cancelled,
        summary_text,
    }
}

fn remove_single_path(hwnd: isize, p: &Path, use_recycle_bin: bool) -> bool {
    if use_recycle_bin {
        shell_recycle_path(hwnd, &p.to_string_lossy()).is_ok()
    } else {
        fs::remove_file(p).is_ok()
    }
}

fn purge_recycle_bin_sids(
    bin_root: &Path,
    cancel_flag: &AtomicBool,
    tracker: &mut CleanupTracker<'_>,
) -> (u64, u64, u64) {
    let mut freed = 0u64;
    let mut deleted = 0u64;
    let mut skipped = 0u64;
    let Ok(sids) = fs::read_dir(bin_root) else {
        return (0, 0, 0);
    };
    for sid_entry in sids.flatten() {
        if cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        let sid_path = sid_entry.path();
        if !sid_path.is_dir() {
            continue;
        }
        let Ok(children) = fs::read_dir(&sid_path) else {
            skipped += 1;
            tracker.skipped_locked += 1;
            continue;
        };
        for child in children.flatten() {
            if cancel_flag.load(Ordering::Relaxed) {
                break;
            }
            let name = child.file_name().to_string_lossy().to_ascii_lowercase();
            // Keep Windows Recycle Bin metadata intact
            if name == "desktop.ini" {
                continue;
            }
            let (f, d, s) = remove_recycle_item_recursive(&child.path(), cancel_flag, tracker);
            freed += f;
            deleted += d;
            skipped += s;
        }
    }
    (freed, deleted, skipped)
}

fn force_remove_file(p: &Path) -> bool {
    if fs::remove_file(p).is_ok() {
        return true;
    }
    // Recycled items often keep read-only attributes from their original location
    if let Ok(meta) = fs::symlink_metadata(p) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(p, perms);
            return fs::remove_file(p).is_ok();
        }
    }
    false
}

fn remove_recycle_item_recursive(
    p: &Path,
    cancel_flag: &AtomicBool,
    tracker: &mut CleanupTracker<'_>,
) -> (u64, u64, u64) {
    if cancel_flag.load(Ordering::Relaxed) {
        return (0, 0, 0);
    }
    let Ok(meta) = fs::symlink_metadata(p) else {
        return (0, 0, 0);
    };
    if meta.file_type().is_symlink() {
        let ok = fs::remove_dir(p).or_else(|_| fs::remove_file(p)).is_ok();
        if ok {
            tracker.deleted_items += 1;
            return (0, 1, 0);
        }
        tracker.skipped_locked += 1;
        return (0, 0, 1);
    }
    if meta.is_file() {
        let sz = meta.len();
        tracker.current_item = p.to_string_lossy().to_string();
        if force_remove_file(p) {
            tracker.freed_bytes += sz;
            tracker.done_bytes += sz;
            tracker.deleted_items += 1;
            tracker.emit(false, None);
            return (sz, 1, 0);
        }
        tracker.skipped_locked += 1;
        tracker.done_bytes += sz;
        tracker.emit(false, None);
        return (0, 0, 1);
    }
    if meta.is_dir() {
        let mut freed = 0u64;
        let mut deleted = 0u64;
        let mut skipped = 0u64;
        if let Ok(rd) = fs::read_dir(p) {
            for entry in rd.flatten() {
                if cancel_flag.load(Ordering::Relaxed) {
                    break;
                }
                let (f, d, s) = remove_recycle_item_recursive(&entry.path(), cancel_flag, tracker);
                freed += f;
                deleted += d;
                skipped += s;
            }
        }
        if fs::remove_dir(p).is_ok() {
            tracker.deleted_items += 1;
            deleted += 1;
        } else {
            tracker.skipped_locked += 1;
            skipped += 1;
        }
        return (freed, deleted, skipped);
    }
    (0, 0, 0)
}

fn remove_tree_direct_tracked(
    p: &Path,
    cancel_flag: &AtomicBool,
    tracker: &mut CleanupTracker<'_>,
) -> (bool, u64) {
    if cancel_flag.load(Ordering::Relaxed) {
        return (false, 0);
    }
    let Ok(meta) = fs::symlink_metadata(p) else {
        return (false, 0);
    };
    if meta.file_type().is_symlink() {
        let ok = fs::remove_dir(p).or_else(|_| fs::remove_file(p)).is_ok();
        if ok {
            tracker.deleted_items += 1;
        }
        return (ok, 0);
    }
    if meta.is_file() {
        let sz = meta.len();
        tracker.current_item = p.to_string_lossy().to_string();
        if fs::remove_file(p).is_ok() {
            tracker.freed_bytes += sz;
            tracker.done_bytes += sz;
            tracker.deleted_items += 1;
            tracker.emit(false, None);
            return (true, sz);
        }
        tracker.skipped_locked += 1;
        tracker.done_bytes += sz;
        tracker.emit(false, None);
        return (false, 0);
    }
    if meta.is_dir() {
        let mut freed_here = 0u64;
        if let Ok(rd) = fs::read_dir(p) {
            for entry in rd.flatten() {
                if cancel_flag.load(Ordering::Relaxed) {
                    return (false, freed_here);
                }
                let (_, f) = remove_tree_direct_tracked(&entry.path(), cancel_flag, tracker);
                freed_here += f;
            }
        }
        if fs::remove_dir(p).is_ok() {
            tracker.deleted_items += 1;
            return (true, freed_here);
        }
        tracker.skipped_locked += 1;
        return (false, freed_here);
    }
    (false, 0)
}

pub fn parse_dism_percent(line: &str) -> Option<f64> {
    let pct_pos = line.find('%')?;
    let before = line[..pct_pos].trim_end();
    let start = before
        .rfind(|c: char| !(c.is_ascii_digit() || c == '.' || c == ','))
        .map(|i| i + 1)
        .unwrap_or(0);
    let num_str = before[start..].replace(',', ".");
    let val = num_str.parse::<f64>().ok()?;
    if (0.0..=100.0).contains(&val) {
        Some(val)
    } else {
        None
    }
}

pub fn run_system_command_streaming<F>(
    program: &str,
    args: &[&str],
    cancel_flag: Arc<AtomicBool>,
    mut on_line: F,
) -> Result<String, String>
where
    F: FnMut(String, Option<f64>),
{
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("Echec lancement {}: {}", program, e))?;

    let (tx, rx) = std::sync::mpsc::channel::<String>();

    if let Some(stdout) = child.stdout.take() {
        let tx_out = tx.clone();
        thread::spawn(move || read_stream_lines(stdout, tx_out));
    }
    if let Some(stderr) = child.stderr.take() {
        let tx_err = tx.clone();
        thread::spawn(move || read_stream_lines(stderr, tx_err));
    }
    drop(tx);

    let mut collected = String::new();
    let mut cancelled = false;
    loop {
        if cancel_flag.load(Ordering::Relaxed) && !cancelled {
            cancelled = true;
            let _ = child.kill();
            on_line("[STOP] Arret demande — interruption du processus...".to_string(), None);
        }
        match rx.recv_timeout(Duration::from_millis(80)) {
            Ok(line) => {
                let pct = parse_dism_percent(&line);
                if !line.trim().is_empty() {
                    collected.push_str(&line);
                    collected.push_str("\r\n");
                    on_line(line, pct);
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(Some(_)) = child.try_wait() {
                    while let Ok(line) = rx.try_recv() {
                        if !line.trim().is_empty() {
                            let pct = parse_dism_percent(&line);
                            collected.push_str(&line);
                            collected.push_str("\r\n");
                            on_line(line, pct);
                        }
                    }
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let status = child
        .wait()
        .map_err(|e| format!("Attente processus {} echouee: {}", program, e))?;
    append_audit_log(&format!(
        "COMMANDE: {} {} -> exit={:?}{}",
        program,
        args.join(" "),
        status.code(),
        if cancelled { " (STOP)" } else { "" }
    ));

    if cancelled {
        Err("Operation interrompue par l'utilisateur.".to_string())
    } else if status.success() {
        Ok(collected)
    } else {
        Err(format!("Code sortie {:?}\r\n{}", status.code(), collected))
    }
}

fn read_stream_lines<R: Read>(reader: R, tx: std::sync::mpsc::Sender<String>) {
    let mut br = BufReader::new(reader);
    let mut buf = Vec::with_capacity(256);
    loop {
        buf.clear();
        let mut byte = [0u8; 1];
        loop {
            match br.read(&mut byte) {
                Ok(0) => {
                    if !buf.is_empty() {
                        let s = String::from_utf8_lossy(&buf).trim_end().to_string();
                        let _ = tx.send(s);
                    }
                    return;
                }
                Ok(_) => {
                    if byte[0] == b'\n' || byte[0] == b'\r' {
                        break;
                    }
                    if buf.len() < 4096 {
                        buf.push(byte[0]);
                    }
                }
                Err(_) => return,
            }
        }
        if !buf.is_empty() {
            let s = String::from_utf8_lossy(&buf).trim_end().to_string();
            if !s.is_empty() {
                let _ = tx.send(s);
            }
        }
    }
}

pub fn launch_uninstaller(cmd: &str) -> Result<(), String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err("Aucune commande de desinstallation declaree dans le registre.".to_string());
    }
    append_audit_log(&format!("DESINSTALLATION LANCEE: {}", trimmed));
    create_process_cmdline(trimmed)
}

pub fn append_audit_log(entry: &str) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!("[{}] {}\r\n", format_unix_date(ts), entry);
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open("audit_actions.log")
    {
        let _ = f.write_all(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hard_block_safety() {
        assert!(is_hard_blocked_path("C:\\").is_some());
        assert!(is_hard_blocked_path("C:\\Windows\\System32").is_some());
        assert!(is_hard_blocked_path("C:\\Windows\\System32\\DriverStore\\FileRepository").is_some());
        assert!(is_hard_blocked_path("C:\\Windows\\WinSxS").is_some());
        assert!(is_hard_blocked_path("C:\\Windows\\Installer").is_some());
        assert!(is_hard_blocked_path("C:\\Program Files\\Steam").is_some());
        assert!(is_hard_blocked_path("C:\\Users\\User\\Documents").is_some());
        assert!(is_hard_blocked_path("C:\\pagefile.sys").is_some());
        assert!(is_hard_blocked_path("C:\\hiberfil.sys").is_some());

        assert!(is_hard_blocked_path("C:\\Windows\\Temp").is_none());
        assert!(is_hard_blocked_path("C:\\Users\\User\\AppData\\Local\\Temp").is_none());
        assert!(is_hard_blocked_path("C:\\NVIDIA\\DisplayDriver").is_none());
        assert!(is_hard_blocked_path("D:\\Projects\\old_app\\node_modules").is_none());
    }

    #[test]
    fn test_contents_only_paths() {
        assert!(should_clean_contents_only("C:\\Windows\\Temp"));
        assert!(should_clean_contents_only("C:\\Users\\User\\AppData\\Local\\Temp"));
        assert!(should_clean_contents_only("C:\\Windows\\SoftwareDistribution\\Download"));
        assert!(should_clean_contents_only("C:\\Users\\User\\AppData\\Local\\npm-cache"));
        assert!(should_clean_contents_only("C:\\Users\\User\\AppData\\Local\\pip\\cache"));
        assert!(!should_clean_contents_only("C:\\NVIDIA\\DisplayDriver"));
        assert!(!should_clean_contents_only("D:\\Proj\\node_modules"));
    }

    #[test]
    fn test_parse_dism_percent() {
        assert_eq!(parse_dism_percent("[==========================100.0%==========================]"), Some(100.0));
        assert_eq!(parse_dism_percent("[========                   16.4%                          ]"), Some(16.4));
        assert_eq!(parse_dism_percent("Progression : 42,5%"), Some(42.5));
        assert_eq!(parse_dism_percent("Aucune valeur ici"), None);
    }
}
