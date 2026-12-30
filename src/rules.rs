use crate::types::{
    DirNode, FileInsight, Finding, InstalledProgram, ScanResult, Verdict,
};

const MB: u64 = 1024 * 1024;

pub struct RuleSummary {
    pub findings: Vec<Finding>,
    pub safe_reclaim_bytes: u64,
    pub conditional_reclaim_bytes: u64,
    pub critical_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct PathClassification {
    pub verdict: Verdict,
    pub category: &'static str,
    pub note: &'static str,
}

fn dir_activity_ts(node: &DirNode, use_access: bool) -> u64 {
    if use_access {
        node.newest_write_ts.max(node.newest_access_ts)
    } else {
        node.newest_write_ts
    }
}

fn norm_lower(p: &str) -> String {
    p.trim()
        .trim_end_matches('\\')
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn strip_drive(p_lower: &str) -> &str {
    let b = p_lower.as_bytes();
    if b.len() >= 3 && b[1] == b':' && b[2] == b'\\' {
        &p_lower[2..]
    } else {
        p_lower
    }
}

fn rel_depth(rel: &str) -> usize {
    if rel == "\\" {
        0
    } else {
        rel.bytes().filter(|&b| b == b'\\').count()
    }
}

pub fn match_installed_program(path_lower: &str, programs: &[InstalledProgram]) -> Option<String> {
    let clean = path_lower.trim_end_matches('\\');
    for prog in programs {
        if !prog.install_location.is_empty() {
            let loc = norm_lower(&prog.install_location);
            if loc.len() > 6 && (clean == loc || clean.starts_with(&(loc.clone() + "\\"))) {
                return Some(format_program_label(prog));
            }
        }
    }
    let folder_name = clean.rsplit('\\').next().unwrap_or("");
    if folder_name.len() >= 4 {
        for prog in programs {
            let pname = prog.name.to_ascii_lowercase();
            let ppub = prog.publisher.to_ascii_lowercase();
            if pname.contains(folder_name)
                || (folder_name.len() >= 5 && !ppub.is_empty() && ppub.contains(folder_name))
            {
                return Some(format_program_label(prog));
            }
        }
    }
    None
}

fn format_program_label(p: &InstalledProgram) -> String {
    if p.publisher.is_empty() {
        p.name.clone()
    } else {
        format!("{} ({})", p.name, p.publisher)
    }
}

pub fn classify_directory_general(path_lower: &str) -> PathClassification {
    let rel = strip_drive(path_lower);

    if rel.contains("\\windows\\system32\\driverstore") {
        return PathClassification {
            verdict: Verdict::CriticalDoNotTouch,
            category: "Pilotes OS",
            note: "Magasin des pilotes Windows (DriverStore). Ne jamais supprimer manuellement.",
        };
    }
    if rel == "\\windows\\winsxs" || rel.starts_with("\\windows\\winsxs\\") {
        return PathClassification {
            verdict: Verdict::CriticalDoNotTouch,
            category: "Composants OS",
            note: "Magasin de composants WinSxS (beaucoup de hardlinks avec System32). Nettoyer uniquement via DISM.",
        };
    }
    if rel == "\\windows\\installer" || rel.starts_with("\\windows\\installer\\") {
        return PathClassification {
            verdict: Verdict::CriticalDoNotTouch,
            category: "Installateurs MSI",
            note: "Base Windows Installer (.msi/.msp). La suppression manuelle casse la desinstallation et mise a jour des programmes.",
        };
    }
    if rel.starts_with("\\windows\\system32")
        || rel.starts_with("\\windows\\syswow64")
        || rel.starts_with("\\windows\\boot")
        || rel.starts_with("\\windows\\servicing")
        || rel.starts_with("\\windows\\fonts")
        || rel.starts_with("\\windows\\microsoft.net")
        || rel.starts_with("\\windows\\assembly")
        || rel.starts_with("\\windows\\systemapps")
        || rel.starts_with("\\system volume information")
        || rel == "\\windows"
    {
        return PathClassification {
            verdict: Verdict::CriticalDoNotTouch,
            category: "Systeme Windows",
            note: "Repertoire critique du systeme d'exploitation Windows. Ne pas modifier.",
        };
    }
    if rel.starts_with("\\program files\\windowsapps") {
        return PathClassification {
            verdict: Verdict::CriticalDoNotTouch,
            category: "Apps Microsoft Store",
            note: "Applications UWP/Store gerees par Windows. Desinstaller via Parametres > Applications.",
        };
    }

    if rel.ends_with("\\windows\\temp")
        || rel.ends_with("\\appdata\\local\\temp")
        || rel.contains("\\appdata\\local\\temp\\")
    {
        return PathClassification {
            verdict: Verdict::SafeToDelete,
            category: "Temporaires",
            note: "Fichiers temporaires. Surs a supprimer (ignorer les fichiers verrouilles en cours d'usage).",
        };
    }
    if rel.contains("\\softwaredistribution\\download") {
        return PathClassification {
            verdict: Verdict::SafeToDelete,
            category: "Cache Windows Update",
            note: "Paquets Windows Update deja telecharges/installes. Sur a nettoyer.",
        };
    }
    if rel.contains("\\$recycle.bin") {
        return PathClassification {
            verdict: Verdict::SafeToDelete,
            category: "Corbeille",
            note: "Fichiers deja places a la corbeille. Vider la corbeille pour liberer l'espace.",
        };
    }
    if rel == "\\windows.old" || rel.starts_with("\\windows.old\\") {
        return PathClassification {
            verdict: Verdict::SafeToDelete,
            category: "Ancien Windows",
            note: "Sauvegarde de mise a niveau Windows.old. Sur a supprimer via Nettoyage de disque si aucun retour arriere prevu.",
        };
    }
    if rel.contains("\\windows\\minidump")
        || rel.contains("\\appdata\\local\\crashdumps")
        || rel.contains("\\livekernelreports")
        || rel.contains("\\windows\\wer")
    {
        return PathClassification {
            verdict: Verdict::SafeToDelete,
            category: "Dumps & Rapports",
            note: "Dumps de crash / rapports d'erreurs Windows. Inutile hors debogage actif.",
        };
    }
    if is_gpu_shader_cache(rel) {
        return PathClassification {
            verdict: Verdict::SafeToDelete,
            category: "Cache Shaders GPU",
            note: "Cache de shaders compiles par le pilote graphique. Regenere automatiquement au besoin.",
        };
    }
    if is_browser_or_electron_cache(rel) {
        return PathClassification {
            verdict: Verdict::SafeToDelete,
            category: "Cache Navigateur / App",
            note: "Cache media/web temporaire. Regenere sans perte de favoris ou sessions.",
        };
    }
    if is_extracted_driver_installer(rel) {
        return PathClassification {
            verdict: Verdict::SafeToDelete,
            category: "Installateurs Pilotes",
            note: "Archive d'extraction de pilote (les pilotes actifs sont dans Windows\\DriverStore). Sur a supprimer.",
        };
    }
    if is_pkg_manager_cache(rel) {
        return PathClassification {
            verdict: Verdict::SafeToDelete,
            category: "Cache Paquets / Dev",
            note: "Cache de paquets/indexation. Sur a vider (re-telecharge si vous recompilez).",
        };
    }

    if rel.contains("\\documents")
        || rel.contains("\\desktop")
        || rel.contains("\\bureau")
        || rel.contains("\\pictures")
        || rel.contains("\\images")
        || rel.contains("\\videos")
        || rel.contains("\\music")
        || rel.contains("\\onedrive")
        || rel.ends_with("\\.ssh")
        || rel.ends_with("\\.gnupg")
    {
        return PathClassification {
            verdict: Verdict::UserData,
            category: "Donnees Perso",
            note: "Fichiers personnels utilisateur. A trier ou archiver manuellement.",
        };
    }

    if rel.contains("\\downloads") || rel.contains("\\telechargements") {
        return PathClassification {
            verdict: Verdict::ConditionalReview,
            category: "Telechargements",
            note: "Contient souvent d'anciens installateurs (.exe/.msi), archives et ISO oublies.",
        };
    }
    if is_vm_or_container_dir(rel) {
        return PathClassification {
            verdict: Verdict::ConditionalReview,
            category: "VM / WSL / Docker",
            note: "Disques virtuels ou conteneurs. Ne pas supprimer aveuglement ; nettoyer via docker/wsl ou compacter.",
        };
    }
    if is_game_library_dir(rel) {
        return PathClassification {
            verdict: Verdict::ConditionalReview,
            category: "Jeux",
            note: "Bibliotheque de jeux. Desinstaller via le lanceur (Steam/Epic/Battle.net) si inutilise.",
        };
    }
    if is_dev_build_artifact(rel) {
        return PathClassification {
            verdict: Verdict::ConditionalReview,
            category: "Build / Dependances",
            note: "Dependances ou artefacts de compilation regenerables si le code source est present.",
        };
    }
    if rel.starts_with("\\program files") {
        return PathClassification {
            verdict: Verdict::ConditionalReview,
            category: "Programmes",
            note: "Logiciels installes. A desinstaller via Parametres Windows > Applications si inutilises.",
        };
    }
    if rel.starts_with("\\programdata") || rel.contains("\\appdata") {
        return PathClassification {
            verdict: Verdict::ConditionalReview,
            category: "Donnees / Caches Apps",
            note: "Configurations, licences, profils ou caches internes de logiciels. Verifier avant action.",
        };
    }

    PathClassification {
        verdict: Verdict::ConditionalReview,
        category: "Autre",
        note: "Dossier personnalise ou racine. Verifier le contenu avant suppression.",
    }
}

fn is_gpu_shader_cache(p: &str) -> bool {
    p.ends_with("\\nvidia\\dxcache")
        || p.ends_with("\\nvidia\\glcache")
        || p.ends_with("\\nvidia corporation\\nv_cache")
        || p.ends_with("\\perdriverversion\\dxcache")
        || p.ends_with("\\amd\\dxcache")
        || p.ends_with("\\amd\\glcache")
        || p.ends_with("\\amd\\vkcache")
        || p.ends_with("\\d3dscache")
        || p.ends_with("\\intel\\shadercache")
}

fn is_browser_or_electron_cache(p: &str) -> bool {
    let is_app = p.contains("\\google\\chrome\\")
        || p.contains("\\microsoft\\edge\\")
        || p.contains("\\bravesoftware\\")
        || p.contains("\\mozilla\\firefox\\")
        || p.contains("\\opera software\\")
        || p.contains("\\vivaldi\\")
        || p.contains("\\discord\\")
        || p.contains("\\slack\\")
        || p.contains("\\teams\\")
        || p.contains("\\spotify\\")
        || p.contains("\\obsidian\\")
        || p.contains("\\code\\");
    if !is_app {
        return false;
    }
    p.ends_with("\\cache")
        || p.ends_with("\\code cache")
        || p.ends_with("\\gpucache")
        || p.ends_with("\\dawnwebgpucache")
        || p.ends_with("\\dawngraphitecache")
        || p.ends_with("\\cache2")
        || p.ends_with("\\service worker\\cachestorage")
        || p.ends_with("\\spotify\\storage")
        || p.ends_with("\\code\\cacheddata")
        || p.ends_with("\\code\\cachedextensionvsixs")
}

fn is_extracted_driver_installer(p: &str) -> bool {
    p == "\\nvidia"
        || p.ends_with("\\nvidia\\displaydriver")
        || p == "\\amd"
        || p == "\\intel\\downloads"
        || p == "\\swsetup"
        || p == "\\dell\\drivers"
        || p == "\\drivers"
}

fn is_pkg_manager_cache(p: &str) -> bool {
    p.ends_with("\\npm-cache")
        || p.ends_with("\\_cacache")
        || p.ends_with("\\pip\\cache")
        || p.ends_with("\\uv\\cache")
        || p.ends_with("\\pnpm\\store")
        || p.ends_with("\\yarn\\cache")
        || p.ends_with("\\.nuget\\packages")
        || p.ends_with("\\.gradle\\caches")
        || p.ends_with("\\.cargo\\registry\\cache")
        || p.ends_with("\\.cargo\\registry\\src")
        || p.ends_with("\\go-build")
        || (p.contains("\\jetbrains\\") && p.ends_with("\\caches"))
        || p.ends_with("\\ms-playwright")
        || p.ends_with("\\huggingface\\hub")
}

fn is_vm_or_container_dir(p: &str) -> bool {
    let is_wsl_distro_pkg = p.contains("\\appdata\\local\\packages\\")
        && rel_depth(p) == 6
        && (p.contains("canonicalgrouplimited") || p.contains("ubuntu") || p.contains("debian"));
    p.ends_with("\\docker")
        || p.ends_with("\\docker\\wsl")
        || is_wsl_distro_pkg
        || p.ends_with("\\.android\\avd")
        || p.ends_with("\\android\\sdk\\system-images")
        || p.ends_with("\\virtualbox vms")
        || p.ends_with("\\vmware")
}

fn is_game_library_dir(p: &str) -> bool {
    p.ends_with("\\steam\\steamapps")
        || p.ends_with("\\epic games")
        || p.ends_with("\\riot games")
        || p.ends_with("\\ubisoft game launcher\\games")
        || p.ends_with("\\ea games")
        || p.ends_with("\\battle.net")
        || p.ends_with("\\xboxgames")
        || p.ends_with("\\gog galaxy\\games")
}

fn is_dev_build_artifact(p: &str) -> bool {
    p.ends_with("\\node_modules")
        || p.ends_with("\\target")
        || p.ends_with("\\.venv")
        || p.ends_with("\\venv")
        || p.ends_with("\\__pycache__")
        || p.ends_with("\\deriveddatacache")
}

pub fn evaluate_rules(scan: &ScanResult, programs: &[InstalledProgram]) -> RuleSummary {
    let mut findings = Vec::new();
    let mut covered_dirs = vec![false; scan.dirs.len()];
    let mut covered_bytes_acc = vec![0u64; scan.dirs.len()];
    let use_access = scan.last_access_policy.is_active();
    let dormant_cutoff = scan.scan_ts.saturating_sub(90 * 86400);

    let mark_subtree_and_add = |root_idx: usize,
                                bytes: u64,
                                covered: &mut Vec<bool>,
                                acc: &mut Vec<u64>,
                                dirs: &[DirNode]| {
        covered[root_idx] = true;
        let prefix = if dirs[root_idx].path_lower.ends_with('\\') {
            dirs[root_idx].path_lower.clone()
        } else {
            format!("{}\\", dirs[root_idx].path_lower)
        };
        for j in (root_idx + 1)..dirs.len() {
            if dirs[j].path_lower.starts_with(&prefix) {
                covered[j] = true;
            }
        }
        let mut cur = Some(root_idx);
        while let Some(c) = cur {
            acc[c] = acc[c].saturating_add(bytes);
            cur = dirs[c].parent;
        }
    };

    let mut order: Vec<usize> = (0..scan.dirs.len()).collect();
    order.sort_by(|&a, &b| scan.dirs[b].depth.cmp(&scan.dirs[a].depth));

    for &idx in &order {
        if covered_dirs[idx] {
            continue;
        }
        let d = &scan.dirs[idx];
        let eff_bytes = d.total_bytes.saturating_sub(covered_bytes_acc[idx]);
        if eff_bytes < 5 * MB {
            continue;
        }
        let rel = strip_drive(&d.path_lower);

        if rel.ends_with("\\windows\\temp") || rel.ends_with("\\appdata\\local\\temp") {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Temporaires".into(),
                title: "Fichiers temporaires".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Fichiers temporaires de programmes et d'installations. Les fichiers non verrouilles peuvent etre supprimes sans aucun risque.".into(),
                action: "Vider le contenu (ignorer les fichiers actuellement utilises par Windows)".into(),
                installed_match: None,
                rule_id: "temp_dir",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel.ends_with("\\windows\\softwaredistribution\\download") {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Windows Update".into(),
                title: "Cache de telechargement Windows Update".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Installateurs de mises a jour Windows deja telecharges. Inutile a conserver une fois les mises a jour appliquees.".into(),
                action: "net stop wuauserv -> supprimer le contenu -> net start wuauserv (ou cleanmgr)".into(),
                installed_match: None,
                rule_id: "wu_download",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel == "\\$recycle.bin" {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Corbeille".into(),
                title: "Corbeille Windows ($Recycle.Bin)".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Fichiers que vous avez deja supprimes mais pas encore purges de la corbeille.".into(),
                action: "Vider la Corbeille Windows".into(),
                installed_match: None,
                rule_id: "recycle_bin",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel == "\\windows.old" {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Ancien Windows".into(),
                title: "Sauvegarde Windows.old".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Ancienne version de Windows conservee apres une mise a niveau. Inutile si votre systeme actuel est stable.".into(),
                action: "Supprimer via Nettoyage de disque (cleanmgr > Nettoyer les fichiers systeme)".into(),
                installed_match: None,
                rule_id: "windows_old",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel.ends_with("\\windows\\minidump")
            || rel.ends_with("\\appdata\\local\\crashdumps")
            || rel.ends_with("\\windows\\livekernelreports")
            || rel.ends_with("\\programdata\\microsoft\\windows\\wer")
        {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Dumps & Rapports".into(),
                title: "Dumps memoire et rapports d'erreur (CrashDumps / WER)".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Captures memoire suite a des plantages d'applications ou ecrans bleus. Inutiles sauf analyse de crash en cours.".into(),
                action: "Suppression sure du contenu".into(),
                installed_match: None,
                rule_id: "crash_dumps",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if is_extracted_driver_installer(rel) {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Installateurs Pilotes".into(),
                title: "Dossier d'extraction d'installateur de pilotes".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Fichiers decompresses lors de l'installation du pilote (NVIDIA/AMD/Intel/OEM). Les vrais pilotes actifs sont deja dans Windows\\System32\\DriverStore.".into(),
                action: "Suppression sure (ne touche pas aux pilotes actifs)".into(),
                installed_match: None,
                rule_id: "driver_extract",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if is_gpu_shader_cache(rel) && eff_bytes >= 25 * MB {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Cache GPU".into(),
                title: "Cache de shaders GPU (DXCache / GLCache)".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Shaders compiles pour accelerer le demarrage des jeux. Surs a vider (les jeux les recompilent automatiquement au lancement).".into(),
                action: "Suppression sure si besoin d'espace".into(),
                installed_match: None,
                rule_id: "gpu_cache",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if is_browser_or_electron_cache(rel) && eff_bytes >= 25 * MB {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Cache Navigateur / App".into(),
                title: "Cache navigateur / application Electron".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Cache de pages web, images et scripts. Aucun impact sur vos favoris, mots de passe ou comptes connectes.".into(),
                action: "Vider le cache (fermer le navigateur/app avant)".into(),
                installed_match: None,
                rule_id: "browser_cache",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if is_pkg_manager_cache(rel) && eff_bytes >= 50 * MB {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Cache Dev / Paquets".into(),
                title: "Cache gestionnaire de paquets / IDE".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Copies en cache de bibliotheques (npm, pip, uv, cargo, nuget, gradle) ou caches IDE. Surs a vider ; re-telecharges si vous recompilez.".into(),
                action: "Purger via l'outil associe (npm cache clean, pip cache purge, uv cache clean) ou suppression directe".into(),
                installed_match: None,
                rule_id: "pkg_cache",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel.ends_with("\\windows\\logs\\cbs") && eff_bytes >= 50 * MB {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Logs OS".into(),
                title: "Journaux Windows CBS volumineux".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Anciens fichiers journaux de maintenance Windows (CBS.log / CbsPersist_*.cab). Surs a nettoyer.".into(),
                action: "Supprimer les anciens .log/.cab apres arret du service TrustedInstaller".into(),
                installed_match: None,
                rule_id: "cbs_logs",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel.ends_with("\\appdata\\local\\microsoft\\windows\\explorer") && eff_bytes >= 50 * MB {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Cache Windows".into(),
                title: "Cache miniatures Explorer (thumbcache)".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Miniatures d'images et videos mises en cache par l'Explorateur Windows. Regenerees automatiquement.".into(),
                action: "Nettoyer via Nettoyage de disque (cleanmgr > Miniatures)".into(),
                installed_match: None,
                rule_id: "thumbcache",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel == "\\windows\\system32\\driverstore" {
            findings.push(Finding {
                verdict: Verdict::CriticalDoNotTouch,
                category: "Pilotes OS".into(),
                title: "Magasin de pilotes Windows (DriverStore)".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Contient tous les pilotes materiels actifs (GPU, reseau, stockage, audio) et leurs sauvegardes. Supprimer ce dossier bloque les peripheriques ou cause un BSOD.".into(),
                action: "NE PAS SUPPRIMER A LA MAIN. Pour retirer d'anciens pilotes inutilises: pnputil /enum-drivers puis cleanmgr (Packages de pilotes)".into(),
                installed_match: None,
                rule_id: "driverstore",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel == "\\windows\\winsxs" {
            let extra = if scan.hardlink_dedup_enabled {
                "Taille deja dedupliquee des liens physiques."
            } else {
                "ATTENTION: contient de nombreux liens physiques (hardlinks) vers System32 ; l'espace reel occupe sur le SSD est souvent tres inferieur a la taille logique affichee (relancez avec --exact pour mesurer l'espace unique exact)."
            };
            findings.push(Finding {
                verdict: Verdict::CriticalDoNotTouch,
                category: "Composants OS".into(),
                title: "Magasin de composants Windows (WinSxS)".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: format!("Coeur modulaire des mises a jour et bibliotheques Windows. {}", extra),
                action: "NE PAS SUPPRIMER A LA MAIN. Nettoyage officiel sur: Dism.exe /Online /Cleanup-Image /StartComponentCleanup".into(),
                installed_match: None,
                rule_id: "winsxs",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel == "\\windows\\installer" {
            findings.push(Finding {
                verdict: Verdict::CriticalDoNotTouch,
                category: "Installateurs MSI".into(),
                title: "Cache Windows Installer (Windows\\Installer)".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Contient les paquets .msi/.msp indispensables pour desinstaller, reparer ou mettre a jour vos logiciels (Office, Adobe, Visual Studio, etc.).".into(),
                action: "NE JAMAIS SUPPRIMER A LA MAIN. Si critique, utiliser uniquement un utilitaire dedie detectant les paquets orphelins (ex: PatchCleaner) apres sauvegarde.".into(),
                installed_match: None,
                rule_id: "windows_installer",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel == "\\windows\\system32" || rel == "\\windows\\syswow64" {
            findings.push(Finding {
                verdict: Verdict::CriticalDoNotTouch,
                category: "Systeme Windows".into(),
                title: "Bibliotheques systeme Windows (System32 / SysWOW64)".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "DLL et executables vitaux de Windows 64-bit et 32-bit.".into(),
                action: "NE PAS TOUCHER".into(),
                installed_match: None,
                rule_id: "sys32",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel == "\\system volume information" {
            findings.push(Finding {
                verdict: Verdict::CriticalDoNotTouch,
                category: "Restauration OS".into(),
                title: "Points de restauration / Cliches VSS (System Volume Information)".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Stocke les points de restauration systeme et l'indexation volume.".into(),
                action: "Ne pas supprimer directement. Ajuster l'espace max via: Proprietes systeme > Protection du systeme > Configurer".into(),
                installed_match: None,
                rule_id: "svi",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel == "\\programdata\\package cache" {
            findings.push(Finding {
                verdict: Verdict::CriticalDoNotTouch,
                category: "Installateurs SDK/C++".into(),
                title: "Package Cache (Visual Studio / Redistributables)".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Cache de reparation/desinstallation des bundles Visual Studio, .NET et SDK C++.".into(),
                action: "Ne pas supprimer a la main si vous gardez ces logiciels/SDK.".into(),
                installed_match: None,
                rule_id: "package_cache",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if is_vm_or_container_dir(rel) && eff_bytes >= 250 * MB {
            findings.push(Finding {
                verdict: Verdict::ConditionalReview,
                category: "VM / WSL / Docker".into(),
                title: "Conteneurs Docker / WSL2 / Machines virtuelles".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Contient des disques virtuels (.vhdx/.vmdk) qui grandissent sans se reduire automatiquement apres suppression interne.".into(),
                action: "Nettoyer les images inutiles (docker system prune -a) ou compacter le .vhdx (Optimize-VHD / wsl --manage)".into(),
                installed_match: None,
                rule_id: "vm_wsl",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if rel.ends_with("\\mobilesync\\backup") && eff_bytes >= 250 * MB {
            findings.push(Finding {
                verdict: Verdict::ConditionalReview,
                category: "Sauvegardes Mobiles".into(),
                title: "Sauvegardes locales iPhone / iPad (MobileSync)".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Sauvegardes completes d'appareils Apple sur le disque. Tres volumineuses.".into(),
                action: "Supprimer d'anciennes sauvegardes via iTunes/Appareils Apple ou deplacer vers un autre disque".into(),
                installed_match: None,
                rule_id: "mobilesync",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if is_game_library_dir(rel) && eff_bytes >= 500 * MB {
            findings.push(Finding {
                verdict: Verdict::ConditionalReview,
                category: "Jeux".into(),
                title: "Bibliotheque de jeux installes".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Fichiers de jeux PC. Les jeux non lances depuis plusieurs mois peuvent etre desinstalles puis re-telecharges plus tard.".into(),
                action: "Desinstaller via le lanceur associe (Steam / Epic / Battle.net / Xbox) ou deplacer vers un autre disque".into(),
                installed_match: match_installed_program(&d.path_lower, programs),
                rule_id: "games",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if is_dev_build_artifact(rel) && eff_bytes >= 150 * MB {
            let act = dir_activity_ts(d, use_access);
            let is_dormant = act == 0 || act < dormant_cutoff;
            findings.push(Finding {
                verdict: Verdict::ConditionalReview,
                category: "Build / Dependances Dev".into(),
                title: if is_dormant {
                    "Artefacts de build / dependances DORMANT (> 90 jours)".into()
                } else {
                    "Artefacts de build / dependances de projet".into()
                },
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: act,
                why: "Dossier regenere par les outils de build (node_modules, target, .venv, DerivedDataCache). Sur les projets inactifs, ca gaspille souvent des Go.".into(),
                action: "Si le projet n'est plus compile activement, suppression sure (regenerable via npm/cargo/uv)".into(),
                installed_match: None,
                rule_id: "dev_build",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }

        if (rel.ends_with("\\downloads") || rel.ends_with("\\telechargements"))
            && rel_depth(rel) == 3
            && eff_bytes >= 250 * MB
        {
            findings.push(Finding {
                verdict: Verdict::ConditionalReview,
                category: "Telechargements".into(),
                title: "Dossier Telechargements volumineux".into(),
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: dir_activity_ts(d, use_access),
                why: "Accumule souvent d'anciens installateurs (.exe/.msi), ISO, et archives (.zip/.rar/.7z) deja installes ou inutilises.".into(),
                action: "Trier par taille et date dans l'onglet Gros Fichiers puis supprimer les anciens installateurs/archives".into(),
                installed_match: None,
                rule_id: "downloads",
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
            continue;
        }
    }

    // Pass 2: Top-level applications in Program Files / Program Files (x86) / AppData / ProgramData (remaining uncovered >= 350 MB)
    for idx in 0..scan.dirs.len() {
        if covered_dirs[idx] {
            continue;
        }
        let d = &scan.dirs[idx];
        let eff_bytes = d.total_bytes.saturating_sub(covered_bytes_acc[idx]);
        if eff_bytes < 350 * MB {
            continue;
        }
        let rel = strip_drive(&d.path_lower);
        let rdepth = rel_depth(rel);
        let is_pf_app = (rel.starts_with("\\program files\\") || rel.starts_with("\\program files (x86)\\"))
            && rdepth == 2
            && !rel.ends_with("\\windowsapps");
        let is_user_local_prog = rel.contains("\\appdata\\local\\programs\\") && rdepth == 6;
        let is_appdata_app = (rel.contains("\\appdata\\local\\")
            || rel.contains("\\appdata\\roaming\\")
            || rel.contains("\\appdata\\locallow\\"))
            && rdepth == 5
            && !rel.ends_with("\\appdata\\local\\programs");
        let is_programdata_app = rel.starts_with("\\programdata\\")
            && rdepth == 2
            && !rel.starts_with("\\programdata\\microsoft");

        if is_pf_app || is_user_local_prog || is_appdata_app || is_programdata_app {
            let matched = match_installed_program(&d.path_lower, programs);
            let act = dir_activity_ts(d, use_access);
            let folder = d.path.rsplit('\\').next().unwrap_or(&d.path);
            let (title, why, action) = if is_pf_app || is_user_local_prog {
                let w = if let Some(ref prog) = matched {
                    format!(
                        "Logiciel installe detecte dans Windows : {}. Ne supprimez jamais son dossier manuellement tant que le logiciel est utile.",
                        prog
                    )
                } else {
                    "Dossier lourd dans Program Files sans correspondance directe dans le registre Uninstall (outil portable, jeu, ou reste d'une ancienne installation).".into()
                };
                let a = if matched.is_some() {
                    "Si inutilise, desinstaller proprement via Parametres > Applications installees".into()
                } else {
                    "Verifier s'il s'agit d'un programme actif ou d'un residu avant toute suppression".into()
                };
                (format!("Application : {}", folder), w, a)
            } else {
                let w = if let Some(ref prog) = matched {
                    format!(
                        "Donnees ou caches internes associes a {}. Peut contenir des profils, sauvegardes ou modeles locaux.",
                        prog
                    )
                } else {
                    "Donnees applicatives dans AppData/ProgramData sans entree active evidente (possible cache lourd, modeles IA, ou reste d'un logiciel desinstalle).".into()
                };
                (
                    format!("Donnees AppData/ProgramData : {}", folder),
                    w,
                    "Inspecter le contenu avant suppression (sauvegardes/licences possibles)".into(),
                )
            };

            findings.push(Finding {
                verdict: Verdict::ConditionalReview,
                category: if is_pf_app || is_user_local_prog {
                    "Programmes".into()
                } else {
                    "Donnees Apps".into()
                },
                title,
                path: d.path.clone(),
                bytes: eff_bytes,
                logical_bytes: d.total_logical_bytes,
                file_count: d.total_files,
                last_activity_ts: act,
                why,
                action,
                installed_match: matched,
                rule_id: if is_pf_app || is_user_local_prog {
                    "program_files_app"
                } else {
                    "appdata_heavy"
                },
            });
            mark_subtree_and_add(idx, eff_bytes, &mut covered_dirs, &mut covered_bytes_acc, &scan.dirs);
        }
    }

    // Pass 3: Root-level large files (hiberfil.sys, pagefile.sys, swapfile.sys, MEMORY.DMP)
    for f in &scan.top_files {
        let fl = f.path.to_ascii_lowercase();
        let rel = strip_drive(&fl);
        let act = if use_access {
            f.write_ts.max(f.access_ts)
        } else {
            f.write_ts
        };
        if rel == "\\hiberfil.sys" {
            findings.push(Finding {
                verdict: Verdict::ConditionalReview,
                category: "Hibernation OS".into(),
                title: "Fichier d'hibernation Windows (hiberfil.sys)".into(),
                path: f.path.clone(),
                bytes: f.size_on_disk,
                logical_bytes: f.size_logical,
                file_count: 1,
                last_activity_ts: act,
                why: "Utilise pour la mise en veille prolongee et le Demarrage rapide Windows. Occupe typiquement 40% a 75% de votre RAM sur le SSD.".into(),
                action: "Pour le desactiver et recuperer tout l'espace (Admin) : powercfg -h off (ou reduire : powercfg /h /type reduced)".into(),
                installed_match: None,
                rule_id: "hiberfil",
            });
        } else if rel == "\\pagefile.sys" || rel == "\\swapfile.sys" {
            findings.push(Finding {
                verdict: Verdict::CriticalDoNotTouch,
                category: "Memoire Virtuelle OS".into(),
                title: format!(
                    "Fichier d'echange memoire ({})",
                    f.path.rsplit('\\').next().unwrap_or("pagefile")
                ),
                path: f.path.clone(),
                bytes: f.size_on_disk,
                logical_bytes: f.size_logical,
                file_count: 1,
                last_activity_ts: act,
                why: "Extension disque de la RAM geree par Windows. Evite les plantages memoire insuffisante sur les gros logiciels/jeux.".into(),
                action: "NE PAS SUPPRIMER. Reglable uniquement via sysdm.cpl > Avance > Performances".into(),
                installed_match: None,
                rule_id: "pagefile",
            });
        } else if rel == "\\windows\\memory.dmp" {
            findings.push(Finding {
                verdict: Verdict::SafeToDelete,
                category: "Dumps & Rapports".into(),
                title: "Dump memoire noyau complet (MEMORY.DMP)".into(),
                path: f.path.clone(),
                bytes: f.size_on_disk,
                logical_bytes: f.size_logical,
                file_count: 1,
                last_activity_ts: act,
                why: "Copie integrale de la RAM creee lors d'un ecran bleu (BSOD). Inutile une fois le probleme resolu.".into(),
                action: "Suppression sure (ou via cleanmgr > Vidages memoire d'erreurs systeme)".into(),
                installed_match: None,
                rule_id: "memory_dmp",
            });
        }
    }

    findings.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    let mut safe_reclaim_bytes = 0u64;
    let mut conditional_reclaim_bytes = 0u64;
    let mut critical_bytes = 0u64;
    for f in &findings {
        match f.verdict {
            Verdict::SafeToDelete => safe_reclaim_bytes += f.bytes,
            Verdict::ConditionalReview => conditional_reclaim_bytes += f.bytes,
            Verdict::CriticalDoNotTouch => critical_bytes += f.bytes,
            Verdict::UserData => {}
        }
    }

    RuleSummary {
        findings,
        safe_reclaim_bytes,
        conditional_reclaim_bytes,
        critical_bytes,
    }
}

pub fn classify_top_files(scan: &ScanResult) -> Vec<FileInsight> {
    let use_access = scan.last_access_policy.is_active();
    scan.top_files
        .iter()
        .map(|f| {
            let fl = f.path.to_ascii_lowercase();
            let rel = strip_drive(&fl);
            let act = if use_access {
                f.write_ts.max(f.access_ts)
            } else {
                f.write_ts
            };
            let mut flags = Vec::new();
            if f.is_sparse {
                flags.push("sparse");
            }
            if f.is_compressed {
                flags.push("compresse");
            }
            if f.is_system {
                flags.push("systeme");
            }
            if f.is_hidden {
                flags.push("cache");
            }
            let flags_str = if flags.is_empty() {
                "-".to_string()
            } else {
                flags.join(", ")
            };

            let (verdict, category, note) = if rel == "\\pagefile.sys" || rel == "\\swapfile.sys" {
                (
                    Verdict::CriticalDoNotTouch,
                    "Memoire OS",
                    "Fichier d'echange Windows. Ne pas supprimer.",
                )
            } else if rel == "\\hiberfil.sys" {
                (
                    Verdict::ConditionalReview,
                    "Hibernation OS",
                    "Desactivable via `powercfg -h off` si veille prolongee inutilisee.",
                )
            } else if rel == "\\windows\\memory.dmp"
                || fl.ends_with(".dmp")
                || fl.ends_with(".hdmp")
                || fl.ends_with(".mdmp")
            {
                (
                    Verdict::SafeToDelete,
                    "Dump Crash",
                    "Fichier dump de plantage. Sur a supprimer hors debogage.",
                )
            } else if rel.contains("\\windows\\installer\\") {
                (
                    Verdict::CriticalDoNotTouch,
                    "MSI Windows",
                    "Paquet Windows Installer. Ne pas supprimer manuellement.",
                )
            } else if fl.ends_with(".vhdx") || fl.ends_with(".vmdk") || fl.ends_with(".vdi") {
                (
                    Verdict::ConditionalReview,
                    "Disque Virtuel",
                    "Disque VM/Docker/WSL2. Peut etre compacte ou purge via son outil.",
                )
            } else if fl.ends_with(".iso") || fl.ends_with(".img") {
                (
                    Verdict::ConditionalReview,
                    "Image ISO",
                    "Image disque. Souvent oubliee apres installation d'un OS ou logiciel.",
                )
            } else if fl.ends_with(".log")
                || fl.ends_with(".tmp")
                || fl.ends_with(".bak")
                || fl.ends_with(".old")
            {
                let c = classify_directory_general(&fl);
                if c.verdict == Verdict::CriticalDoNotTouch {
                    (
                        Verdict::ConditionalReview,
                        "Log / Backup",
                        "Fichier journal/sauvegarde volumineux dans un dossier systeme. Verifier avant action.",
                    )
                } else {
                    (
                        Verdict::SafeToDelete,
                        "Log / Temp / Bak",
                        "Journal, temporaire ou ancienne sauvegarde volumineuse.",
                    )
                }
            } else if fl.ends_with(".exe") || fl.ends_with(".msi") || fl.ends_with(".msix") {
                if rel.contains("\\downloads\\")
                    || rel.contains("\\telechargements\\")
                    || rel.contains("\\temp\\")
                {
                    (
                        Verdict::SafeToDelete,
                        "Installateur",
                        "Installateur dans Telechargements/Temp. Inutile une fois le logiciel installe.",
                    )
                } else {
                    let c = classify_directory_general(&fl);
                    (c.verdict, c.category, c.note)
                }
            } else {
                let c = classify_directory_general(&fl);
                (c.verdict, c.category, c.note)
            };

            FileInsight {
                path: f.path.clone(),
                bytes: f.size_on_disk,
                logical_bytes: f.size_logical,
                last_activity_ts: act,
                verdict,
                category: category.to_string(),
                note: note.to_string(),
                flags: flags_str,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{format_bytes, format_unix_date};

    #[test]
    fn test_classifications() {
        assert_eq!(
            classify_directory_general("c:\\windows\\system32\\driverstore\\filerepository")
                .verdict,
            Verdict::CriticalDoNotTouch
        );
        assert_eq!(
            classify_directory_general("c:\\windows\\winsxs").verdict,
            Verdict::CriticalDoNotTouch
        );
        assert_eq!(
            classify_directory_general("c:\\windows\\installer").verdict,
            Verdict::CriticalDoNotTouch
        );
        assert_eq!(
            classify_directory_general("c:\\users\\user\\appdata\\local\\temp").verdict,
            Verdict::SafeToDelete
        );
        assert_eq!(
            classify_directory_general("c:\\users\\user\\appdata\\local\\nvidia\\dxcache")
                .verdict,
            Verdict::SafeToDelete
        );
        assert_eq!(
            classify_directory_general("c:\\nvidia\\displaydriver").verdict,
            Verdict::SafeToDelete
        );
        assert_eq!(
            classify_directory_general("c:\\users\\user\\documents").verdict,
            Verdict::UserData
        );
        assert_eq!(
            classify_directory_general("c:\\users\\user\\downloads").verdict,
            Verdict::ConditionalReview
        );
    }

    #[test]
    fn test_formatters() {
        assert_eq!(format_bytes(512), "512 o");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 Go");
        assert_eq!(format_unix_date(0), "-");
        assert_eq!(format_unix_date(1_700_000_000), "2023-11-14 22:13");
    }
}
