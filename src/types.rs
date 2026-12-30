use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    SafeToDelete,
    ConditionalReview,
    UserData,
    CriticalDoNotTouch,
}

impl Verdict {
    pub fn label_fr(self) -> &'static str {
        match self {
            Verdict::SafeToDelete => "SUR / INUTILE",
            Verdict::ConditionalReview => "A VERIFIER",
            Verdict::UserData => "DONNEES PERSO",
            Verdict::CriticalDoNotTouch => "CRITIQUE / NE PAS TOUCHER",
        }
    }

    pub fn label_en(self) -> &'static str {
        match self {
            Verdict::SafeToDelete => "SAFE / UNUSED",
            Verdict::ConditionalReview => "REVIEW",
            Verdict::UserData => "USER DATA",
            Verdict::CriticalDoNotTouch => "CRITICAL / OS",
        }
    }

    pub fn label_lang(self, en: bool) -> &'static str {
        if en {
            self.label_en()
        } else {
            self.label_fr()
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Verdict::SafeToDelete => "safe",
            Verdict::ConditionalReview => "conditional",
            Verdict::UserData => "userdata",
            Verdict::CriticalDoNotTouch => "critical",
        }
    }
}

#[derive(Clone, Debug)]
pub struct DiskSpace {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct DriveInfo {
    pub root: String,
    pub label: String,
    pub kind_label: &'static str,
    pub space: Option<DiskSpace>,
}

#[derive(Clone, Debug)]
pub struct ScanProgress {
    pub dirs: u64,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastAccessPolicy {
    UserEnabled,
    Disabled,
    SystemManagedEnabled,
    SystemManagedDisabled,
    Unknown(u32),
}

impl LastAccessPolicy {
    pub fn is_active(self) -> bool {
        matches!(
            self,
            LastAccessPolicy::UserEnabled | LastAccessPolicy::SystemManagedEnabled
        )
    }

    pub fn description_fr(self) -> &'static str {
        match self {
            LastAccessPolicy::UserEnabled => "Active (NtfsDisableLastAccessUpdate=0, suivi complet)",
            LastAccessPolicy::Disabled => "Desactive (NtfsDisableLastAccessUpdate=1, date d'acces non fiable -> recours a LastWrite + Prefetch)",
            LastAccessPolicy::SystemManagedEnabled => "Gere par Windows - Actif (NtfsDisableLastAccessUpdate=2, fiable sur volumes systeme)",
            LastAccessPolicy::SystemManagedDisabled => "Gere par Windows - Desactive (NtfsDisableLastAccessUpdate=3 -> recours a LastWrite + Prefetch)",
            LastAccessPolicy::Unknown(_) => "Indetermine (lecture registre impossible -> recours a LastWrite + Prefetch)",
        }
    }
}

#[derive(Clone, Debug)]
pub struct InstalledProgram {
    pub name: String,
    pub publisher: String,
    pub install_location: String,
    pub install_date: String,
    pub estimated_kb: u64,
    pub last_registry_write: u64,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
}

#[derive(Clone, Debug)]
pub struct DirNode {
    pub path: String,
    pub path_lower: String,
    pub parent: Option<usize>,
    pub self_bytes: u64,
    pub self_logical_bytes: u64,
    pub self_cloud_bytes: u64,
    pub self_files: u64,
    pub self_cloud_files: u64,
    pub total_bytes: u64,
    pub total_logical_bytes: u64,
    pub total_cloud_bytes: u64,
    pub total_files: u64,
    pub total_dirs: u64,
    pub total_cloud_files: u64,
    pub newest_write_ts: u64,
    pub newest_access_ts: u64,
    pub self_dormant_bytes: u64,
    pub total_dormant_bytes: u64,
    pub self_stale_1y_bytes: u64,
    pub total_stale_1y_bytes: u64,
    pub depth: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileRecord {
    pub path: String,
    pub size_on_disk: u64,
    pub size_logical: u64,
    pub write_ts: u64,
    pub access_ts: u64,
    pub create_ts: u64,
    pub is_sparse: bool,
    pub is_compressed: bool,
    pub is_system: bool,
    pub is_hidden: bool,
}

impl Ord for FileRecord {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .size_on_disk
            .cmp(&self.size_on_disk)
            .then_with(|| self.path.cmp(&other.path))
    }
}

impl PartialOrd for FileRecord {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, Default)]
pub struct ExtStats {
    pub bytes: u64,
    pub count: u64,
    pub dormant_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct AccessErrorEntry {
    pub path: String,
    pub code: u32,
}

#[derive(Clone, Debug)]
pub struct ReparseEntry {
    pub path: String,
    pub tag: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ActivityBuckets {
    pub active_30d_bytes: u64,
    pub active_30d_files: u64,
    pub recent_90d_bytes: u64,
    pub recent_90d_files: u64,
    pub dormant_180_365d_bytes: u64,
    pub dormant_180_365d_files: u64,
    pub stale_over_1y_bytes: u64,
    pub stale_over_1y_files: u64,
}

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub root_path: String,
    pub scan_ts: u64,
    pub elapsed_ms: u128,
    pub is_elevated: bool,
    pub disk_space: Option<DiskSpace>,
    pub last_access_policy: LastAccessPolicy,
    pub dirs: Vec<DirNode>,
    pub top_files: Vec<FileRecord>,
    pub extensions: HashMap<String, ExtStats>,
    pub activity: ActivityBuckets,
    pub access_errors: Vec<AccessErrorEntry>,
    pub access_error_count: u64,
    pub reparse_skipped: Vec<ReparseEntry>,
    pub reparse_skipped_count: u64,
    pub hardlink_dedup_saved_bytes: u64,
    pub hardlink_dedup_enabled: bool,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub verdict: Verdict,
    pub category: String,
    pub title: String,
    pub path: String,
    pub bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub last_activity_ts: u64,
    pub why: String,
    pub action: String,
    pub installed_match: Option<String>,
    pub rule_id: &'static str,
}

#[derive(Clone, Debug)]
pub struct PrefetchApp {
    pub exe_name: String,
    pub last_run_ts: u64,
    pub first_seen_ts: u64,
    pub pf_count: u32,
}

#[derive(Clone, Debug)]
pub struct DirInsight {
    pub path: String,
    pub bytes: u64,
    pub logical_bytes: u64,
    pub cloud_bytes: u64,
    pub file_count: u64,
    pub last_activity_ts: u64,
    pub dormant_ratio: f64,
    pub verdict: Verdict,
    pub category: String,
    pub note: String,
    pub installed_program: Option<String>,
    pub depth: u16,
}

#[derive(Clone, Debug)]
pub struct FileInsight {
    pub path: String,
    pub bytes: u64,
    pub logical_bytes: u64,
    pub last_activity_ts: u64,
    pub verdict: Verdict,
    pub category: String,
    pub note: String,
    pub flags: String,
}

#[derive(Clone, Debug)]
pub struct CategoryBreakdown {
    pub name: String,
    pub bytes: u64,
    pub pct_of_scanned: f64,
}

#[derive(Clone, Debug)]
pub struct AuditReport {
    pub scan: ScanResult,
    pub installed_programs: Vec<InstalledProgram>,
    pub prefetch_apps: Vec<PrefetchApp>,
    pub prefetch_accessible: bool,
    pub findings: Vec<Finding>,
    pub safe_reclaim_bytes: u64,
    pub conditional_reclaim_bytes: u64,
    pub critical_bytes: u64,
    pub top_dirs: Vec<DirInsight>,
    pub dormant_heavy_dirs: Vec<DirInsight>,
    pub top_files: Vec<FileInsight>,
    pub categories: Vec<CategoryBreakdown>,
    pub top_extensions: Vec<(String, ExtStats)>,
}

pub fn format_bytes(bytes: u64) -> String {
    format_bytes_lang(bytes, false)
}

pub fn format_bytes_lang(bytes: u64, en: bool) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} {}", b / TB, if en { "TB" } else { "To" })
    } else if b >= GB {
        format!("{:.2} {}", b / GB, if en { "GB" } else { "Go" })
    } else if b >= MB {
        format!("{:.1} {}", b / MB, if en { "MB" } else { "Mo" })
    } else if b >= KB {
        format!("{:.0} {}", b / KB, if en { "KB" } else { "Ko" })
    } else {
        format!("{} {}", bytes, if en { "B" } else { "o" })
    }
}

pub fn format_unix_date(unix_secs: u64) -> String {
    if unix_secs == 0 {
        return "-".to_string();
    }
    let days = (unix_secs / 86400) as i64;
    let rem = unix_secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02} {:02}:{:02}", y, m, d, hour, min)
}

pub fn format_age_fr(scan_ts: u64, ts: u64) -> String {
    format_age_lang(scan_ts, ts, false)
}

pub fn format_age_lang(scan_ts: u64, ts: u64, en: bool) -> String {
    if ts == 0 || scan_ts <= ts {
        return if en { "Today" } else { "Aujourd'hui" }.to_string();
    }
    let days = (scan_ts - ts) / 86400;
    if days == 0 {
        if en { "Today" } else { "Aujourd'hui" }.to_string()
    } else if days == 1 {
        if en { "1 day" } else { "1 jour" }.to_string()
    } else if days < 30 {
        if en { format!("{} days", days) } else { format!("{} jours", days) }
    } else if days < 365 {
        if en { format!("{} mo", days / 30) } else { format!("{} mois", days / 30) }
    } else {
        let years = days / 365;
        let months = (days % 365) / 30;
        if months > 0 {
            if en { format!("{} yr {} mo", years, months) } else { format!("{} an(s) {} m", years, months) }
        } else if en {
            format!("{} yr", years)
        } else {
            format!("{} an(s)", years)
        }
    }
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}
