use crate::types::{
    AccessErrorEntry, ActivityBuckets, DirNode, ExtStats, FileRecord, ReparseEntry, ScanProgress,
    ScanResult,
};
use crate::win32::{
    get_disk_space, is_process_elevated, query_file_hardlink_info, query_ntfs_last_access_policy,
    read_directory_win32, FileIdKey, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE,
    FILE_ATTRIBUTE_SYSTEM,
};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub struct ScanConfig {
    pub root_path: String,
    pub threads: usize,
    pub top_files_limit: usize,
    pub dedup_hardlinks: bool,
    pub show_progress: bool,
    pub cancel_flag: Option<Arc<AtomicBool>>,
    pub progress_cb: Option<Arc<dyn Fn(ScanProgress) + Send + Sync>>,
}

struct WorkQueue {
    queue: VecDeque<usize>,
    active_workers: usize,
    finished: bool,
}

struct SharedTree {
    dirs: Vec<DirNode>,
    seen_inodes: HashSet<FileIdKey>,
    hardlink_dedup_saved_bytes: u64,
    access_errors: Vec<AccessErrorEntry>,
    access_error_count: u64,
    reparse_skipped: Vec<ReparseEntry>,
    reparse_skipped_count: u64,
}

pub fn normalize_root_path(input: &str) -> String {
    let mut s = input.trim().replace('/', "\\");
    if s.len() == 2 && s.as_bytes()[1] == b':' {
        s.push('\\');
    } else if s.len() > 3 {
        while s.ends_with('\\') {
            s.pop();
        }
    }
    s
}

fn join_win_path(parent: &str, child: &str) -> String {
    if parent.ends_with('\\') {
        format!("{}{}", parent, child)
    } else {
        format!("{}\\{}", parent, child)
    }
}

fn extract_extension_lower(name: &str) -> String {
    if let Some(pos) = name.rfind('.') {
        if pos > 0 && pos + 1 < name.len() {
            let ext = &name[pos..];
            if ext.len() <= 16 && !ext.contains(' ') {
                return ext.to_ascii_lowercase();
            }
        }
    }
    "(sans ext)".to_string()
}

pub fn run_scan(cfg: &ScanConfig) -> ScanResult {
    let start = Instant::now();
    let scan_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let root = normalize_root_path(&cfg.root_path);
    let is_elevated = is_process_elevated();
    let disk_space = get_disk_space(&root);
    let last_access_policy = query_ntfs_last_access_policy();

    let root_node = DirNode {
        path: root.clone(),
        path_lower: root.to_ascii_lowercase(),
        parent: None,
        self_bytes: 0,
        self_logical_bytes: 0,
        self_cloud_bytes: 0,
        self_files: 0,
        self_cloud_files: 0,
        total_bytes: 0,
        total_logical_bytes: 0,
        total_cloud_bytes: 0,
        total_files: 0,
        total_dirs: 0,
        total_cloud_files: 0,
        newest_write_ts: 0,
        newest_access_ts: 0,
        self_dormant_bytes: 0,
        total_dormant_bytes: 0,
        self_stale_1y_bytes: 0,
        total_stale_1y_bytes: 0,
        depth: 0,
    };

    let mut initial_q = VecDeque::new();
    initial_q.push_back(0usize);

    let queue_pair = Arc::new((
        Mutex::new(WorkQueue {
            queue: initial_q,
            active_workers: 0,
            finished: false,
        }),
        Condvar::new(),
    ));

    let shared_tree = Arc::new(Mutex::new(SharedTree {
        dirs: vec![root_node],
        seen_inodes: HashSet::new(),
        hardlink_dedup_saved_bytes: 0,
        access_errors: Vec::new(),
        access_error_count: 0,
        reparse_skipped: Vec::new(),
        reparse_skipped_count: 0,
    }));

    let scanned_files_counter = Arc::new(AtomicU64::new(0));
    let scanned_dirs_counter = Arc::new(AtomicU64::new(0));
    let scanned_bytes_counter = Arc::new(AtomicU64::new(0));

    let dormant_cutoff = scan_ts.saturating_sub(180 * 86400);
    let stale_1y_cutoff = scan_ts.saturating_sub(365 * 86400);
    let active_30d_cutoff = scan_ts.saturating_sub(30 * 86400);
    let recent_90d_cutoff = scan_ts.saturating_sub(90 * 86400);

    let num_threads = cfg.threads.max(1);
    let mut handles = Vec::with_capacity(num_threads);

    struct WorkerOutput {
        top_heap: BinaryHeap<Reverse<FileRecord>>,
        extensions: HashMap<String, ExtStats>,
        activity: ActivityBuckets,
    }

    for _ in 0..num_threads {
        let qp = Arc::clone(&queue_pair);
        let st = Arc::clone(&shared_tree);
        let files_cnt = Arc::clone(&scanned_files_counter);
        let dirs_cnt = Arc::clone(&scanned_dirs_counter);
        let bytes_cnt = Arc::clone(&scanned_bytes_counter);
        let top_limit = cfg.top_files_limit;
        let dedup_hardlinks = cfg.dedup_hardlinks;
        let use_access_ts = last_access_policy.is_active();
        let cancel_ref = cfg.cancel_flag.clone();

        handles.push(thread::spawn(move || {
            let mut local_top: BinaryHeap<Reverse<FileRecord>> =
                BinaryHeap::with_capacity(top_limit + 1);
            let mut local_ext: HashMap<String, ExtStats> = HashMap::with_capacity(512);
            let mut local_act = ActivityBuckets::default();

            loop {
                if cancel_ref
                    .as_ref()
                    .map(|c| c.load(Ordering::Relaxed))
                    .unwrap_or(false)
                {
                    let (lock, cvar) = &*qp;
                    let mut wq = lock.lock().unwrap();
                    wq.finished = true;
                    cvar.notify_all();
                    break;
                }
                let dir_idx = {
                    let (lock, cvar) = &*qp;
                    let mut wq = lock.lock().unwrap();
                    loop {
                        if cancel_ref
                            .as_ref()
                            .map(|c| c.load(Ordering::Relaxed))
                            .unwrap_or(false)
                        {
                            wq.finished = true;
                            cvar.notify_all();
                            break None;
                        }
                        if let Some(idx) = wq.queue.pop_front() {
                            wq.active_workers += 1;
                            break Some(idx);
                        }
                        if wq.finished || wq.active_workers == 0 {
                            wq.finished = true;
                            cvar.notify_all();
                            break None;
                        }
                        wq = cvar.wait(wq).unwrap();
                    }
                };

                let Some(dir_idx) = dir_idx else {
                    break;
                };

                let (dir_path, dir_depth) = {
                    let tree = st.lock().unwrap();
                    let d = &tree.dirs[dir_idx];
                    (d.path.clone(), d.depth)
                };

                dirs_cnt.fetch_add(1, Ordering::Relaxed);

                let entries_res = read_directory_win32(&dir_path);

                let mut self_bytes: u64 = 0;
                let mut self_logical: u64 = 0;
                let mut self_cloud: u64 = 0;
                let mut self_files: u64 = 0;
                let mut self_cloud_files: u64 = 0;
                let mut newest_write_ts: u64 = 0;
                let mut newest_access_ts: u64 = 0;
                let mut self_dormant_bytes: u64 = 0;
                let mut self_stale_1y_bytes: u64 = 0;
                let mut child_dirs: Vec<(String, u64, u64)> = Vec::new();
                let mut local_reparses: Vec<ReparseEntry> = Vec::new();
                let mut access_err: Option<AccessErrorEntry> = None;

                match entries_res {
                    Err(code) => {
                        access_err = Some(AccessErrorEntry {
                            path: dir_path.clone(),
                            code,
                        });
                    }
                    Ok(entries) => {
                        for entry in entries {
                            let is_dir = (entry.attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                            let is_reparse = (entry.attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                            let full_path = join_win_path(&dir_path, &entry.name);

                            if is_dir {
                                if is_reparse {
                                    local_reparses.push(ReparseEntry {
                                        path: full_path,
                                        tag: entry.reparse_tag,
                                    });
                                } else {
                                    child_dirs.push((full_path, entry.write_ts, entry.access_ts));
                                }
                                continue;
                            }

                            if entry.is_cloud_only {
                                self_cloud += entry.size_logical;
                                self_cloud_files += 1;
                                continue;
                            }

                            let mut counted_disk = entry.size_on_disk;
                            if dedup_hardlinks && counted_disk > 0 {
                                if let Some((fkey, nlinks)) = query_file_hardlink_info(&full_path) {
                                    if nlinks > 1 {
                                        let mut tree = st.lock().unwrap();
                                        if !tree.seen_inodes.insert(fkey) {
                                            tree.hardlink_dedup_saved_bytes += counted_disk;
                                            counted_disk = 0;
                                        }
                                    }
                                }
                            }

                            self_bytes += counted_disk;
                            self_logical += entry.size_logical;
                            self_files += 1;
                            if entry.write_ts > newest_write_ts {
                                newest_write_ts = entry.write_ts;
                            }
                            if entry.access_ts > newest_access_ts {
                                newest_access_ts = entry.access_ts;
                            }

                            let activity_ts = if use_access_ts {
                                entry.write_ts.max(entry.access_ts)
                            } else {
                                entry.write_ts
                            };

                            if activity_ts == 0 || activity_ts < dormant_cutoff {
                                self_dormant_bytes += counted_disk;
                            }
                            if activity_ts == 0 || activity_ts < stale_1y_cutoff {
                                self_stale_1y_bytes += counted_disk;
                                local_act.stale_over_1y_bytes += counted_disk;
                                local_act.stale_over_1y_files += 1;
                            } else if activity_ts < dormant_cutoff {
                                local_act.dormant_180_365d_bytes += counted_disk;
                                local_act.dormant_180_365d_files += 1;
                            } else if activity_ts < active_30d_cutoff {
                                if activity_ts >= recent_90d_cutoff {
                                    local_act.recent_90d_bytes += counted_disk;
                                    local_act.recent_90d_files += 1;
                                } else {
                                    local_act.dormant_180_365d_bytes += counted_disk;
                                    local_act.dormant_180_365d_files += 1;
                                }
                            } else {
                                local_act.active_30d_bytes += counted_disk;
                                local_act.active_30d_files += 1;
                            }

                            let ext = extract_extension_lower(&entry.name);
                            let e = local_ext.entry(ext).or_default();
                            e.bytes += counted_disk;
                            e.count += 1;
                            if activity_ts == 0 || activity_ts < dormant_cutoff {
                                e.dormant_bytes += counted_disk;
                            }

                            if top_limit > 0 && counted_disk > 0 {
                                let qualifies = local_top.len() < top_limit
                                    || local_top
                                        .peek()
                                        .map(|r| counted_disk > r.0.size_on_disk)
                                        .unwrap_or(true);
                                if qualifies {
                                    let rec = FileRecord {
                                        path: full_path,
                                        size_on_disk: counted_disk,
                                        size_logical: entry.size_logical,
                                        write_ts: entry.write_ts,
                                        access_ts: entry.access_ts,
                                        create_ts: entry.create_ts,
                                        is_sparse: (entry.attrs & FILE_ATTRIBUTE_SPARSE_FILE) != 0,
                                        is_compressed: (entry.attrs & FILE_ATTRIBUTE_COMPRESSED)
                                            != 0,
                                        is_system: (entry.attrs & FILE_ATTRIBUTE_SYSTEM) != 0,
                                        is_hidden: (entry.attrs & FILE_ATTRIBUTE_HIDDEN) != 0,
                                    };
                                    local_top.push(Reverse(rec));
                                    if local_top.len() > top_limit {
                                        local_top.pop();
                                    }
                                }
                            }
                        }
                    }
                }

                files_cnt.fetch_add(self_files, Ordering::Relaxed);
                bytes_cnt.fetch_add(self_bytes, Ordering::Relaxed);

                let new_indices: Vec<usize> = {
                    let mut tree = st.lock().unwrap();
                    if let Some(err) = access_err {
                        tree.access_error_count += 1;
                        if tree.access_errors.len() < 300 {
                            tree.access_errors.push(err);
                        }
                    }
                    if !local_reparses.is_empty() {
                        tree.reparse_skipped_count += local_reparses.len() as u64;
                        for rp in local_reparses {
                            if tree.reparse_skipped.len() < 200 {
                                tree.reparse_skipped.push(rp);
                            }
                        }
                    }

                    {
                        let node = &mut tree.dirs[dir_idx];
                        node.self_bytes = self_bytes;
                        node.self_logical_bytes = self_logical;
                        node.self_cloud_bytes = self_cloud;
                        node.self_files = self_files;
                        node.self_cloud_files = self_cloud_files;
                        node.total_bytes = self_bytes;
                        node.total_logical_bytes = self_logical;
                        node.total_cloud_bytes = self_cloud;
                        node.total_files = self_files;
                        node.total_cloud_files = self_cloud_files;
                        node.newest_write_ts = newest_write_ts;
                        node.newest_access_ts = newest_access_ts;
                        node.self_dormant_bytes = self_dormant_bytes;
                        node.total_dormant_bytes = self_dormant_bytes;
                        node.self_stale_1y_bytes = self_stale_1y_bytes;
                        node.total_stale_1y_bytes = self_stale_1y_bytes;
                    }

                    let mut ids = Vec::with_capacity(child_dirs.len());
                    for (cpath, cw_ts, ca_ts) in child_dirs {
                        let cid = tree.dirs.len();
                        let path_lower = cpath.to_ascii_lowercase();
                        tree.dirs.push(DirNode {
                            path: cpath,
                            path_lower,
                            parent: Some(dir_idx),
                            self_bytes: 0,
                            self_logical_bytes: 0,
                            self_cloud_bytes: 0,
                            self_files: 0,
                            self_cloud_files: 0,
                            total_bytes: 0,
                            total_logical_bytes: 0,
                            total_cloud_bytes: 0,
                            total_files: 0,
                            total_dirs: 0,
                            total_cloud_files: 0,
                            newest_write_ts: cw_ts,
                            newest_access_ts: ca_ts,
                            self_dormant_bytes: 0,
                            total_dormant_bytes: 0,
                            self_stale_1y_bytes: 0,
                            total_stale_1y_bytes: 0,
                            depth: dir_depth.saturating_add(1),
                        });
                        ids.push(cid);
                    }
                    ids
                };

                {
                    let (lock, cvar) = &*qp;
                    let mut wq = lock.lock().unwrap();
                    for id in new_indices {
                        wq.queue.push_back(id);
                    }
                    wq.active_workers = wq.active_workers.saturating_sub(1);
                    if wq.queue.is_empty() && wq.active_workers == 0 {
                        wq.finished = true;
                    }
                    cvar.notify_all();
                }
            }

            WorkerOutput {
                top_heap: local_top,
                extensions: local_ext,
                activity: local_act,
            }
        }));
    }

    let progress_stop = Arc::new((Mutex::new(false), Condvar::new()));
    let progress_handle = if cfg.show_progress || cfg.progress_cb.is_some() {
        let stop_pair = Arc::clone(&progress_stop);
        let f_mon = Arc::clone(&scanned_files_counter);
        let d_mon = Arc::clone(&scanned_dirs_counter);
        let b_mon = Arc::clone(&scanned_bytes_counter);
        let show_cli = cfg.show_progress;
        let cb_opt = cfg.progress_cb.clone();
        Some(thread::spawn(move || {
            let (lock, cvar) = &*stop_pair;
            let mut guard = lock.lock().unwrap();
            let mut printed = false;
            while !*guard {
                let (g, _) = cvar
                    .wait_timeout(guard, std::time::Duration::from_millis(250))
                    .unwrap();
                guard = g;
                let f = f_mon.load(Ordering::Relaxed);
                let d = d_mon.load(Ordering::Relaxed);
                let b = b_mon.load(Ordering::Relaxed);
                if show_cli {
                    eprint!(
                        "\r[Scan] {} dossiers | {} fichiers | {:.2} Go analyses...   ",
                        d,
                        f,
                        (b as f64) / (1024.0 * 1024.0 * 1024.0)
                    );
                    printed = true;
                }
                if let Some(ref cb) = cb_opt {
                    cb(ScanProgress {
                        dirs: d,
                        files: f,
                        bytes: b,
                    });
                }
            }
            if printed {
                eprintln!();
            }
        }))
    } else {
        None
    };

    let mut global_top: BinaryHeap<Reverse<FileRecord>> =
        BinaryHeap::with_capacity(cfg.top_files_limit + 1);
    let mut global_ext: HashMap<String, ExtStats> = HashMap::with_capacity(2048);
    let mut global_act = ActivityBuckets::default();

    for h in handles {
        let out = h.join().expect("worker panicked");
        for rev in out.top_heap {
            let rec = rev.0;
            if cfg.top_files_limit > 0 {
                let qualifies = global_top.len() < cfg.top_files_limit
                    || global_top
                        .peek()
                        .map(|r| rec.size_on_disk > r.0.size_on_disk)
                        .unwrap_or(true);
                if qualifies {
                    global_top.push(Reverse(rec));
                    if global_top.len() > cfg.top_files_limit {
                        global_top.pop();
                    }
                }
            }
        }
        for (k, v) in out.extensions {
            let e = global_ext.entry(k).or_default();
            e.bytes += v.bytes;
            e.count += v.count;
            e.dormant_bytes += v.dormant_bytes;
        }
        global_act.active_30d_bytes += out.activity.active_30d_bytes;
        global_act.active_30d_files += out.activity.active_30d_files;
        global_act.recent_90d_bytes += out.activity.recent_90d_bytes;
        global_act.recent_90d_files += out.activity.recent_90d_files;
        global_act.dormant_180_365d_bytes += out.activity.dormant_180_365d_bytes;
        global_act.dormant_180_365d_files += out.activity.dormant_180_365d_files;
        global_act.stale_over_1y_bytes += out.activity.stale_over_1y_bytes;
        global_act.stale_over_1y_files += out.activity.stale_over_1y_files;
    }

    if let Some(ph) = progress_handle {
        let (lock, cvar) = &*progress_stop;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
        let _ = ph.join();
    }

    let mut tree = Arc::try_unwrap(shared_tree)
        .ok()
        .expect("shared_tree still referenced")
        .into_inner()
        .unwrap();

    // Bottom-up aggregation: child_idx is strictly > parent_idx because parents are added before children.
    for i in (1..tree.dirs.len()).rev() {
        if let Some(p) = tree.dirs[i].parent {
            let child_bytes = tree.dirs[i].total_bytes;
            let child_logical = tree.dirs[i].total_logical_bytes;
            let child_cloud = tree.dirs[i].total_cloud_bytes;
            let child_files = tree.dirs[i].total_files;
            let child_dirs = tree.dirs[i].total_dirs;
            let child_cfiles = tree.dirs[i].total_cloud_files;
            let child_nw = tree.dirs[i].newest_write_ts;
            let child_na = tree.dirs[i].newest_access_ts;
            let child_dorm = tree.dirs[i].total_dormant_bytes;
            let child_stale = tree.dirs[i].total_stale_1y_bytes;

            let parent = &mut tree.dirs[p];
            parent.total_bytes += child_bytes;
            parent.total_logical_bytes += child_logical;
            parent.total_cloud_bytes += child_cloud;
            parent.total_files += child_files;
            parent.total_dirs += 1 + child_dirs;
            parent.total_cloud_files += child_cfiles;
            if child_nw > parent.newest_write_ts {
                parent.newest_write_ts = child_nw;
            }
            if child_na > parent.newest_access_ts {
                parent.newest_access_ts = child_na;
            }
            parent.total_dormant_bytes += child_dorm;
            parent.total_stale_1y_bytes += child_stale;
        }
    }

    let mut top_files: Vec<FileRecord> = global_top.into_iter().map(|r| r.0).collect();
    top_files.sort_by(|a, b| b.size_on_disk.cmp(&a.size_on_disk));

    ScanResult {
        root_path: root,
        scan_ts,
        elapsed_ms: start.elapsed().as_millis(),
        is_elevated,
        disk_space,
        last_access_policy,
        dirs: tree.dirs,
        top_files,
        extensions: global_ext,
        activity: global_act,
        access_errors: tree.access_errors,
        access_error_count: tree.access_error_count,
        reparse_skipped: tree.reparse_skipped,
        reparse_skipped_count: tree.reparse_skipped_count,
        hardlink_dedup_saved_bytes: tree.hardlink_dedup_saved_bytes,
        hardlink_dedup_enabled: cfg.dedup_hardlinks,
    }
}
