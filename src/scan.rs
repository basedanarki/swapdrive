use crate::apfs::{
    accounted_bytes, ctime_secs, is_mount_point_fast, list_mount_points_nowait, mtime_ns,
};
use crate::config::SwapConfig;
use crate::stub::OffloadStub;
use anyhow::{Context, Result};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use rayon::prelude::*;
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

#[derive(Clone, Debug)]
pub struct ScannedFile {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub private_bytes: u64,
    pub logical_bytes: u64,
    pub mtime_ns: i64,
    pub mtime_secs: i64,
    pub ctime_secs: i64,
    pub ino: u64,
    pub dev: u64,
    pub nlink: u64,
    pub mode: u32,
}

#[derive(Clone, Debug)]
pub struct ScannedStub {
    pub rel_path: String,
    pub target_rel: String,
    pub stub: Option<OffloadStub>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ExclusionCounts {
    pub excluded_dir_name: u64,
    pub excluded_path: u64,
    pub excluded_glob: u64,
    pub filtered_extension: u64,
    pub dotfile: u64,
    pub mount_boundary: u64,
    pub symlink: u64,
    pub browser_profile_dirs: u64,
    pub secret_name: u64,
    pub volatile_name: u64,
    pub unreadable: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DirUsage {
    pub path: String,
    pub files: u64,
    pub private_bytes: u64,
    pub physical_bytes: u64,
    pub logical_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct ScanReport {
    pub files: Vec<ScannedFile>,
    pub stubs: Vec<ScannedStub>,
    pub total_files: u64,
    pub total_private_bytes: u64,
    pub total_physical_bytes: u64,
    pub total_logical_bytes: u64,
    pub total_stubs: u64,
    pub stub_count: u64,
    pub present_stubs: u64,
    pub offloaded_bytes: u64,
    pub unreadable_stubs: u64,
    pub clone_shared_files: u64,
    pub excluded: ExclusionCounts,
    pub excluded_examples: Vec<String>,
    pub top_dirs: Vec<DirUsage>,
    pub elapsed_ms: f64,
}

struct SharedCtx {
    root: PathBuf,
    scan_root: PathBuf,
    root_dev: u64,
    stub_suffix: String,
    same_fs: bool,
    prune_mounts: bool,
    mounted_paths: HashSet<PathBuf>,
    accounting: crate::config::ApfsAccounting,
    tiny_fallback: u64,
    dir_names_out: HashSet<String>,
    abs_paths_out: Vec<PathBuf>,
    rel_paths_out: Vec<String>,
    glob_out: GlobSet,
    include_exts: Vec<String>,
    skip_dotfiles: bool,
    browser_markers: Vec<String>,
    secret_re: Regex,
    volatile_re: Regex,
    collect_files: bool,
    parse_stubs: bool,

    c_dir_name: AtomicU64,
    c_path: AtomicU64,
    c_glob: AtomicU64,
    c_ext: AtomicU64,
    c_dotfile: AtomicU64,
    c_mount: AtomicU64,
    c_symlink: AtomicU64,
    c_browser: AtomicU64,
    c_secret: AtomicU64,
    c_volatile: AtomicU64,
    c_unreadable: AtomicU64,

    total_files: AtomicU64,
    total_private: AtomicU64,
    total_physical: AtomicU64,
    total_logical: AtomicU64,
    clone_shared_files: AtomicU64,

    examples: Mutex<Vec<String>>,
    files: Mutex<Vec<ScannedFile>>,
    stubs: Mutex<Vec<ScannedStub>>,
    dir_buckets: Mutex<BTreeMap<String, (u64, u64, u64, u64)>>,
}

impl SharedCtx {
    fn note_example(&self, rel: &str) {
        if let Ok(mut g) = self.examples.lock() {
            if g.len() < 50 {
                g.push(rel.to_string());
            }
        }
    }

    fn is_excluded_path(&self, abs: &Path, rel: &str) -> bool {
        if self
            .abs_paths_out
            .iter()
            .any(|p| abs == p || abs.starts_with(p))
        {
            return true;
        }
        self.rel_paths_out
            .iter()
            .any(|p| {
                let bare = p.trim_end_matches('/');
                rel == bare || rel.starts_with(p.as_str())
            })
    }

    fn bucket_key(&self, rel: &str) -> String {
        let base_prefix = self
            .scan_root
            .strip_prefix(&self.root)
            .ok()
            .and_then(|p| p.to_str())
            .unwrap_or("")
            .trim_matches('/');
        let inner = if base_prefix.is_empty() {
            rel
        } else {
            rel.strip_prefix(base_prefix)
                .and_then(|s| s.strip_prefix('/'))
                .unwrap_or(rel)
        };
        let parts: Vec<&str> = inner.split('/').collect();
        let depth = if parts.len() <= 1 {
            return if base_prefix.is_empty() {
                ".".to_string()
            } else {
                base_prefix.to_string()
            };
        } else if parts.len() == 2 {
            1
        } else {
            2
        };
        let joined = parts[..depth].join("/");
        if base_prefix.is_empty() {
            joined
        } else {
            format!("{base_prefix}/{joined}")
        }
    }
}

pub fn build_globset(patterns: &[String]) -> Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for pat in patterns {
        let g = GlobBuilder::new(pat)
            .literal_separator(true)
            .build()
            .with_context(|| format!("invalid glob pattern {pat:?}"))?;
        b.add(g);
    }
    Ok(b.build()?)
}

/// High-speed parallel APFS scan over `cfg.scan_root_path(root)` using a scoped `rayon` thread pool.
/// Never follows symlinks and strictly stops at cross-device / `statfs` mount boundaries.
pub fn scan_drive(
    root: &Path,
    cfg: &SwapConfig,
    collect_files: bool,
    parse_stubs: bool,
    top_n: usize,
) -> Result<ScanReport> {
    scan_drive_targets(root, cfg, &[], collect_files, parse_stubs, top_n)
}

/// Parallel APFS scan scoped strictly to `norm_targets` (relative paths under `root`).
/// When `norm_targets` is empty or contains `"."`, scans the full `cfg.scan_root_path(root)`.
pub fn scan_drive_targets(
    root: &Path,
    cfg: &SwapConfig,
    norm_targets: &[String],
    collect_files: bool,
    parse_stubs: bool,
    top_n: usize,
) -> Result<ScanReport> {
    let t0 = Instant::now();
    let scan_root = cfg.scan_root_path(root);
    let root_md = fs::symlink_metadata(&scan_root)
        .with_context(|| format!("scan_root does not exist: {}", scan_root.display()))?;
    if root_md.file_type().is_symlink() {
        anyhow::bail!("scan_root must not be a symlink: {}", scan_root.display());
    }
    let root_dev = root_md.dev();

    let rel_paths_out: Vec<String> = cfg
        .scan
        .exclude_paths
        .iter()
        .map(|s| s.trim_start_matches("./").trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .map(|s| format!("{s}/"))
        .collect();
    let mut abs_paths_out = cfg.hardcoded_exclude_abs(root);
    for rp in &rel_paths_out {
        abs_paths_out.push(root.join(rp.trim_end_matches('/')));
    }

    let mut mounted_paths = if cfg.scan.prune_mount_points {
        list_mount_points_nowait()
    } else {
        HashSet::new()
    };
    // Never prune the scan root itself (e.g. if scanning a volume root).
    mounted_paths.remove(&scan_root);
    mounted_paths.remove(root);

    let ctx = SharedCtx {
        root: root.to_path_buf(),
        scan_root: scan_root.clone(),
        root_dev,
        stub_suffix: cfg.drive.stub_suffix.clone(),
        same_fs: cfg.scan.same_filesystem_only,
        prune_mounts: cfg.scan.prune_mount_points,
        mounted_paths,
        accounting: cfg.scan.apfs_accounting,
        tiny_fallback: cfg.scan.tiny_file_delayed_alloc_bytes.as_u64(),
        dir_names_out: cfg.scan.exclude_dir_names.iter().cloned().collect(),
        abs_paths_out,
        rel_paths_out,
        glob_out: build_globset(&cfg.scan.exclude_globs)?,
        include_exts: cfg
            .scan
            .include_extensions
            .iter()
            .map(|e| {
                let low = e.trim().to_ascii_lowercase();
                if low.starts_with('.') { low } else { format!(".{low}") }
            })
            .filter(|e| e.len() > 1)
            .collect(),
        skip_dotfiles: cfg.scan.skip_dotfiles,
        browser_markers: cfg.scan.browser_profile_markers.clone(),
        secret_re: Regex::new(&cfg.scan.secret_name_regex)?,
        volatile_re: Regex::new(&cfg.scan.volatile_name_regex)?,
        collect_files,
        parse_stubs,
        c_dir_name: AtomicU64::new(0),
        c_path: AtomicU64::new(0),
        c_glob: AtomicU64::new(0),
        c_ext: AtomicU64::new(0),
        c_dotfile: AtomicU64::new(0),
        c_mount: AtomicU64::new(0),
        c_symlink: AtomicU64::new(0),
        c_browser: AtomicU64::new(0),
        c_secret: AtomicU64::new(0),
        c_volatile: AtomicU64::new(0),
        c_unreadable: AtomicU64::new(0),
        total_files: AtomicU64::new(0),
        total_private: AtomicU64::new(0),
        total_physical: AtomicU64::new(0),
        total_logical: AtomicU64::new(0),
        clone_shared_files: AtomicU64::new(0),
        examples: Mutex::new(Vec::new()),
        files: Mutex::new(Vec::new()),
        stubs: Mutex::new(Vec::new()),
        dir_buckets: Mutex::new(BTreeMap::new()),
    };

    let threads = cfg.effective_walk_threads();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()?;
    let full_scan = norm_targets.is_empty() || norm_targets.iter().any(|t| t == ".");
    if full_scan {
        pool.install(|| walk_dir_par(&ctx, &scan_root));
    } else {
        // Deduplicate overlapping targets so files are never scanned twice.
        let mut sorted: Vec<String> = norm_targets.to_vec();
        sorted.sort();
        sorted.dedup();
        let mut roots_to_scan: Vec<String> = Vec::with_capacity(sorted.len());
        for t in sorted {
            if roots_to_scan
                .iter()
                .any(|p| t == *p || t.starts_with(&format!("{p}/")))
            {
                continue;
            }
            roots_to_scan.push(t);
        }
        pool.install(|| {
            roots_to_scan.par_iter().for_each(|rel_t| {
                let abs = root.join(rel_t);
                if !abs.starts_with(&scan_root) && abs != scan_root {
                    return;
                }
                if ctx.is_excluded_path(&abs, rel_t) || ctx.glob_out.is_match(rel_t) {
                    return;
                }
                let Ok(md) = fs::symlink_metadata(&abs) else {
                    // Check for companion `<target><stub_suffix>` when verifying a single offloaded path.
                    let stub_abs = crate::stub::stub_path_for(&abs, &ctx.stub_suffix);
                    if let Ok(smd) = fs::symlink_metadata(&stub_abs) {
                        if smd.is_file() && !smd.file_type().is_symlink() {
                            let srel = format!("{rel_t}{}", ctx.stub_suffix);
                            let parsed = if ctx.parse_stubs {
                                OffloadStub::read(&stub_abs)
                            } else {
                                None
                            };
                            ctx.stubs.lock().unwrap().push(ScannedStub {
                                rel_path: srel,
                                target_rel: rel_t.clone(),
                                stub: parsed,
                            });
                        }
                    }
                    return;
                };
                if md.file_type().is_symlink() {
                    ctx.c_symlink.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if ctx.same_fs && md.dev() != ctx.root_dev {
                    ctx.c_mount.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if md.is_dir() {
                    walk_dir_par(&ctx, &abs);
                } else if md.is_file() {
                    record_single_file(&ctx, abs, rel_t.clone(), md);
                }
            });
        });
    }

    let mut files = ctx.files.into_inner().unwrap();
    if collect_files {
        files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    }
    let mut stubs = ctx.stubs.into_inner().unwrap();
    stubs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let total_stubs = stubs.len() as u64;
    let present_set: Option<HashSet<&str>> = if collect_files {
        Some(files.iter().map(|f| f.rel_path.as_str()).collect())
    } else {
        None
    };
    let (stub_count, present_stubs, offloaded_bytes, unreadable_stubs) = if stubs.len() >= 128 && present_set.is_none() {
        pool.install(|| {
            stubs
                .par_iter()
                .map(|st| {
                    if let Some(ref s) = st.stub {
                        if !root.join(&s.path).exists() {
                            (1u64, 0u64, s.bytes, 0u64)
                        } else {
                            (0, 1, 0, 0)
                        }
                    } else if parse_stubs {
                        (0, 0, 0, 1)
                    } else {
                        (1, 0, 0, 0)
                    }
                })
                .reduce(|| (0, 0, 0, 0), |a, b| (a.0 + b.0, a.1 + b.1, a.2 + b.2, a.3 + b.3))
        })
    } else {
        let mut sc = 0u64;
        let mut ps = 0u64;
        let mut ob = 0u64;
        let mut us = 0u64;
        for st in &stubs {
            if let Some(ref s) = st.stub {
                let exists = match &present_set {
                    Some(set) => set.contains(s.path.as_str()),
                    None => root.join(&s.path).exists(),
                };
                if !exists {
                    sc += 1;
                    ob = ob.saturating_add(s.bytes);
                } else {
                    ps += 1;
                }
            } else if parse_stubs {
                us += 1;
            } else {
                sc += 1;
            }
        }
        (sc, ps, ob, us)
    };

    let buckets = ctx.dir_buckets.into_inner().unwrap();
    let mut top_dirs: Vec<DirUsage> = buckets
        .into_iter()
        .map(|(path, (f, pr, ph, lo))| DirUsage {
            path,
            files: f,
            private_bytes: pr,
            physical_bytes: ph,
            logical_bytes: lo,
        })
        .collect();
    top_dirs.sort_by(|a, b| b.private_bytes.cmp(&a.private_bytes).then(a.path.cmp(&b.path)));
    if top_n > 0 && top_dirs.len() > top_n {
        top_dirs.truncate(top_n);
    }

    let mut examples = ctx.examples.into_inner().unwrap();
    examples.sort();
    examples.dedup();

    Ok(ScanReport {
        files,
        stubs,
        total_files: ctx.total_files.load(Ordering::Relaxed),
        total_private_bytes: ctx.total_private.load(Ordering::Relaxed),
        total_physical_bytes: ctx.total_physical.load(Ordering::Relaxed),
        total_logical_bytes: ctx.total_logical.load(Ordering::Relaxed),
        total_stubs,
        stub_count,
        present_stubs,
        offloaded_bytes,
        unreadable_stubs,
        clone_shared_files: ctx.clone_shared_files.load(Ordering::Relaxed),
        excluded: ExclusionCounts {
            excluded_dir_name: ctx.c_dir_name.load(Ordering::Relaxed),
            excluded_path: ctx.c_path.load(Ordering::Relaxed),
            excluded_glob: ctx.c_glob.load(Ordering::Relaxed),
            filtered_extension: ctx.c_ext.load(Ordering::Relaxed),
            dotfile: ctx.c_dotfile.load(Ordering::Relaxed),
            mount_boundary: ctx.c_mount.load(Ordering::Relaxed),
            symlink: ctx.c_symlink.load(Ordering::Relaxed),
            browser_profile_dirs: ctx.c_browser.load(Ordering::Relaxed),
            secret_name: ctx.c_secret.load(Ordering::Relaxed),
            volatile_name: ctx.c_volatile.load(Ordering::Relaxed),
            unreadable: ctx.c_unreadable.load(Ordering::Relaxed),
        },
        excluded_examples: examples,
        top_dirs,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

fn record_single_file(ctx: &SharedCtx, path: PathBuf, rel: String, md: fs::Metadata) {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    if let Some(target_rel) = rel.strip_suffix(&ctx.stub_suffix).map(str::to_string) {
        let parsed = if ctx.parse_stubs {
            OffloadStub::read(&path)
        } else {
            None
        };
        ctx.stubs.lock().unwrap().push(ScannedStub {
            rel_path: rel,
            target_rel,
            stub: parsed,
        });
        return;
    }
    if ctx.skip_dotfiles && name.starts_with('.') {
        ctx.c_dotfile.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if !ctx.include_exts.is_empty() {
        let low = name.to_ascii_lowercase();
        if !ctx.include_exts.iter().any(|ext| low.ends_with(ext)) {
            ctx.c_ext.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    if ctx.secret_re.is_match(&name) {
        ctx.c_secret.fetch_add(1, Ordering::Relaxed);
        ctx.note_example(&rel);
        return;
    }
    if ctx.volatile_re.is_match(&name) {
        ctx.c_volatile.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let (priv_b, phys_b, log_b) = accounted_bytes(ctx.accounting, &path, &md, ctx.tiny_fallback);
    ctx.total_files.fetch_add(1, Ordering::Relaxed);
    ctx.total_private.fetch_add(priv_b, Ordering::Relaxed);
    ctx.total_physical.fetch_add(phys_b, Ordering::Relaxed);
    ctx.total_logical.fetch_add(log_b, Ordering::Relaxed);
    if priv_b == 0 && log_b > 0 {
        ctx.clone_shared_files.fetch_add(1, Ordering::Relaxed);
    }
    let bkey = ctx.bucket_key(&rel);
    {
        let mut g = ctx.dir_buckets.lock().unwrap();
        let e = g.entry(bkey).or_insert((0, 0, 0, 0));
        e.0 += 1;
        e.1 = e.1.saturating_add(priv_b);
        e.2 = e.2.saturating_add(phys_b);
        e.3 = e.3.saturating_add(log_b);
    }
    if ctx.collect_files {
        ctx.files.lock().unwrap().push(ScannedFile {
            rel_path: rel,
            abs_path: path,
            private_bytes: priv_b,
            logical_bytes: log_b,
            mtime_ns: mtime_ns(&md),
            mtime_secs: md.mtime(),
            ctime_secs: ctime_secs(&md),
            ino: md.ino(),
            dev: md.dev(),
            nlink: md.nlink(),
            mode: md.mode() & 0o7777,
        });
    }
}

fn walk_dir_par(ctx: &SharedCtx, dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else {
        ctx.c_unreadable.fetch_add(1, Ordering::Relaxed);
        return;
    };

    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut local_files: Vec<ScannedFile> = Vec::new();
    let mut local_stubs: Vec<ScannedStub> = Vec::new();
    let mut local_buckets: BTreeMap<String, (u64, u64, u64, u64)> = BTreeMap::new();
    let mut lf = 0u64;
    let mut lpr = 0u64;
    let mut lph = 0u64;
    let mut llo = 0u64;
    let mut lclones = 0u64;

    for entry in rd {
        let Ok(entry) = entry else {
            ctx.c_unreadable.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let path = entry.path();
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        let rel = match path.strip_prefix(&ctx.root) {
            Ok(p) => p.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };

        // Pre-lstat lexical pruning: NEVER call lstat()/statfs() on mounted paths or excluded paths
        // (avoids blocking NFSv3 RPC GETATTR probes on busy/hung loopback rclone mounts).
        if ctx.prune_mounts && ctx.mounted_paths.contains(&path) {
            ctx.c_mount.fetch_add(1, Ordering::Relaxed);
            ctx.note_example(&rel);
            continue;
        }
        if ctx.is_excluded_path(&path, &rel) {
            ctx.c_path.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if ctx.glob_out.is_match(&rel) {
            ctx.c_glob.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let Ok(md) = fs::symlink_metadata(&path) else {
            ctx.c_unreadable.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let ft = md.file_type();
        if ft.is_symlink() {
            ctx.c_symlink.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if ft.is_dir() {
            if ctx.skip_dotfiles && name.starts_with('.') {
                ctx.c_dotfile.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if ctx.dir_names_out.contains(name.as_ref()) {
                ctx.c_dir_name.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if (ctx.same_fs && md.dev() != ctx.root_dev)
                || (ctx.prune_mounts
                    && is_mount_point_fast(&path, &md, ctx.root_dev, &ctx.mounted_paths))
            {
                ctx.c_mount.fetch_add(1, Ordering::Relaxed);
                ctx.note_example(&rel);
                continue;
            }
            if ctx.secret_re.is_match(&name) {
                ctx.c_secret.fetch_add(1, Ordering::Relaxed);
                ctx.note_example(&rel);
                continue;
            }
            if ctx
                .browser_markers
                .iter()
                .any(|m| fs::symlink_metadata(path.join(m)).is_ok())
            {
                ctx.c_browser.fetch_add(1, Ordering::Relaxed);
                ctx.note_example(&rel);
                continue;
            }
            subdirs.push(path);
            continue;
        }

        if !ft.is_file() {
            continue;
        }
        if ctx.same_fs && md.dev() != ctx.root_dev {
            ctx.c_mount.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        if let Some(target_rel) = rel.strip_suffix(&ctx.stub_suffix).map(str::to_string) {
            let parsed = if ctx.parse_stubs {
                OffloadStub::read(&path)
            } else {
                None
            };
            local_stubs.push(ScannedStub {
                rel_path: rel,
                target_rel,
                stub: parsed,
            });
            continue;
        }

        if ctx.skip_dotfiles && name.starts_with('.') {
            ctx.c_dotfile.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if !ctx.include_exts.is_empty() {
            let low = name.to_ascii_lowercase();
            if !ctx.include_exts.iter().any(|ext| low.ends_with(ext)) {
                ctx.c_ext.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        }
        if ctx.secret_re.is_match(&name) {
            ctx.c_secret.fetch_add(1, Ordering::Relaxed);
            ctx.note_example(&rel);
            continue;
        }
        if ctx.volatile_re.is_match(&name) {
            ctx.c_volatile.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let (priv_b, phys_b, log_b) =
            accounted_bytes(ctx.accounting, &path, &md, ctx.tiny_fallback);
        lf += 1;
        lpr = lpr.saturating_add(priv_b);
        lph = lph.saturating_add(phys_b);
        llo = llo.saturating_add(log_b);
        if priv_b == 0 && log_b > 0 {
            lclones += 1;
        }

        let bkey = ctx.bucket_key(&rel);
        let entry_b = local_buckets.entry(bkey).or_insert((0, 0, 0, 0));
        entry_b.0 += 1;
        entry_b.1 = entry_b.1.saturating_add(priv_b);
        entry_b.2 = entry_b.2.saturating_add(phys_b);
        entry_b.3 = entry_b.3.saturating_add(log_b);

        if ctx.collect_files {
            local_files.push(ScannedFile {
                rel_path: rel,
                abs_path: path,
                private_bytes: priv_b,
                logical_bytes: log_b,
                mtime_ns: mtime_ns(&md),
                mtime_secs: md.mtime(),
                ctime_secs: ctime_secs(&md),
                ino: md.ino(),
                dev: md.dev(),
                nlink: md.nlink(),
                mode: md.mode() & 0o7777,
            });
        }
    }

    if lf > 0 {
        ctx.total_files.fetch_add(lf, Ordering::Relaxed);
        ctx.total_private.fetch_add(lpr, Ordering::Relaxed);
        ctx.total_physical.fetch_add(lph, Ordering::Relaxed);
        ctx.total_logical.fetch_add(llo, Ordering::Relaxed);
        ctx.clone_shared_files.fetch_add(lclones, Ordering::Relaxed);
        let mut g = ctx.dir_buckets.lock().unwrap();
        for (k, (f, pr, ph, lo)) in local_buckets {
            let e = g.entry(k).or_insert((0, 0, 0, 0));
            e.0 += f;
            e.1 = e.1.saturating_add(pr);
            e.2 = e.2.saturating_add(ph);
            e.3 = e.3.saturating_add(lo);
        }
    }
    if !local_files.is_empty() {
        ctx.files.lock().unwrap().extend(local_files);
    }
    if !local_stubs.is_empty() {
        ctx.stubs.lock().unwrap().extend(local_stubs);
    }

    if subdirs.len() == 1 {
        walk_dir_par(ctx, &subdirs[0]);
    } else if !subdirs.is_empty() {
        subdirs.par_iter().for_each(|sub| walk_dir_par(ctx, sub));
    }
}

/// Collect every `.offloaded` stub under a file or directory without crossing mount boundaries or symlinks.
pub fn stubs_under(target: &Path, suffix: &str) -> Vec<PathBuf> {
    let Ok(md) = fs::symlink_metadata(target) else {
        return Vec::new();
    };
    if md.file_type().is_symlink() {
        return Vec::new();
    }
    if md.is_file() {
        let ok = target
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n.ends_with(suffix))
            .unwrap_or(false);
        return if ok { vec![target.to_path_buf()] } else { Vec::new() };
    }
    let root_dev = md.dev();
    let mounts = list_mount_points_nowait();
    let mut out = Vec::new();
    let mut stack = vec![target.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if mounts.contains(&p) {
                continue;
            }
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                if !is_mount_point_fast(&p, &m, root_dev, &mounts) {
                    stack.push(p);
                }
            } else if m.is_file() {
                if p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| n.ends_with(suffix))
                    .unwrap_or(false)
                {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}
