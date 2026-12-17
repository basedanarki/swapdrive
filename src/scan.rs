use crate::apfs::{
    accounted_bytes, ctime_ns, ctime_secs, is_mount_point_fast, list_mount_points_nowait, mtime_ns,
};
#[cfg(target_os = "macos")]
use crate::apfs::{accounted_bytes_from_raw, read_dir_bulk_apfs, BulkObjKind};
use crate::config::{
    ApfsAccounting, SecretNameMatcher, SwapConfig, VolatileNameMatcher,
};
use crate::paths::{rel_eq_or_within_ci, shared_rayon_pool, DrivePaths};
use crate::stub::OffloadStub;
use anyhow::{Context, Result};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use rayon::prelude::*;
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
    pub ctime_ns: i64,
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
    pub unreadable_dirs: Vec<(String, String)>,
    pub top_dirs: Vec<DirUsage>,
    pub elapsed_ms: f64,
}

struct SharedCtx {
    scan_base_prefix: String,
    root_dev: u64,
    stub_suffix: String,
    same_fs: bool,
    prune_mounts: bool,
    mounted_paths: HashSet<PathBuf>,
    drive_paths: DrivePaths,
    excluded_parent_rels: HashSet<String>,
    always_check_exclusions: bool,
    accounting: ApfsAccounting,
    tiny_fallback: u64,
    dir_names_out: HashSet<String>,
    rel_paths_out: Vec<String>,
    glob_out: GlobSet,
    has_glob_out: bool,
    include_exts: Vec<String>,
    skip_dotfiles: bool,
    browser_leaf_markers: HashSet<String>,
    browser_nested_markers: Vec<(String, String)>,
    secret_matcher: SecretNameMatcher,
    volatile_matcher: VolatileNameMatcher,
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
    unreadable_dirs: Mutex<Vec<(String, String)>>,
    files: Mutex<Vec<ScannedFile>>,
    stubs: Mutex<Vec<ScannedStub>>,
    dir_buckets: Mutex<BTreeMap<String, (u64, u64, u64, u64)>>,
}

impl SharedCtx {
    fn note_example(&self, rel: &str) {
        if let Ok(mut g) = self.examples.lock() {
            if g.len() < 50 {
                g.push(crate::error::escape_path_controls(rel));
            }
        }
    }

    #[inline]
    fn is_excluded_rel(&self, rel: &str) -> bool {
        if self.drive_paths.is_scan_excluded_rel(rel) {
            return true;
        }
        self.rel_paths_out
            .iter()
            .any(|p| rel_eq_or_within_ci(rel, p))
    }

    #[inline]
    fn dir_needs_exclusions(&self, dir_rel: &str) -> bool {
        if self.always_check_exclusions {
            return true;
        }
        if dir_rel.is_empty() {
            return self.excluded_parent_rels.contains("");
        }
        self.excluded_parent_rels
            .contains(&dir_rel.to_ascii_lowercase())
    }

    #[inline]
    fn matches_secret_file(&self, dir_rel: &str, name: &str) -> bool {
        self.secret_matcher.is_match_file(dir_rel, name)
    }

    fn bucket_key(&self, rel: &str) -> String {
        let base_prefix = self.scan_base_prefix.as_str();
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

    fn bucket_key_for_dir(&self, dir_rel: &str) -> String {
        let base_prefix = self.scan_base_prefix.as_str();
        let dir_clean = dir_rel.trim_matches('/');
        if dir_clean == base_prefix || dir_clean.is_empty() {
            return if base_prefix.is_empty() {
                ".".to_string()
            } else {
                base_prefix.to_string()
            };
        }
        let inner_dir = if base_prefix.is_empty() {
            dir_clean
        } else {
            dir_clean
                .strip_prefix(base_prefix)
                .and_then(|s| s.strip_prefix('/'))
                .unwrap_or(dir_clean)
        };
        let mut it = inner_dir.split('/');
        let first = it.next().unwrap_or("");
        let joined = match it.next() {
            Some(second) if !second.is_empty() => format!("{first}/{second}"),
            _ => first.to_string(),
        };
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

    let drive_paths = DrivePaths::from_config(root, cfg);
    let rel_paths_out: Vec<String> = cfg
        .scan
        .exclude_paths
        .iter()
        .map(|s| s.trim_start_matches("./").trim_end_matches('/').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut mounted_paths = if cfg.scan.prune_mount_points {
        list_mount_points_nowait()
    } else {
        HashSet::new()
    };
    // Never prune the scan root itself (e.g. if scanning a volume root).
    mounted_paths.remove(&scan_root);
    mounted_paths.remove(root);
    mounted_paths.remove(&drive_paths.root_canon);

    let mut excluded_parent_rels: HashSet<String> = drive_paths.control_parent_rels.clone();
    for rp in &rel_paths_out {
        if let Some((parent, _)) = rp.rsplit_once('/') {
            excluded_parent_rels.insert(parent.to_string());
        } else {
            excluded_parent_rels.insert(String::new());
        }
    }
    if cfg.scan.prune_mount_points {
        for mp in &mounted_paths {
            let rel_opt = mp
                .strip_prefix(&drive_paths.root_canon)
                .or_else(|_| mp.strip_prefix(root))
                .ok()
                .map(|r| r.to_string_lossy().replace('\\', "/").to_ascii_lowercase());
            if let Some(mrel) = rel_opt {
                if let Some((parent, _)) = mrel.rsplit_once('/') {
                    excluded_parent_rels.insert(parent.to_string());
                } else {
                    excluded_parent_rels.insert(String::new());
                }
            }
        }
    }

    let mut browser_leaf_markers: HashSet<String> = HashSet::new();
    let mut browser_nested_markers: Vec<(String, String)> = Vec::new();
    for m in &cfg.scan.browser_profile_markers {
        let clean = m.trim_matches('/');
        if clean.is_empty() {
            continue;
        }
        if let Some((first, _)) = clean.split_once('/') {
            browser_nested_markers.push((first.to_string(), clean.to_string()));
        } else {
            browser_leaf_markers.insert(clean.to_string());
        }
    }

    let scan_base_prefix = scan_root
        .strip_prefix(root)
        .ok()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .trim_matches('/')
        .replace('\\', "/");
    let has_glob_out = !cfg.scan.exclude_globs.is_empty();
    let always_check_exclusions = drive_paths.root_inside_control
        || (!scan_base_prefix.is_empty()
            && (drive_paths.is_control_rel(&scan_base_prefix)
                || rel_paths_out
                    .iter()
                    .any(|p| rel_eq_or_within_ci(&scan_base_prefix, p))));
    let ctx = SharedCtx {
        scan_base_prefix: scan_base_prefix.clone(),
        root_dev,
        stub_suffix: cfg.drive.stub_suffix.clone(),
        same_fs: cfg.scan.same_filesystem_only,
        prune_mounts: cfg.scan.prune_mount_points,
        mounted_paths,
        drive_paths,
        excluded_parent_rels,
        always_check_exclusions,
        accounting: cfg.scan.apfs_accounting,
        tiny_fallback: cfg.scan.tiny_file_delayed_alloc_bytes.as_u64(),
        dir_names_out: cfg
            .scan
            .exclude_dir_names
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        rel_paths_out,
        glob_out: build_globset(&cfg.scan.exclude_globs)?,
        has_glob_out,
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
        browser_leaf_markers,
        browser_nested_markers,
        secret_matcher: SecretNameMatcher::compile(&cfg.scan.secret_name_regex)?,
        volatile_matcher: VolatileNameMatcher::compile(&cfg.scan.volatile_name_regex)?,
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
        unreadable_dirs: Mutex::new(Vec::new()),
        files: Mutex::new(Vec::new()),
        stubs: Mutex::new(Vec::new()),
        dir_buckets: Mutex::new(BTreeMap::new()),
    };

    let threads = cfg.effective_walk_threads();
    let pool = shared_rayon_pool(threads)?;
    let full_scan = norm_targets.is_empty() || norm_targets.iter().any(|t| t == ".");
    if full_scan {
        pool.install(|| walk_dir_par(&ctx, &scan_root, &scan_base_prefix, true));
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
        let target_read_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
        pool.install(|| {
            roots_to_scan.par_iter().for_each(|rel_t| {
                let abs = root.join(rel_t);
                if !abs.starts_with(&scan_root) && abs != scan_root {
                    return;
                }
                if crate::apfs::has_invalid_root_colon_prefix(rel_t)
                    || crate::apfs::has_invalid_rel_chars(rel_t)
                {
                    ctx.c_path.fetch_add(1, Ordering::Relaxed);
                    ctx.note_example(rel_t);
                    return;
                }
                if ctx.is_excluded_rel(rel_t) || ctx.glob_out.is_match(rel_t) {
                    return;
                }
                let segs: Vec<&str> = rel_t.split('/').collect();
                if segs.len() > 1
                    && segs[..segs.len() - 1]
                        .iter()
                        .any(|s| ctx.dir_names_out.contains(&s.to_ascii_lowercase()))
                {
                    ctx.c_dir_name.fetch_add(1, Ordering::Relaxed);
                    ctx.note_example(rel_t);
                    return;
                }
                let root_can_local = &ctx.drive_paths.root_canon;
                let on_disk_rel = |p: &Path, fallback: &str| -> String {
                    p.canonicalize()
                        .ok()
                        .and_then(|c| {
                            c.strip_prefix(root_can_local)
                                .or_else(|_| c.strip_prefix(root))
                                .ok()
                                .map(|r| r.to_string_lossy().replace('\\', "/"))
                        })
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| fallback.to_string())
                };
                let Ok(md) = fs::symlink_metadata(&abs) else {
                    // Check for companion `<target><stub_suffix>` when verifying a single offloaded path.
                    let stub_abs = crate::stub::stub_path_for(&abs, &ctx.stub_suffix);
                    if let Ok(smd) = fs::symlink_metadata(&stub_abs) {
                        if smd.is_file() && !smd.file_type().is_symlink() {
                            let srel_fb = format!("{rel_t}{}", ctx.stub_suffix);
                            let srel = on_disk_rel(&stub_abs, &srel_fb);
                            let target_rel = crate::ops::strip_suffix_ci(&srel, &ctx.stub_suffix)
                                .unwrap_or(rel_t)
                                .to_string();
                            let parsed = if ctx.parse_stubs {
                                OffloadStub::read(&stub_abs)
                            } else {
                                None
                            };
                            ctx.stubs.lock().unwrap().push(ScannedStub {
                                rel_path: srel,
                                target_rel,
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
                if md.is_dir()
                    && segs
                        .iter()
                        .any(|s| ctx.dir_names_out.contains(&s.to_ascii_lowercase()))
                {
                    ctx.c_dir_name.fetch_add(1, Ordering::Relaxed);
                    ctx.note_example(rel_t);
                    return;
                }
                if ctx.same_fs && md.dev() != ctx.root_dev {
                    ctx.c_mount.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if md.is_dir() {
                    if let Err(e) = fs::read_dir(&abs) {
                        let mut slot = target_read_err.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(
                                anyhow::Error::new(e)
                                    .context(format!("cannot read directory {rel_t}")),
                            );
                        }
                        return;
                    }
                    walk_dir_par(&ctx, &abs, rel_t, true);
                } else if md.is_file() {
                    let disk_rel = on_disk_rel(&abs, rel_t);
                    record_single_file(&ctx, abs, disk_rel, md);
                }
            });
        });
        if let Some(err) = target_read_err.into_inner().unwrap() {
            return Err(err);
        }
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
    let mut unreadable_dirs = ctx.unreadable_dirs.into_inner().unwrap();
    unreadable_dirs.sort();
    unreadable_dirs.dedup();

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
        unreadable_dirs,
        top_dirs,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

fn record_single_file(ctx: &SharedCtx, path: PathBuf, rel: String, md: fs::Metadata) {
    if crate::apfs::has_invalid_root_colon_prefix(&rel)
        || crate::apfs::has_invalid_rel_chars(&rel)
    {
        ctx.c_path.fetch_add(1, Ordering::Relaxed);
        ctx.note_example(&rel);
        return;
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    if let Some(target_rel) =
        crate::ops::strip_suffix_ci(&rel, &ctx.stub_suffix).map(str::to_string)
    {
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
    if ctx.secret_matcher.is_match_path(&rel) {
        ctx.c_secret.fetch_add(1, Ordering::Relaxed);
        ctx.note_example(&rel);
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
    if ctx.volatile_matcher.is_match(&name) {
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
            ctime_ns: ctime_ns(&md),
            ctime_secs: ctime_secs(&md),
            ino: md.ino(),
            dev: md.dev(),
            nlink: md.nlink(),
            mode: md.mode() & 0o7777,
        });
    }
}

fn join_rel(dir_rel: &str, name: &str) -> String {
    if dir_rel.is_empty() {
        name.to_string()
    } else {
        let mut s = String::with_capacity(dir_rel.len() + 1 + name.len());
        s.push_str(dir_rel);
        s.push('/');
        s.push_str(name);
        s
    }
}

#[derive(Default)]
struct DirTallies {
    files: u64,
    private: u64,
    physical: u64,
    logical: u64,
    clones: u64,
}

fn commit_dir_results(
    ctx: &SharedCtx,
    dir_rel: &str,
    t: DirTallies,
    local_files: Vec<ScannedFile>,
    local_stubs: Vec<ScannedStub>,
) {
    if t.files > 0 {
        ctx.total_files.fetch_add(t.files, Ordering::Relaxed);
        ctx.total_private.fetch_add(t.private, Ordering::Relaxed);
        ctx.total_physical.fetch_add(t.physical, Ordering::Relaxed);
        ctx.total_logical.fetch_add(t.logical, Ordering::Relaxed);
        ctx.clone_shared_files.fetch_add(t.clones, Ordering::Relaxed);
        let bkey = ctx.bucket_key_for_dir(dir_rel);
        let mut g = ctx.dir_buckets.lock().unwrap();
        let e = g.entry(bkey).or_insert((0, 0, 0, 0));
        e.0 += t.files;
        e.1 = e.1.saturating_add(t.private);
        e.2 = e.2.saturating_add(t.physical);
        e.3 = e.3.saturating_add(t.logical);
    }
    if !local_files.is_empty() {
        ctx.files.lock().unwrap().extend(local_files);
    }
    if !local_stubs.is_empty() {
        ctx.stubs.lock().unwrap().extend(local_stubs);
    }
}

fn walk_dir_par(ctx: &SharedCtx, dir: &Path, dir_rel: &str, is_root: bool) {
    #[cfg(target_os = "macos")]
    {
        let want_private = matches!(
            ctx.accounting,
            ApfsAccounting::Auto | ApfsAccounting::PrivateSize
        );
        if let Some(bulk_res) = read_dir_bulk_apfs(
            dir,
            want_private,
            ctx.collect_files,
            ctx.tiny_fallback,
        ) {
            let entries = match bulk_res {
                Ok(e) => e,
                Err(errno) => {
                    ctx.c_unreadable.fetch_add(1, Ordering::Relaxed);
                    let label = if dir_rel.is_empty() {
                        ".".to_string()
                    } else {
                        crate::error::escape_path_controls(dir_rel)
                    };
                    let err_msg = std::io::Error::from_raw_os_error(errno).to_string();
                    ctx.unreadable_dirs.lock().unwrap().push((label, err_msg));
                    return;
                }
            };

            if !is_root
                && (!ctx.browser_leaf_markers.is_empty()
                    || !ctx.browser_nested_markers.is_empty())
            {
                let mut is_browser = false;
                for e in &entries {
                    if let Some(name) = e.name.to_str() {
                        if ctx.browser_leaf_markers.contains(name) {
                            is_browser = true;
                            break;
                        }
                        if !ctx.browser_nested_markers.is_empty()
                            && e.kind == BulkObjKind::Dir
                        {
                            for (first, full) in &ctx.browser_nested_markers {
                                if name == first && fs::symlink_metadata(dir.join(full)).is_ok() {
                                    is_browser = true;
                                    break;
                                }
                            }
                            if is_browser {
                                break;
                            }
                        }
                    }
                }
                if is_browser {
                    ctx.c_browser.fetch_add(1, Ordering::Relaxed);
                    ctx.note_example(dir_rel);
                    return;
                }
            }

            let check_exclusions = ctx.dir_needs_exclusions(dir_rel);
            let check_globs = ctx.has_glob_out;

            let mut subdirs: Vec<(PathBuf, String)> = Vec::new();
            let mut local_files: Vec<ScannedFile> = Vec::new();
            let mut local_stubs: Vec<ScannedStub> = Vec::new();
            let mut tallies = DirTallies::default();

            for entry in entries {
                if entry.has_error {
                    ctx.c_unreadable.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                // Zero-allocation, zero-syscall fast path for symlinks outside excluded parents.
                if entry.kind == BulkObjKind::Lnk && !check_exclusions && !check_globs {
                    ctx.c_symlink.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                let name_cow = entry.name.to_string_lossy();
                let name = name_cow.as_ref();

                if (dir_rel.is_empty() && crate::apfs::has_invalid_root_colon_prefix(name))
                    || crate::apfs::has_invalid_rel_chars(name)
                {
                    ctx.c_path.fetch_add(1, Ordering::Relaxed);
                    ctx.note_example(name);
                    continue;
                }

                if check_exclusions {
                    let rel = join_rel(dir_rel, name);
                    if ctx.prune_mounts && ctx.mounted_paths.contains(&dir.join(&entry.name)) {
                        ctx.c_mount.fetch_add(1, Ordering::Relaxed);
                        ctx.note_example(&rel);
                        continue;
                    }
                    if ctx.is_excluded_rel(&rel) {
                        ctx.c_path.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if check_globs && ctx.glob_out.is_match(&rel) {
                        ctx.c_glob.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                } else if check_globs {
                    let rel = join_rel(dir_rel, name);
                    if ctx.glob_out.is_match(&rel) {
                        ctx.c_glob.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }

                match entry.kind {
                    BulkObjKind::Lnk => {
                        ctx.c_symlink.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    BulkObjKind::Dir => {
                        if ctx.secret_matcher.is_match_file("", name) {
                            let rel = join_rel(dir_rel, name);
                            ctx.c_secret.fetch_add(1, Ordering::Relaxed);
                            ctx.note_example(&rel);
                            continue;
                        }
                        if ctx.skip_dotfiles && name.starts_with('.') {
                            ctx.c_dotfile.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if ctx.dir_names_out.contains(&name.to_ascii_lowercase()) {
                            ctx.c_dir_name.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if (ctx.same_fs && entry.dev != ctx.root_dev)
                            || (ctx.prune_mounts && entry.is_mount_point)
                        {
                            let rel = join_rel(dir_rel, name);
                            ctx.c_mount.fetch_add(1, Ordering::Relaxed);
                            ctx.note_example(&rel);
                            continue;
                        }
                        let path = dir.join(&entry.name);
                        if ctx.prune_mounts && ctx.mounted_paths.contains(&path) {
                            let rel = join_rel(dir_rel, name);
                            ctx.c_mount.fetch_add(1, Ordering::Relaxed);
                            ctx.note_example(&rel);
                            continue;
                        }
                        subdirs.push((path, join_rel(dir_rel, name)));
                    }
                    BulkObjKind::Reg => {
                        if ctx.same_fs && entry.dev != ctx.root_dev {
                            ctx.c_mount.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if crate::ops::strip_suffix_ci(name, &ctx.stub_suffix).is_some() {
                            let path = dir.join(&entry.name);
                            let rel = join_rel(dir_rel, name);
                            if let Some(target_rel) =
                                crate::ops::strip_suffix_ci(&rel, &ctx.stub_suffix).map(str::to_string)
                            {
                                let parsed = if ctx.parse_stubs {
                                    OffloadStub::read_regular_known_size(&path, entry.logical_bytes)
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
                        }
                        if ctx.matches_secret_file(dir_rel, name) {
                            let rel = join_rel(dir_rel, name);
                            ctx.c_secret.fetch_add(1, Ordering::Relaxed);
                            ctx.note_example(&rel);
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
                        if ctx.volatile_matcher.is_match(name) {
                            ctx.c_volatile.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        let (priv_b, phys_b, log_b) = accounted_bytes_from_raw(
                            ctx.accounting,
                            entry.logical_bytes,
                            entry.alloc_bytes,
                            entry.private_bytes,
                            ctx.tiny_fallback,
                        );
                        tallies.files += 1;
                        tallies.private = tallies.private.saturating_add(priv_b);
                        tallies.physical = tallies.physical.saturating_add(phys_b);
                        tallies.logical = tallies.logical.saturating_add(log_b);
                        if priv_b == 0 && log_b > 0 {
                            tallies.clones += 1;
                        }
                        if ctx.collect_files {
                            let rel = join_rel(dir_rel, name);
                            local_files.push(ScannedFile {
                                rel_path: rel,
                                abs_path: dir.join(&entry.name),
                                private_bytes: priv_b,
                                logical_bytes: log_b,
                                mtime_ns: entry.mtime_ns,
                                mtime_secs: entry.mtime_secs,
                                ctime_ns: entry.ctime_ns,
                                ctime_secs: entry.ctime_secs,
                                ino: entry.ino,
                                dev: entry.dev,
                                nlink: entry.nlink,
                                mode: entry.mode,
                            });
                        }
                    }
                    BulkObjKind::Other => {}
                }
            }

            commit_dir_results(ctx, dir_rel, tallies, local_files, local_stubs);

            if subdirs.len() == 1 {
                walk_dir_par(ctx, &subdirs[0].0, &subdirs[0].1, false);
            } else if !subdirs.is_empty() {
                subdirs
                    .par_iter()
                    .for_each(|(sub, sub_rel)| walk_dir_par(ctx, sub, sub_rel, false));
            }
            return;
        }
    }

    walk_dir_fallback(ctx, dir, dir_rel, is_root);
}

fn walk_dir_fallback(ctx: &SharedCtx, dir: &Path, dir_rel: &str, is_root: bool) {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            ctx.c_unreadable.fetch_add(1, Ordering::Relaxed);
            let label = if dir_rel.is_empty() {
                ".".to_string()
            } else {
                crate::error::escape_path_controls(dir_rel)
            };
            ctx.unreadable_dirs
                .lock()
                .unwrap()
                .push((label, e.to_string()));
            return;
        }
    };

    let mut raw_entries: Vec<fs::DirEntry> = Vec::new();
    for entry in rd {
        match entry {
            Ok(e) => raw_entries.push(e),
            Err(_) => {
                ctx.c_unreadable.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    if !is_root
        && (!ctx.browser_leaf_markers.is_empty() || !ctx.browser_nested_markers.is_empty())
    {
        let mut is_browser = false;
        for e in &raw_entries {
            let name_os = e.file_name();
            if let Some(name) = name_os.to_str() {
                if ctx.browser_leaf_markers.contains(name) {
                    is_browser = true;
                    break;
                }
                if !ctx.browser_nested_markers.is_empty() {
                    for (first, full) in &ctx.browser_nested_markers {
                        if name == first && fs::symlink_metadata(dir.join(full)).is_ok() {
                            is_browser = true;
                            break;
                        }
                    }
                    if is_browser {
                        break;
                    }
                }
            }
        }
        if is_browser {
            ctx.c_browser.fetch_add(1, Ordering::Relaxed);
            ctx.note_example(dir_rel);
            return;
        }
    }

    let check_exclusions = ctx.dir_needs_exclusions(dir_rel);
    let check_globs = ctx.has_glob_out;

    let mut subdirs: Vec<(PathBuf, String)> = Vec::new();
    let mut local_files: Vec<ScannedFile> = Vec::new();
    let mut local_stubs: Vec<ScannedStub> = Vec::new();
    let mut tallies = DirTallies::default();

    for entry in raw_entries {
        if !check_exclusions && !check_globs {
            if let Ok(dft) = entry.file_type() {
                if dft.is_symlink() {
                    ctx.c_symlink.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
        }
        let path = entry.path();
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        let rel = join_rel(dir_rel, &name);

        if crate::apfs::has_invalid_root_colon_prefix(&rel)
            || crate::apfs::has_invalid_rel_chars(&rel)
        {
            ctx.c_path.fetch_add(1, Ordering::Relaxed);
            ctx.note_example(&rel);
            continue;
        }

        // Pre-lstat lexical pruning: NEVER call lstat()/statfs() on mounted paths or excluded paths
        // (avoids blocking NFSv3 RPC GETATTR probes on busy/hung loopback rclone mounts).
        if check_exclusions {
            if ctx.prune_mounts && ctx.mounted_paths.contains(&path) {
                ctx.c_mount.fetch_add(1, Ordering::Relaxed);
                ctx.note_example(&rel);
                continue;
            }
            if ctx.is_excluded_rel(&rel) {
                ctx.c_path.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        }
        if check_globs && ctx.glob_out.is_match(&rel) {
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
            if ctx.secret_matcher.is_match_file("", &name) {
                ctx.c_secret.fetch_add(1, Ordering::Relaxed);
                ctx.note_example(&rel);
                continue;
            }
            if ctx.skip_dotfiles && name.starts_with('.') {
                ctx.c_dotfile.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if ctx.dir_names_out.contains(&name.to_ascii_lowercase()) {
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
            subdirs.push((path, rel));
            continue;
        }

        if !ft.is_file() {
            continue;
        }
        if ctx.same_fs && md.dev() != ctx.root_dev {
            ctx.c_mount.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        if let Some(target_rel) =
        crate::ops::strip_suffix_ci(&rel, &ctx.stub_suffix).map(str::to_string)
    {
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

        if ctx.matches_secret_file(dir_rel, &name) {
            ctx.c_secret.fetch_add(1, Ordering::Relaxed);
            ctx.note_example(&rel);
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
        if ctx.volatile_matcher.is_match(&name) {
            ctx.c_volatile.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let (priv_b, phys_b, log_b) =
            accounted_bytes(ctx.accounting, &path, &md, ctx.tiny_fallback);
        tallies.files += 1;
        tallies.private = tallies.private.saturating_add(priv_b);
        tallies.physical = tallies.physical.saturating_add(phys_b);
        tallies.logical = tallies.logical.saturating_add(log_b);
        if priv_b == 0 && log_b > 0 {
            tallies.clones += 1;
        }

        if ctx.collect_files {
            local_files.push(ScannedFile {
                rel_path: rel,
                abs_path: path,
                private_bytes: priv_b,
                logical_bytes: log_b,
                mtime_ns: mtime_ns(&md),
                mtime_secs: md.mtime(),
                ctime_ns: ctime_ns(&md),
                ctime_secs: ctime_secs(&md),
                ino: md.ino(),
                dev: md.dev(),
                nlink: md.nlink(),
                mode: md.mode() & 0o7777,
            });
        }
    }

    commit_dir_results(ctx, dir_rel, tallies, local_files, local_stubs);

    if subdirs.len() == 1 {
        walk_dir_par(ctx, &subdirs[0].0, &subdirs[0].1, false);
    } else if !subdirs.is_empty() {
        subdirs
            .par_iter()
            .for_each(|(sub, sub_rel)| walk_dir_par(ctx, sub, sub_rel, false));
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
            .map(|n| crate::ops::strip_suffix_ci(n, suffix).is_some())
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
            } else if m.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| crate::ops::strip_suffix_ci(n, suffix).is_some())
                    .unwrap_or(false)
            {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}
