use crate::apfs::{has_invalid_rel_chars, has_invalid_root_colon_prefix};
use crate::config::SwapConfig;
use crate::ops::{is_protected_control_rel, normalize_path_best_effort};
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

/// Shared process-wide Rayon thread pool cache keyed by worker count so repeated
/// scans, hashing passes, and stub checks avoid OS thread spawn/teardown churn.
pub(crate) fn shared_rayon_pool(threads: usize) -> Result<Arc<rayon::ThreadPool>> {
    let n = threads.max(1);
    static POOLS: OnceLock<Mutex<HashMap<usize, Arc<rayon::ThreadPool>>>> = OnceLock::new();
    let map_lock = POOLS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = map_lock.lock() {
        if let Some(pool) = g.get(&n) {
            return Ok(Arc::clone(pool));
        }
    }
    let built = Arc::new(rayon::ThreadPoolBuilder::new().num_threads(n).build()?);
    if let Ok(mut g) = map_lock.lock() {
        return Ok(Arc::clone(g.entry(n).or_insert_with(|| Arc::clone(&built))));
    }
    Ok(built)
}

#[inline]
pub(crate) fn rel_eq_or_within_ci(rel: &str, prefix_low: &str) -> bool {
    let rb = rel.as_bytes();
    let pb = prefix_low.as_bytes();
    if pb.is_empty() || rb.len() < pb.len() {
        return false;
    }
    rb[..pb.len()].eq_ignore_ascii_case(pb)
        && (rb.len() == pb.len() || rb[pb.len()] == b'/')
}

fn path_comps_ci(p: &Path) -> Vec<String> {
    p.components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect()
}

fn comps_eq_or_within(cand: &[String], base: &[String]) -> bool {
    !base.is_empty() && cand.len() >= base.len() && cand[..base.len()] == base[..]
}

/// Command-scoped pre-canonicalized path & security boundary context.
///
/// Canonicalizes `root` and configured hardcoded control paths ONCE at construction so
/// hot per-file loops (`scan`, `ls`, `push`, `pull`, `verify`, `Guard`) execute with
/// zero `fs::canonicalize()` syscalls while preserving 100% of symlink-escape,
/// case-insensitive APFS control-path, and stub-location-binding invariants.
pub struct DrivePaths {
    pub root: PathBuf,
    pub root_canon: PathBuf,
    pub root_not_symlink: bool,
    pub root_inside_control: bool,
    pub control_rel_prefixes: Vec<String>,
    pub control_parent_rels: HashSet<String>,
    pub active_config_rel: Option<String>,
    verified_dirs: RwLock<HashSet<PathBuf>>,
}

impl DrivePaths {
    pub fn from_config(root: &Path, cfg: &SwapConfig) -> Self {
        let root_canon = normalize_path_best_effort(root);
        let root_not_symlink = fs::symlink_metadata(root)
            .map(|m| !m.file_type().is_symlink())
            .unwrap_or(false);
        let root_comps = path_comps_ci(&root_canon);

        let mut control_rel_prefixes: Vec<String> = Vec::new();
        let mut control_parent_rels: HashSet<String> = HashSet::new();
        let mut root_inside_control = false;

        let active_config_rel = cfg.active_config_rel(root);

        for p in cfg.hardcoded_exclude_abs(root) {
            let norm_p = normalize_path_best_effort(&p);
            let p_comps = path_comps_ci(&norm_p);
            if comps_eq_or_within(&root_comps, &p_comps) {
                root_inside_control = true;
            }
            if comps_eq_or_within(&p_comps, &root_comps) && p_comps.len() > root_comps.len() {
                let rel_low = p_comps[root_comps.len()..].join("/");
                Self::push_control_rel(
                    &mut control_rel_prefixes,
                    &mut control_parent_rels,
                    rel_low,
                );
            }
        }

        let mut verified = HashSet::new();
        if root_not_symlink {
            verified.insert(root.to_path_buf());
        }

        Self {
            root: root.to_path_buf(),
            root_canon,
            root_not_symlink,
            root_inside_control,
            control_rel_prefixes,
            control_parent_rels,
            active_config_rel,
            verified_dirs: RwLock::new(verified),
        }
    }

    fn push_control_rel(
        prefixes: &mut Vec<String>,
        parent_rels: &mut HashSet<String>,
        rel_low: String,
    ) {
        if let Some((parent, _)) = rel_low.rsplit_once('/') {
            parent_rels.insert(parent.to_string());
        } else {
            parent_rels.insert(String::new());
        }
        if !prefixes.iter().any(|existing| existing == &rel_low) {
            prefixes.push(rel_low);
        }
    }

    /// Zero-syscall scanner exclusion check matching `cfg.hardcoded_exclude_abs(root)` + `.git`
    /// (preserves `swapdrive.toml` visibility in `status`/`insights` while `is_control_rel` blocks mutations).
    #[inline]
    pub fn is_scan_excluded_rel(&self, rel: &str) -> bool {
        if self.root_inside_control
            || rel.split('/').any(|s| s.eq_ignore_ascii_case(".git"))
        {
            return true;
        }
        self.control_rel_prefixes
            .iter()
            .any(|pfx| rel_eq_or_within_ci(rel, pfx))
    }

    /// Zero-syscall, zero-allocation case-insensitive control-plane path check.
    #[inline]
    pub fn is_control_rel(&self, rel: &str) -> bool {
        if self.root_inside_control || is_protected_control_rel(rel) {
            return true;
        }
        if let Some(ref ac) = self.active_config_rel {
            if ac.eq_ignore_ascii_case(rel) {
                return true;
            }
        }
        self.control_rel_prefixes
            .iter()
            .any(|pfx| rel_eq_or_within_ci(rel, pfx))
    }

    /// Normalize and validate a drive-relative path without calling `fs::canonicalize()`.
    /// Rejects traversal, backslashes, absolute paths, Windows drive prefixes, control/bidi
    /// characters, and symlinks on ANY parent component (cached) or leaf (always checked).
    pub fn safe_rel_path(&self, rel: &str) -> Option<(String, PathBuf)> {
        if !self.root_not_symlink
            || rel.is_empty()
            || has_invalid_rel_chars(rel)
            || rel.starts_with('/')
            || has_invalid_root_colon_prefix(rel)
        {
            return None;
        }
        let mut norm = rel;
        while let Some(rest) = norm.strip_prefix("./") {
            norm = rest;
        }
        if norm.is_empty() || norm.starts_with('/') || norm.ends_with('/') {
            return None;
        }
        if norm.split('/').any(|seg| matches!(seg, "" | "." | "..")) {
            return None;
        }

        let leaf_abs = self.root.join(norm);
        if let Some(parent) = leaf_abs.parent() {
            let parent_cached = self
                .verified_dirs
                .read()
                .map(|g| g.contains(parent))
                .unwrap_or(false);
            if !parent_cached {
                let mut cur = self.root.clone();
                let mut segs = norm.split('/').peekable();
                let mut newly_verified: Vec<PathBuf> = Vec::new();
                while let Some(seg) = segs.next() {
                    if segs.peek().is_none() {
                        break;
                    }
                    cur.push(seg);
                    if self
                        .verified_dirs
                        .read()
                        .map(|g| g.contains(&cur))
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    if let Ok(md) = fs::symlink_metadata(&cur) {
                        if md.file_type().is_symlink() {
                            return None;
                        }
                        if md.is_dir() {
                            newly_verified.push(cur.clone());
                        }
                    }
                }
                if !newly_verified.is_empty() {
                    if let Ok(mut g) = self.verified_dirs.write() {
                        for d in newly_verified {
                            g.insert(d);
                        }
                    }
                }
            }
        }

        // Always lstat the final leaf so a leaf symlink is never cached past.
        if let Ok(md) = fs::symlink_metadata(&leaf_abs) {
            if md.file_type().is_symlink() {
                return None;
            }
        }

        Some((norm.to_string(), leaf_abs))
    }

    /// Pre-seed already-verified parent directories (e.g. from `ensure_parent_verified`).
    pub fn mark_verified_dir(&self, dir: PathBuf) {
        if let Ok(mut g) = self.verified_dirs.write() {
            g.insert(dir);
        }
    }

    /// Validate a stub's restore target (`s_path`, optional `s_key`) against its on-disk
    /// location (`stub_path`) with zero `fs::canonicalize()` syscalls on valid stubs.
    /// Falls back to canonicalize ONLY on a casing/location mismatch so APFS case-folded
    /// user paths and relocated stubs preserve 100% exact semantics.
    pub fn validate_stub_restore_target(
        &self,
        cfg: &SwapConfig,
        stub_path: &Path,
        s_path: &str,
        s_key: Option<&str>,
    ) -> std::result::Result<(String, PathBuf), &'static str> {
        if let Some(k) = s_key {
            if crate::archive::validate_strict_remote_key(k).is_err() {
                return Err(
                    "stub key escapes remote prefix or is not a valid relative object key",
                );
            }
        }
        let Some((norm_rel, dest)) = self.safe_rel_path(s_path) else {
            return Err("stub path escapes drive root or traverses symlink");
        };
        if self.is_control_rel(&norm_rel) {
            return Err(
                "stub target is a protected control/metadata path (.git, .swapdrive, config)",
            );
        }
        if let Ok(md) = fs::symlink_metadata(stub_path) {
            if md.file_type().is_symlink() {
                return Err("stub path is a symlink (symlinks are refused)");
            }
        }

        let suffix = &cfg.drive.stub_suffix;
        let fast_expected = crate::stub::real_path_from_stub(stub_path, suffix).and_then(|p| {
            p.strip_prefix(&self.root)
                .or_else(|_| p.strip_prefix(&self.root_canon))
                .ok()
                .map(|r| r.to_string_lossy().replace('\\', "/"))
        });
        if fast_expected.as_deref() != Some(norm_rel.as_str()) {
            let stub_on_disk = stub_path
                .canonicalize()
                .unwrap_or_else(|_| stub_path.to_path_buf());
            let canon_expected =
                crate::stub::real_path_from_stub(&stub_on_disk, suffix).and_then(|p| {
                    p.strip_prefix(&self.root_canon)
                        .or_else(|_| p.strip_prefix(&self.root))
                        .ok()
                        .map(|r| r.to_string_lossy().replace('\\', "/"))
                });
            if canon_expected.as_deref() != Some(norm_rel.as_str()) {
                return Err(
                    "stub internal path does not match stub location (refusing redirected restore)",
                );
            }
        }
        Ok((norm_rel, dest))
    }
}
