use crate::apfs::{
    ctime_ns, dir_sparse_usage, fsync_dir, host_free_bytes, is_writable, list_mount_points_nowait,
    mtime_ns, open_files_under, open_nofollow_readonly, place_file_no_clobber, private_bytes,
    reflink_or_copy, safe_rel_path, set_mtime_ns, stat_identity, stat_identity_strict, FileLock,
};
use crate::config::{
    expand_dir_globs, EvictionOrder, HashAlgorithm, LayoutMode, PackCompression, PolicyAction,
    StorageClass, SwapConfig, WriteMode,
};
use crate::db::{HashRecord, MirrorRecord, PinRecord, RemoteRecord, StateDb};
use crate::error::SwapError;
use crate::hash::{
    hash_reader_full_fast, inspect_mp4_faststart, sha256_file_fast, FaststartStatus,
    SecretContentScan,
};
use crate::mount::{mount_status, MountStatus};
use crate::pack::{
    build_verified_pack, build_verified_pack_in_memory, extract_member_verified,
    extract_range_verified_and_finalize, extract_slice_verified_and_finalize, PackMemberInput,
};
use crate::remote::{content_type_for, ConflictPolicy, RemoteClient, UploadSpec};
use crate::scan::{
    build_globset, scan_drive, scan_drive_targets, stubs_under, DirUsage, ExclusionCounts,
    ScannedFile,
};
use crate::stub::{
    append_journal, append_journal_batch, now_iso, pending_multipart_aborts,
    pending_upload_intents, real_path_from_stub, recent_fetches, reconcile_journal, stub_path_for,
    unique_stub_tmp_path, write_unique_stub_tmp_at, OffloadStub, ReconcileAction,
    UploadIntentMember,
};
use anyhow::Result;
use futures::stream::FuturesUnordered;
use futures::TryStreamExt;
use globset::GlobSet;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize)]
pub struct StatusReport {
    pub drive: String,
    pub root: String,
    pub scan_root: String,
    pub backend_kind: String,
    pub bucket: String,
    pub prefix: String,
    pub layout_mode: String,
    pub transfer_engine: String,
    pub scan_elapsed_ms: f64,
    pub local_files: u64,
    pub local_private_bytes: u64,
    pub local_physical_bytes: u64,
    pub local_logical_bytes: u64,
    pub clone_shared_files: u64,
    pub sparse_savings_bytes: u64,
    pub clone_savings_bytes: u64,
    pub total_stubs: u64,
    pub offloaded_stubs: u64,
    pub present_stubs: u64,
    pub offloaded_bytes: u64,
    pub unreadable_stubs: u64,
    pub mount_cache_files: u64,
    pub mount_cache_physical_bytes: u64,
    pub mount_cache_logical_bytes: u64,
    pub mount_cache_counted_in_cap: bool,
    pub effective_used_bytes: u64,
    pub hot_cap_bytes: u64,
    pub low_water_bytes: u64,
    pub over_cap: bool,
    pub hot_utilization_pct: f64,
    pub host_free_bytes: u64,
    pub min_host_free_bytes: u64,
    pub host_free_healthy: bool,
    pub stop_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_write_lease: Option<WriteLeaseInfo>,
    pub active_pins: usize,
    pub active_pin_bytes: u64,
    pub indexed_remote_objects: u64,
    pub indexed_remote_bytes: u64,
    pub live_remote_objects: Option<u64>,
    pub live_remote_bytes: Option<u64>,
    pub est_monthly_storage_usd: f64,
    pub egress_usd: f64,
    pub mount: MountStatus,
    pub excluded: ExclusionCounts,
    pub excluded_examples: Vec<String>,
    pub top_dirs: Vec<DirUsage>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RemoteInventoryReport {
    pub drive: String,
    pub bucket: String,
    pub prefix: String,
    pub captured_at: String,
    pub inventory_sha256: String,
    pub object_count: usize,
    pub total_bytes: u64,
    pub est_monthly_storage_usd: f64,
    pub objects: Vec<crate::remote::ListedObject>,
}

fn compute_inventory_sha256(
    bucket: &str,
    prefix: &str,
    objects: &[crate::remote::ListedObject],
) -> Result<String> {
    use sha2::{Digest, Sha256};
    let canonical = serde_json::json!({
        "bucket": bucket,
        "prefix": prefix,
        "objects": objects,
    });
    let bytes = serde_json::to_vec(&canonical)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// Complete read-only listing of the configured remote bucket and prefix (strictly RO credentials).
pub async fn run_remote_inventory(root: &Path, cfg: &SwapConfig) -> Result<RemoteInventoryReport> {
    let _read_lock = acquire_read_lock(root, cfg);
    let client = RemoteClient::connect_ro(root, cfg)?;
    let prefix = cfg.normalized_prefix();
    let objects = client.list_prefix(&prefix).await?;
    let total_bytes: u64 = objects.iter().map(|object| object.size).sum();
    let object_count = objects.len();
    let captured_at = now_iso();
    let inventory_sha256 = compute_inventory_sha256(&cfg.backend.bucket, &prefix, &objects)?;
    let est_usd = (total_bytes as f64 / 1e9) * cfg.effective_storage_usd_per_gb_month();
    let est_monthly_storage_usd = (est_usd * 10_000.0).round() / 10_000.0;
    Ok(RemoteInventoryReport {
        drive: cfg.drive.name.clone(),
        bucket: cfg.backend.bucket.clone(),
        prefix,
        captured_at,
        inventory_sha256,
        object_count,
        total_bytes,
        est_monthly_storage_usd,
        objects,
    })
}

/// Resolve remote object sizes for `uniq_keys`:
/// - Uses a single `list_prefix(cfg.normalized_prefix())` when `uniq_keys.len() > 200`
///   to avoid hundreds of serial `HEAD` calls, AND falls back to concurrent `HEAD`
///   for any key outside `cfg.normalized_prefix()` so cross-prefix drives never false-fail.
/// - Uses bounded concurrent `HEAD` directly when `uniq_keys.len() <= 200`.
pub(crate) async fn resolve_remote_object_sizes(
    cli: &RemoteClient,
    cfg: &SwapConfig,
    uniq_keys: Vec<String>,
) -> Result<(HashMap<String, Option<u64>>, HashMap<String, String>)> {
    let mut remote_sizes: HashMap<String, Option<u64>> = HashMap::new();
    let mut remote_errs: HashMap<String, String> = HashMap::new();
    if uniq_keys.is_empty() {
        return Ok((remote_sizes, remote_errs));
    }

    let head_keys: Vec<String> = if uniq_keys.len() > 200 {
        let norm_pfx = cfg.normalized_prefix();
        let listed = cli.list_prefix(&norm_pfx).await?;
        let lmap: HashMap<String, u64> = listed.into_iter().map(|o| (o.key, o.size)).collect();
        let mut outside_prefix = Vec::new();
        for k in uniq_keys {
            if norm_pfx.is_empty() || k.starts_with(&norm_pfx) {
                let sz = lmap.get(&k).copied();
                remote_sizes.insert(k, sz);
            } else {
                outside_prefix.push(k);
            }
        }
        outside_prefix
    } else {
        uniq_keys
    };

    if !head_keys.is_empty() {
        let tuning = cfg.effective_transfer_tuning();
        let hsem = Arc::new(Semaphore::new(tuning.download_concurrency.clamp(1, 32)));
        let mut htasks = FuturesUnordered::new();
        for k in head_keys {
            let p = hsem.clone().acquire_owned().await?;
            let c = cli.clone();
            htasks.push(tokio::spawn(async move {
                let _p = p;
                let r = c.head(&k).await;
                (k, r)
            }));
        }
        while let Some((k, r)) = htasks.try_next().await? {
            match r {
                Ok(Some(m)) => {
                    remote_sizes.insert(k, Some(m.size));
                }
                Ok(None) => {
                    remote_sizes.insert(k, None);
                }
                Err(e) => {
                    remote_errs.insert(k, e.to_string());
                }
            }
        }
    }

    Ok((remote_sizes, remote_errs))
}

pub async fn run_status(
    root: &Path,
    cfg: &SwapConfig,
    top_n: usize,
    query_remote: bool,
) -> Result<StatusReport> {
    let _read_lock = acquire_read_lock(root, cfg);
    let active_write_lease = inspect_active_write_lease(root, cfg);
    let scan = scan_drive(root, cfg, false, true, top_n)?;
    let free = host_free_bytes(root).unwrap_or(0);
    let mnt = mount_status(root, cfg);
    let mounts = list_mount_points_nowait();
    let (mc_files, mc_phys, mc_log) = dir_sparse_usage(
        &cfg.cache_dir_path(root),
        cfg.scan.tiny_file_delayed_alloc_bytes.as_u64(),
        &mounts,
    );
    let effective_used = if cfg.budget.count_mount_cache {
        scan.total_private_bytes.saturating_add(mc_phys)
    } else {
        scan.total_private_bytes
    };

    let backend_id = cfg.backend_identity_key(root);
    let (active_pins, active_pin_bytes, idx_objs, idx_bytes) =
        match StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))? {
            Some(db) => {
                let pins = db.pins_list(true)?;
                let pbytes: u64 = pins.iter().map(|p| p.bytes).sum();
                let (io, ib) = if db.remote_matches_backend(&backend_id) {
                    db.remote_summary()?
                } else {
                    (0, 0)
                };
                (pins.len(), pbytes, io, ib)
            }
            None => (0, 0, 0, 0),
        };

    let (live_objs, live_bytes) = if query_remote {
        let client = RemoteClient::connect_ro(root, cfg)?;
        let objs = client.list_prefix(&cfg.normalized_prefix()).await?;
        let total_b: u64 = objs.iter().map(|o| o.size).sum();
        (Some(objs.len() as u64), Some(total_b))
    } else {
        (None, None)
    };

    let basis_bytes = live_bytes.unwrap_or_else(|| idx_bytes.max(scan.offloaded_bytes));
    let est_usd = (basis_bytes as f64 / 1e9) * cfg.effective_storage_usd_per_gb_month();
    let cap = cfg.budget.hot_cap_bytes.as_u64();
    let util_pct = if cap > 0 {
        (effective_used as f64 / cap as f64) * 100.0
    } else {
        0.0
    };

    Ok(StatusReport {
        drive: cfg.drive.name.clone(),
        root: root.display().to_string(),
        scan_root: cfg.scan_root_path(root).display().to_string(),
        backend_kind: cfg.backend.kind.as_str().to_string(),
        bucket: cfg.backend.bucket.clone(),
        prefix: cfg.normalized_prefix(),
        layout_mode: cfg.layout.mode.as_str().to_string(),
        transfer_engine: cfg.transfer.engine.as_str().to_string(),
        scan_elapsed_ms: scan.elapsed_ms,
        local_files: scan.total_files,
        local_private_bytes: scan.total_private_bytes,
        local_physical_bytes: scan.total_physical_bytes,
        local_logical_bytes: scan.total_logical_bytes,
        clone_shared_files: scan.clone_shared_files,
        sparse_savings_bytes: scan
            .total_logical_bytes
            .saturating_sub(scan.total_physical_bytes),
        clone_savings_bytes: scan
            .total_physical_bytes
            .saturating_sub(scan.total_private_bytes),
        total_stubs: scan.total_stubs,
        offloaded_stubs: scan.stub_count,
        present_stubs: scan.present_stubs,
        offloaded_bytes: scan.offloaded_bytes,
        unreadable_stubs: scan.unreadable_stubs,
        mount_cache_files: mc_files,
        mount_cache_physical_bytes: mc_phys,
        mount_cache_logical_bytes: mc_log,
        mount_cache_counted_in_cap: cfg.budget.count_mount_cache,
        effective_used_bytes: effective_used,
        hot_cap_bytes: cap,
        low_water_bytes: cfg.budget.low_water_bytes.as_u64(),
        over_cap: cfg.budget.enabled && effective_used > cap,
        hot_utilization_pct: (util_pct * 100.0).round() / 100.0,
        host_free_bytes: free,
        min_host_free_bytes: cfg.effective_min_host_free_bytes(root),
        host_free_healthy: free >= cfg.effective_min_host_free_bytes(root),
        stop_present: cfg.is_stop_present(root),
        active_write_lease,
        active_pins,
        active_pin_bytes,
        indexed_remote_objects: idx_objs,
        indexed_remote_bytes: idx_bytes,
        live_remote_objects: live_objs,
        live_remote_bytes: live_bytes,
        est_monthly_storage_usd: (est_usd * 10_000.0).round() / 10_000.0,
        egress_usd: 0.0,
        mount: mnt,
        excluded: scan.excluded,
        excluded_examples: scan.excluded_examples,
        top_dirs: scan.top_dirs,
    })
}

// ---------- Reader/Writer Lock Separation & Guard ----------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WriteLeaseInfo {
    pub pid: u32,
    pub op: String,
    pub scope: String,
    pub started_at: String,
}

/// Inspect whether a background writer currently holds the exclusive `write.lock` lease.
pub fn inspect_active_write_lease(root: &Path, cfg: &SwapConfig) -> Option<WriteLeaseInfo> {
    let lock_path = cfg.state_dir_path(root).join("write.lock");
    if !FileLock::is_exclusively_locked(&lock_path) {
        return None;
    }
    let raw = fs::read_to_string(&lock_path).ok()?;
    serde_json::from_str::<WriteLeaseInfo>(raw.trim()).ok()
}

/// Acquire a non-blocking shared reader lock (`read.lock`) if the drive's state dir exists.
/// Readers (`status`, `ls`, `info`, `remote inventory`, `insights`, `pull`) NEVER block on
/// `write.lock`, so foreground agents stay responsive while background writers hold a write lease.
pub fn acquire_read_lock(root: &Path, cfg: &SwapConfig) -> Option<FileLock> {
    let lock_path = cfg.state_dir_path(root).join("read.lock");
    FileLock::try_shared_if_dir_exists(&lock_path)
}

/// Acquire a scoped exclusive write lease (`write.lock`) with holder metadata (`pid`, `op`, `scope`).
/// Serializes mutating writers (`push`, `sync`, `enforce`, `auto`, `gc`, `mv`, `rm`) without
/// blocking concurrent readers or `pull` restores.
pub fn acquire_write_lease(
    root: &Path,
    cfg: &SwapConfig,
    caller: &str,
    scope: &str,
) -> Result<FileLock> {
    let state_dir = cfg.state_dir_path(root);
    // Respect any legacy v0.3 writer holding `drive.lock`.
    if FileLock::is_exclusively_locked(&state_dir.join("drive.lock")) {
        return Err(SwapError::lock_busy(format!(
            "another swapdrive write command holds legacy drive.lock (requested by {caller})"
        )));
    }
    let lock_path = state_dir.join("write.lock");
    let info = WriteLeaseInfo {
        pid: std::process::id(),
        op: caller.to_string(),
        scope: scope.to_string(),
        started_at: now_iso(),
    };
    let body = serde_json::to_string(&info)?;
    match FileLock::try_exclusive_with_content(&lock_path, &body)? {
        Some(l) => Ok(l),
        None => {
            let holder = fs::read_to_string(&lock_path)
                .ok()
                .and_then(|s| serde_json::from_str::<WriteLeaseInfo>(s.trim()).ok());
            let detail = match holder {
                Some(h) => format!(
                    "another swapdrive write lease is active (op={}, pid={}, scope={}, started_at={}) — requested by {caller}",
                    h.op, h.pid, h.scope, h.started_at
                ),
                None => format!(
                    "another swapdrive write command holds write.lock (requested by {caller})"
                ),
            };
            Err(SwapError::lock_busy(detail))
        }
    }
}

struct CompiledPolicyRule {
    globs: GlobSet,
    min_bytes: Option<u64>,
    max_bytes: Option<u64>,
    action: PolicyAction,
    pack: Option<bool>,
    min_idle_hours: Option<f64>,
    gdrive_profile: Option<String>,
    immutable: Option<bool>,
    storage_class: Option<StorageClass>,
}

#[derive(Clone, Copy, Debug)]
pub struct PolicyMatch {
    pub action: PolicyAction,
    pub pack: Option<bool>,
    pub min_idle_hours: Option<f64>,
    pub reason: &'static str,
}

pub struct Guard {
    keep_globs: GlobSet,
    mirror_globs: GlobSet,
    never_globs: GlobSet,
    policy_rules: Vec<CompiledPolicyRule>,
    pub(crate) drive_paths: crate::paths::DrivePaths,
    pinned_paths: Vec<String>,
    open_files: Option<HashSet<String>>,
    check_open: bool,
}

impl Guard {
    pub fn build(root: &Path, cfg: &SwapConfig, pins: &[PinRecord]) -> Result<Self> {
        Self::build_with_open(root, cfg, pins, cfg.budget.check_open_files)
    }

    pub fn build_with_open(
        root: &Path,
        cfg: &SwapConfig,
        pins: &[PinRecord],
        check_open: bool,
    ) -> Result<Self> {
        let open_files = if check_open {
            open_files_under(root)
        } else {
            Some(HashSet::new())
        };
        let mut policy_rules = Vec::with_capacity(cfg.policy.rules.len());
        for r in &cfg.policy.rules {
            policy_rules.push(CompiledPolicyRule {
                globs: build_globset(&expand_dir_globs(&r.patterns))?,
                min_bytes: r.min_bytes.map(|b| b.as_u64()),
                max_bytes: r.max_bytes.map(|b| b.as_u64()),
                action: r.action,
                pack: r.pack,
                min_idle_hours: r.min_idle_hours,
                gdrive_profile: r
                    .gdrive_profile
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty()),
                immutable: r.immutable,
                storage_class: r.storage_class,
            });
        }
        Ok(Self {
            keep_globs: build_globset(&cfg.budget.keep_local)?,
            mirror_globs: build_globset(&expand_dir_globs(&cfg.budget.mirror_paths))?,
            never_globs: build_globset(&cfg.budget.never_offload)?,
            policy_rules,
            drive_paths: crate::paths::DrivePaths::from_config(root, cfg),
            pinned_paths: pins
                .iter()
                .map(|p| p.path.trim_start_matches("./").trim_end_matches('/').to_string())
                .collect(),
            open_files,
            check_open,
        })
    }

    #[inline]
    pub fn is_hardcoded(&self, _root: &Path, rel: &str) -> bool {
        self.drive_paths.is_control_rel(rel) || self.never_globs.is_match(rel)
    }

    pub fn policy_for(&self, root: &Path, rel: &str, size: u64) -> PolicyMatch {
        if self.is_hardcoded(root, rel) {
            return PolicyMatch {
                action: PolicyAction::Keep,
                pack: None,
                min_idle_hours: None,
                reason: "hardcoded never-offload control file",
            };
        }
        let fname = Path::new(rel)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(rel);
        for rule in &self.policy_rules {
            if let Some(lo) = rule.min_bytes {
                if size < lo {
                    continue;
                }
            }
            if let Some(hi) = rule.max_bytes {
                if size > hi {
                    continue;
                }
            }
            if rule.globs.is_match(rel) || rule.globs.is_match(fname) {
                let reason = match rule.action {
                    PolicyAction::Keep => "on keep policy rule",
                    PolicyAction::Mirror => "on mirror policy (backup only)",
                    PolicyAction::Offload => "on offload policy rule",
                };
                return PolicyMatch {
                    action: rule.action,
                    pack: rule.pack,
                    min_idle_hours: rule.min_idle_hours,
                    reason,
                };
            }
        }
        if self.mirror_globs.is_match(rel) || self.mirror_globs.is_match(fname) {
            return PolicyMatch {
                action: PolicyAction::Mirror,
                pack: None,
                min_idle_hours: None,
                reason: "on mirror_paths (backup only)",
            };
        }
        if self.keep_globs.is_match(rel) || self.keep_globs.is_match(fname) {
            return PolicyMatch {
                action: PolicyAction::Keep,
                pack: None,
                min_idle_hours: None,
                reason: "on keep_local",
            };
        }
        PolicyMatch {
            action: PolicyAction::Offload,
            pack: None,
            min_idle_hours: None,
            reason: "default offload",
        }
    }

    /// Return any explicit per-folder `gdrive_profile` pinned by the first matching `[[policy.rules]]`.
    pub fn gdrive_profile_for(&self, root: &Path, rel: &str, size: u64) -> Option<String> {
        if self.is_hardcoded(root, rel) {
            return None;
        }
        let fname = Path::new(rel)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(rel);
        for rule in &self.policy_rules {
            if let Some(lo) = rule.min_bytes {
                if size < lo {
                    continue;
                }
            }
            if let Some(hi) = rule.max_bytes {
                if size > hi {
                    continue;
                }
            }
            if rule.globs.is_match(rel) || rule.globs.is_match(fname) {
                return rule.gdrive_profile.clone();
            }
        }
        None
    }

    /// Return whether the first matching `[[policy.rules]]` marks this path immutable.
    pub fn is_immutable_for(&self, root: &Path, rel: &str, size: u64) -> bool {
        if self.is_hardcoded(root, rel) {
            return false;
        }
        let fname = Path::new(rel)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(rel);
        for rule in &self.policy_rules {
            if let Some(lo) = rule.min_bytes {
                if size < lo {
                    continue;
                }
            }
            if let Some(hi) = rule.max_bytes {
                if size > hi {
                    continue;
                }
            }
            if rule.globs.is_match(rel) || rule.globs.is_match(fname) {
                return rule.immutable.unwrap_or(false);
            }
        }
        false
    }

    /// Return the effective storage class for this path (first matching rule override or `[backend].storage_class`).
    pub fn storage_class_for(
        &self,
        root: &Path,
        rel: &str,
        size: u64,
        default_class: StorageClass,
    ) -> StorageClass {
        if self.is_hardcoded(root, rel) {
            return default_class;
        }
        let fname = Path::new(rel)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(rel);
        for rule in &self.policy_rules {
            if let Some(lo) = rule.min_bytes {
                if size < lo {
                    continue;
                }
            }
            if let Some(hi) = rule.max_bytes {
                if size > hi {
                    continue;
                }
            }
            if rule.globs.is_match(rel) || rule.globs.is_match(fname) {
                return rule.storage_class.unwrap_or(default_class);
            }
        }
        default_class
    }

    pub fn why_keep_sized(&self, root: &Path, rel: &str, size: u64) -> Option<&'static str> {
        let pm = self.policy_for(root, rel, size);
        match pm.action {
            PolicyAction::Keep | PolicyAction::Mirror => return Some(pm.reason),
            PolicyAction::Offload => {}
        }
        if self
            .pinned_paths
            .iter()
            .any(|p| rel == p || rel.starts_with(&format!("{p}/")))
        {
            return Some("pinned path");
        }
        if self.check_open {
            let abs = root.join(rel);
            match &self.open_files {
                None => return Some("open-file check unavailable"),
                Some(set) if set.contains(&abs.to_string_lossy().into_owned()) => {
                    return Some("open in a process");
                }
                _ => {}
            }
        }
        None
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Candidate {
    pub path: String,
    pub bytes: u64,
    pub private_bytes: u64,
    pub sha256: String,
    pub blake3: Option<String>,
    pub mtime_ns: i64,
    #[serde(skip)]
    pub ctime_ns: i64,
    pub ino: u64,
    pub dev: u64,
    pub mode: u32,
    pub age_secs: f64,
    pub key: String,
    pub stored_bytes: u64,
    pub encoding: String,
    pub member: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_codec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gdrive_profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clone_group: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PlanReport {
    pub drive: String,
    pub hot_cap_bytes: u64,
    pub low_water_bytes: u64,
    pub used_private_bytes: u64,
    pub need_to_free_bytes: u64,
    pub plannable_files: usize,
    pub plannable_private_bytes: u64,
    pub plannable_clone_groups: usize,
    pub candidates: Vec<Candidate>,
    pub kept_bytes_by_reason: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unreadable_paths: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn now_epoch_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub fn build_plan(root: &Path, cfg: &SwapConfig, limit: usize) -> Result<PlanReport> {
    let scan = scan_drive(root, cfg, true, false, 0)?;
    let db_opt = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))?;
    let pins = match &db_opt {
        Some(db) => db.pins_list(true)?,
        None => Vec::new(),
    };
    let guard = Guard::build(root, cfg, &pins)?;
    let now = now_epoch_secs();
    let held = recent_fetches(&cfg.journal_file_path(root), cfg.budget.refetch_hold_hours, now);
    let tiers: Vec<(u64, f64)> = cfg
        .budget
        .tiers
        .iter()
        .map(|t| (t.min_file_bytes.as_u64(), t.min_idle_hours * 3600.0))
        .collect();
    let floor = tiers.iter().map(|t| t.0).min().unwrap_or(0);
    let require_exact = matches!(cfg.layout.mode, LayoutMode::Readable);

    let mut hash_map: HashMap<String, HashRecord> = HashMap::new();
    if let Some(ref db) = db_opt {
        for h in db.load_all_hashes()? {
            hash_map.insert(h.rel_path.clone(), h);
        }
    }

    let mut kept: BTreeMap<String, u64> = BTreeMap::new();
    let mut bump_kept = |reason: &str, bytes: u64| {
        *kept.entry(reason.to_string()).or_insert(0) += bytes;
    };

    let mut sha_blocked: HashSet<String> = HashSet::new();
    let mut sha_sizes: HashMap<String, HashSet<u64>> = HashMap::new();
    let mut ino_total: HashMap<(u64, u64), u64> = HashMap::new();
    let mut ino_nlink: HashMap<(u64, u64), u64> = HashMap::new();
    let mut ino_blocked: HashSet<(u64, u64)> = HashSet::new();

    let mut units: Vec<(f64, String, Vec<Candidate>)> = Vec::new();
    type CloneEligEntry = (Candidate, (u64, u64), u64);
    let mut clone_elig: HashMap<String, Vec<CloneEligEntry>> = HashMap::new();
    let mut hardlink_elig: HashMap<(u64, u64), Vec<Candidate>> = HashMap::new();

    let age_cap = (cfg.budget.age_cap_days.max(1) * 86400) as f64;
    let score_for = |bytes: u64, age: f64| -> f64 {
        match cfg.budget.eviction_order {
            EvictionOrder::ColdestLargest => -(bytes as f64) * age.min(age_cap),
            EvictionOrder::Lru | EvictionOrder::Oldest => -age,
            EvictionOrder::Largest => -(bytes as f64),
        }
    };

    for f in &scan.files {
        let ino_key = (f.dev, f.ino);
        *ino_total.entry(ino_key).or_insert(0) += 1;
        ino_nlink.insert(ino_key, f.nlink);

        let Some(h) = hash_map.get(&f.rel_path) else {
            bump_kept("not hashed/uploaded yet", f.logical_bytes);
            ino_blocked.insert(ino_key);
            continue;
        };
        let sha = h.sha256.clone();
        sha_sizes.entry(sha.clone()).or_default().insert(f.logical_bytes);

        let block_both = |sb: &mut HashSet<String>, ib: &mut HashSet<(u64, u64)>| {
            sb.insert(sha.clone());
            ib.insert(ino_key);
        };

        if h.is_secret {
            bump_kept("secret content excluded", f.logical_bytes);
            block_both(&mut sha_blocked, &mut ino_blocked);
            continue;
        }
        if h.is_sqlite {
            bump_kept("SQLite database", f.logical_bytes);
            block_both(&mut sha_blocked, &mut ino_blocked);
            continue;
        }
        if let Some(why) = guard.why_keep_sized(root, &f.rel_path, f.logical_bytes) {
            bump_kept(why, f.logical_bytes);
            block_both(&mut sha_blocked, &mut ino_blocked);
            continue;
        }
        let pm = guard.policy_for(root, &f.rel_path, f.logical_bytes);
        if pm.min_idle_hours.is_none() && f.logical_bytes < floor {
            bump_kept("smaller than every tier", f.logical_bytes);
            block_both(&mut sha_blocked, &mut ino_blocked);
            continue;
        }
        if !h.matches_stat(f.logical_bytes, f.mtime_ns, f.ctime_ns, f.ino, f.dev) {
            bump_kept("changed since hashed", f.logical_bytes);
            block_both(&mut sha_blocked, &mut ino_blocked);
            continue;
        }
        let remote_rec = match &db_opt {
            Some(db) if db.remote_matches_backend(&cfg.backend_identity_key(root)) => {
                db.find_remote_for_path_or_sha(&f.rel_path, &sha, require_exact)?
            }
            _ => None,
        };
        let Some(loc) = remote_rec else {
            bump_kept("not in the bucket yet", f.logical_bytes);
            block_both(&mut sha_blocked, &mut ino_blocked);
            continue;
        };
        if loc.bytes != f.logical_bytes {
            bump_kept("remote size mismatch", f.logical_bytes);
            block_both(&mut sha_blocked, &mut ino_blocked);
            continue;
        }
        let latest_ts = f.mtime_secs.max(f.ctime_secs) as f64;
        let age = (now - latest_ts).max(0.0);
        let idle_ok = match pm.min_idle_hours {
            Some(hrs) => age >= hrs.max(0.0) * 3600.0,
            None => tiers.iter().any(|&(min_b, min_s)| f.logical_bytes >= min_b && age >= min_s),
        };
        if !idle_ok {
            bump_kept("written too recently for its size tier", f.logical_bytes);
            block_both(&mut sha_blocked, &mut ino_blocked);
            continue;
        }
        if held.contains(&f.rel_path) {
            bump_kept("fetched back within refetch_hold_hours", f.logical_bytes);
            block_both(&mut sha_blocked, &mut ino_blocked);
            continue;
        }

        let cand = Candidate {
            path: f.rel_path.clone(),
            bytes: f.logical_bytes,
            private_bytes: f.private_bytes,
            sha256: sha.clone(),
            blake3: h.blake3.clone(),
            mtime_ns: f.mtime_ns,
            ctime_ns: f.ctime_ns,
            ino: f.ino,
            dev: f.dev,
            mode: f.mode,
            age_secs: age,
            key: loc.object_key,
            stored_bytes: loc.stored_bytes,
            encoding: loc.encoding,
            member: loc.member,
            pack_offset: loc.pack_offset,
            pack_length: loc.pack_length,
            pack_codec: loc.pack_codec,
            gdrive_profile: loc.gdrive_profile,
            storage_class: loc.storage_class,
            clone_group: None,
        };

        if f.private_bytes == 0 && f.logical_bytes > 0 {
            clone_elig.entry(sha).or_default().push((cand, ino_key, f.nlink));
        } else if f.nlink > 1 && f.logical_bytes > 0 {
            hardlink_elig.entry(ino_key).or_default().push(cand);
        } else {
            let sc = score_for(f.private_bytes, age);
            let pkey = cand.path.clone();
            units.push((sc, pkey, vec![cand]));
        }
    }

    let mut clone_groups_count = 0usize;
    let clone_reason = "shares every block with a clone (removal frees nothing)";

    for (sha, entries) in clone_elig {
        let links_complete = entries.iter().all(|(_, ik, nl)| {
            *nl <= 1 || (!ino_blocked.contains(ik) && ino_total.get(ik).copied().unwrap_or(0) == *nl)
        });
        let same_size = sha_sizes.get(&sha).map(|s| s.len() == 1).unwrap_or(false);
        if !cfg.budget.allow_clone_groups
            || sha_blocked.contains(&sha)
            || entries.len() < 2
            || !same_size
            || !links_complete
        {
            for (c, _, _) in entries {
                bump_kept(clone_reason, c.bytes);
            }
            continue;
        }
        let mut members: Vec<Candidate> = entries.into_iter().map(|(c, _, _)| c).collect();
        members.sort_by(|a, b| a.path.cmp(&b.path));
        let group_bytes = members[0].bytes;
        let group_age = members
            .iter()
            .map(|c| c.age_secs)
            .fold(f64::INFINITY, f64::min);
        let gid = format!("clone:{sha}");
        let last = members.len() - 1;
        for (i, c) in members.iter_mut().enumerate() {
            c.clone_group = Some(gid.clone());
            c.private_bytes = if i == last { group_bytes } else { 0 };
        }
        let first_p = members[0].path.clone();
        units.push((score_for(group_bytes, group_age), first_p, members));
        clone_groups_count += 1;
    }

    for (ik, mut members) in hardlink_elig {
        let nl = ino_nlink.get(&ik).copied().unwrap_or(1);
        if ino_blocked.contains(&ik)
            || ino_total.get(&ik).copied().unwrap_or(0) != nl
            || members.len() as u64 != nl
        {
            for c in members {
                bump_kept(clone_reason, c.bytes);
            }
            continue;
        }
        members.sort_by(|a, b| a.path.cmp(&b.path));
        let gb = if members[0].private_bytes > 0 {
            members[0].bytes.min(members[0].private_bytes)
        } else {
            members[0].bytes
        };
        let group_age = members
            .iter()
            .map(|c| c.age_secs)
            .fold(f64::INFINITY, f64::min);
        let gid = format!("hardlink:{}:{}", ik.0, ik.1);
        let last = members.len() - 1;
        for (i, c) in members.iter_mut().enumerate() {
            c.clone_group = Some(gid.clone());
            c.private_bytes = if i == last { gb } else { 0 };
        }
        let first_p = members[0].path.clone();
        units.push((score_for(gb, group_age), first_p, members));
        clone_groups_count += 1;
    }

    units.sort_by(|a, b| {
        a.0.partial_cmp(&b.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
    });

    let mut all_cands: Vec<Candidate> = units.into_iter().flat_map(|(_, _, m)| m).collect();
    let plannable_files = all_cands.len();
    let plannable_private_bytes: u64 = all_cands.iter().map(|c| c.private_bytes).sum();
    if limit > 0 && all_cands.len() > limit {
        all_cands.truncate(limit);
    }

    let cap = cfg.budget.hot_cap_bytes.as_u64();
    let low = cfg.budget.low_water_bytes.as_u64();
    let mc_phys = if cfg.budget.count_mount_cache {
        let mounts = list_mount_points_nowait();
        dir_sparse_usage(
            &cfg.cache_dir_path(root),
            cfg.scan.tiny_file_delayed_alloc_bytes.as_u64(),
            &mounts,
        )
        .1
    } else {
        0
    };
    let used_effective = scan.total_private_bytes.saturating_add(mc_phys);
    let need = if used_effective > cap {
        used_effective.saturating_sub(low)
    } else {
        0
    };

    Ok(PlanReport {
        drive: cfg.drive.name.clone(),
        hot_cap_bytes: cap,
        low_water_bytes: low,
        used_private_bytes: used_effective,
        need_to_free_bytes: need,
        plannable_files,
        plannable_private_bytes,
        plannable_clone_groups: clone_groups_count,
        candidates: all_cands,
        kept_bytes_by_reason: kept,
        unreadable_paths: scan.excluded.unreadable,
    })
}

// ---------- Transactional WAL Eviction ----------

#[derive(Clone, Debug, Serialize)]
pub struct OffloadedRow {
    pub path: String,
    pub bytes: u64,
    pub freed_bytes: u64,
    pub key: String,
    pub encoding: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RefusedRow {
    pub path: String,
    pub why: String,
}

struct StagedMember {
    cand: Candidate,
    abs: PathBuf,
    staged: PathBuf,
    stub: PathBuf,
    tmp_stub: Option<PathBuf>,
    stub_body: OffloadStub,
}

fn infer_http_error_status(msg: &str) -> u16 {
    let low = msg.to_ascii_lowercase();
    if low.contains("429") || low.contains("too many requests") || low.contains("slowdown") {
        429
    } else if low.contains("500")
        || low.contains("502")
        || low.contains("503")
        || low.contains("504")
        || low.contains("internal server error")
        || low.contains("service unavailable")
        || low.contains("bad gateway")
    {
        503
    } else {
        0
    }
}

fn rollback_staged(items: &[StagedMember], stubs_placed: &[PathBuf]) {
    for s in stubs_placed.iter().rev() {
        if let Ok(m) = fs::symlink_metadata(s) {
            if !m.file_type().is_symlink() {
                let _ = fs::remove_file(s);
            }
        }
    }
    for it in items.iter().rev() {
        if let Some(ref tmp) = it.tmp_stub {
            let _ = fs::remove_file(tmp);
        }
        if let Ok(staged_md) = fs::symlink_metadata(&it.staged) {
            if !staged_md.file_type().is_symlink() {
                match crate::apfs::place_file_no_clobber(&it.staged, &it.abs) {
                    Ok(true) => {}
                    Ok(false) => {
                        // Target path already exists (restored by concurrent pull or rewritten by user);
                        // never clobber `abs`, and remove redundant staged copy so it cannot leak SSD space.
                        let _ = fs::remove_file(&it.staged);
                    }
                    Err(_) => {}
                }
            }
        }
    }
}

pub fn evict_batch(
    root: &Path,
    cfg: &SwapConfig,
    batch: &[Candidate],
    remote_sizes: &HashMap<String, u64>,
) -> std::result::Result<Vec<OffloadedRow>, String> {
    evict_batch_inner(root, cfg, batch, remote_sizes, true)
}

fn apfs_meta_pool() -> Option<rayon::ThreadPool> {
    let threads = if cfg!(target_os = "macos") {
        num_cpus::get().clamp(2, 6)
    } else {
        num_cpus::get().clamp(2, 8)
    };
    rayon::ThreadPoolBuilder::new().num_threads(threads).build().ok()
}

/// Eviction issues per-stub `fsync(2)` calls; on macOS APFS, 4 threads avoids the APFS
/// transaction-flush lock contention that appears at 6+ concurrent `fsync` writers.
fn apfs_evict_pool() -> Option<rayon::ThreadPool> {
    let threads = if cfg!(target_os = "macos") {
        4
    } else {
        num_cpus::get().clamp(2, 8)
    };
    rayon::ThreadPoolBuilder::new().num_threads(threads).build().ok()
}

/// Fast lexical + cached-parent `safe_rel_path` for pull batches whose parent directories have
/// already been verified symlink-free and created on disk. Still checks leaf `dest` for symlinks.
fn safe_rel_path_cached(
    root: &Path,
    rel: &str,
    verified_parents: &HashSet<PathBuf>,
) -> Option<(String, PathBuf)> {
    if rel.is_empty()
        || crate::apfs::has_invalid_rel_chars(rel)
        || rel.starts_with('/')
        || crate::apfs::has_invalid_root_colon_prefix(rel)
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
    let parts: Vec<&str> = norm.split('/').collect();
    if parts.iter().any(|seg| matches!(*seg, "" | "." | "..")) {
        return None;
    }
    let mut cur = root.to_path_buf();
    for seg in &parts[..parts.len() - 1] {
        cur.push(seg);
    }
    if !verified_parents.contains(&cur) {
        return safe_rel_path(root, rel);
    }
    cur.push(parts[parts.len() - 1]);
    Some((parts.join("/"), cur))
}

fn validate_safe_rel_with_cache(
    root: &Path,
    rel: &str,
    checked_dirs: &mut HashSet<PathBuf>,
) -> Option<PathBuf> {
    if rel.is_empty()
        || crate::apfs::has_invalid_rel_chars(rel)
        || rel.starts_with('/')
        || crate::apfs::has_invalid_root_colon_prefix(rel)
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
    let parts: Vec<&str> = norm.split('/').collect();
    if parts.iter().any(|seg| matches!(*seg, "" | "." | "..")) {
        return None;
    }
    if !checked_dirs.contains(root) {
        if fs::symlink_metadata(root).ok()?.file_type().is_symlink() {
            return None;
        }
        checked_dirs.insert(root.to_path_buf());
    }
    let mut cur = root.to_path_buf();
    for seg in &parts[..parts.len() - 1] {
        cur.push(seg);
        if !checked_dirs.contains(&cur) {
            if let Ok(md) = fs::symlink_metadata(&cur) {
                if md.file_type().is_symlink() {
                    return None;
                }
            }
            if !is_writable(&cur) {
                return None;
            }
            checked_dirs.insert(cur.clone());
        }
    }
    cur.push(parts[parts.len() - 1]);
    if parts.len() == 1 && !is_writable(root) {
        return None;
    }
    Some(cur)
}

fn evict_batch_inner(
    root: &Path,
    cfg: &SwapConfig,
    batch: &[Candidate],
    remote_sizes: &HashMap<String, u64>,
    rehash_bytes: bool,
) -> std::result::Result<Vec<OffloadedRow>, String> {
    let is_group = batch.len() > 1;
    // Fast pre-check remote sizes and validate each unique parent directory ONCE for symlinks & writability.
    let mut checked_dirs: HashSet<PathBuf> = HashSet::new();
    let mut resolved: Vec<(&Candidate, PathBuf)> = Vec::with_capacity(batch.len());
    for c in batch {
        if crate::archive::validate_logical_rel_path(&c.path).is_err() {
            let why = format!("logical path {:?} is invalid or escaping; refusing eviction", c.path);
            return Err(if is_group {
                format!("clone group member {}: {why}", c.path)
            } else {
                why
            });
        }
        if crate::archive::validate_strict_remote_key(&c.key).is_err() {
            let why = format!("remote key {:?} is invalid or escaping; refusing eviction", c.key);
            return Err(if is_group {
                format!("clone group member {}: {why}", c.path)
            } else {
                why
            });
        }
        let Some(&listed) = remote_sizes.get(&c.key) else {
            let why = format!("object {} is not listed in the bucket", c.key);
            return Err(if is_group {
                format!("clone group member {}: {why}", c.path)
            } else {
                why
            });
        };
        if c.stored_bytes > 0 && listed != c.stored_bytes {
            let why = format!(
                "object {} is {listed} bytes in bucket, expected {}",
                c.key, c.stored_bytes
            );
            return Err(if is_group {
                format!("clone group member {}: {why}", c.path)
            } else {
                why
            });
        }
        let Some(abs) = validate_safe_rel_with_cache(root, &c.path, &mut checked_dirs) else {
            let why = "path escapes root, traverses symlink, or parent folder is read-only";
            return Err(if is_group {
                format!("clone group member {}: {why}", c.path)
            } else {
                why.into()
            });
        };
        resolved.push((c, abs));
    }

    let tx_id = format!(
        "tx-{}-{}",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let ts_now = now_iso();
    let suffix = &cfg.drive.stub_suffix;
    let journal_path = cfg.journal_file_path(root);
    let pid = std::process::id();
    let bucket_name = &cfg.backend.bucket;
    let hash_buf = cfg.hash.buffer_bytes.as_usize();

    // Phase 0 (read-only): verify every member and precompute deterministic staged & tmp_stub paths
    // WITHOUT mutating the filesystem yet so WAL `offload-prepare` is written strictly ahead of any move.
    struct PlannedMember {
        cand: Candidate,
        abs: PathBuf,
        staged: PathBuf,
        stub: PathBuf,
        tmp_stub: PathBuf,
        stub_body: OffloadStub,
        stat_id: (u64, u64, u64, i128),
    }

    let verify_one = |(idx, (c, abs)): (usize, (&Candidate, PathBuf))| -> std::result::Result<PlannedMember, String> {
        let st = if rehash_bytes {
            let mut file = open_nofollow_readonly(&abs).map_err(|e| format!("unreadable: {e}"))?;
            let st0 = file.metadata().map_err(|e| format!("fstat failed: {e}"))?;
            if !st0.is_file() {
                return Err("not a regular file".into());
            }
            if st0.size() != c.bytes
                || mtime_ns(&st0) != c.mtime_ns
                || (c.ctime_ns != 0 && ctime_ns(&st0) != c.ctime_ns)
                || st0.ino() != c.ino
                || st0.dev() != c.dev
            {
                return Err("changed since hashed".into());
            }
            let got_sha = sha256_file_fast(&mut file, hash_buf)
                .map_err(|e| format!("hash read failed: {e}"))?;
            if got_sha != c.sha256 {
                return Err("bytes changed since hashed".into());
            }
            let st1 = file.metadata().map_err(|e| format!("fstat failed: {e}"))?;
            if stat_identity_strict(&st1) != stat_identity_strict(&st0) {
                return Err("changed while verified".into());
            }
            st1
        } else {
            let st0 = fs::symlink_metadata(&abs).map_err(|e| format!("lstat failed: {e}"))?;
            if st0.file_type().is_symlink() || !st0.is_file() {
                return Err("not a regular file".into());
            }
            if st0.size() != c.bytes
                || mtime_ns(&st0) != c.mtime_ns
                || (c.ctime_ns != 0 && ctime_ns(&st0) != c.ctime_ns)
                || st0.ino() != c.ino
                || st0.dev() != c.dev
            {
                return Err("changed since hashed".into());
            }
            st0
        };

        let stub = stub_path_for(&abs, suffix);
        let tmp_stub =
            unique_stub_tmp_path(&stub).map_err(|e| format!("cannot plan temp stub: {e}"))?;
        let fname = abs.file_name().and_then(|s| s.to_str()).unwrap_or("file");
        let staged = abs.with_file_name(format!(".{fname}.evicting.{pid}.{idx}"));

        let location_desc = match cfg.backend.kind {
            crate::config::BackendKind::Local => "local remote storage",
            crate::config::BackendKind::Gdrive => "Google Drive remote storage",
            _ => "remote object storage",
        };
        let stub_body = OffloadStub {
            stub_version: 1,
            offloaded: format!(
                "The bytes of this file are offloaded to {location_desc}, verified by sha256. Restore it with: swapdrive pull {}",
                crate::error::shell_quote_path(&c.path)
            ),
            path: c.path.clone(),
            bytes: c.bytes,
            sha256: c.sha256.clone(),
            blake3: c.blake3.clone(),
            mtime_ns: Some(c.mtime_ns),
            mode: Some(c.mode),
            key: c.key.clone(),
            manifest_sha256: None,
            encoding: c.encoding.clone(),
            gdrive_profile: c.gdrive_profile.clone(),
            member: c.member.clone(),
            pack_offset: c.pack_offset,
            pack_length: c.pack_length,
            pack_codec: c.pack_codec.clone(),
            offloaded_at: Some(ts_now.clone()),
            bucket: Some(bucket_name.clone()),
            dataset_id: None,
            storage_class: c.storage_class.clone(),
        };
        Ok(PlannedMember {
            cand: c.clone(),
            abs,
            staged,
            stub,
            tmp_stub,
            stub_body,
            stat_id: stat_identity(&st),
        })
    };

    let pool = if resolved.len() >= 16 { apfs_evict_pool() } else { None };
    let plan_results: Vec<std::result::Result<PlannedMember, String>> = match &pool {
        Some(p) => p.install(|| resolved.into_par_iter().enumerate().map(verify_one).collect()),
        None => resolved.into_iter().enumerate().map(verify_one).collect(),
    };
    let mut planned_items: Vec<PlannedMember> = Vec::with_capacity(plan_results.len());
    for res in plan_results {
        planned_items.push(res?);
    }

    // 1. Durable fsynced WAL `offload-prepare` STRICTLY BEFORE moving any file or writing temp stubs.
    let members_json: Vec<serde_json::Value> = planned_items
        .iter()
        .map(|it| {
            serde_json::json!({
                "path": it.cand.path,
                "staged": it.staged.strip_prefix(root).unwrap_or(&it.staged).to_string_lossy().replace('\\', "/"),
                "tmp_stub": it.tmp_stub.strip_prefix(root).unwrap_or(&it.tmp_stub).to_string_lossy().replace('\\', "/"),
                "sha256": it.cand.sha256,
                "bytes": it.cand.bytes,
                "key": it.cand.key,
                "dataset_id": serde_json::Value::Null,
            })
        })
        .collect();
    if let Err(e) = append_journal(
        &journal_path,
        &serde_json::json!({
            "at": ts_now,
            "op": "offload-prepare",
            "tx_id": tx_id,
            "agent": cfg.drive.agent,
            "members": members_json,
        }),
    ) {
        return Err(format!("cannot write WAL offload-prepare: {e}"));
    }

    // 2a. Stage real files (`abs -> staged`) and write unique temp stubs (covered by WAL above).
    let stage_one = |pm: PlannedMember| -> (Option<StagedMember>, Option<String>) {
        if let Err(e) = fs::rename(&pm.abs, &pm.staged) {
            return (None, Some(format!("stage rename failed: {e}")));
        }
        let moved_st = fs::symlink_metadata(&pm.staged).map_err(|e| e.to_string());
        if moved_st.as_ref().map(stat_identity).ok() != Some(pm.stat_id) {
            let sm = StagedMember {
                cand: pm.cand,
                abs: pm.abs,
                staged: pm.staged,
                stub: pm.stub,
                tmp_stub: None,
                stub_body: pm.stub_body,
            };
            return (Some(sm), Some("replaced concurrently during rename".into()));
        }
        if let Err(e) = write_unique_stub_tmp_at(&pm.tmp_stub, &pm.stub_body) {
            let sm = StagedMember {
                cand: pm.cand,
                abs: pm.abs,
                staged: pm.staged,
                stub: pm.stub,
                tmp_stub: Some(pm.tmp_stub),
                stub_body: pm.stub_body,
            };
            return (Some(sm), Some(format!("cannot write temp stub: {e}")));
        }
        (
            Some(StagedMember {
                cand: pm.cand,
                abs: pm.abs,
                staged: pm.staged,
                stub: pm.stub,
                tmp_stub: Some(pm.tmp_stub),
                stub_body: pm.stub_body,
            }),
            None,
        )
    };
    let stage_results: Vec<(Option<StagedMember>, Option<String>)> = match &pool {
        Some(p) => p.install(|| planned_items.into_par_iter().map(stage_one).collect()),
        None => planned_items.into_iter().map(stage_one).collect(),
    };
    let mut staged_items: Vec<StagedMember> = Vec::with_capacity(stage_results.len());
    let mut first_err: Option<String> = None;
    for (sm_opt, err_opt) in stage_results {
        if let Some(sm) = sm_opt {
            staged_items.push(sm);
        }
        if first_err.is_none() {
            if let Some(e) = err_opt {
                first_err = Some(e);
            }
        }
    }
    if let Some(why) = first_err {
        rollback_staged(&staged_items, &[]);
        let all_restored = staged_items
            .iter()
            .all(|it| fs::symlink_metadata(&it.staged).is_err());
        if all_restored {
            let _ = append_journal(
                &journal_path,
                &serde_json::json!({"at": now_iso(), "op": "offload-rollback", "tx_id": tx_id, "reason": why}),
            );
        }
        return Err(why);
    }

    // Issue ONE ordered APFS volume barrier (per `man 2 fcntl` F_BARRIERFSYNC) after all Phase 1
    // temp stubs have been `fsync(2)`'d, strictly BEFORE Phase 2 renames any stub into place.
    #[cfg(target_os = "macos")]
    if let Some(first_parent) = staged_items.first().and_then(|it| it.stub.parent()) {
        if let Err(e) = fsync_dir(first_parent) {
            rollback_staged(&staged_items, &[]);
            let all_restored = staged_items
                .iter()
                .all(|it| fs::symlink_metadata(&it.staged).is_err());
            if all_restored {
                let _ = append_journal(
                    &journal_path,
                    &serde_json::json!({"at": now_iso(), "op": "offload-rollback", "tx_id": tx_id, "reason": format!("stub write barrier failed: {e}")}),
                );
            }
            return Err(format!("stub write barrier failed: {e}"));
        }
    }

    // 2. Atomically move unique temp stubs into final `<file>.offloaded` (parallelized on APFS-tuned pool).
    let place_one = |it: &mut StagedMember| -> std::result::Result<PathBuf, String> {
        if let Ok(sm) = fs::symlink_metadata(&it.stub) {
            if sm.file_type().is_symlink() {
                return Err("refused symlinked stub target".into());
            }
        }
        let tmp = it.tmp_stub.take().unwrap();
        if let Err(e) = fs::rename(&tmp, &it.stub) {
            it.tmp_stub = Some(tmp);
            return Err(format!("cannot place stub: {e}"));
        }
        Ok(it.stub.clone())
    };
    let place_results: Vec<std::result::Result<PathBuf, String>> = match &pool {
        Some(p) => p.install(|| staged_items.par_iter_mut().map(place_one).collect()),
        None => staged_items.iter_mut().map(place_one).collect(),
    };
    let mut stubs_placed: Vec<PathBuf> = Vec::with_capacity(place_results.len());
    let mut parents_to_sync: HashSet<PathBuf> = HashSet::new();
    let mut place_err: Option<String> = None;
    for r in place_results {
        match r {
            Ok(sp) => {
                if let Some(parent) = sp.parent() {
                    parents_to_sync.insert(parent.to_path_buf());
                }
                stubs_placed.push(sp);
            }
            Err(e) if place_err.is_none() => place_err = Some(e),
            Err(_) => {}
        }
    }
    if let Some(why) = place_err {
        rollback_staged(&staged_items, &stubs_placed);
        let _ = append_journal(
            &journal_path,
            &serde_json::json!({"at": now_iso(), "op": "offload-rollback", "tx_id": tx_id, "reason": why}),
        );
        return Err(why);
    }
    for parent in &parents_to_sync {
        let _ = fsync_dir(parent);
    }

    // 3. Log per-file `offload` rows in one fsynced WAL batch BEFORE unlinking staged payload bytes.
    let offload_rows: Vec<serde_json::Value> = staged_items
        .iter()
        .map(|it| {
            serde_json::json!({
                "at": it.stub_body.offloaded_at,
                "op": "offload",
                "tx_id": tx_id,
                "agent": cfg.drive.agent,
                "path": it.cand.path,
                "bytes": it.cand.bytes,
                "sha256": it.cand.sha256,
                "key": it.cand.key,
                "encoding": it.cand.encoding,
                "member": it.cand.member,
            })
        })
        .collect();
    if let Err(e) = append_journal_batch(&journal_path, &offload_rows) {
        rollback_staged(&staged_items, &stubs_placed);
        let _ = append_journal(
            &journal_path,
            &serde_json::json!({"at": now_iso(), "op": "offload-rollback", "tx_id": tx_id, "reason": e.to_string()}),
        );
        return Err(format!("cannot write WAL offload row: {e}"));
    }

    // 4. Inspect ATTR_CMNEXT_PRIVATESIZE right before unlink so external APFS clones/snapshots report 0 freed.
    let tiny = cfg.scan.tiny_file_delayed_alloc_bytes.as_u64();
    let unlink_one = |it: &StagedMember| -> (OffloadedRow, bool) {
        let (freed, unlinked_ok) = match fs::symlink_metadata(&it.staged) {
            Ok(md) => {
                let b = if md.nlink() > 1 {
                    0
                } else {
                    private_bytes(&it.staged, &md, tiny)
                };
                match fs::remove_file(&it.staged) {
                    Ok(()) => (b, true),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (0, true),
                    Err(_) => (0, false),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (0, true),
            Err(_) => (0, false),
        };
        (
            OffloadedRow {
                path: it.cand.path.clone(),
                bytes: it.cand.bytes,
                freed_bytes: freed,
                key: it.cand.key.clone(),
                encoding: it.cand.encoding.clone(),
            },
            unlinked_ok,
        )
    };
    let unlink_results: Vec<(OffloadedRow, bool)> = match &pool {
        Some(p) => p.install(|| staged_items.par_iter().map(unlink_one).collect()),
        None => staged_items.iter().map(unlink_one).collect(),
    };
    let all_unlinked = unlink_results.iter().all(|(_, ok)| *ok);
    let rows: Vec<OffloadedRow> = unlink_results.into_iter().map(|(r, _)| r).collect();

    let total_freed: u64 = rows.iter().map(|r| r.freed_bytes).sum();
    // Only mark `offload-commit` once every staged `.evicting` copy is confirmed unlinked;
    // otherwise leave the WAL transaction open so `reconcile_journal` finishes cleanup later.
    if all_unlinked {
        let _ = append_journal(
            &journal_path,
            &serde_json::json!({
                "at": now_iso(),
                "op": "offload-commit",
                "tx_id": tx_id,
                "freed_bytes": total_freed,
            }),
        );
    }

    Ok(rows)
}

fn iter_batches(cands: &[Candidate]) -> Vec<&[Candidate]> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < cands.len() {
        if let Some(ref grp) = cands[i].clone_group {
            let mut j = i + 1;
            while j < cands.len() && cands[j].clone_group.as_deref() == Some(grp.as_str()) {
                j += 1;
            }
            out.push(&cands[i..j]);
            i = j;
        } else {
            out.push(&cands[i..i + 1]);
            i += 1;
        }
    }
    out
}

// ---------- Push (Hash -> Upload -> Verify -> Optional Evict) ----------

#[derive(Clone, Debug, Serialize)]
pub struct PushReport {
    pub drive: String,
    pub execute: bool,
    pub evict: bool,
    pub matched_files: usize,
    pub skipped_keep_local: usize,
    pub hashed_files: usize,
    pub reused_hashes: usize,
    pub skipped_secret_or_sqlite: usize,
    pub deduped_in_batch: usize,
    pub uploaded_objects: usize,
    pub uploaded_bytes: u64,
    #[serde(default)]
    pub would_upload_objects: usize,
    #[serde(default)]
    pub would_upload_bytes: u64,
    pub packed_files: usize,
    pub already_remote: usize,
    #[serde(default)]
    pub would_evict: Vec<String>,
    pub evict_offloaded: Vec<OffloadedRow>,
    pub evict_refused: Vec<RefusedRow>,
    pub failed: Vec<RefusedRow>,
    pub elapsed_ms: f64,
}

pub(crate) fn remote_key_for(cfg: &SwapConfig, rel_path: &str, sha256: &str) -> String {
    let pfx = cfg.normalized_prefix();
    match cfg.layout.mode {
        LayoutMode::Readable | LayoutMode::Hybrid => format!("{pfx}{rel_path}"),
        LayoutMode::Cas => {
            if cfg.layout.cas_prefix_shard == 2 && sha256.len() >= 2 {
                format!("{pfx}cas/{}/{sha256}", &sha256[..2])
            } else {
                format!("{pfx}cas/{sha256}")
            }
        }
        LayoutMode::CasNamed => {
            let fname = Path::new(rel_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("object");
            let short = &sha256[..16.min(sha256.len())];
            format!("{pfx}{short}/{fname}")
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_push(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    execute: bool,
    evict: bool,
    force_pack: bool,
    force_evict_keep: bool,
    skip_keep: bool,
    create_only: bool,
) -> Result<PushReport> {
    run_push_inner(
        root,
        cfg,
        targets,
        execute,
        evict,
        force_pack,
        force_evict_keep,
        skip_keep,
        false,
        false,
        false,
        create_only,
    )
    .await
}

/// Reconcile any interrupted `upload-intent` journal records against the remote bucket (RO `HEAD`).
/// If a remote object was durably uploaded before a crash and never recorded in SQLite `remote_index`,
/// this backfills `remote_index` so retries never duplicate uploads or leave billed objects untracked.
pub async fn reconcile_upload_intents(
    root: &Path,
    cfg: &SwapConfig,
    dry_run: bool,
) -> Result<Vec<ReconcileAction>> {
    let journal_path = cfg.journal_file_path(root);
    let intents = pending_upload_intents(&journal_path)?;
    let mp_aborts = pending_multipart_aborts(&journal_path)?;
    if intents.is_empty() && mp_aborts.is_empty() {
        return Ok(Vec::new());
    }
    let mut actions = Vec::with_capacity(intents.len() + mp_aborts.len());

    if !intents.is_empty() {
        let client = RemoteClient::connect_ro(root, cfg)?;
        let mut db = if !dry_run {
            Some(StateDb::open(&cfg.state_dir_path(root))?)
        } else {
            None
        };

        for intent in intents {
            // Never convert a crashed `FailConflict` intent into a committed/indexed remote record:
            // we cannot tell whether we or a peer created the object at that logical key.
            if intent.conflict_policy.as_deref() == Some("fail_conflict") {
                if !dry_run {
                    append_journal(
                        &journal_path,
                        &serde_json::json!({
                            "at": now_iso(),
                            "op": "upload-abort",
                            "tx_id": intent.tx_id,
                            "object_key": intent.object_key,
                            "reason": "fail_conflict_intent_not_recovered",
                            "reconciled": true,
                        }),
                    )?;
                }
                actions.push(ReconcileAction {
                    tx_id: intent.tx_id,
                    action: if dry_run {
                        "would_abort_fail_conflict"
                    } else {
                        "upload_fail_conflict_aborted"
                    }
                    .into(),
                    members: intent.members.len(),
                });
                continue;
            }

            let head_res = client.head_with_sha256(&intent.object_key).await;
            let (head_obj, meta_sha) = match head_res {
                Ok(Some((obj, msha))) => (Some(obj), msha),
                Ok(None) => (None, None),
                Err(_) => {
                    // Transient network/HEAD failure: keep intent pending rather than aborting or blocking push.
                    actions.push(ReconcileAction {
                        tx_id: intent.tx_id,
                        action: "head_error_pending".into(),
                        members: intent.members.len(),
                    });
                    continue;
                }
            };

            let expected_sha = intent
                .members
                .first()
                .and_then(|m| m.pack_sha256.as_deref().or(Some(m.sha256.as_str())))
                .unwrap_or("");
            let mut verified_mode: Option<&'static str> = None;
            if let Some(ref obj) = head_obj {
                let meta_ok = meta_sha
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case(expected_sha))
                    .unwrap_or(true);
                if obj.size == intent.expected_stored_bytes && !expected_sha.is_empty() && meta_ok {
                    // Always cryptographically verify exact remote bytes via streaming readback so
                    // mutable metadata headers or CAS key substrings can never mask corrupt bytes.
                    if let Ok((got_sha, got_len)) = client
                        .readback_sha256(&intent.object_key, Some(obj.size))
                        .await
                    {
                        if got_sha.eq_ignore_ascii_case(expected_sha)
                            && got_len == intent.expected_stored_bytes
                        {
                            let is_cas = intent
                                .is_cas_key
                                .unwrap_or_else(|| intent.object_key.contains(expected_sha));
                            verified_mode = Some(if is_cas {
                                "reconcile_cas_readback"
                            } else {
                                "reconcile_readback"
                            });
                        }
                    }
                }
            }

            if let Some(vmode) = verified_mode {
                let recovered_profile = head_obj
                    .as_ref()
                    .and_then(|o| o.gdrive_profile.clone());
                let recovered_sc = head_obj
                    .as_ref()
                    .and_then(|o| o.storage_class.clone());
                let stored = head_obj
                    .map(|o| o.size)
                    .unwrap_or(intent.expected_stored_bytes);
                if !dry_run {
                    let ts = now_iso();
                    let recs: Vec<RemoteRecord> = intent
                        .members
                        .iter()
                        .map(|m| RemoteRecord {
                            object_key: intent.object_key.clone(),
                            rel_path: Some(m.rel_path.clone()),
                            sha256: m.sha256.clone(),
                            blake3: m.blake3.clone(),
                            bytes: m.bytes,
                            stored_bytes: stored,
                            encoding: m.encoding.clone(),
                            member: m.member.clone(),
                            pack_sha256: m.pack_sha256.clone(),
                            pack_offset: m.pack_offset,
                            pack_length: m.pack_length,
                            pack_codec: m.pack_codec.clone(),
                            gdrive_profile: recovered_profile.clone(),
                            storage_class: recovered_sc.clone(),
                            verified_at: ts.clone(),
                            verify_mode: vmode.into(),
                        })
                        .collect();
                    if let Some(ref mut d) = db {
                        d.prepare_remote_backend(&cfg.backend_identity_key(root))?;
                        d.upsert_remotes(&recs)?;
                    }
                    append_journal(
                        &journal_path,
                        &serde_json::json!({
                            "at": ts,
                            "op": "upload-commit",
                            "tx_id": intent.tx_id,
                            "object_key": intent.object_key,
                            "verify_mode": vmode,
                            "reconciled": true,
                        }),
                    )?;
                }
                actions.push(ReconcileAction {
                    tx_id: intent.tx_id,
                    action: if dry_run {
                        "would_recover_upload"
                    } else {
                        "upload_recovered"
                    }
                    .into(),
                    members: intent.members.len(),
                });
            } else {
                if !dry_run {
                    append_journal(
                        &journal_path,
                        &serde_json::json!({
                            "at": now_iso(),
                            "op": "upload-abort",
                            "tx_id": intent.tx_id,
                            "object_key": intent.object_key,
                            "reconciled": true,
                        }),
                    )?;
                }
                actions.push(ReconcileAction {
                    tx_id: intent.tx_id,
                    action: if dry_run {
                        "would_abort_upload"
                    } else {
                        "upload_aborted"
                    }
                    .into(),
                    members: intent.members.len(),
                });
            }
        }
    }

    if !mp_aborts.is_empty() {
        let rw_client = if !dry_run {
            RemoteClient::connect_rw(root, cfg).ok()
        } else {
            None
        };
        for mp in mp_aborts {
            if dry_run {
                actions.push(ReconcileAction {
                    tx_id: format!("mp-{}", &mp.upload_id[..12.min(mp.upload_id.len())]),
                    action: "would_abort_multipart".into(),
                    members: 1,
                });
                continue;
            }
            if let Some(ref cli) = rw_client {
                match cli.abort_multipart_by_id(&mp.object_key, &mp.upload_id).await {
                    Ok(()) => {
                        let _ = append_journal(
                            &journal_path,
                            &serde_json::json!({
                                "at": now_iso(),
                                "op": "multipart-abort-resolved",
                                "object_key": mp.object_key,
                                "upload_id": mp.upload_id,
                                "reconciled": true,
                            }),
                        );
                        actions.push(ReconcileAction {
                            tx_id: format!("mp-{}", &mp.upload_id[..12.min(mp.upload_id.len())]),
                            action: "multipart_aborted".into(),
                            members: 1,
                        });
                    }
                    Err(_) => {
                        actions.push(ReconcileAction {
                            tx_id: format!("mp-{}", &mp.upload_id[..12.min(mp.upload_id.len())]),
                            action: "multipart_abort_pending".into(),
                            members: 1,
                        });
                    }
                }
            }
        }
    }
    Ok(actions)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_push_inner(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    execute: bool,
    evict: bool,
    force_pack: bool,
    force_evict_keep: bool,
    skip_keep: bool,
    only_mirror_policy: bool,
    record_mirror_all: bool,
    already_locked: bool,
    force_create_only: bool,
) -> Result<PushReport> {
    let t0 = Instant::now();
    if execute && cfg.is_stop_present(root) {
        return Err(SwapError::stopped(format!(
            "STOP file is present at {}; refusing push",
            cfg.stop_file_display()
        )));
    }
    if force_create_only {
        if cfg.backend.kind == crate::config::BackendKind::Gdrive {
            return Err(SwapError::refused(
                "--create-only is not supported on backend.kind = \"gdrive\" (Google Drive lacks atomic If-None-Match creation)",
            ));
        }
        if cfg.transfer.engine == crate::config::TransferEngine::Rclone {
            return Err(SwapError::refused(
                "--create-only requires transfer.engine = \"native\"",
            ));
        }
    }

    let normalized_targets = normalize_targets(root, targets)?;
    for t in &normalized_targets {
        if t != "." && crate::ops::is_protected_control_path(root, cfg, t) {
            return Err(SwapError::refused(format!(
                "refusing {} on protected control/metadata path {t:?}",
                if record_mirror_all { "sync" } else { "push" }
            )));
        }
    }
    if !record_mirror_all && !only_mirror_policy {
        for t in &normalized_targets {
            if t == "." {
                continue;
            }
            let abs = root.join(t);
            let stub_abs = stub_path_for(&abs, &cfg.drive.stub_suffix);
            let abs_md = crate::ops::check_path_accessible(&abs, t)?;
            let stub_md = crate::ops::check_path_accessible(&stub_abs, t)?;
            if abs_md.is_none() && stub_md.is_none() {
                return Err(SwapError::missing(format!(
                    "no file, directory, or stub at {t}"
                )));
            }
        }
    }
    let lease_scope = if normalized_targets.is_empty() {
        "*".to_string()
    } else {
        normalized_targets.join(",")
    };
    let _lock = if execute && !already_locked {
        Some(acquire_write_lease(
            root,
            cfg,
            if record_mirror_all { "sync" } else { "push" },
            &lease_scope,
        )?)
    } else {
        None
    };

    if execute {
        // Recover any interrupted prior uploads via targeted RO HEAD before checking `remote_index`.
        let _ = reconcile_upload_intents(root, cfg, false).await?;
    }

    let scan = scan_drive_targets(root, cfg, &normalized_targets, true, false, 0)?;
    let mut selected: Vec<ScannedFile> = scan.files;

    let mut db = if execute {
        Some(StateDb::open(&cfg.state_dir_path(root))?)
    } else {
        StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))?
    };

    let policy_guard = {
        let pins = if skip_keep {
            match &db {
                Some(d) => d.pins_list(true)?,
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };
        // Skip pre-upload open-file check here; open files are still checked right before --evict.
        Guard::build_with_open(root, cfg, &pins, false)?
    };

    selected.retain(|f| !policy_guard.is_hardcoded(root, &f.rel_path));
    if only_mirror_policy {
        selected.retain(|f| {
            policy_guard.policy_for(root, &f.rel_path, f.logical_bytes).action
                == PolicyAction::Mirror
        });
    }
    let matched_files = selected.len();

    let mut skipped_keep_local = 0usize;
    if skip_keep {
        let before = selected.len();
        selected.retain(|f| match policy_guard.why_keep_sized(root, &f.rel_path, f.logical_bytes) {
            None => true,
            Some(why) => force_evict_keep && why == "on keep_local",
        });
        skipped_keep_local = before - selected.len();
    }

    let mut cached_hashes: HashMap<String, HashRecord> = HashMap::new();
    if let Some(ref d) = db {
        for h in d.load_all_hashes()? {
            cached_hashes.insert(h.rel_path.clone(), h);
        }
    }

    let want_blake3 = cfg.hash.dual_blake3 || cfg.hash.algorithm == HashAlgorithm::Blake3;
    let buf_bytes = cfg.hash.buffer_bytes.as_usize();
    let custom_secret_re = if cfg.scan.secret_content_regex.trim().is_empty()
        || cfg.scan.secret_content_regex == crate::config::DEFAULT_SECRET_CONTENT_REGEX
    {
        None
    } else {
        Some(crate::config::compile_secret_content_regex(
            &cfg.scan.secret_content_regex,
        )?)
    };
    let secret_scan = if cfg.scan.secret_content_regex.trim().is_empty() {
        SecretContentScan::None
    } else if let Some(ref re) = custom_secret_re {
        SecretContentScan::Custom(re)
    } else {
        SecretContentScan::DefaultLazy
    };
    let secret_max = cfg.scan.secret_content_scan_max_bytes.as_usize();
    let skip_cached = cfg.hash.skip_unchanged_stat;
    let now_s = now_epoch_secs();
    let settle = cfg.budget.settle_seconds as f64;

    let mut reused = 0usize;
    let mut to_hash: Vec<&ScannedFile> = Vec::new();
    let mut ready_hashes: Vec<(&ScannedFile, HashRecord)> = Vec::new();
    let mut failed: Vec<RefusedRow> = scan
        .unreadable_dirs
        .into_iter()
        .map(|(path, why)| RefusedRow {
            path,
            why: format!("cannot read directory: {why}"),
        })
        .collect();

    for f in &selected {
        if skip_cached {
            if let Some(prev) = cached_hashes.get(&f.rel_path) {
                if prev.matches_stat(f.logical_bytes, f.mtime_ns, f.ctime_ns, f.ino, f.dev) {
                    reused += 1;
                    ready_hashes.push((f, prev.clone()));
                    continue;
                }
            }
        }
        if execute && settle > 0.0 && (now_s - f.mtime_secs as f64) < settle {
            failed.push(RefusedRow {
                path: f.rel_path.clone(),
                why: "settling (modified within settle_seconds)".into(),
            });
            continue;
        }
        to_hash.push(f);
    }

    let workers = cfg.effective_workers(cfg.hash.parallel_workers);
    let pool = crate::paths::shared_rayon_pool(workers)?;
    let ts_hash = now_iso();
    let root_pfx = format!("{}/", root.display());
    let root_can_pfx = Some(format!("{}/", policy_guard.drive_paths.root_canon.display()));
    let clean_why = |raw: String| -> String {
        let mut s = raw.replace(&root_pfx, "");
        if let Some(ref cp) = root_can_pfx {
            s = s.replace(cp, "");
        }
        crate::error::redact_sensitive(&s)
    };
    let hashed_results: Vec<std::result::Result<(&ScannedFile, HashRecord), RefusedRow>> = pool
        .install(|| {
            to_hash
                .par_iter()
                .map(|f| {
                    let mut file = open_nofollow_readonly(&f.abs_path).map_err(|e| RefusedRow {
                        path: f.rel_path.clone(),
                        why: clean_why(format!("{e:#}")),
                    })?;
                    let st_before = file.metadata().map_err(|e| RefusedRow {
                        path: f.rel_path.clone(),
                        why: clean_why(format!("{e:#}")),
                    })?;
                    let out = hash_reader_full_fast(
                        &mut file,
                        buf_bytes,
                        want_blake3,
                        secret_scan,
                        secret_max,
                    )
                    .map_err(|e| RefusedRow {
                        path: f.rel_path.clone(),
                        why: clean_why(format!("{e:#}")),
                    })?;
                    let st_after = file.metadata().map_err(|e| RefusedRow {
                        path: f.rel_path.clone(),
                        why: clean_why(format!("{e:#}")),
                    })?;
                    if stat_identity_strict(&st_before) != stat_identity_strict(&st_after) {
                        return Err(RefusedRow {
                            path: f.rel_path.clone(),
                            why: "changed while hashing".into(),
                        });
                    }
                    Ok((
                        *f,
                        HashRecord {
                            rel_path: f.rel_path.clone(),
                            size: st_after.size(),
                            mtime_ns: mtime_ns(&st_after),
                            ctime_ns: ctime_ns(&st_after),
                            ino: st_after.ino(),
                            dev: st_after.dev(),
                            sha256: out.sha256,
                            blake3: out.blake3,
                            is_secret: out.has_secret,
                            is_sqlite: out.is_sqlite,
                            updated_at: ts_hash.clone(),
                        },
                    ))
                })
                .collect()
        });

    let mut new_hash_rows: Vec<HashRecord> = Vec::new();
    for res in hashed_results {
        match res {
            Ok((f, hr)) => {
                new_hash_rows.push(hr.clone());
                ready_hashes.push((f, hr));
            }
            Err(r) => failed.push(r),
        }
    }
    let hashed_count = new_hash_rows.len();
    if execute {
        if let Some(ref mut d) = db {
            d.upsert_hashes(&new_hash_rows)?;
        }
    }

    let mut skipped_sec_sql = scan.excluded.secret_name as usize;
    let mut upload_candidates: Vec<(&ScannedFile, HashRecord)> = Vec::new();
    for (f, hr) in ready_hashes {
        if hr.is_secret || (cfg.scan.skip_sqlite && hr.is_sqlite) {
            skipped_sec_sql += 1;
            continue;
        }
        upload_candidates.push((f, hr));
    }

    let require_exact = matches!(cfg.layout.mode, LayoutMode::Readable);
    let mut already_remote = 0usize;
    let mut deduped_in_batch = 0usize;
    let mut need_upload: Vec<(&ScannedFile, HashRecord)> = Vec::new();
    let mut seen_batch_sha: HashSet<String> = HashSet::new();
    let mut sha_dups: HashMap<String, Vec<(&ScannedFile, HashRecord)>> = HashMap::new();
    let mut remote_map: HashMap<String, RemoteRecord> = HashMap::new();
    let mut per_run_spent = 0u64;
    let run_cap = cfg.transfer.per_run_upload_cap_bytes.as_u64();
    let current_backend_id = cfg.backend_identity_key(root);
    let remote_index_matches_backend = db
        .as_ref()
        .is_some_and(|d| d.remote_matches_backend(&current_backend_id));
    let remote_cap = cfg.transfer.remote_cap_bytes.as_u64();
    let indexed_remote_bytes = if remote_cap > 0 && remote_index_matches_backend {
        match &db {
            Some(d) => d.remote_summary().map(|(_, b)| b).unwrap_or(0),
            None => 0,
        }
    } else {
        0
    };

    for (f, hr) in upload_candidates {
        let existing = if remote_index_matches_backend {
            match &db {
                Some(d) => d.find_remote_for_path_or_sha(&f.rel_path, &hr.sha256, require_exact)?,
                None => None,
            }
        } else {
            None
        };
        if let Some(rec) = existing {
            if rec.bytes == f.logical_bytes {
                already_remote += 1;
                remote_map.insert(f.rel_path.clone(), rec);
                continue;
            }
        }
        if !require_exact && !seen_batch_sha.insert(hr.sha256.clone()) {
            deduped_in_batch += 1;
            sha_dups.entry(hr.sha256.clone()).or_default().push((f, hr));
            continue;
        }
        if run_cap > 0 && per_run_spent.saturating_add(f.logical_bytes) > run_cap {
            if !require_exact {
                seen_batch_sha.remove(&hr.sha256);
            }
            failed.push(RefusedRow {
                path: f.rel_path.clone(),
                why: "deferred by transfer.per_run_upload_cap_bytes".into(),
            });
            continue;
        }
        if remote_cap > 0
            && indexed_remote_bytes
                .saturating_add(per_run_spent)
                .saturating_add(f.logical_bytes)
                > remote_cap
        {
            if !require_exact {
                seen_batch_sha.remove(&hr.sha256);
            }
            failed.push(RefusedRow {
                path: f.rel_path.clone(),
                why: "deferred by transfer.remote_cap_bytes".into(),
            });
            continue;
        }
        per_run_spent = per_run_spent.saturating_add(f.logical_bytes);
        need_upload.push((f, hr));
    }

    let pack_globs = build_globset(&cfg.layout.pack_globs)?;
    let standalone_min = cfg.layout.standalone_min_bytes.as_u64();
    let pack_on = force_pack
        || (cfg.layout.pack_enabled && matches!(cfg.layout.mode, LayoutMode::Hybrid | LayoutMode::Cas));

    let mut standalone_list: Vec<(&ScannedFile, HashRecord)> = Vec::new();
    let mut pack_pool: Vec<(&ScannedFile, HashRecord)> = Vec::new();
    for (f, hr) in need_upload {
        let rule_pack = policy_guard
            .policy_for(root, &f.rel_path, f.logical_bytes)
            .pack;
        let wants_pack = if force_pack {
            true
        } else if let Some(rp) = rule_pack {
            rp
        } else if !pack_on {
            false
        } else if !cfg.layout.pack_globs.is_empty() {
            pack_globs.is_match(&f.rel_path) && f.logical_bytes < standalone_min
        } else {
            f.logical_bytes < standalone_min
        };
        if wants_pack {
            pack_pool.push((f, hr));
        } else {
            standalone_list.push((f, hr));
        }
    }
    if !force_pack && pack_pool.len() < cfg.layout.pack_min_files {
        standalone_list.append(&mut pack_pool);
    }

    if !execute {
        let up_bytes: u64 = standalone_list
            .iter()
            .chain(pack_pool.iter())
            .map(|(f, _)| f.logical_bytes)
            .sum();
        let pack_obj_est = if pack_pool.is_empty() {
            0
        } else {
            let psum: u64 = pack_pool.iter().map(|(f, _)| f.logical_bytes).sum();
            ((psum / cfg.layout.pack_max_bytes.as_u64().max(1)) + 1) as usize
        };
        let planned_objs = standalone_list.len() + pack_obj_est;
        let mut would_evict = Vec::new();
        let mut dry_evict_refused = Vec::new();
        if evict {
            let mut planned_remote: HashSet<&str> =
                remote_map.keys().map(String::as_str).collect();
            for (f, _) in standalone_list.iter().chain(pack_pool.iter()) {
                planned_remote.insert(f.rel_path.as_str());
            }
            for dups in sha_dups.values() {
                for (f, _) in dups {
                    planned_remote.insert(f.rel_path.as_str());
                }
            }
            let pins = match &db {
                Some(d) => d.pins_list(true)?,
                None => Vec::new(),
            };
            let guard = Guard::build(root, cfg, &pins)?;
            for f in &selected {
                if !planned_remote.contains(f.rel_path.as_str()) {
                    continue;
                }
                if let Some(why) = guard.why_keep_sized(root, &f.rel_path, f.logical_bytes) {
                    if !(force_evict_keep && why == "on keep_local") {
                        dry_evict_refused.push(RefusedRow {
                            path: f.rel_path.clone(),
                            why: why.to_string(),
                        });
                        continue;
                    }
                }
                would_evict.push(f.rel_path.clone());
            }
        }
        return Ok(PushReport {
            drive: cfg.drive.name.clone(),
            execute: false,
            evict,
            matched_files,
            skipped_keep_local,
            hashed_files: hashed_count,
            reused_hashes: reused,
            skipped_secret_or_sqlite: skipped_sec_sql,
            deduped_in_batch,
            uploaded_objects: planned_objs,
            uploaded_bytes: up_bytes,
            would_upload_objects: planned_objs,
            would_upload_bytes: up_bytes,
            packed_files: pack_pool.len(),
            already_remote,
            would_evict,
            evict_offloaded: Vec::new(),
            evict_refused: dry_evict_refused,
            failed,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    let client = RemoteClient::connect_rw(root, cfg)?;
    let journal_path = cfg.journal_file_path(root);
    let mut uploaded_objects = 0usize;
    let mut uploaded_bytes = 0u64;
    let mut packed_files = 0usize;
    let mut fresh_remote_sizes: HashMap<String, u64> = HashMap::new();

    // Upload standalone files concurrently using a bounded sliding window and batched SQLite/WAL commits
    // (safe across crashes because `upload-intent` is already durably fsynced ahead of every PUT).
    let standalone_total = standalone_list.len();
    let tuning = client.effective_tuning();
    let max_up_aimd = if cfg.backend.kind == crate::config::BackendKind::Gdrive {
        8
    } else {
        16
    };
    let mut up_aimd = crate::tuner::AdaptiveConcurrency::new(
        cfg.transfer.upload_concurrency == 0,
        tuning.upload_concurrency,
        1,
        max_up_aimd,
    );
    let mut tasks = FuturesUnordered::new();

    let max_run_secs = cfg.transfer.max_run_seconds;
    let mut queued_standalone: Vec<(String, &ScannedFile, HashRecord, String)> = Vec::new();
    let mut intent_rows: Vec<serde_json::Value> = Vec::new();
    let intent_ts = now_iso();
    for (f, hr) in standalone_list {
        if max_run_secs > 0 && t0.elapsed().as_secs() >= max_run_secs {
            if let Some(dups) = sha_dups.remove(&hr.sha256) {
                for (df, _) in dups {
                    failed.push(RefusedRow {
                        path: df.rel_path.clone(),
                        why: "deferred by transfer.max_run_seconds".into(),
                    });
                }
            }
            failed.push(RefusedRow {
                path: f.rel_path.clone(),
                why: "deferred by transfer.max_run_seconds".into(),
            });
            continue;
        }
        let key = remote_key_for(cfg, &f.rel_path, &hr.sha256);
        let tx_id = format!(
            "up-{}-{}",
            std::process::id(),
            &Uuid::new_v4().simple().to_string()[..12]
        );
        let mut members = vec![UploadIntentMember {
            rel_path: f.rel_path.clone(),
            sha256: hr.sha256.clone(),
            blake3: hr.blake3.clone(),
            bytes: f.logical_bytes,
            encoding: "identity".into(),
            member: None,
            pack_sha256: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
        }];
        if let Some(dups) = sha_dups.get(&hr.sha256) {
            for (df, dhr) in dups {
                members.push(UploadIntentMember {
                    rel_path: df.rel_path.clone(),
                    sha256: dhr.sha256.clone(),
                    blake3: dhr.blake3.clone(),
                    bytes: df.logical_bytes,
                    encoding: "identity".into(),
                    member: None,
                    pack_sha256: None,
                    pack_offset: None,
                    pack_length: None,
                    pack_codec: None,
                });
            }
        }
        let want_create_only = force_create_only
            || cfg.layout.write_mode == WriteMode::CreateOnly
            || policy_guard.is_immutable_for(root, &f.rel_path, f.logical_bytes);
        let is_cas_key = matches!(cfg.layout.mode, LayoutMode::Cas | LayoutMode::CasNamed);
        let conflict_policy_label = if !want_create_only {
            "overwrite"
        } else if is_cas_key {
            "verify_cas_idempotent"
        } else {
            "fail_conflict"
        };
        intent_rows.push(serde_json::json!({
            "at": intent_ts,
            "op": "upload-intent",
            "tx_id": tx_id,
            "object_key": key,
            "expected_stored_bytes": f.logical_bytes,
            "conflict_policy": conflict_policy_label,
            "is_cas_key": is_cas_key,
            "members": members,
        }));
        queued_standalone.push((tx_id, f, hr, key));
    }
    if !intent_rows.is_empty() {
        append_journal_batch(&journal_path, &intent_rows)?;
    }

    let mut standalone_iter = queued_standalone.into_iter().peekable();
    let mut standalone_done = 0usize;
    let mut pending_db_recs: Vec<RemoteRecord> = Vec::new();
    let mut upload_journal_done: Vec<serde_json::Value> = Vec::new();
    let mut pending_samples: Vec<(u64, &str, &str, u64, u64, u16)> = Vec::new();
    let provider_tag = cfg.telemetry_provider_name();
    while standalone_iter.peek().is_some() || !tasks.is_empty() {
        while tasks.len() < up_aimd.current() {
            let Some((tx_id, f, hr, key)) = standalone_iter.next() else {
                break;
            };
            let cli = client.clone();
            let abs = f.abs_path.clone();
            let rel = f.rel_path.clone();
            let sha = hr.sha256.clone();
            let b3 = hr.blake3.clone();
            let sz = f.logical_bytes;
            let ctype = content_type_for(cfg, &rel);
            let pinned_prof = policy_guard.gdrive_profile_for(root, &rel, sz);
            let storage_class =
                policy_guard.storage_class_for(root, &rel, sz, cfg.backend.storage_class);
            let want_create_only = force_create_only
                || cfg.layout.write_mode == WriteMode::CreateOnly
                || policy_guard.is_immutable_for(root, &rel, sz);
            let conflict_policy = if !want_create_only {
                ConflictPolicy::Overwrite
            } else if matches!(cfg.layout.mode, LayoutMode::Cas | LayoutMode::CasNamed) {
                ConflictPolicy::VerifyCasIdempotent
            } else {
                ConflictPolicy::FailConflict
            };
            tasks.push(tokio::spawn(async move {
                let op_t0 = Instant::now();
                let res = cli
                    .put_file_with_spec(
                        &abs,
                        &key,
                        &sha,
                        sz,
                        &ctype,
                        UploadSpec {
                            pinned_profile: pinned_prof.as_deref(),
                            conflict_policy,
                            storage_class,
                        },
                    )
                    .await;
                let op_ms = op_t0.elapsed().as_millis().max(1) as u64;
                (tx_id, rel, sha, b3, sz, key, op_ms, res)
            }));
        }
        let Some(joined) = tasks.try_next().await? else {
            break;
        };
        standalone_done += 1;
        let (tx_id, rel, sha, b3, sz, key, op_ms, res) = joined;
        match res {
            Ok(receipt) => {
                pending_samples.push((
                    now_epoch_secs() as u64,
                    provider_tag,
                    "put",
                    receipt.bytes,
                    op_ms,
                    200,
                ));
                let rec = RemoteRecord {
                    object_key: key.clone(),
                    rel_path: Some(rel.clone()),
                    sha256: sha.clone(),
                    blake3: b3,
                    bytes: sz,
                    stored_bytes: receipt.bytes,
                    encoding: "identity".into(),
                    member: None,
                    pack_sha256: None,
                    pack_offset: None,
                    pack_length: None,
                    pack_codec: None,
                    gdrive_profile: receipt.gdrive_profile.clone(),
                    storage_class: receipt.storage_class.clone(),
                    verified_at: now_iso(),
                    verify_mode: receipt.verified_mode,
                };
                if let Some(dups) = sha_dups.remove(&sha) {
                    for (df, dhr) in dups {
                        let mut drec = rec.clone();
                        drec.rel_path = Some(df.rel_path.clone());
                        drec.blake3 = dhr.blake3;
                        drec.verify_mode = "dedup".into();
                        remote_map.insert(df.rel_path.clone(), drec);
                    }
                }
                pending_db_recs.push(rec.clone());
                upload_journal_done.push(serde_json::json!({
                    "at": now_iso(),
                    "op": "upload-commit",
                    "tx_id": tx_id,
                    "object_key": key,
                }));
                fresh_remote_sizes.insert(rec.object_key.clone(), receipt.bytes);
                remote_map.insert(rel, rec);
                if receipt.already_existed {
                    already_remote += 1;
                } else {
                    uploaded_objects += 1;
                    uploaded_bytes = uploaded_bytes.saturating_add(receipt.bytes);
                }
                let _ = up_aimd.record_success(receipt.bytes);
            }
            Err(e) => {
                if matches!(e.downcast_ref::<SwapError>(), Some(SwapError::Refused(_)))
                    && e.to_string().contains("symlinked path")
                {
                    return Err(e);
                }
                let msg = e.to_string();
                let is_conflict = matches!(e.downcast_ref::<SwapError>(), Some(SwapError::Conflict(_)));
                let err_code = infer_http_error_status(&msg);
                let is_throttle = err_code == 429
                    || err_code >= 500
                    || msg.to_ascii_lowercase().contains("timed out");
                let _ = up_aimd.record_error(is_throttle);
                if err_code > 0 {
                    pending_samples.push((
                        now_epoch_secs() as u64,
                        provider_tag,
                        "put",
                        0,
                        op_ms,
                        err_code,
                    ));
                }
                // Abort immediately on pre-upload local errors and hard 412 conflicts so
                // `reconcile_upload_intents` never misattributes a conflicted object as ours.
                let pre_upload_local_err = is_conflict
                    || msg.contains("file size changed before upload")
                    || msg.contains("unreadable");
                if pre_upload_local_err {
                    upload_journal_done.push(serde_json::json!({
                        "at": now_iso(),
                        "op": "upload-abort",
                        "tx_id": tx_id,
                        "object_key": key,
                        "reason": msg,
                    }));
                }
                if let Some(dups) = sha_dups.remove(&sha) {
                    for (df, _) in dups {
                        failed.push(RefusedRow {
                            path: df.rel_path.clone(),
                            why: msg.clone(),
                        });
                    }
                }
                failed.push(RefusedRow { path: rel, why: msg });
            }
        }
        // Flush `remote_index` strictly BEFORE WAL `upload-commit` in batches of 128 so SQLite
        // commit overhead drops 128x while preserving `UploadCommit => InRemoteIndex`.
        if pending_db_recs.len() >= 128 || upload_journal_done.len() >= 128 {
            if !pending_db_recs.is_empty() {
                if let Some(ref mut d) = db {
                    d.prepare_remote_backend(&current_backend_id)?;
                    d.upsert_remotes(&pending_db_recs)?;
                }
                pending_db_recs.clear();
            }
            if !upload_journal_done.is_empty() {
                let _ = append_journal_batch(&journal_path, &upload_journal_done);
                upload_journal_done.clear();
            }
        }
        if standalone_total >= 10 && (standalone_done.is_multiple_of(15) || standalone_done == standalone_total) {
            eprintln!(
                "[swapdrive] standalone {standalone_done}/{standalone_total} ({} uploaded, {:.1}s)",
                crate::size::ByteSize::format_binary(uploaded_bytes),
                t0.elapsed().as_secs_f64()
            );
        }
    }
    if !pending_db_recs.is_empty() {
        if let Some(ref mut d) = db {
            d.prepare_remote_backend(&current_backend_id)?;
            d.upsert_remotes(&pending_db_recs)?;
        }
        pending_db_recs.clear();
    }
    if !upload_journal_done.is_empty() {
        let _ = append_journal_batch(&journal_path, &upload_journal_done);
        upload_journal_done.clear();
    }

    // Build and upload packed tar archives for small/archival files.
    if !pack_pool.is_empty() {
        let staging = cfg.staging_dir_path(root);
        fs::create_dir_all(&staging)?;
        let free = host_free_bytes(root).unwrap_or(0);
        if free < cfg.effective_min_host_free_bytes(root) {
            for (f, hr) in pack_pool {
                if let Some(dups) = sha_dups.remove(&hr.sha256) {
                    for (df, _) in dups {
                        failed.push(RefusedRow {
                            path: df.rel_path.clone(),
                            why: "host free disk below min_host_free_bytes; skipped pack staging".into(),
                        });
                    }
                }
                failed.push(RefusedRow {
                    path: f.rel_path.clone(),
                    why: "host free disk below min_host_free_bytes; skipped pack staging".into(),
                });
            }
        } else {
            let staging_cap = cfg.budget.staging_max_bytes.as_u64();
            let mut max_pack = cfg.layout.pack_max_bytes.as_u64().max(1 << 20);
            if staging_cap > 0 {
                max_pack = max_pack.min(staging_cap.max(1 << 20));
            }
            // Partition small files by `(gdrive_profile, storage_class)` so pinned folders pack
            // strictly into their assigned account and storage tier.
            type PackBucketKey = (Option<String>, StorageClass);
            type PackBucketItems<'a> = Vec<(&'a ScannedFile, HashRecord)>;
            let mut by_bucket_tier: BTreeMap<PackBucketKey, PackBucketItems<'_>> = BTreeMap::new();
            for item in pack_pool {
                let pin_prof = policy_guard.gdrive_profile_for(
                    root,
                    &item.0.rel_path,
                    item.0.logical_bytes,
                );
                let sc = policy_guard.storage_class_for(
                    root,
                    &item.0.rel_path,
                    item.0.logical_bytes,
                    cfg.backend.storage_class,
                );
                by_bucket_tier.entry((pin_prof, sc)).or_default().push(item);
            }
            type PackGroup<'a> = (Option<String>, StorageClass, Vec<(&'a ScannedFile, HashRecord)>);
            let mut groups: Vec<PackGroup<'_>> = Vec::new();
            for ((pin_prof, sc), items) in by_bucket_tier {
                let mut cur: Vec<(&ScannedFile, HashRecord)> = Vec::new();
                let mut cur_sz = 0u64;
                for item in items {
                    if !cur.is_empty() && cur_sz.saturating_add(item.0.logical_bytes) > max_pack {
                        groups.push((pin_prof.clone(), sc, std::mem::take(&mut cur)));
                        cur_sz = 0;
                    }
                    cur_sz = cur_sz.saturating_add(item.0.logical_bytes);
                    cur.push(item);
                }
                if !cur.is_empty() {
                    groups.push((pin_prof, sc, cur));
                }
            }

            let pfx = cfg.normalized_prefix();
            let total_groups = groups.len();
            let lvl = cfg.layout.pack_compression_level;
            let pack_staging_cap = if staging_cap > 0 {
                (staging_cap / max_pack).clamp(1, 8) as usize
            } else {
                8
            };
            let build_conc = up_aimd.current().min(pack_staging_cap).clamp(1, 2);

            struct PendingPackGroup {
                gidx: usize,
                pinned_profile: Option<String>,
                storage_class: StorageClass,
                create_only: bool,
                inputs: Vec<PackMemberInput>,
                comp: PackCompression,
                ext: &'static str,
            }
            let mut pending_groups: VecDeque<PendingPackGroup> = VecDeque::with_capacity(total_groups);
            for (gidx, (pinned_profile, storage_class, group)) in groups.into_iter().enumerate() {
                let all_incompressible = group.iter().all(|(f, _)| cfg.is_never_compress(&f.rel_path));
                let group_create_only = force_create_only
                    || cfg.layout.write_mode == WriteMode::CreateOnly
                    || group
                        .iter()
                        .any(|(f, _)| policy_guard.is_immutable_for(root, &f.rel_path, f.logical_bytes));
                let comp = if all_incompressible {
                    PackCompression::None
                } else {
                    cfg.layout.pack_compression
                };
                let ext = match comp {
                    PackCompression::None => "tar",
                    PackCompression::Gzip => "tar.gz",
                    PackCompression::Zstd => "tar.zst",
                };
                let inputs: Vec<PackMemberInput> = group
                    .into_iter()
                    .map(|(f, hr)| PackMemberInput {
                        rel_path: f.rel_path.clone(),
                        abs_path: f.abs_path.clone(),
                        member_name: hr.sha256.clone(),
                        expected_bytes: f.logical_bytes,
                        expected_sha256: hr.sha256,
                    })
                    .collect();
                pending_groups.push_back(PendingPackGroup {
                    gidx,
                    pinned_profile,
                    storage_class,
                    create_only: group_create_only,
                    inputs,
                    comp,
                    ext,
                });
            }

            type BuildTaskOut = (
                usize,
                Option<String>,
                StorageClass,
                bool,
                &'static str,
                PathBuf,
                Result<crate::pack::BuiltPack>,
            );
            type UploadTaskOut = (
                usize,
                crate::pack::BuiltPack,
                String,
                String,
                u64,
                Result<crate::remote::PutReceipt>,
            );
            let mut build_tasks: FuturesUnordered<tokio::task::JoinHandle<BuildTaskOut>> =
                FuturesUnordered::new();
            let mut upload_tasks: FuturesUnordered<tokio::task::JoinHandle<UploadTaskOut>> =
                FuturesUnordered::new();

            let mut stopped_reason: Option<&'static str> = None;
            let mut packs_finished = 0usize;

            // Pipeline pack builds on blocking workers with bounded concurrent pack uploads so
            // SSD/CPU archive construction overlaps network upload across every provider.
            while !pending_groups.is_empty() || !build_tasks.is_empty() || !upload_tasks.is_empty() {
                if stopped_reason.is_none()
                    && (cfg.is_stop_present(root)
                        || (max_run_secs > 0 && t0.elapsed().as_secs() >= max_run_secs))
                {
                    stopped_reason = Some(if cfg.is_stop_present(root) {
                        "STOP file set"
                    } else {
                        "deferred by transfer.max_run_seconds"
                    });
                }
                if let Some(why) = stopped_reason {
                    while let Some(pg) = pending_groups.pop_front() {
                        for m in pg.inputs {
                            if let Some(dups) = sha_dups.remove(&m.expected_sha256) {
                                for (df, _) in dups {
                                    failed.push(RefusedRow {
                                        path: df.rel_path.clone(),
                                        why: why.into(),
                                    });
                                }
                            }
                            failed.push(RefusedRow {
                                path: m.rel_path,
                                why: why.into(),
                            });
                        }
                    }
                } else {
                    let max_in_flight = up_aimd.current().clamp(1, pack_staging_cap);
                    while build_tasks.len() < build_conc
                        && build_tasks.len() + upload_tasks.len() < max_in_flight
                    {
                        let Some(pg) = pending_groups.pop_front() else {
                            break;
                        };
                        let est_pack_bytes: u64 = pg
                            .inputs
                            .iter()
                            .map(|m| ((m.expected_bytes + 511) & !511).saturating_add(1024))
                            .sum::<u64>()
                            .saturating_add(2048);
                        let use_mem = pg.comp == PackCompression::None
                            && client.supports_in_memory_pack(est_pack_bytes);
                        let tmp_pack = if use_mem {
                            PathBuf::new()
                        } else {
                            staging.join(format!("pack-{}.{}", Uuid::new_v4().simple(), pg.ext))
                        };
                        let tp = tmp_pack.clone();
                        let gidx = pg.gidx;
                        let pinned_profile = pg.pinned_profile;
                        let sc = pg.storage_class;
                        let group_create_only = pg.create_only;
                        let ext = pg.ext;
                        let inputs = pg.inputs;
                        let comp = pg.comp;
                        build_tasks.push(tokio::task::spawn_blocking(move || {
                            let res = if use_mem {
                                build_verified_pack_in_memory(inputs)
                            } else {
                                build_verified_pack(&tp, inputs, comp, lvl)
                            };
                            (gidx, pinned_profile, sc, group_create_only, ext, tp, res)
                        }));
                    }
                }

                enum PackEvent {
                    Built((
                        usize,
                        Option<String>,
                        StorageClass,
                        bool,
                        &'static str,
                        PathBuf,
                        Result<crate::pack::BuiltPack>,
                    )),
                    Uploaded((
                        usize,
                        crate::pack::BuiltPack,
                        String,
                        String,
                        u64,
                        Result<crate::remote::PutReceipt>,
                    )),
                }

                let ev: Option<PackEvent> = tokio::select! {
                    b = build_tasks.try_next(), if !build_tasks.is_empty() => b?.map(PackEvent::Built),
                    u = upload_tasks.try_next(), if !upload_tasks.is_empty() => u?.map(PackEvent::Uploaded),
                };

                match ev {
                    Some(PackEvent::Built((
                        gidx,
                        pinned_profile,
                        pack_sc,
                        group_create_only,
                        ext,
                        tmp_pack,
                        built_res,
                    ))) => {
                        let built = built_res?;
                        for ch in &built.changed {
                            if let Some(dups) = sha_dups.remove(&ch.expected_sha256) {
                                for (df, _) in dups {
                                    failed.push(RefusedRow {
                                        path: df.rel_path.clone(),
                                        why: "representative changed after hashing; excluded from pack".into(),
                                    });
                                }
                            }
                            failed.push(RefusedRow {
                                path: ch.rel_path.clone(),
                                why: "changed after hashing; excluded from pack".into(),
                            });
                        }
                        if built.included.is_empty() {
                            if !tmp_pack.as_os_str().is_empty() {
                                let _ = fs::remove_file(&tmp_pack);
                            }
                            continue;
                        }
                        if stopped_reason.is_none()
                            && (cfg.is_stop_present(root)
                                || (max_run_secs > 0 && t0.elapsed().as_secs() >= max_run_secs))
                        {
                            stopped_reason = Some(if cfg.is_stop_present(root) {
                                "STOP file set"
                            } else {
                                "deferred by transfer.max_run_seconds"
                            });
                        }
                        if let Some(why) = stopped_reason {
                            if !built.archive_path.as_os_str().is_empty() {
                                let _ = fs::remove_file(&built.archive_path);
                            }
                            for m in &built.included {
                                if let Some(dups) = sha_dups.remove(&m.expected_sha256) {
                                    for (df, _) in dups {
                                        failed.push(RefusedRow {
                                            path: df.rel_path.clone(),
                                            why: why.into(),
                                        });
                                    }
                                }
                                failed.push(RefusedRow {
                                    path: m.rel_path.clone(),
                                    why: why.into(),
                                });
                            }
                            continue;
                        }

                        let key = format!("{pfx}packs/{}.{ext}", built.archive_sha256);
                        let pack_tx_id = format!(
                            "up-pack-{}-{}",
                            std::process::id(),
                            &Uuid::new_v4().simple().to_string()[..12]
                        );
                        let mut pack_intent_members: Vec<UploadIntentMember> =
                            Vec::with_capacity(built.included.len());
                        for m in &built.included {
                            let (p_off, p_len) = built
                                .member_offsets
                                .get(&m.member_name)
                                .map(|&(o, l)| (Some(o), Some(l)))
                                .unwrap_or((None, None));
                            pack_intent_members.push(UploadIntentMember {
                                rel_path: m.rel_path.clone(),
                                sha256: m.expected_sha256.clone(),
                                blake3: None,
                                bytes: m.expected_bytes,
                                encoding: "pack".into(),
                                member: Some(m.member_name.clone()),
                                pack_sha256: Some(built.archive_sha256.clone()),
                                pack_offset: p_off,
                                pack_length: p_len,
                                pack_codec: Some(built.pack_codec.to_string()),
                            });
                        }
                        let pack_conflict_label = if group_create_only {
                            "verify_cas_idempotent"
                        } else {
                            "overwrite"
                        };
                        // Durable WAL `upload-intent` strictly BEFORE starting the remote PUT.
                        append_journal(
                            &journal_path,
                            &serde_json::json!({
                                "at": now_iso(),
                                "op": "upload-intent",
                                "tx_id": pack_tx_id,
                                "object_key": key,
                                "expected_stored_bytes": built.archive_bytes,
                                "conflict_policy": pack_conflict_label,
                                "is_cas_key": true,
                                "members": pack_intent_members,
                            }),
                        )?;
                        let cli = client.clone();
                        let mut built = built;
                        let mem_payload = built.archive_mem.take();
                        let pack_conflict = if group_create_only {
                            ConflictPolicy::VerifyCasIdempotent
                        } else {
                            ConflictPolicy::Overwrite
                        };
                        upload_tasks.push(tokio::spawn(async move {
                            let pack_t0 = Instant::now();
                            let spec = UploadSpec {
                                pinned_profile: pinned_profile.as_deref(),
                                conflict_policy: pack_conflict,
                                storage_class: pack_sc,
                            };
                            let res = if let Some(mem) = mem_payload {
                                cli.put_bytes_with_spec(
                                    mem,
                                    &key,
                                    &built.archive_sha256,
                                    built.content_type,
                                    spec,
                                )
                                .await
                            } else {
                                cli.put_file_with_spec(
                                    &built.archive_path,
                                    &key,
                                    &built.archive_sha256,
                                    built.archive_bytes,
                                    built.content_type,
                                    spec,
                                )
                                .await
                            };
                            let pack_ms = pack_t0.elapsed().as_millis().max(1) as u64;
                            (gidx, built, key, pack_tx_id, pack_ms, res)
                        }));
                    }
                    Some(PackEvent::Uploaded((_gidx, built, key, pack_tx_id, pack_ms, res))) => {
                        if !built.archive_path.as_os_str().is_empty() {
                            let _ = fs::remove_file(&built.archive_path);
                        }
                        packs_finished += 1;
                        match res {
                            Ok(receipt) => {
                                pending_samples.push((
                                    now_epoch_secs() as u64,
                                    provider_tag,
                                    "put",
                                    receipt.bytes,
                                    pack_ms,
                                    200,
                                ));
                                let ts = now_iso();
                                let mut pack_db_recs: Vec<RemoteRecord> =
                                    Vec::with_capacity(built.included.len());
                                for m in &built.included {
                                    let (p_off, p_len) = built
                                        .member_offsets
                                        .get(&m.member_name)
                                        .map(|&(o, l)| (Some(o), Some(l)))
                                        .unwrap_or((None, None));
                                    let rec = RemoteRecord {
                                        object_key: key.clone(),
                                        rel_path: Some(m.rel_path.clone()),
                                        sha256: m.expected_sha256.clone(),
                                        blake3: None,
                                        bytes: m.expected_bytes,
                                        stored_bytes: receipt.bytes,
                                        encoding: "pack".into(),
                                        member: Some(m.member_name.clone()),
                                        pack_sha256: Some(built.archive_sha256.clone()),
                                        pack_offset: p_off,
                                        pack_length: p_len,
                                        pack_codec: Some(built.pack_codec.to_string()),
                                        gdrive_profile: receipt.gdrive_profile.clone(),
                                        storage_class: receipt.storage_class.clone(),
                                        verified_at: ts.clone(),
                                        verify_mode: receipt.verified_mode.clone(),
                                    };
                                    pack_db_recs.push(rec.clone());
                                    if let Some(dups) = sha_dups.remove(&m.expected_sha256) {
                                        for (df, dhr) in dups {
                                            let mut drec = rec.clone();
                                            drec.rel_path = Some(df.rel_path.clone());
                                            drec.blake3 = dhr.blake3;
                                            drec.verify_mode = "dedup".into();
                                            remote_map.insert(df.rel_path.clone(), drec);
                                        }
                                    }
                                    remote_map.insert(m.rel_path.clone(), rec);
                                    packed_files += 1;
                                }
                                if let Some(ref mut d) = db {
                                    d.prepare_remote_backend(&current_backend_id)?;
                                    d.upsert_remotes(&pack_db_recs)?;
                                }
                                let _ = append_journal(
                                    &journal_path,
                                    &serde_json::json!({
                                        "at": now_iso(),
                                        "op": "upload-commit",
                                        "tx_id": pack_tx_id,
                                        "object_key": key,
                                    }),
                                );
                                fresh_remote_sizes.insert(key.clone(), receipt.bytes);
                                if receipt.already_existed {
                                    already_remote += 1;
                                } else {
                                    uploaded_objects += 1;
                                    uploaded_bytes = uploaded_bytes.saturating_add(receipt.bytes);
                                }
                                let _ = up_aimd.record_success(receipt.bytes);
                                if total_groups > 1 {
                                    eprintln!(
                                        "[swapdrive] pack {packs_finished}/{total_groups} ({} members, {}, total {} uploaded, {:.1}s)",
                                        built.included.len(),
                                        crate::size::ByteSize::format_binary(receipt.bytes),
                                        crate::size::ByteSize::format_binary(uploaded_bytes),
                                        t0.elapsed().as_secs_f64()
                                    );
                                }
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                let is_conflict = matches!(
                                    e.downcast_ref::<SwapError>(),
                                    Some(SwapError::Conflict(_))
                                );
                                let err_code = infer_http_error_status(&msg);
                                let is_throttle = err_code == 429
                                    || err_code >= 500
                                    || msg.to_ascii_lowercase().contains("timed out");
                                let _ = up_aimd.record_error(is_throttle);
                                if err_code > 0 {
                                    pending_samples.push((
                                        now_epoch_secs() as u64,
                                        provider_tag,
                                        "put",
                                        0,
                                        pack_ms,
                                        err_code,
                                    ));
                                }
                                if is_conflict {
                                    let _ = append_journal(
                                        &journal_path,
                                        &serde_json::json!({
                                            "at": now_iso(),
                                            "op": "upload-abort",
                                            "tx_id": pack_tx_id,
                                            "object_key": key,
                                            "reason": msg,
                                        }),
                                    );
                                }
                                // Leave ambiguous remote/timeout/post-PUT failures pending so `reconcile_upload_intents`
                                // verifies the content-addressed pack key safely instead of hiding billed uploads.
                                for m in &built.included {
                                    if let Some(dups) = sha_dups.remove(&m.expected_sha256) {
                                        for (df, _) in dups {
                                            failed.push(RefusedRow {
                                                path: df.rel_path.clone(),
                                                why: msg.clone(),
                                            });
                                        }
                                    }
                                    failed.push(RefusedRow {
                                        path: m.rel_path.clone(),
                                        why: msg.clone(),
                                    });
                                }
                            }
                        }
                    }
                    None => break,
                }
            }
        }
    }

    // Record per-path mirror backup entries so deleted local copies can be restored via `cold sync --restore-missing`
    // even when deduplicated inside a pack or CAS object.
    if !remote_map.is_empty() && (record_mirror_all || cfg.has_mirror_config()) {
        let sync_ts = now_iso();
        let mut mrows: Vec<MirrorRecord> = Vec::new();
        for f in &selected {
            let Some(loc) = remote_map.get(&f.rel_path) else {
                continue;
            };
            if record_mirror_all
                || policy_guard
                    .policy_for(root, &f.rel_path, f.logical_bytes)
                    .action
                    == PolicyAction::Mirror
            {
                mrows.push(MirrorRecord {
                    rel_path: f.rel_path.clone(),
                    sha256: loc.sha256.clone(),
                    bytes: f.logical_bytes,
                    mtime_ns: f.mtime_ns,
                    mode: f.mode,
                    object_key: loc.object_key.clone(),
                    encoding: loc.encoding.clone(),
                    member: loc.member.clone(),
                    pack_offset: loc.pack_offset,
                    pack_length: loc.pack_length,
                    pack_codec: loc.pack_codec.clone(),
                    gdrive_profile: loc.gdrive_profile.clone(),
                    storage_class: loc.storage_class.clone(),
                    synced_at: sync_ts.clone(),
                });
            }
        }
        if !mrows.is_empty() {
            if let Some(ref mut d) = db {
                d.prepare_remote_backend(&current_backend_id)?;
                d.upsert_mirrors(&mrows)?;
            }
        }
    }

    // Optional explicit eviction of uploaded targets using the same transactional WAL (chunked for fast NVMe commits).
    let mut evict_offloaded = Vec::new();
    let mut evict_refused = Vec::new();
    if evict && !remote_map.is_empty() {
        let pins = match &db {
            Some(d) => d.pins_list(true)?,
            None => Vec::new(),
        };
        let guard = Guard::build(root, cfg, &pins)?;
        // Avoid an expensive full-bucket LIST when keys were just uploaded & verified in this run;
        // HEAD only pre-existing keys concurrently (or LIST + cross-prefix HEAD fallback if >200).
        let mut listed = fresh_remote_sizes;
        let unverified_keys: Vec<String> = remote_map
            .values()
            .map(|r| r.object_key.clone())
            .filter(|k| !listed.contains_key(k))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if !unverified_keys.is_empty() {
            let (resolved_sizes, resolved_errs) =
                resolve_remote_object_sizes(&client, cfg, unverified_keys).await?;
            if let Some((bad_k, err)) = resolved_errs.into_iter().next() {
                return Err(SwapError::remote(format!("head {bad_k}: {err}")));
            }
            for (k, sz_opt) in resolved_sizes {
                if let Some(sz) = sz_opt {
                    listed.insert(k, sz);
                }
            }
        }
        let mut eligible: Vec<Candidate> = Vec::with_capacity(remote_map.len());
        for f in &selected {
            let Some(loc) = remote_map.get(&f.rel_path) else {
                continue;
            };
            if let Some(why) = guard.why_keep_sized(root, &f.rel_path, f.logical_bytes) {
                if !(force_evict_keep && why == "on keep_local") {
                    evict_refused.push(RefusedRow {
                        path: f.rel_path.clone(),
                        why: why.to_string(),
                    });
                    continue;
                }
            }
            eligible.push(Candidate {
                path: f.rel_path.clone(),
                bytes: f.logical_bytes,
                private_bytes: f.private_bytes,
                sha256: loc.sha256.clone(),
                blake3: loc.blake3.clone(),
                mtime_ns: f.mtime_ns,
                ctime_ns: f.ctime_ns,
                ino: f.ino,
                dev: f.dev,
                mode: f.mode,
                age_secs: 0.0,
                key: loc.object_key.clone(),
                stored_bytes: loc.stored_bytes,
                encoding: loc.encoding.clone(),
                member: loc.member.clone(),
                pack_offset: loc.pack_offset,
                pack_length: loc.pack_length,
                pack_codec: loc.pack_codec.clone(),
                gdrive_profile: loc.gdrive_profile.clone(),
                storage_class: loc.storage_class.clone(),
                clone_group: None,
            });
        }
        let total_elig = eligible.len();
        const EVICT_CHUNK: usize = 1024;
        for (cidx, chunk) in eligible.chunks(EVICT_CHUNK).enumerate() {
            if cfg.is_stop_present(root) {
                for c in chunk {
                    evict_refused.push(RefusedRow {
                        path: c.path.clone(),
                        why: "STOP file set".into(),
                    });
                }
                continue;
            }
            // Candidates freshly hashed in this run already have verified sha256; stat_identity checks
            // detect concurrent modification before and after stage rename without re-reading every byte.
            match evict_batch_inner(root, cfg, chunk, &listed, false) {
                Ok(rows) => evict_offloaded.extend(rows),
                Err(_) => {
                    for c in chunk {
                        match evict_batch_inner(root, cfg, std::slice::from_ref(c), &listed, true) {
                            Ok(rows) => evict_offloaded.extend(rows),
                            Err(why) => evict_refused.push(RefusedRow {
                                path: c.path.clone(),
                                why,
                            }),
                        }
                    }
                }
            }
            let done = ((cidx + 1) * EVICT_CHUNK).min(total_elig);
            if total_elig >= 2048 && (done.is_multiple_of(4096) || done == total_elig) {
                eprintln!(
                    "[swapdrive] evicted {done}/{total_elig} ({:.1}s)",
                    t0.elapsed().as_secs_f64()
                );
            }
        }
    }

    if !pending_samples.is_empty() {
        if let Some(ref mut d) = db {
            let _ = d.record_transfer_samples_batch(&pending_samples);
        }
        pending_samples.clear();
    }

    // Automatic post-push housekeeping under the active write lease:
    // 1. Compact committed WAL journal pairs once the journal exceeds 4 MiB.
    // 2. Fold hot catalog staging tables into Split-Layer Merkle + Packed Blob superblocks
    //    automatically whenever hot row counts cross the threshold, keeping large archives tiny.
    if let Some(d) = db.take() {
        let should_compact = d.needs_auto_compact();
        drop(d);
        if should_compact {
            let _ = crate::catalog::compact_state_db_in_dir(&cfg.state_dir_path(root), true);
        }
    }
    let jpath = cfg.journal_file_path(root);
    if fs::metadata(&jpath).map(|m| m.len()).unwrap_or(0) >= (4 << 20) {
        let now_ep = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let _ = crate::stub::compact_journal(&jpath, cfg.budget.refetch_hold_hours, now_ep, false);
    }

    Ok(PushReport {
        drive: cfg.drive.name.clone(),
        execute: true,
        evict,
        matched_files,
        skipped_keep_local,
        hashed_files: hashed_count,
        reused_hashes: reused,
        skipped_secret_or_sqlite: skipped_sec_sql,
        deduped_in_batch,
        uploaded_objects,
        uploaded_bytes,
        would_upload_objects: 0,
        would_upload_bytes: 0,
        packed_files,
        already_remote,
        would_evict: Vec::new(),
        evict_offloaded,
        evict_refused,
        failed,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

// ---------- Enforce Hot Budget ----------

#[derive(Clone, Debug, Serialize)]
pub struct EnforceReport {
    pub drive: String,
    pub execute: bool,
    pub skipped: Option<String>,
    pub budget_bytes: u64,
    pub low_water_bytes: u64,
    pub used_before: u64,
    pub used_after: u64,
    pub freed_bytes: u64,
    pub reconciled: Vec<ReconcileAction>,
    pub would_offload: Vec<Candidate>,
    pub offloaded: Vec<OffloadedRow>,
    pub refused: Vec<RefusedRow>,
    pub kept_bytes_by_reason: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unreadable_paths: u64,
}

pub async fn run_enforce(
    root: &Path,
    cfg: &SwapConfig,
    execute: bool,
    max_bytes_override: Option<u64>,
) -> Result<EnforceReport> {
    run_enforce_inner(root, cfg, execute, max_bytes_override, false).await
}

pub(crate) async fn run_enforce_inner(
    root: &Path,
    cfg: &SwapConfig,
    execute: bool,
    max_bytes_override: Option<u64>,
    already_locked: bool,
) -> Result<EnforceReport> {
    if execute && cfg.is_stop_present(root) {
        return Err(SwapError::stopped(format!(
            "STOP file is present at {}; nothing offloaded",
            cfg.stop_file_display()
        )));
    }
    if !cfg.budget.enabled {
        return Ok(EnforceReport {
            drive: cfg.drive.name.clone(),
            execute,
            skipped: Some("budget.enabled is false".into()),
            budget_bytes: cfg.budget.hot_cap_bytes.as_u64(),
            low_water_bytes: cfg.budget.low_water_bytes.as_u64(),
            used_before: 0,
            used_after: 0,
            freed_bytes: 0,
            reconciled: Vec::new(),
            would_offload: Vec::new(),
            offloaded: Vec::new(),
            refused: Vec::new(),
            kept_bytes_by_reason: BTreeMap::new(),
            unreadable_paths: 0,
        });
    }

    let mut _lock = None;
    let mut reconciled = Vec::new();
    if execute {
        _lock = if !already_locked {
            Some(acquire_write_lease(root, cfg, "enforce", "budget")?)
        } else {
            None
        };
        reconciled = reconcile_journal(
            root,
            &cfg.journal_file_path(root),
            &cfg.drive.stub_suffix,
            false,
        )?;
    }

    let plan = build_plan(root, cfg, 0)?;
    let cap = plan.hot_cap_bytes;
    let low = plan.low_water_bytes;
    let used_before = plan.used_private_bytes;

    if used_before <= cap {
        return Ok(EnforceReport {
            drive: cfg.drive.name.clone(),
            execute,
            skipped: Some("within hot budget".into()),
            budget_bytes: cap,
            low_water_bytes: low,
            used_before,
            used_after: used_before,
            freed_bytes: 0,
            reconciled,
            would_offload: Vec::new(),
            offloaded: Vec::new(),
            refused: Vec::new(),
            kept_bytes_by_reason: plan.kept_bytes_by_reason,
            unreadable_paths: plan.unreadable_paths,
        });
    }

    let need = used_before.saturating_sub(low);
    if !execute {
        let mut acc = 0u64;
        let mut would = Vec::new();
        for batch in iter_batches(&plan.candidates) {
            if acc >= need {
                break;
            }
            for c in batch {
                acc = acc.saturating_add(c.private_bytes);
                would.push(c.clone());
            }
        }
        return Ok(EnforceReport {
            drive: cfg.drive.name.clone(),
            execute: false,
            skipped: None,
            budget_bytes: cap,
            low_water_bytes: low,
            used_before,
            used_after: used_before.saturating_sub(acc),
            freed_bytes: acc,
            reconciled: Vec::new(),
            would_offload: would,
            offloaded: Vec::new(),
            refused: Vec::new(),
            kept_bytes_by_reason: plan.kept_bytes_by_reason,
            unreadable_paths: plan.unreadable_paths,
        });
    }

    let client = RemoteClient::connect_ro(root, cfg)?;
    let uniq_cand_keys: Vec<String> = plan
        .candidates
        .iter()
        .map(|c| c.key.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let (resolved_sizes, resolved_errs) =
        resolve_remote_object_sizes(&client, cfg, uniq_cand_keys).await?;
    if let Some((bad_k, err)) = resolved_errs.into_iter().next() {
        return Err(SwapError::remote(format!("head {bad_k}: {err}")));
    }
    let remote_sizes: HashMap<String, u64> = resolved_sizes
        .into_iter()
        .filter_map(|(k, sz)| sz.map(|s| (k, s)))
        .collect();

    let limit = max_bytes_override.unwrap_or_else(|| cfg.budget.max_offload_bytes_per_run.as_u64());
    let mut freed = 0u64;
    let mut offloaded_logical = 0u64;
    let mut offloaded = Vec::new();
    let mut refused = Vec::new();

    for batch in iter_batches(&plan.candidates) {
        if freed >= need || (limit > 0 && offloaded_logical >= limit) {
            break;
        }
        let batch_logical: u64 = batch.iter().map(|c| c.bytes).sum();
        if batch.len() > 1 && offloaded_logical > 0 && limit > 0 && offloaded_logical + batch_logical > limit {
            continue;
        }
        match evict_batch(root, cfg, batch, &remote_sizes) {
            Ok(rows) => {
                freed = freed.saturating_add(rows.iter().map(|r| r.freed_bytes).sum::<u64>());
                offloaded_logical = offloaded_logical.saturating_add(rows.iter().map(|r| r.bytes).sum::<u64>());
                offloaded.extend(rows);
            }
            Err(why) => {
                for c in batch {
                    refused.push(RefusedRow {
                        path: c.path.clone(),
                        why: why.clone(),
                    });
                }
            }
        }
    }

    let after_scan = scan_drive(root, cfg, false, false, 0)?;
    Ok(EnforceReport {
        drive: cfg.drive.name.clone(),
        execute: true,
        skipped: None,
        budget_bytes: cap,
        low_water_bytes: low,
        used_before,
        used_after: after_scan.total_private_bytes,
        freed_bytes: freed,
        reconciled,
        would_offload: Vec::new(),
        offloaded,
        refused,
        kept_bytes_by_reason: plan.kept_bytes_by_reason,
        unreadable_paths: after_scan.excluded.unreadable.max(plan.unreadable_paths),
    })
}

// ---------- Pull (Concurrent Stub Restore) ----------

#[derive(Clone, Debug, Serialize)]
pub struct PullItem {
    pub path: String,
    pub status: String,
    pub bytes: u64,
    pub sha256: Option<String>,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PullReport {
    pub drive: String,
    pub ok: usize,
    pub failed: usize,
    pub restored_bytes: u64,
    pub elapsed_ms: f64,
    pub items: Vec<PullItem>,
}

/// Refuse stubs explicitly tagged with a different bucket than the configured drive bucket.
pub(crate) fn check_stub_bucket_match(
    cfg: &SwapConfig,
    stub: &OffloadStub,
) -> std::result::Result<(), String> {
    if let Some(ref sb) = stub.bucket {
        if !sb.is_empty() && sb != &cfg.backend.bucket {
            return Err(format!(
                "stub bucket {sb:?} does not match configured backend.bucket {:?}",
                cfg.backend.bucket
            ));
        }
    }
    Ok(())
}

/// Authoritative stub-restore target validator: enforces drive-root containment, no symlinks,
/// exact stub-location binding (`stub.path` must match the stub's own path minus `stub_suffix`),
/// and refuses hardcoded control/metadata paths (`.git/**`, `.swapdrive/**`, `.cold/**`, configs).
pub(crate) fn validate_stub_restore_target(
    root: &Path,
    cfg: Option<&SwapConfig>,
    stub_suffix: &str,
    stub_path: &Path,
    s_path: &str,
    s_key: Option<&str>,
    verified_parents: Option<&HashSet<PathBuf>>,
) -> std::result::Result<(String, PathBuf), &'static str> {
    if let Some(k) = s_key {
        if crate::archive::validate_strict_remote_key(k).is_err() {
            return Err("stub key escapes remote prefix or is not a valid relative object key");
        }
    }
    let resolved = match verified_parents {
        Some(vp) => safe_rel_path_cached(root, s_path, vp),
        None => safe_rel_path(root, s_path),
    };
    let Some((norm_rel, dest)) = resolved else {
        return Err("stub path escapes drive root or traverses symlink");
    };
    let protected = match cfg {
        Some(c) => crate::ops::is_protected_control_path(root, c, &norm_rel),
        None => crate::ops::is_protected_control_rel(&norm_rel),
    };
    if protected {
        return Err("stub target is a protected control/metadata path (.git, .swapdrive, config)");
    }
    if let Ok(md) = fs::symlink_metadata(stub_path) {
        if md.file_type().is_symlink() {
            return Err("stub path is a symlink (symlinks are refused)");
        }
    }
    let root_can = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    // Resolve the stub to its true on-disk casing (APFS case-insensitive lookups like
    // `DATA.BIN.OFFLOADED` resolve to `data.bin.offloaded`), while still refusing any
    // stub whose real on-disk location differs from `stub.path` (redirected restore).
    let stub_on_disk = stub_path
        .canonicalize()
        .unwrap_or_else(|_| stub_path.to_path_buf());
    let expected_real = crate::stub::real_path_from_stub(&stub_on_disk, stub_suffix)
        .and_then(|p| {
            p.strip_prefix(&root_can)
                .or_else(|_| p.strip_prefix(root))
                .ok()
                .map(|r| r.to_string_lossy().replace('\\', "/"))
        });
    if expected_real.as_deref() != Some(norm_rel.as_str()) {
        return Err("stub internal path does not match stub location (refusing redirected restore)");
    }
    Ok((norm_rel, dest))
}

pub(crate) fn collect_pull_stubs(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
) -> Result<Vec<PathBuf>> {
    let suffix = &cfg.drive.stub_suffix;
    let normalized = normalize_targets(root, targets)?;
    let mut stubs = Vec::new();
    let mut seen = HashSet::new();
    for rel in normalized {
        if rel != "." && crate::ops::is_protected_control_path(root, cfg, &rel) {
            return Err(SwapError::refused(format!(
                "refusing pull on protected control/metadata path {rel:?}"
            )));
        }
        let p = if rel == "." {
            root.to_path_buf()
        } else {
            let Some((_, abs)) = crate::apfs::safe_rel_path(root, &rel) else {
                return Err(SwapError::refused(format!(
                    "target path \"{rel}\" escapes drive root or traverses a symlink"
                )));
            };
            abs
        };
        let p_md = crate::ops::check_path_accessible(&p, &rel)?;
        let found = if p_md.as_ref().is_some_and(|m| m.is_dir()) {
            fs::read_dir(&p)
                .map_err(|e| anyhow::Error::new(e).context(format!("cannot read directory {rel}")))?;
            stubs_under(&p, suffix)
        } else if p
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| crate::ops::strip_suffix_ci(n, suffix).is_some())
            .unwrap_or(false)
        {
            vec![p]
        } else {
            let sp = stub_path_for(&p, suffix);
            if let Some(smd) = crate::ops::check_path_accessible(&sp, &rel)? {
                if smd.file_type().is_symlink() {
                    return Err(SwapError::refused(format!(
                        "stub path for \"{rel}\" traverses a symlink (symlinks are refused)"
                    )));
                }
            }
            vec![sp]
        };
        for s in found {
            if seen.insert(s.clone()) {
                stubs.push(s);
            }
        }
    }
    Ok(stubs)
}

pub async fn run_pull(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    concurrency_override: Option<usize>,
) -> Result<PullReport> {
    run_pull_with_ia_cap(root, cfg, targets, concurrency_override, None).await
}

pub async fn run_pull_with_ia_cap(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    concurrency_override: Option<usize>,
    max_ia_bytes_override: Option<u64>,
) -> Result<PullReport> {
    let t0 = Instant::now();
    // Acquire shared reader lock (never blocks against background write.lock leases).
    let _read_lock = FileLock::try_shared(&cfg.state_dir_path(root).join("read.lock")).ok().flatten();
    let stubs = collect_pull_stubs(root, cfg, targets)?;

    if stubs.is_empty() {
        return Err(SwapError::refused(
            "nothing to pull: no .offloaded stub found under the given paths",
        ));
    }

    // Check host free-disk floor using unique sha256 bytes (clones share blocks via clonefile/FICLONE)
    // and partition duplicate stubs so each unique sha256 is fetched once then CoW-cloned to siblings.
    let parsed_stubs: Vec<(PathBuf, Option<OffloadStub>)> = if stubs.len() >= 16 {
        match apfs_meta_pool() {
            Some(pool) => pool.install(|| {
                stubs
                    .into_par_iter()
                    .map(|s| {
                        let p = OffloadStub::read(&s);
                        (s, p)
                    })
                    .collect()
            }),
            None => stubs
                .into_iter()
                .map(|s| {
                    let p = OffloadStub::read(&s);
                    (s, p)
                })
                .collect(),
        }
    } else {
        stubs
            .into_iter()
            .map(|s| {
                let p = OffloadStub::read(&s);
                (s, p)
            })
            .collect()
    };

    let dp = Arc::new(crate::paths::DrivePaths::from_config(root, cfg));
    let mut need_bytes = 0u64;
    let mut seen_sha_floor: HashSet<String> = HashSet::new();
    let mut pack_counts_map: HashMap<String, usize> = HashMap::new();
    let mut primary_stubs: Vec<(PathBuf, Option<OffloadStub>)> =
        Vec::with_capacity(parsed_stubs.len());
    let mut dup_stubs_by_sha: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let mut dup_rel_paths: Vec<(PathBuf, String)> = Vec::new();
    let mut ia_probe_items: Vec<(String, String, u64, Option<String>)> = Vec::new();
    for (s, parsed_opt) in parsed_stubs {
        if let Some(parsed) = parsed_opt {
            if let Err(why) = dp.validate_stub_restore_target(
                cfg,
                &s,
                &parsed.path,
                Some(&parsed.key),
            ) {
                let disp = s
                    .strip_prefix(root)
                    .map(|r| r.display().to_string())
                    .unwrap_or_else(|_| s.display().to_string());
                return Err(SwapError::refused(format!(
                    "refusing pull of invalid stub {disp}: {why}"
                )));
            }
            if let Err(why) = check_stub_bucket_match(cfg, &parsed) {
                let disp = s
                    .strip_prefix(root)
                    .map(|r| r.display().to_string())
                    .unwrap_or_else(|_| s.display().to_string());
                return Err(SwapError::refused(format!(
                    "refusing pull of foreign-bucket stub {disp}: {why}"
                )));
            }
            ia_probe_items.push((
                parsed.key.clone(),
                parsed.sha256.clone(),
                parsed.bytes,
                parsed.storage_class.clone(),
            ));
            if seen_sha_floor.insert(parsed.sha256.clone()) {
                need_bytes = need_bytes.saturating_add(parsed.bytes);
                if parsed.encoding == "pack" {
                    *pack_counts_map.entry(parsed.key.clone()).or_insert(0) += 1;
                }
                primary_stubs.push((s, Some(parsed)));
            } else {
                dup_rel_paths.push((s.clone(), parsed.path));
                dup_stubs_by_sha.entry(parsed.sha256).or_default().push(s);
            }
        } else {
            primary_stubs.push((s, None));
        }
    }
    let ia_check = crate::archive::resolve_authoritative_ia_bytes(
        root,
        cfg,
        &ia_probe_items,
        max_ia_bytes_override,
    )
    .await?;
    if !ia_check.within_cap {
        let cap = ia_check.effective_cap.unwrap_or(0);
        return Err(SwapError::refused(format!(
            "pull would retrieve {} from STANDARD_IA ({} unknown-class objects treated as IA), exceeding max_ia_restore_bytes cap {} (pass --max-ia-bytes to override)",
            crate::size::ByteSize::format_binary(ia_check.ia_bytes),
            ia_check.unknown_entries,
            crate::size::ByteSize::format_binary(cap),
        )));
    }
    let free = host_free_bytes(root).unwrap_or(0);
    let floor = cfg.effective_min_host_free_bytes(root);
    if free.saturating_sub(need_bytes) < floor {
        return Err(SwapError::disk_floor(format!(
            "{} free, pull needs {} unique, floor is {}",
            crate::size::ByteSize::format_binary(free),
            crate::size::ByteSize::format_binary(need_bytes),
            crate::size::ByteSize::format_binary(floor),
        )));
    }

    let client = RemoteClient::connect_ro(root, cfg)?;
    let work_dir = cfg
        .state_dir_path(root)
        .join(format!("fetch-work-{}-{}", std::process::id(), &Uuid::new_v4().simple().to_string()[..6]));
    fs::create_dir_all(&work_dir)?;
    // Hold an exclusive active marker inside work_dir so concurrent `gc --stale-secs 0`
    // skips this in-flight pull's temporary pack cache.
    let _work_lock = FileLock::try_exclusive(&work_dir.join(".active.lock"))?;

    let initial_conc = concurrency_override
        .unwrap_or(client.effective_tuning().download_concurrency)
        .clamp(1, 64);
    let max_dn_aimd = if cfg.backend.kind == crate::config::BackendKind::Gdrive {
        12
    } else {
        24
    };
    let mut dn_aimd = crate::tuner::AdaptiveConcurrency::new(
        concurrency_override.is_none() && cfg.transfer.download_concurrency == 0,
        initial_conc,
        1,
        max_dn_aimd,
    );
    type PackCache = HashMap<String, (PathBuf, Arc<fs::File>)>;
    let pack_cache: Arc<Mutex<PackCache>> = Arc::new(Mutex::new(HashMap::new()));
    let pack_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>> = Arc::new(Mutex::new(HashMap::new()));
    let pack_keys: Vec<String> = pack_counts_map.keys().cloned().collect();
    let pack_size_hints: Arc<HashMap<String, u64>> = Arc::new(
        if !pack_keys.is_empty() {
            StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))
                .ok()
                .flatten()
                .and_then(|d| d.stored_bytes_for_keys(&pack_keys).ok())
                .unwrap_or_default()
        } else {
            HashMap::new()
        },
    );
    let pack_counts = Arc::new(pack_counts_map);
    let cfg_arc = Arc::new(cfg.clone());
    let root_arc = Arc::new(root.to_path_buf());
    let work_arc = Arc::new(work_dir.clone());

    let is_single_range_pull = primary_stubs.len() == 1
        && pack_counts.len() == 1
        && pack_counts.values().next().copied() == Some(1)
        && primary_stubs[0]
            .1
            .as_ref()
            .map(|s| {
                s.encoding == "pack"
                    && s.pack_offset.is_some()
                    && s.pack_codec.as_deref().unwrap_or("none") == "none"
            })
            .unwrap_or(false);

    let mut items = Vec::with_capacity(primary_stubs.len());
    let mut restored_hashes = Vec::new();
    let mut restored_parents: HashSet<PathBuf> = HashSet::new();
    let mut fetch_journal_rows: Vec<serde_json::Value> = Vec::new();
    let mut verified_source_by_sha: HashMap<String, PathBuf> = HashMap::new();
    let fetch_ts = now_iso();

    // Pre-validate & create unique target parent directories once so batch pack extraction and
    // duplicate CoW clones skip redundant ancestor `lstat` walks and `create_dir_all` calls.
    let mut verified_parents: HashSet<PathBuf> = HashSet::new();
    let root_not_symlink = fs::symlink_metadata(root)
        .map(|m| !m.file_type().is_symlink())
        .unwrap_or(false);
    if root_not_symlink {
        verified_parents.insert(root.to_path_buf());
    }
    let ensure_parent_verified = |rel: &str, vp: &mut HashSet<PathBuf>| {
        if !root_not_symlink
            || rel.is_empty()
            || rel.contains('\0')
            || rel.contains('\\')
            || rel.starts_with('/')
        {
            return;
        }
        let mut norm = rel;
        while let Some(rest) = norm.strip_prefix("./") {
            norm = rest;
        }
        let parts: Vec<&str> = norm.split('/').collect();
        if parts.len() < 2 || parts.iter().any(|seg| matches!(*seg, "" | "." | "..")) {
            return;
        }
        let mut cur = root.to_path_buf();
        for seg in &parts[..parts.len() - 1] {
            cur.push(seg);
            if vp.contains(&cur) {
                continue;
            }
            match fs::symlink_metadata(&cur) {
                Ok(md) if md.file_type().is_symlink() || !md.is_dir() => return,
                Ok(_) => {
                    vp.insert(cur.clone());
                }
                Err(_) => {
                    if fs::create_dir(&cur).is_ok() || cur.is_dir() {
                        if fs::symlink_metadata(&cur)
                            .map(|m| !m.file_type().is_symlink() && m.is_dir())
                            .unwrap_or(false)
                        {
                            vp.insert(cur.clone());
                        } else {
                            return;
                        }
                    } else {
                        return;
                    }
                }
            }
        }
    };

    // Fast batch path for whole-pack uncompressed pulls (demand > 8, > 16 MiB, or no range read):
    // download each distinct pack once, then extract all its members on an APFS-tuned rayon pool.
    // Every stub in `dup_rel_paths` and `primary_stubs` (with `Some`) already passed full
    // `dp.validate_stub_restore_target` above, so parent directories are guaranteed safe.
    for (_, rel) in &dup_rel_paths {
        ensure_parent_verified(rel, &mut verified_parents);
    }
    let supports_range = client.supports_range_read();
    let mut batch_pack_stubs: HashMap<String, Vec<(PathBuf, Option<String>)>> = HashMap::new();
    let mut batch_pack_profiles: HashMap<String, Option<String>> = HashMap::new();
    let mut remaining_primary: Vec<PathBuf> = Vec::new();
    for (stub_path, parsed_opt) in primary_stubs {
        if let Some(ref s) = parsed_opt {
            ensure_parent_verified(&s.path, &mut verified_parents);
            let is_uncompressed = s.encoding == "pack"
                && matches!(s.pack_codec.as_deref(), None | Some("none"))
                && !s.key.to_ascii_lowercase().ends_with(".gz")
                && !s.key.to_ascii_lowercase().ends_with(".zst");
            let demand = pack_counts.get(&s.key).copied().unwrap_or(1);
            let wants_whole_pack = is_uncompressed
                && s.pack_offset.is_some()
                && s.pack_length.is_some()
                && (demand > 8
                    || s.pack_length.unwrap_or(0) > (16 << 20)
                    || !supports_range);
            if wants_whole_pack {
                batch_pack_profiles
                    .entry(s.key.clone())
                    .or_insert_with(|| s.gdrive_profile.clone());
                batch_pack_stubs
                    .entry(s.key.clone())
                    .or_default()
                    .push((stub_path, Some(s.sha256.clone())));
                continue;
            }
        }
        remaining_primary.push(stub_path);
    }
    for vp in &verified_parents {
        dp.mark_verified_dir(vp.clone());
    }

    if !batch_pack_stubs.is_empty() {
        let mut pack_dl_tasks = FuturesUnordered::new();
        let mut keys_iter = batch_pack_profiles.into_iter().peekable();
        let mut downloaded_packs: HashMap<String, CachedPackSource> =
            HashMap::with_capacity(batch_pack_stubs.len());
        while keys_iter.peek().is_some() || !pack_dl_tasks.is_empty() {
            while pack_dl_tasks.len() < dn_aimd.current() {
                let Some((pkey, prof)) = keys_iter.next() else {
                    break;
                };
                let cli = client.clone();
                let wd = work_arc.clone();
                let hint = pack_size_hints.get(&pkey).copied();
                pack_dl_tasks.push(tokio::spawn(async move {
                    if let Ok(Some(mem)) = cli.get_bytes_in_memory(&pkey, hint).await {
                        let dl_bytes = mem.len() as u64;
                        return (pkey, None, Ok((CachedPackSource::Mem(Arc::new(mem)), dl_bytes)));
                    }
                    let dst = wd.join(format!("pack-{}.archive", Uuid::new_v4().simple()));
                    let res = cli
                        .get_to_part_on_profile(&pkey, &dst, hint, prof.as_deref())
                        .await;
                    match res {
                        Ok((_, dl_bytes)) => match fs::File::open(&dst) {
                            Ok(fd) => (pkey, Some(dst), Ok((CachedPackSource::File(Arc::new(fd)), dl_bytes))),
                            Err(e) => (pkey, Some(dst), Err(anyhow::Error::from(e))),
                        },
                        Err(e) => (pkey, Some(dst), Err(e)),
                    }
                }));
            }
            if let Some(joined) = pack_dl_tasks.try_next().await? {
                let (pkey, dst_opt, res) = joined;
                match res {
                    Ok((src, dl_bytes)) => {
                        let _ = dn_aimd.record_success(dl_bytes);
                        if let (Some(dst), CachedPackSource::File(ref fd_arc)) = (dst_opt, &src) {
                            pack_cache
                                .lock()
                                .await
                                .insert(pkey.clone(), (dst, fd_arc.clone()));
                        }
                        downloaded_packs.insert(pkey, src);
                    }
                    Err(_) => {
                        if let Some(stubs_for_pack) = batch_pack_stubs.remove(&pkey) {
                            remaining_primary.extend(stubs_for_pack.into_iter().map(|(p, _)| p));
                        }
                    }
                }
            }
        }

        let mut extract_jobs: Vec<(PathBuf, String, CachedPackSource)> = Vec::new();
        for (pkey, stub_list) in batch_pack_stubs {
            if let Some(src) = downloaded_packs.get(&pkey) {
                for (sp, _) in stub_list {
                    extract_jobs.push((sp, pkey.clone(), src.clone()));
                }
            } else {
                remaining_primary.extend(stub_list.into_iter().map(|(p, _)| p));
            }
        }

        if !extract_jobs.is_empty() {
            let root_c = root.to_path_buf();
            let cfg_c = cfg_arc.clone();
            let dp_c = dp.clone();
            let suffix = cfg.drive.stub_suffix.clone();
            let buf_b = cfg.hash.buffer_bytes.as_usize();
            let ts_c = fetch_ts.clone();
            let vp_c = Arc::new(verified_parents.clone());
            let dup_shas: Arc<HashSet<String>> =
                Arc::new(dup_stubs_by_sha.keys().cloned().collect());
            let extracted = tokio::task::spawn_blocking(move || {
                let run_one = |(stub_path, expected_key, cached_src): (
                    PathBuf,
                    String,
                    CachedPackSource,
                )| {
                    pull_cached_pack_member(
                        &root_c,
                        &cfg_c,
                        &dp_c,
                        &suffix,
                        buf_b,
                        &ts_c,
                        &stub_path,
                        &expected_key,
                        &cached_src,
                        &vp_c,
                        &dup_shas,
                    )
                };
                match apfs_meta_pool() {
                    Some(pool) => pool.install(|| {
                        extract_jobs
                            .into_par_iter()
                            .map(run_one)
                            .collect::<Vec<_>>()
                    }),
                    None => extract_jobs.into_iter().map(run_one).collect::<Vec<_>>(),
                }
            })
            .await?;

            for (it, hrec, parent_opt, dup_src_opt) in extracted {
                if let (Some(ref sha), Some(abs)) = (&it.sha256, dup_src_opt) {
                    verified_source_by_sha.entry(sha.clone()).or_insert(abs);
                }
                if it.status == "restored" {
                    if let Some(p) = parent_opt {
                        restored_parents.insert(p);
                    }
                    fetch_journal_rows.push(serde_json::json!({
                        "at": fetch_ts,
                        "op": "fetch",
                        "agent": cfg.drive.agent,
                        "path": it.path,
                        "bytes": it.bytes,
                        "sha256": it.sha256,
                    }));
                }
                items.push(it);
                if let Some(h) = hrec {
                    restored_hashes.push(h);
                }
            }
        }
    }

    let mut stub_iter = remaining_primary.into_iter().peekable();
    let mut tasks = FuturesUnordered::new();
    while stub_iter.peek().is_some() || !tasks.is_empty() {
        while tasks.len() < dn_aimd.current() {
            let Some(stub) = stub_iter.next() else {
                break;
            };
            let cli = client.clone();
            let c = cfg_arc.clone();
            let dp_t = dp.clone();
            let r = root_arc.clone();
            let wd = work_arc.clone();
            let pc = pack_cache.clone();
            let pl = pack_locks.clone();
            let pcnt = pack_counts.clone();
            let phints = pack_size_hints.clone();
            tasks.push(tokio::spawn(async move {
                pull_one(&r, &c, &dp_t, &cli, &stub, &wd, &pc, &pl, &pcnt, &phints).await
            }));
        }
        let Some((it, hrec, parent_opt)) = tasks.try_next().await? else {
            break;
        };
        if it.status == "restored" || it.status == "present" {
            if it.status == "restored" {
                let _ = dn_aimd.record_success(it.bytes);
            }
            if !dup_stubs_by_sha.is_empty() {
                if let Some(ref sha) = it.sha256 {
                    if dup_stubs_by_sha.contains_key(sha)
                        && !verified_source_by_sha.contains_key(sha)
                    {
                        if let Some((_, abs)) = safe_rel_path(root, &it.path) {
                            if abs.is_file() {
                                verified_source_by_sha.insert(sha.clone(), abs);
                            }
                        }
                    }
                }
            }
        } else if it.status == "failed" {
            let detail_low = it.detail.as_deref().unwrap_or("").to_ascii_lowercase();
            let is_throttle = infer_http_error_status(&detail_low) >= 429
                || detail_low.contains("timed out");
            let _ = dn_aimd.record_error(is_throttle);
        }
        if it.status == "restored" {
            if let Some(p) = parent_opt {
                restored_parents.insert(p);
            }
            fetch_journal_rows.push(serde_json::json!({
                "at": fetch_ts,
                "op": "fetch",
                "agent": cfg.drive.agent,
                "path": it.path,
                "bytes": it.bytes,
                "sha256": it.sha256,
            }));
        }
        items.push(it);
        if let Some(h) = hrec {
            restored_hashes.push(h);
        }
    }

    // Materialize duplicate-sha256 stubs via zero-copy CoW clonefile/FICLONE (falling back to normal pull if primary failed).
    if !dup_stubs_by_sha.is_empty() {
        let mut fallback_stubs: Vec<PathBuf> = Vec::new();
        struct CloneJob {
            src_abs: PathBuf,
            src_attr: Option<(i64, u32)>,
            stub_path: PathBuf,
        }
        let mut clone_jobs: Vec<CloneJob> = Vec::new();
        for (sha, dup_list) in dup_stubs_by_sha {
            if let Some(src_abs) = verified_source_by_sha.get(&sha) {
                let src_attr = fs::symlink_metadata(src_abs)
                    .ok()
                    .map(|m| (mtime_ns(&m), m.mode() & 0o777));
                for dst_stub in dup_list {
                    clone_jobs.push(CloneJob {
                        src_abs: src_abs.clone(),
                        src_attr,
                        stub_path: dst_stub,
                    });
                }
            } else {
                fallback_stubs.extend(dup_list);
            }
        }
        if !clone_jobs.is_empty() {
            let root_c = root.to_path_buf();
            let cfg_c = cfg_arc.clone();
            let dp_c = dp.clone();
            let suffix = cfg.drive.stub_suffix.clone();
            let buf_b = cfg.hash.buffer_bytes.as_usize();
            let ts_c = fetch_ts.clone();
            let vp_c = Arc::new(verified_parents);
            let cloned_results = tokio::task::spawn_blocking(move || {
                let run_one = |job: CloneJob| {
                    pull_clone_from_verified(
                        &root_c,
                        &cfg_c,
                        &dp_c,
                        &suffix,
                        buf_b,
                        &ts_c,
                        &job.src_abs,
                        job.src_attr,
                        &job.stub_path,
                        &vp_c,
                    )
                };
                match apfs_meta_pool() {
                    Some(pool) => pool.install(|| {
                        clone_jobs
                            .into_par_iter()
                            .map(run_one)
                            .collect::<Vec<_>>()
                    }),
                    None => clone_jobs.into_iter().map(run_one).collect::<Vec<_>>(),
                }
            })
            .await?;
            for (it, hrec, parent_opt) in cloned_results {
                if it.status == "restored" {
                    if let Some(p) = parent_opt {
                        restored_parents.insert(p);
                    }
                    fetch_journal_rows.push(serde_json::json!({
                        "at": fetch_ts,
                        "op": "fetch",
                        "agent": cfg.drive.agent,
                        "path": it.path,
                        "bytes": it.bytes,
                        "sha256": it.sha256,
                    }));
                }
                items.push(it);
                if let Some(h) = hrec {
                    restored_hashes.push(h);
                }
            }
        }
        if !fallback_stubs.is_empty() {
            let fallback_sem = Arc::new(Semaphore::new(dn_aimd.current().max(1)));
            let mut fb_tasks = FuturesUnordered::new();
            for stub in fallback_stubs {
                let permit = fallback_sem.clone().acquire_owned().await?;
                let cli = client.clone();
                let c = cfg_arc.clone();
                let dp_t = dp.clone();
                let r = root_arc.clone();
                let wd = work_arc.clone();
                let pc = pack_cache.clone();
                let pl = pack_locks.clone();
                let pcnt = pack_counts.clone();
                let phints = pack_size_hints.clone();
                fb_tasks.push(tokio::spawn(async move {
                    let _permit = permit;
                    pull_one(&r, &c, &dp_t, &cli, &stub, &wd, &pc, &pl, &pcnt, &phints).await
                }));
            }
            while let Some((it, hrec, parent_opt)) = fb_tasks.try_next().await? {
                if it.status == "restored" {
                    if let Some(p) = parent_opt {
                        restored_parents.insert(p);
                    }
                    fetch_journal_rows.push(serde_json::json!({
                        "at": fetch_ts,
                        "op": "fetch",
                        "agent": cfg.drive.agent,
                        "path": it.path,
                        "bytes": it.bytes,
                        "sha256": it.sha256,
                    }));
                }
                items.push(it);
                if let Some(h) = hrec {
                    restored_hashes.push(h);
                }
            }
        }
    }
    for parent in &restored_parents {
        let _ = fsync_dir(parent);
    }
    if !fetch_journal_rows.is_empty() {
        let _ = append_journal_batch(&cfg.journal_file_path(root), &fetch_journal_rows);
    }
    if !restored_hashes.is_empty() || items.iter().any(|i| i.status == "failed") {
        if let Ok(mut db) = StateDb::open(&cfg.state_dir_path(root)) {
            if !restored_hashes.is_empty() {
                let _ = db.upsert_hashes(&restored_hashes);
            }
            let pull_bytes: u64 = items
                .iter()
                .filter(|i| i.status == "restored")
                .map(|i| i.bytes)
                .sum();
            let elapsed_ms = t0.elapsed().as_millis().max(1) as u64;
            let op = if is_single_range_pull {
                "range_get"
            } else {
                "get"
            };
            if pull_bytes > 0 {
                let _ = db.record_transfer_sample(
                    now_epoch_secs() as u64,
                    cfg.telemetry_provider_name(),
                    op,
                    pull_bytes,
                    elapsed_ms,
                    200,
                );
            }
            for it in items.iter().filter(|i| i.status == "failed") {
                let err_code = infer_http_error_status(it.detail.as_deref().unwrap_or(""));
                if err_code > 0 {
                    let _ = db.record_transfer_sample(
                        now_epoch_secs() as u64,
                        cfg.telemetry_provider_name(),
                        op,
                        0,
                        elapsed_ms,
                        err_code,
                    );
                }
            }
        }
    }
    drop(pack_cache);
    drop(_work_lock);
    let _ = fs::remove_dir_all(&work_dir);

    items.sort_by(|a, b| a.path.cmp(&b.path));
    let ok = items
        .iter()
        .filter(|i| i.status == "restored" || i.status == "present")
        .count();
    let failed = items.len() - ok;
    let restored_bytes = items
        .iter()
        .filter(|i| i.status == "restored")
        .map(|i| i.bytes)
        .sum();

    Ok(PullReport {
        drive: cfg.drive.name.clone(),
        ok,
        failed,
        restored_bytes,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        items,
    })
}

#[derive(Clone)]
enum CachedPackSource {
    Mem(Arc<bytes::Bytes>),
    File(Arc<fs::File>),
}

#[allow(clippy::too_many_arguments)]
fn pull_cached_pack_member(
    root: &Path,
    cfg: &SwapConfig,
    dp: &crate::paths::DrivePaths,
    suffix: &str,
    buf_bytes: usize,
    updated_at: &str,
    stub_path: &Path,
    expected_key: &str,
    cached_src: &CachedPackSource,
    verified_parents: &HashSet<PathBuf>,
    dup_shas: &HashSet<String>,
) -> (PullItem, Option<HashRecord>, Option<PathBuf>, Option<PathBuf>) {
    let real_guess =
        real_path_from_stub(stub_path, suffix).unwrap_or_else(|| stub_path.to_path_buf());
    let rel_guess = real_guess
        .strip_prefix(root)
        .unwrap_or(&real_guess)
        .to_string_lossy()
        .replace('\\', "/");

    let mut stub_lock = match FileLock::lock_existing_exclusive(stub_path) {
        Ok(l) => l,
        Err(_) => {
            if real_guess.is_file() {
                let local_sha = crate::hash::sha256_path(&real_guess, 1 << 20).ok();
                return (
                    PullItem {
                        path: rel_guess,
                        status: "present".into(),
                        bytes: fs::metadata(&real_guess).map(|m| m.len()).unwrap_or(0),
                        sha256: local_sha,
                        detail: Some("already present on disk".into()),
                    },
                    None,
                    None,
                    None,
                );
            }
            return (
                PullItem {
                    path: crate::error::redact_sensitive(&rel_guess),
                    status: "failed".into(),
                    bytes: 0,
                    sha256: None,
                    detail: Some("no file and no stub".into()),
                },
                None,
                None,
                None,
            );
        }
    };

    let s = match OffloadStub::read_from_locked_file(stub_lock.file_mut()) {
        Ok(Some(stub)) => stub,
        Ok(None) => {
            return (
                if real_guess.is_file() {
                    PullItem {
                        path: rel_guess,
                        status: "present".into(),
                        bytes: fs::metadata(&real_guess).map(|m| m.len()).unwrap_or(0),
                        sha256: None,
                        detail: Some("restored concurrently by another fetch".into()),
                    }
                } else {
                    PullItem {
                        path: rel_guess,
                        status: "failed".into(),
                        bytes: 0,
                        sha256: None,
                        detail: Some("stub vanished without restoring file".into()),
                    }
                },
                None,
                None,
                None,
            );
        }
        Err(()) => {
            return (
                PullItem {
                    path: rel_guess,
                    status: "failed".into(),
                    bytes: 0,
                    sha256: None,
                    detail: Some("stub JSON is unreadable or invalid".into()),
                },
                None,
                None,
                None,
            );
        }
    };

    let (norm_rel, dest) = match dp.validate_stub_restore_target(
        cfg,
        stub_path,
        &s.path,
        Some(&s.key),
    ) {
            Ok(pair) => pair,
            Err(why) => {
                let stub_rel = stub_path
                    .strip_prefix(root)
                    .unwrap_or(stub_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                return (
                    PullItem {
                        path: stub_rel,
                        status: "failed".into(),
                        bytes: 0,
                        sha256: None,
                        detail: Some(why.into()),
                    },
                    None,
                    None,
                    None,
                );
            }
        };
    if let Err(why) = check_stub_bucket_match(cfg, &s) {
        return (
            PullItem {
                path: norm_rel,
                status: "failed".into(),
                bytes: 0,
                sha256: None,
                detail: Some(why),
            },
            None,
            None,
            None,
        );
    }
    let (Some(off), Some(len)) = (s.pack_offset, s.pack_length) else {
        return (
            PullItem {
                path: norm_rel,
                status: "failed".into(),
                bytes: s.bytes,
                sha256: Some(s.sha256),
                detail: Some("stub missing pack offset/length".into()),
            },
            None,
            None,
            None,
        );
    };
    if s.encoding != "pack" || s.key != expected_key {
        return (
            PullItem {
                path: norm_rel,
                status: "failed".into(),
                bytes: s.bytes,
                sha256: Some(s.sha256),
                detail: Some("stub changed pack key concurrently".into()),
            },
            None,
            None,
            None,
        );
    }

    if let Some(parent) = dest.parent() {
        if !verified_parents.contains(parent) {
            if let Err(e) = fs::create_dir_all(parent) {
                return (
                    PullItem {
                        path: norm_rel,
                        status: "failed".into(),
                        bytes: 0,
                        sha256: Some(s.sha256),
                        detail: Some(e.to_string()),
                    },
                    None,
                    None,
                    None,
                );
            }
        }
    }

    let fname = dest.file_name().and_then(|x| x.to_str()).unwrap_or("file");
    let part = dest.with_file_name(format!(
        ".{fname}.{}.{}.part",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));

    let part_md = match match cached_src {
        CachedPackSource::Mem(buf) => extract_slice_verified_and_finalize(
            buf.as_ref(),
            off,
            len,
            &part,
            &s.sha256,
            s.mtime_ns,
            s.mode,
        ),
        CachedPackSource::File(fd) => extract_range_verified_and_finalize(
            fd,
            off,
            len,
            &part,
            &s.sha256,
            s.mtime_ns,
            s.mode,
        ),
    } {
        Ok(md) => md,
        Err(e) => {
            let _ = fs::remove_file(&part);
            return (
                PullItem {
                    path: norm_rel,
                    status: "failed".into(),
                    bytes: s.bytes,
                    sha256: Some(s.sha256),
                    detail: Some(format!("{e}; stub kept")),
                },
                None,
                None,
                None,
            );
        }
    };

    match place_file_no_clobber(&part, &dest) {
        Ok(true) => {}
        Ok(false) => {
            let _ = fs::remove_file(&part);
            if fs::symlink_metadata(&dest)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return (
                    PullItem {
                        path: norm_rel,
                        status: "failed".into(),
                        bytes: s.bytes,
                        sha256: Some(s.sha256),
                        detail: Some("stub path escapes drive root or traverses symlink".into()),
                    },
                    None,
                    None,
                    None,
                );
            }
            let ok_sha = crate::hash::sha256_path(&dest, buf_bytes)
                .map(|h| h == s.sha256)
                .unwrap_or(false);
            if ok_sha {
                let _ = fs::remove_file(stub_path);
                drop(stub_lock);
                let dup_src = dup_shas.contains(&s.sha256).then(|| dest.clone());
                return (
                    PullItem {
                        path: norm_rel,
                        status: "present".into(),
                        bytes: s.bytes,
                        sha256: Some(s.sha256),
                        detail: Some("restored concurrently (sha256 verified); stub cleaned".into()),
                    },
                    None,
                    None,
                    dup_src,
                );
            }
            return (
                PullItem {
                    path: norm_rel,
                    status: "failed".into(),
                    bytes: s.bytes,
                    sha256: Some(s.sha256),
                    detail: Some("a different file appeared at path during pull; kept local file and stub".into()),
                },
                None,
                None,
                None,
            );
        }
        Err(e) => {
            let _ = fs::remove_file(&part);
            return (
                PullItem {
                    path: norm_rel,
                    status: "failed".into(),
                    bytes: s.bytes,
                    sha256: Some(s.sha256),
                    detail: Some(format!("atomic restore failed: {e}")),
                },
                None,
                None,
                None,
            );
        }
    }

    let parent_opt = dest.parent().map(|p| p.to_path_buf());
    let _ = fs::remove_file(stub_path);
    drop(stub_lock);

    let md_opt = fs::symlink_metadata(&dest).ok().or(part_md);
    let hrec = md_opt.map(|md| HashRecord {
        rel_path: norm_rel.clone(),
        size: md.size(),
        mtime_ns: mtime_ns(&md),
        ctime_ns: ctime_ns(&md),
        ino: md.ino(),
        dev: md.dev(),
        sha256: s.sha256.clone(),
        blake3: s.blake3.clone(),
        is_secret: false,
        is_sqlite: false,
        updated_at: updated_at.to_string(),
    });
    let dup_src = dup_shas.contains(&s.sha256).then_some(dest);

    (
        PullItem {
            path: norm_rel,
            status: "restored".into(),
            bytes: s.bytes,
            sha256: Some(s.sha256),
            detail: None,
        },
        hrec,
        parent_opt,
        dup_src,
    )
}

#[allow(clippy::too_many_arguments)]
fn pull_clone_from_verified(
    root: &Path,
    cfg: &SwapConfig,
    dp: &crate::paths::DrivePaths,
    suffix: &str,
    buf_bytes: usize,
    updated_at: &str,
    src_abs: &Path,
    src_attr: Option<(i64, u32)>,
    stub_path: &Path,
    verified_parents: &HashSet<PathBuf>,
) -> (PullItem, Option<HashRecord>, Option<PathBuf>) {
    let real_guess = real_path_from_stub(stub_path, suffix).unwrap_or_else(|| stub_path.to_path_buf());
    let rel_guess = real_guess
        .strip_prefix(root)
        .unwrap_or(&real_guess)
        .to_string_lossy()
        .replace('\\', "/");

    let mut stub_lock = match FileLock::lock_existing_exclusive(stub_path) {
        Ok(l) => l,
        Err(_) => {
            if real_guess.is_file() {
                let local_sha = crate::hash::sha256_path(&real_guess, 1 << 20).ok();
                return (
                    PullItem {
                        path: rel_guess,
                        status: "present".into(),
                        bytes: fs::metadata(&real_guess).map(|m| m.len()).unwrap_or(0),
                        sha256: local_sha,
                        detail: Some("already present on disk".into()),
                    },
                    None,
                    None,
                );
            }
            return (
                PullItem {
                    path: crate::error::redact_sensitive(&rel_guess),
                    status: "failed".into(),
                    bytes: 0,
                    sha256: None,
                    detail: Some("no file and no stub".into()),
                },
                None,
                None,
            );
        }
    };
    let s = match OffloadStub::read_from_locked_file(stub_lock.file_mut()) {
        Ok(Some(stub)) => stub,
        Ok(None) => {
            return (
                if real_guess.is_file() {
                    PullItem {
                        path: rel_guess,
                        status: "present".into(),
                        bytes: fs::metadata(&real_guess).map(|m| m.len()).unwrap_or(0),
                        sha256: None,
                        detail: Some("restored concurrently by another fetch".into()),
                    }
                } else {
                    PullItem {
                        path: rel_guess,
                        status: "failed".into(),
                        bytes: 0,
                        sha256: None,
                        detail: Some("stub vanished without restoring file".into()),
                    }
                },
                None,
                None,
            );
        }
        Err(()) => {
            return (
                PullItem {
                    path: rel_guess,
                    status: "failed".into(),
                    bytes: 0,
                    sha256: None,
                    detail: Some("stub JSON is unreadable or invalid".into()),
                },
                None,
                None,
            );
        }
    };
    let (norm_rel, dest) = match dp.validate_stub_restore_target(
        cfg,
        stub_path,
        &s.path,
        Some(&s.key),
    ) {
        Ok(pair) => pair,
        Err(why) => {
            let stub_rel = stub_path
                .strip_prefix(root)
                .unwrap_or(stub_path)
                .to_string_lossy()
                .replace('\\', "/");
            return (
                PullItem {
                    path: stub_rel,
                    status: "failed".into(),
                    bytes: 0,
                    sha256: None,
                    detail: Some(why.into()),
                },
                None,
                None,
            );
        }
    };
    if let Err(why) = check_stub_bucket_match(cfg, &s) {
        return (
            PullItem {
                path: norm_rel,
                status: "failed".into(),
                bytes: 0,
                sha256: None,
                detail: Some(why),
            },
            None,
            None,
        );
    }
    if let Some(parent) = dest.parent() {
        if !verified_parents.contains(parent) {
            if let Err(e) = fs::create_dir_all(parent) {
                return (
                    PullItem {
                        path: norm_rel,
                        status: "failed".into(),
                        bytes: 0,
                        sha256: Some(s.sha256),
                        detail: Some(e.to_string()),
                    },
                    None,
                    None,
                );
            }
        }
    }
    let fname = dest.file_name().and_then(|x| x.to_str()).unwrap_or("file");
    let part = dest.with_file_name(format!(
        ".{fname}.{}.{}.part",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let cloned_fast = match reflink_or_copy(src_abs, &part) {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&part);
            return (
                PullItem {
                    path: norm_rel,
                    status: "failed".into(),
                    bytes: s.bytes,
                    sha256: Some(s.sha256),
                    detail: Some(format!("clone restore failed: {e}; stub kept")),
                },
                None,
                None,
            );
        }
    };
    let (src_mtime_eq, src_mode_eq) = match (cloned_fast && cfg!(target_os = "macos"), src_attr) {
        (true, Some((sm, sp))) => (
            s.mtime_ns.map(|ns| ns == sm).unwrap_or(true),
            s.mode.map(|m| (m & 0o777) == sp).unwrap_or(true),
        ),
        _ => (false, false),
    };
    if !src_mtime_eq {
        if let Some(ns) = s.mtime_ns {
            let _ = set_mtime_ns(&part, ns);
        }
    }
    if !src_mode_eq {
        if let Some(mode) = s.mode {
            let _ = fs::set_permissions(&part, fs::Permissions::from_mode(mode & 0o777));
        }
    }
    match place_file_no_clobber(&part, &dest) {
        Ok(true) => {}
        Ok(false) => {
            let _ = fs::remove_file(&part);
            if fs::symlink_metadata(&dest)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return (
                    PullItem {
                        path: norm_rel,
                        status: "failed".into(),
                        bytes: s.bytes,
                        sha256: Some(s.sha256),
                        detail: Some("stub path escapes drive root or traverses symlink".into()),
                    },
                    None,
                    None,
                );
            }
            let ok_sha = crate::hash::sha256_path(&dest, buf_bytes)
                .map(|h| h == s.sha256)
                .unwrap_or(false);
            if ok_sha {
                let _ = fs::remove_file(stub_path);
                drop(stub_lock);
                return (
                    PullItem {
                        path: norm_rel,
                        status: "present".into(),
                        bytes: s.bytes,
                        sha256: Some(s.sha256),
                        detail: Some("restored concurrently (sha256 verified); stub cleaned".into()),
                    },
                    None,
                    None,
                );
            }
            return (
                PullItem {
                    path: norm_rel,
                    status: "failed".into(),
                    bytes: s.bytes,
                    sha256: Some(s.sha256),
                    detail: Some("a different file appeared at path during pull; kept local file and stub".into()),
                },
                None,
                None,
            );
        }
        Err(e) => {
            let _ = fs::remove_file(&part);
            return (
                PullItem {
                    path: norm_rel,
                    status: "failed".into(),
                    bytes: s.bytes,
                    sha256: Some(s.sha256),
                    detail: Some(format!("atomic restore failed: {e}")),
                },
                None,
                None,
            );
        }
    }
    let parent_opt = dest.parent().map(|p| p.to_path_buf());
    let _ = fs::remove_file(stub_path);
    drop(stub_lock);

    let hrec = fs::symlink_metadata(&dest).ok().map(|md| HashRecord {
        rel_path: norm_rel.clone(),
        size: md.size(),
        mtime_ns: mtime_ns(&md),
        ctime_ns: ctime_ns(&md),
        ino: md.ino(),
        dev: md.dev(),
        sha256: s.sha256.clone(),
        blake3: s.blake3.clone(),
        is_secret: false,
        is_sqlite: false,
        updated_at: updated_at.to_string(),
    });
    (
        PullItem {
            path: norm_rel,
            status: "restored".into(),
            bytes: s.bytes,
            sha256: Some(s.sha256),
            detail: None,
        },
        hrec,
        parent_opt,
    )
}

#[allow(clippy::too_many_arguments)]
async fn pull_one(
    root: &Path,
    cfg: &SwapConfig,
    dp: &crate::paths::DrivePaths,
    client: &RemoteClient,
    stub_path: &Path,
    work_dir: &Path,
    pack_cache: &Mutex<HashMap<String, (PathBuf, Arc<fs::File>)>>,
    pack_locks: &Mutex<HashMap<String, Arc<Mutex<()>>>>,
    pack_counts: &HashMap<String, usize>,
    pack_size_hints: &HashMap<String, u64>,
) -> (PullItem, Option<HashRecord>, Option<PathBuf>) {
    let real_guess = real_path_from_stub(stub_path, &cfg.drive.stub_suffix)
        .unwrap_or_else(|| stub_path.to_path_buf());
    let rel_guess = real_guess
        .strip_prefix(root)
        .unwrap_or(&real_guess)
        .to_string_lossy()
        .replace('\\', "/");

    let mut stub_lock = match FileLock::lock_existing_exclusive(stub_path) {
        Ok(l) => l,
        Err(_) => {
            if real_guess.is_file() {
                let local_sha = crate::hash::sha256_path(&real_guess, 1 << 20).ok();
                return (
                    PullItem {
                        path: rel_guess,
                        status: "present".into(),
                        bytes: fs::metadata(&real_guess).map(|m| m.len()).unwrap_or(0),
                        sha256: local_sha,
                        detail: Some("already present on disk".into()),
                    },
                    None,
                    None,
                );
            }
            return (
                PullItem {
                    path: crate::error::redact_sensitive(&rel_guess),
                    status: "failed".into(),
                    bytes: 0,
                    sha256: None,
                    detail: Some("no file and no stub".into()),
                },
                None,
                None,
            );
        }
    };

    let s = match OffloadStub::read_from_locked_file(stub_lock.file_mut()) {
        Ok(Some(stub)) => stub,
        Ok(None) => {
            return (
                if real_guess.is_file() {
                    PullItem {
                        path: rel_guess,
                        status: "present".into(),
                        bytes: fs::metadata(&real_guess).map(|m| m.len()).unwrap_or(0),
                        sha256: None,
                        detail: Some("restored concurrently by another fetch".into()),
                    }
                } else {
                    PullItem {
                        path: rel_guess,
                        status: "failed".into(),
                        bytes: 0,
                        sha256: None,
                        detail: Some("stub vanished without restoring file".into()),
                    }
                },
                None,
                None,
            );
        }
        Err(()) => {
            return (
                PullItem {
                    path: rel_guess,
                    status: "failed".into(),
                    bytes: 0,
                    sha256: None,
                    detail: Some("stub JSON is unreadable or invalid".into()),
                },
                None,
                None,
            );
        }
    };

    let (norm_rel, dest) = match dp.validate_stub_restore_target(
        cfg,
        stub_path,
        &s.path,
        Some(&s.key),
    ) {
        Ok(pair) => pair,
        Err(why) => {
            let stub_rel = stub_path
                .strip_prefix(root)
                .unwrap_or(stub_path)
                .to_string_lossy()
                .replace('\\', "/");
            return (
                PullItem {
                    path: stub_rel,
                    status: "failed".into(),
                    bytes: 0,
                    sha256: None,
                    detail: Some(why.into()),
                },
                None,
                None,
            );
        }
    };
    if let Err(why) = check_stub_bucket_match(cfg, &s) {
        return (
            PullItem {
                path: norm_rel,
                status: "failed".into(),
                bytes: 0,
                sha256: None,
                detail: Some(why),
            },
            None,
            None,
        );
    }

    if dest.is_file() {
        let ok_sha = crate::hash::sha256_path(&dest, cfg.hash.buffer_bytes.as_usize())
            .map(|h| h == s.sha256)
            .unwrap_or(false);
        if ok_sha {
            let _ = fs::remove_file(stub_path);
            drop(stub_lock);
            return (
                PullItem {
                    path: norm_rel,
                    status: "present".into(),
                    bytes: s.bytes,
                    sha256: Some(s.sha256),
                    detail: Some("already restored (sha256 verified); stub cleaned".into()),
                },
                None,
                None,
            );
        }
        return (
            PullItem {
                path: norm_rel,
                status: "failed".into(),
                bytes: s.bytes,
                sha256: Some(s.sha256),
                detail: Some("a different file already exists at path; stub kept".into()),
            },
            None,
            None,
        );
    }

    if let Some(parent) = dest.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return (
                PullItem {
                    path: norm_rel,
                    status: "failed".into(),
                    bytes: 0,
                    sha256: Some(s.sha256),
                    detail: Some(e.to_string()),
                },
                None,
                None,
            );
        }
    }

    let fname = dest.file_name().and_then(|x| x.to_str()).unwrap_or("file");
    let part = dest.with_file_name(format!(
        ".{fname}.{}.{}.part",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));

    let dl_res: Result<()> = match s.encoding.as_str() {
        "identity" => async {
            let (got_sha, got_len) = client
                .get_to_part_on_profile(&s.key, &part, Some(s.bytes), s.gdrive_profile.as_deref())
                .await?;
            if got_len != s.bytes || got_sha != s.sha256 {
                return Err(SwapError::remote(format!(
                    "integrity mismatch: got {got_len}B {} != expected {}B {}",
                    &got_sha[..12],
                    s.bytes,
                    &s.sha256[..12.min(s.sha256.len())]
                )));
            }
            Ok(())
        }
        .await,
        "gzip" | "zstd" => async {
            let raw_part = work_dir.join(format!("raw-{}.bin", Uuid::new_v4().simple()));
            let _ = client
                .get_to_part_on_profile(&s.key, &raw_part, None, s.gdrive_profile.as_deref())
                .await?;
            let enc = s.encoding.clone();
            let part_c = part.clone();
            let want_sha = s.sha256.clone();
            let rp = raw_part.clone();
            let res = tokio::task::spawn_blocking(move || -> Result<()> {
                use sha2::{Digest, Sha256};
                use std::io::{Read, Write};
                let f = fs::File::open(&rp)?;
                let mut reader: Box<dyn Read> = if enc == "gzip" {
                    Box::new(flate2::read::GzDecoder::new(f))
                } else {
                    Box::new(zstd::stream::read::Decoder::new(f)?)
                };
                let mut out = fs::File::create(&part_c)?;
                let mut sha = Sha256::new();
                let mut buf = vec![0u8; 1 << 20];
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    out.write_all(&buf[..n])?;
                    sha.update(&buf[..n]);
                }
                out.flush()?;
                out.sync_all()?;
                let got = hex::encode(sha.finalize());
                if got != want_sha {
                    return Err(SwapError::remote(format!(
                        "decompressed sha256 mismatch: got {} != {}",
                        &got[..12],
                        &want_sha[..12.min(want_sha.len())]
                    )));
                }
                Ok(())
            })
            .await?;
            let _ = fs::remove_file(&raw_part);
            res
        }
        .await,
        "pack" => async {
            let member = s
                .member
                .as_deref()
                .ok_or_else(|| SwapError::remote("pack stub missing member field"))?;
            let is_uncompressed = matches!(s.pack_codec.as_deref(), None | Some("none"))
                && !s.key.to_ascii_lowercase().ends_with(".gz")
                && !s.key.to_ascii_lowercase().ends_with(".zst");
            let demand = pack_counts.get(&s.key).copied().unwrap_or(1);

            // Fast surgical path: fetch ONLY the member's byte span via HTTP Range when pulling <= 8 members.
            if let (true, Some(off), Some(len)) = (is_uncompressed, s.pack_offset, s.pack_length) {
                if demand <= 8 && len <= (16 << 20) && client.supports_range_read() {
                    let already_cached = pack_cache.lock().await.contains_key(&s.key);
                    if !already_cached {
                        let data = client
                            .get_exact_range_on_profile(
                                &s.key,
                                off,
                                len,
                                s.gdrive_profile.as_deref(),
                            )
                            .await?;
                        let want_sha = s.sha256.clone();
                        let part_c = part.clone();
                        tokio::task::spawn_blocking(move || -> Result<()> {
                            use sha2::{Digest, Sha256};
                            use std::io::Write;
                            let got = hex::encode(Sha256::digest(&data));
                            if got != want_sha {
                                return Err(SwapError::remote(format!(
                                    "pack range @{off}+{len} sha256 mismatch: expected {}, got {}",
                                    &want_sha[..12.min(want_sha.len())],
                                    &got[..12]
                                )));
                            }
                            let mut out = fs::File::create(&part_c)?;
                            out.write_all(&data)?;
                            out.flush()?;
                            Ok(())
                        })
                        .await??;
                        return Ok(());
                    }
                }
            }

            let key_lock = {
                let mut g = pack_locks.lock().await;
                g.entry(s.key.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(())))
                    .clone()
            };
            let (cached_path, cached_fd) = {
                let _kl = key_lock.lock().await;
                let existing = pack_cache.lock().await.get(&s.key).cloned();
                if let Some(entry) = existing {
                    entry
                } else {
                    let dst = work_dir.join(format!("pack-{}.archive", Uuid::new_v4().simple()));
                    let size_hint = pack_size_hints.get(&s.key).copied();
                    let _ = client
                        .get_to_part_on_profile(&s.key, &dst, size_hint, s.gdrive_profile.as_deref())
                        .await?;
                    let fd = Arc::new(fs::File::open(&dst)?);
                    let entry = (dst, fd);
                    pack_cache.lock().await.insert(s.key.clone(), entry.clone());
                    entry
                }
            };
            let part_c = part.clone();
            let want_sha = s.sha256.clone();
            if let (true, Some(off), Some(len)) = (is_uncompressed, s.pack_offset, s.pack_length) {
                tokio::task::spawn_blocking(move || {
                    extract_range_verified_and_finalize(
                        &cached_fd, off, len, &part_c, &want_sha, None, None,
                    )?;
                    Ok::<_, anyhow::Error>(())
                })
                .await??;
            } else {
                let key_hint = s.key.clone();
                let member_s = member.to_string();
                tokio::task::spawn_blocking(move || {
                    extract_member_verified(&cached_path, &key_hint, &member_s, &part_c, &want_sha)?;
                    Ok::<_, anyhow::Error>(())
                })
                .await??;
            }
            Ok(())
        }
        .await,
        other => Err(SwapError::remote(format!("unsupported stub encoding {other:?}"))),
    };

    if let Err(e) = dl_res {
        let _ = fs::remove_file(&part);
        return (
            PullItem {
                path: norm_rel,
                status: "failed".into(),
                bytes: s.bytes,
                sha256: Some(s.sha256),
                detail: Some(format!("{e}; stub kept")),
            },
            None,
            None,
        );
    }

    if let Some(ns) = s.mtime_ns {
        let _ = set_mtime_ns(&part, ns);
    }
    if let Some(mode) = s.mode {
        let _ = fs::set_permissions(&part, fs::Permissions::from_mode(mode & 0o777));
    }
    match place_file_no_clobber(&part, &dest) {
        Ok(true) => {}
        Ok(false) => {
            let _ = fs::remove_file(&part);
            let ok_sha = crate::hash::sha256_path(&dest, cfg.hash.buffer_bytes.as_usize())
                .map(|h| h == s.sha256)
                .unwrap_or(false);
            if ok_sha {
                let _ = fs::remove_file(stub_path);
                drop(stub_lock);
                return (
                    PullItem {
                        path: norm_rel,
                        status: "present".into(),
                        bytes: s.bytes,
                        sha256: Some(s.sha256),
                        detail: Some("restored concurrently (sha256 verified); stub cleaned".into()),
                    },
                    None,
                    None,
                );
            }
            return (
                PullItem {
                    path: norm_rel,
                    status: "failed".into(),
                    bytes: s.bytes,
                    sha256: Some(s.sha256),
                    detail: Some("a different file appeared at path during pull; kept local file and stub".into()),
                },
                None,
                None,
            );
        }
        Err(e) => {
            let _ = fs::remove_file(&part);
            return (
                PullItem {
                    path: norm_rel,
                    status: "failed".into(),
                    bytes: s.bytes,
                    sha256: Some(s.sha256),
                    detail: Some(format!("atomic restore failed: {e}")),
                },
                None,
                None,
            );
        }
    }
    let parent_opt = dest.parent().map(|p| p.to_path_buf());
    let _ = fs::remove_file(stub_path);
    drop(stub_lock);

    let hrec = fs::symlink_metadata(&dest).ok().map(|md| HashRecord {
        rel_path: norm_rel.clone(),
        size: md.size(),
        mtime_ns: mtime_ns(&md),
        ctime_ns: ctime_ns(&md),
        ino: md.ino(),
        dev: md.dev(),
        sha256: s.sha256.clone(),
        blake3: s.blake3.clone(),
        is_secret: false,
        is_sqlite: false,
        updated_at: now_iso(),
    });

    (
        PullItem {
            path: norm_rel,
            status: "restored".into(),
            bytes: s.bytes,
            sha256: Some(s.sha256),
            detail: None,
        },
        hrec,
        parent_opt,
    )
}

// ---------- Verify (Stubs + MP4 Faststart) ----------

#[derive(Clone, Debug, Serialize)]
pub struct FaststartItem {
    pub path: String,
    pub bytes: u64,
    pub status: FaststartStatus,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifyReport {
    pub drive: String,
    pub stubs_checked: usize,
    pub stubs_ignored: usize,
    pub stubs_ok: usize,
    pub stubs_relocated: Vec<RefusedRow>,
    pub stubs_bad: Vec<RefusedRow>,
    pub mp4_checked: usize,
    pub mp4_faststart: usize,
    pub mp4_moov_at_end: usize,
    pub mp4_moov_at_end_sample: Vec<FaststartItem>,
    pub elapsed_ms: f64,
}

#[allow(clippy::too_many_arguments)]
pub async fn run_verify(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    remote_check: bool,
    deep_sha: bool,
    check_faststart: bool,
    extra_ignore_globs: &[String],
    warn_relocated: bool,
) -> Result<VerifyReport> {
    let t0 = Instant::now();
    let norm_targets = normalize_targets(root, targets)?;
    for t in &norm_targets {
        if t == "." {
            continue;
        }
        let abs = root.join(t);
        let stub_abs = stub_path_for(&abs, &cfg.drive.stub_suffix);
        let abs_md = crate::ops::check_path_accessible(&abs, t)?;
        let stub_md = crate::ops::check_path_accessible(&stub_abs, t)?;
        if abs_md.is_none() && stub_md.is_none() {
            return Err(SwapError::missing(format!(
                "no file, directory, or stub at {t}"
            )));
        }
    }
    let scan = scan_drive_targets(root, cfg, &norm_targets, check_faststart, true, 0)?;
    let mut all_ignore = cfg.scan.ignore_stub_globs.clone();
    all_ignore.extend_from_slice(extra_ignore_globs);
    let ignore_set = build_globset(&all_ignore)?;

    let mut stubs_ignored = 0usize;
    let stubs: Vec<_> = scan
        .stubs
        .into_iter()
        .filter(|st| {
            let in_target = norm_targets.is_empty()
                || norm_targets.iter().any(|t| {
                    let t_low = t.to_ascii_lowercase();
                    let tr_low = st.target_rel.to_ascii_lowercase();
                    t == "."
                        || tr_low == t_low
                        || st.rel_path.eq_ignore_ascii_case(t)
                        || tr_low.starts_with(&format!("{t_low}/"))
                });
            if !in_target {
                return false;
            }
            if ignore_set.is_match(&st.rel_path) || ignore_set.is_match(&st.target_rel) {
                stubs_ignored += 1;
                return false;
            }
            true
        })
        .collect();

    let client = if remote_check || deep_sha {
        Some(RemoteClient::connect_ro(root, cfg)?)
    } else {
        None
    };

    // Deduplicate remote object keys and resolve sizes in parallel (or single LIST + cross-prefix
    // HEAD fallback when >200 keys) so verifying 100k packed stubs issues ~50 HEAD calls instead
    // of 100k serial HEAD calls, without false-failing on cross-prefix stubs.
    let (remote_sizes, remote_errs) = if let Some(ref cli) = client {
        let uniq_keys: Vec<String> = stubs
            .iter()
            .filter_map(|st| st.stub.as_ref().map(|s| s.key.clone()))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        resolve_remote_object_sizes(cli, cfg, uniq_keys).await?
    } else {
        (HashMap::new(), HashMap::new())
    };

    let dp = crate::paths::DrivePaths::from_config(root, cfg);
    enum StubLocalCheck {
        Ok,
        Relocated(RefusedRow),
        Bad(RefusedRow),
    }
    let check_one = |st: &crate::scan::ScannedStub| -> StubLocalCheck {
        let Some(ref s) = st.stub else {
            return StubLocalCheck::Bad(RefusedRow {
                path: st.rel_path.clone(),
                why: "unreadable or missing required v1 stub fields".into(),
            });
        };
        let stub_abs = root.join(&st.rel_path);
        if let Err(why) = dp.validate_stub_restore_target(cfg, &stub_abs, &s.path, Some(&s.key)) {
            let is_pure_relocation =
                why == "stub internal path does not match stub location (refusing redirected restore)";
            let row = RefusedRow {
                path: st.rel_path.clone(),
                why: if is_pure_relocation {
                    format!("stub path {:?} != expected {:?}", s.path, st.target_rel)
                } else {
                    why.into()
                },
            };
            return if warn_relocated && is_pure_relocation {
                StubLocalCheck::Relocated(row)
            } else {
                StubLocalCheck::Bad(row)
            };
        }
        if let Err(why) = check_stub_bucket_match(cfg, s) {
            return StubLocalCheck::Bad(RefusedRow {
                path: st.rel_path.clone(),
                why,
            });
        }
        StubLocalCheck::Ok
    };

    let local_checks: Vec<StubLocalCheck> = if stubs.len() >= 64 {
        let workers = cfg.effective_workers(cfg.hash.parallel_workers);
        crate::paths::shared_rayon_pool(workers)?
            .install(|| stubs.par_iter().map(check_one).collect())
    } else {
        stubs.iter().map(check_one).collect()
    };

    let mut stubs_ok = 0usize;
    let mut stubs_relocated = Vec::new();
    let mut stubs_bad = Vec::new();
    for (st, chk) in stubs.iter().zip(local_checks) {
        let s = match chk {
            StubLocalCheck::Ok => st.stub.as_ref().expect("checked ok"),
            StubLocalCheck::Relocated(row) => {
                stubs_relocated.push(row);
                continue;
            }
            StubLocalCheck::Bad(row) => {
                stubs_bad.push(row);
                continue;
            }
        };
        if let Some(ref cli) = client {
            if let Some(err) = remote_errs.get(&s.key) {
                stubs_bad.push(RefusedRow {
                    path: s.path.clone(),
                    why: format!("head failed: {err}"),
                });
                continue;
            }
            match remote_sizes.get(&s.key).copied().flatten() {
                None => {
                    stubs_bad.push(RefusedRow {
                        path: s.path.clone(),
                        why: format!("remote object {} missing", s.key),
                    });
                    continue;
                }
                Some(rsize) => {
                    if s.encoding == "identity" && rsize != s.bytes {
                        stubs_bad.push(RefusedRow {
                            path: s.path.clone(),
                            why: format!("remote size {rsize} != stub bytes {}", s.bytes),
                        });
                        continue;
                    }
                    if deep_sha && s.encoding == "identity" {
                        match cli
                            .readback_sha256_on_profile(
                                &s.key,
                                Some(s.bytes),
                                s.gdrive_profile.as_deref(),
                            )
                            .await
                        {
                            Ok((got, _)) if got != s.sha256 => {
                                stubs_bad.push(RefusedRow {
                                    path: s.path.clone(),
                                    why: format!("deep readback sha256 mismatch: {}", &got[..12]),
                                });
                                continue;
                            }
                            Err(e) => {
                                stubs_bad.push(RefusedRow {
                                    path: s.path.clone(),
                                    why: format!("deep readback failed: {e}"),
                                });
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        stubs_ok += 1;
    }

    let mut mp4_checked = 0usize;
    let mut mp4_faststart = 0usize;
    let mut mp4_moov_at_end = 0usize;
    let mut moov_sample = Vec::new();

    if check_faststart {
        let mp4s: Vec<_> = scan
            .files
            .into_iter()
            .filter(|f| {
                let low = f.rel_path.to_ascii_lowercase();
                (low.ends_with(".mp4") || low.ends_with(".mov") || low.ends_with(".m4v"))
                    && (norm_targets.is_empty()
                        || norm_targets.iter().any(|t| {
                            t == "." || f.rel_path == *t || f.rel_path.starts_with(&format!("{t}/"))
                        }))
            })
            .collect();
        let results: Vec<(String, u64, FaststartStatus)> = mp4s
            .par_iter()
            .map(|f| (f.rel_path.clone(), f.logical_bytes, inspect_mp4_faststart(&f.abs_path)))
            .collect();
        mp4_checked = results.len();
        for (p, b, st) in results {
            match st {
                FaststartStatus::Faststart => mp4_faststart += 1,
                FaststartStatus::MoovAtEnd => {
                    mp4_moov_at_end += 1;
                    if moov_sample.len() < 25 {
                        moov_sample.push(FaststartItem {
                            path: p,
                            bytes: b,
                            status: st,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    Ok(VerifyReport {
        drive: cfg.drive.name.clone(),
        stubs_checked: stubs.len(),
        stubs_ignored,
        stubs_ok,
        stubs_relocated,
        stubs_bad,
        mp4_checked,
        mp4_faststart,
        mp4_moov_at_end,
        mp4_moov_at_end_sample: moov_sample,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

pub(crate) fn forged_stub_refusal(rep: &VerifyReport) -> Option<String> {
    let forged: Vec<String> = rep
        .stubs_bad
        .iter()
        .filter(|b| {
            b.why.starts_with("stub path ")
                || b.why.starts_with("stub key ")
                || b.why.contains("escapes drive root")
                || b.why.contains("protected control/metadata")
                || b.why.contains("symlinks are refused")
                || b.why.contains("refusing redirected restore")
        })
        .take(10)
        .map(|b| format!("{} ({})", b.path, b.why))
        .collect();
    if forged.is_empty() {
        None
    } else {
        Some(format!(
            "verify refused {} forged/redirected stub(s): {}",
            forged.len(),
            forged.join("; ")
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum ManifestFormat {
    Standard,
    #[value(alias = "clips")]
    MediaCatalog,
}

impl ManifestFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::MediaCatalog => "media-catalog",
        }
    }
}

/// Export a zero-LIST JSON manifest merging the local SQLite `remote_index` with on-disk `.offloaded` stubs.
#[allow(dead_code)]
pub fn export_manifest(
    root: &Path,
    cfg: &SwapConfig,
    format: ManifestFormat,
) -> Result<serde_json::Value> {
    crate::archive::export_manifest_with_opts(
        root,
        cfg,
        format,
        &crate::archive::ManifestOptions::default(),
    )
}

/// Resolve a raw object key, local relative path, or `.offloaded` stub path into `(object_key, gdrive_profile)`.
pub fn resolve_remote_key_and_profile(
    root: &Path,
    cfg: &SwapConfig,
    target: &str,
) -> Result<(String, Option<String>)> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed.contains('\0') {
        return Err(SwapError::invalid_arg(
            "url target must be a non-empty relative path or object key",
        ));
    }
    let norm = normalize_targets(root, &[trimmed.to_string()])?
        .into_iter()
        .next()
        .unwrap_or_default();
    if norm.is_empty() || norm == "." {
        return Err(SwapError::invalid_arg(
            "url target must name a file or object key inside the drive root",
        ));
    }
    let suffix = &cfg.drive.stub_suffix;
    let abs = root.join(&norm);
    let stub_cand = if crate::ops::strip_suffix_ci(&norm, suffix).is_some() {
        Some(abs.clone())
    } else {
        let sp = stub_path_for(&abs, suffix);
        sp.exists().then_some(sp)
    };
    if let Some(stub_abs) = stub_cand {
        if let Ok(md) = fs::symlink_metadata(&stub_abs) {
            if md.file_type().is_symlink() {
                return Err(SwapError::refused(
                    "stub path is a symlink (symlinks are refused)",
                ));
            }
            if md.is_file() {
                let s = OffloadStub::read(&stub_abs).ok_or_else(|| {
                    SwapError::refused(format!("unreadable or invalid stub at {}", stub_abs.display()))
                })?;
                if let Err(why) = validate_stub_restore_target(
                    root,
                    Some(cfg),
                    suffix,
                    &stub_abs,
                    &s.path,
                    Some(&s.key),
                    None,
                ) {
                    return Err(SwapError::refused(why));
                }
                return Ok((s.key, s.gdrive_profile));
            }
        }
    }
    if let Some(db) = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))? {
        if db.remote_matches_backend(&cfg.backend_identity_key(root)) {
            if let Some((key, prof)) = db.find_remote_key_and_profile_by_path_or_key(&norm)? {
                let valid_key = crate::archive::validate_strict_remote_key(&key)?;
                return Ok((valid_key, prof));
            }
        }
    }
    let valid_key = crate::archive::validate_strict_remote_key(&norm)?;
    Ok((valid_key, None))
}

fn xml_escape(s: &str) -> String {
    let clean = crate::error::escape_path_controls(s);
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn render_launchd_plist(cfg: &SwapConfig, cfg_path: &Path, bin_path: &Path) -> String {
    let log_dir = cfg.resolve_under_root(
        &cfg.resolve_root(cfg_path),
        &format!("{}/logs", cfg.drive.state_dir.trim_end_matches('/')),
    );
    let log_out = log_dir.join("scheduled.log");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{bin}</string>
    <string>--config</string>
    <string>{cfg}</string>
    <string>auto</string>
    <string>--execute</string>
  </array>
  <key>StartInterval</key>
  <integer>{interval}</integer>
  <key>RunAtLoad</key>
  <{run_at_load}/>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
</dict>
</plist>
"#,
        label = xml_escape(&cfg.schedule.launchd_label),
        bin = xml_escape(&bin_path.display().to_string()),
        cfg = xml_escape(&cfg_path.display().to_string()),
        interval = cfg.schedule.interval_seconds,
        run_at_load = if cfg.schedule.run_at_load { "true" } else { "false" },
        log = xml_escape(&log_out.display().to_string()),
    )
}

pub(crate) fn normalize_targets(root: &Path, raw: &[String]) -> Result<Vec<String>> {
    use std::path::Component;
    let root_can = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut out = Vec::with_capacity(raw.len());
    for t in raw {
        if t == "." || t.is_empty() {
            out.push(".".to_string());
            continue;
        }
        if crate::apfs::has_invalid_rel_chars(t) {
            return Err(SwapError::refused(format!(
                "target path {t:?} contains backslashes or control characters which are refused"
            )));
        }
        if crate::apfs::has_invalid_root_colon_prefix(t) {
            return Err(SwapError::refused(format!(
                "target path {t:?} uses an invalid drive-letter or colon prefix (pass a path relative to the drive root)"
            )));
        }
        let p = Path::new(t);
        let rel = if p.is_absolute() {
            let can = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
            can.strip_prefix(root)
                .or_else(|_| can.strip_prefix(&root_can))
                .map_err(|_| {
                    SwapError::refused(format!(
                        "target path {t:?} is outside drive root (pass a path relative to the drive root)"
                    ))
                })?
                .to_string_lossy()
                .replace('\\', "/")
        } else {
            let mut parts: Vec<String> = Vec::new();
            for comp in p.components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(seg) => {
                        let s = seg.to_string_lossy().into_owned();
                        if !s.is_empty() {
                            parts.push(s);
                        }
                    }
                    Component::ParentDir => {
                        return Err(SwapError::refused(format!(
                            "target path {t:?} escapes drive root ('..' is refused)"
                        )));
                    }
                    Component::RootDir | Component::Prefix(_) => {
                        return Err(SwapError::refused(format!(
                            "target path {t:?} is outside drive root (pass a path relative to the drive root)"
                        )));
                    }
                }
            }
            parts.join("/")
        };
        if crate::apfs::has_invalid_root_colon_prefix(&rel)
            || crate::apfs::has_invalid_rel_chars(&rel)
        {
            return Err(SwapError::refused(format!(
                "target path {t:?} uses an invalid drive-letter, colon prefix, backslash, or control character"
            )));
        }
        if rel.is_empty() {
            out.push(".".to_string());
        } else {
            // Refuse explicit targets that traverse or name a symlink under `root`.
            let mut cur = root.to_path_buf();
            for seg in rel.split('/') {
                if seg.is_empty() || seg == "." {
                    continue;
                }
                cur.push(seg);
                if let Ok(md) = fs::symlink_metadata(&cur) {
                    if md.file_type().is_symlink() {
                        return Err(SwapError::refused(format!(
                            "target path {t:?} traverses a symlink (symlinks are refused)"
                        )));
                    }
                }
            }
            out.push(crate::apfs::canonical_rel_under_root(root, &rel));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod v04_engine_tests {
    use super::*;
    use crate::config::{AuthSource, AuthSpec, BackendKind};
    use crate::s3mock::S3MockServer;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[tokio::test]
    async fn remote_inventory_uses_ro_credentials_only_and_retains_metadata() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let mock_dir = root.join("mock-s3");
        let server = S3MockServer::start(mock_dir).await.unwrap();

        let env_ro = root.join("ro.env");
        fs::write(
            &env_ro,
            format!(
                "R2_ACCESS_KEY_ID=test-ro-ak\nR2_SECRET_ACCESS_KEY=test-ro-sk\nR2_ENDPOINT={}\n",
                server.endpoint()
            ),
        )
        .unwrap();
        fs::set_permissions(&env_ro, fs::Permissions::from_mode(0o600)).unwrap();

        let mut cfg = SwapConfig::default();
        cfg.drive.name = "ro-test".into();
        cfg.backend.kind = BackendKind::S3;
        cfg.backend.bucket = "audit-bkt".into();
        cfg.backend.prefix = "backup/".into();
        cfg.backend.endpoint = Some(server.endpoint());
        cfg.auth.ro = AuthSpec {
            source: AuthSource::EnvFile,
            env_file: Some(env_ro.display().to_string()),
            ..AuthSpec::default()
        };
        // Seed objects using a valid rw spec first, then break auth.rw before running inventory.
        cfg.auth.rw = cfg.auth.ro.clone();
        let seed_a = root.join("a.bin");
        let seed_b = root.join("b.bin");
        let bytes_a = vec![0x11u8; 4096];
        let bytes_b = vec![0x22u8; 2048];
        fs::write(&seed_a, &bytes_a).unwrap();
        fs::write(&seed_b, &bytes_b).unwrap();
        use sha2::Digest;
        let sha_a = hex::encode(sha2::Sha256::digest(&bytes_a));
        let sha_b = hex::encode(sha2::Sha256::digest(&bytes_b));
        let rw_cli = RemoteClient::connect_rw(&root, &cfg).unwrap();
        rw_cli
            .put_file_with_spec(
                &seed_b,
                "backup/z-last.bin",
                &sha_b,
                2048,
                "application/octet-stream",
                UploadSpec::default(),
            )
            .await
            .unwrap();
        rw_cli
            .put_file_with_spec(
                &seed_a,
                "backup/a-first.bin",
                &sha_a,
                4096,
                "application/octet-stream",
                UploadSpec::default(),
            )
            .await
            .unwrap();

        // Point auth.rw at a missing env file so any accidental connect_rw fails!
        cfg.auth.rw = AuthSpec {
            source: AuthSource::EnvFile,
            env_file: Some(root.join("missing-rw.env").display().to_string()),
            ..AuthSpec::default()
        };
        assert!(RemoteClient::connect_rw(&root, &cfg).is_err());

        let inv = run_remote_inventory(&root, &cfg).await.unwrap();
        assert_eq!(inv.drive, "ro-test");
        assert_eq!(inv.bucket, "audit-bkt");
        assert_eq!(inv.prefix, "backup/");
        assert_eq!(inv.object_count, 2);
        assert_eq!(inv.total_bytes, 6144);
        assert_eq!(inv.inventory_sha256.len(), 64);
        assert!(!inv.captured_at.is_empty());
        assert_eq!(inv.objects[0].key, "backup/a-first.bin");
        assert_eq!(inv.objects[1].key, "backup/z-last.bin");
        assert!(inv.objects[0].e_tag.is_some());
        assert!(inv.objects[0].last_modified.is_some());

        let inv2 = run_remote_inventory(&root, &cfg).await.unwrap();
        assert_eq!(inv.inventory_sha256, inv2.inventory_sha256);

        server.stop();
    }
}
