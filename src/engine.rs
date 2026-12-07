use crate::apfs::{
    dir_sparse_usage, fsync_dir, host_free_bytes, is_writable, list_mount_points_nowait, mtime_ns,
    open_files_under, open_nofollow_readonly, private_bytes, reflink_or_copy, safe_rel_path,
    set_mtime_ns, stat_identity, FileLock,
};
use crate::config::{
    expand_dir_globs, SwapConfig, EvictionOrder, HashAlgorithm, LayoutMode, PackCompression,
    PolicyAction,
};
use crate::db::{HashRecord, MirrorRecord, PinRecord, RemoteRecord, StateDb};
use crate::error::SwapError;
use crate::hash::{hash_reader_full, inspect_mp4_faststart, sha256_file_fast, FaststartStatus};
use crate::mount::{mount_status, MountStatus};
use crate::pack::{
    build_verified_pack, extract_member_verified, extract_range_verified_file, PackMemberInput,
};
use crate::remote::{content_type_for, RemoteClient};
use crate::scan::{
    build_globset, scan_drive, scan_drive_targets, stubs_under, DirUsage, ExclusionCounts,
    ScannedFile,
};
use crate::stub::{
    append_journal, append_journal_batch, now_iso, real_path_from_stub, recent_fetches,
    reconcile_journal, stub_path_for, write_unique_stub_tmp, OffloadStub, ReconcileAction,
};
use anyhow::{Context, Result};
use futures::stream::FuturesUnordered;
use futures::TryStreamExt;
use globset::GlobSet;
use rayon::prelude::*;
use regex::bytes::Regex as BytesRegex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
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

pub async fn run_status(
    root: &Path,
    cfg: &SwapConfig,
    top_n: usize,
    query_remote: bool,
) -> Result<StatusReport> {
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

    let (active_pins, active_pin_bytes, idx_objs, idx_bytes) =
        match StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))? {
            Some(db) => {
                let pins = db.pins_list(true)?;
                let pbytes: u64 = pins.iter().map(|p| p.bytes).sum();
                let (io, ib) = db.remote_summary()?;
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
    let est_usd = (basis_bytes as f64 / 1e9) * cfg.backend.storage_usd_per_gb_month;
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
        backend_kind: format!("{:?}", cfg.backend.kind).to_ascii_lowercase(),
        bucket: cfg.backend.bucket.clone(),
        prefix: cfg.normalized_prefix(),
        layout_mode: format!("{:?}", cfg.layout.mode).to_ascii_lowercase(),
        transfer_engine: format!("{:?}", cfg.transfer.engine).to_ascii_lowercase(),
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
        min_host_free_bytes: cfg.budget.min_host_free_bytes.as_u64(),
        host_free_healthy: free >= cfg.budget.min_host_free_bytes.as_u64(),
        stop_present: cfg.is_stop_present(root),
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

// ---------- Guard & Eviction Planner ----------

pub fn acquire_drive_lock(root: &Path, cfg: &SwapConfig, caller: &str) -> Result<FileLock> {
    let lock_path = cfg.state_dir_path(root).join("drive.lock");
    match FileLock::try_exclusive(&lock_path)? {
        Some(l) => Ok(l),
        None => Err(SwapError::refused(format!(
            "another swapdrive write command holds drive.lock (requested by {caller})"
        ))),
    }
}

struct CompiledPolicyRule {
    globs: GlobSet,
    min_bytes: Option<u64>,
    max_bytes: Option<u64>,
    action: PolicyAction,
    pack: Option<bool>,
    min_idle_hours: Option<f64>,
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
    hardcoded_abs: Vec<PathBuf>,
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
            });
        }
        Ok(Self {
            keep_globs: build_globset(&cfg.budget.keep_local)?,
            mirror_globs: build_globset(&expand_dir_globs(&cfg.budget.mirror_paths))?,
            never_globs: build_globset(&cfg.budget.never_offload)?,
            policy_rules,
            hardcoded_abs: cfg.hardcoded_exclude_abs(root),
            pinned_paths: pins
                .iter()
                .map(|p| p.path.trim_start_matches("./").trim_end_matches('/').to_string())
                .collect(),
            open_files,
            check_open,
        })
    }

    pub fn is_hardcoded(&self, root: &Path, rel: &str) -> bool {
        if rel == "swapdrive.toml" || rel.starts_with(".swapdrive/") || rel == "cold.toml" || rel.starts_with(".cold/") || self.never_globs.is_match(rel) {
            return true;
        }
        let abs = root.join(rel);
        self.hardcoded_abs
            .iter()
            .any(|p| abs == *p || abs.starts_with(p))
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
        if h.size != f.logical_bytes || h.mtime_ns != f.mtime_ns || h.ino != f.ino {
            bump_kept("changed since hashed", f.logical_bytes);
            block_both(&mut sha_blocked, &mut ino_blocked);
            continue;
        }
        let remote_rec = match &db_opt {
            Some(db) => db.find_remote_for_path_or_sha(&f.rel_path, &sha, require_exact)?,
            None => None,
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
        if fs::symlink_metadata(&it.staged).is_ok() && fs::symlink_metadata(&it.abs).is_err() {
            let _ = fs::rename(&it.staged, &it.abs);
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
        4
    } else {
        num_cpus::get().clamp(2, 8)
    };
    rayon::ThreadPoolBuilder::new().num_threads(threads).build().ok()
}

fn validate_safe_rel_with_cache(
    root: &Path,
    rel: &str,
    checked_dirs: &mut HashSet<PathBuf>,
) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.starts_with('/') {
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

    let stage_one = |(idx, (c, abs)): (usize, (&Candidate, PathBuf))| -> std::result::Result<StagedMember, String> {
        let st = if rehash_bytes {
            let mut file = open_nofollow_readonly(&abs).map_err(|e| format!("unreadable: {e}"))?;
            let st0 = file.metadata().map_err(|e| format!("fstat failed: {e}"))?;
            if !st0.is_file() {
                return Err("not a regular file".into());
            }
            if st0.size() != c.bytes || mtime_ns(&st0) != c.mtime_ns || st0.ino() != c.ino {
                return Err("changed since hashed".into());
            }
            let got_sha = sha256_file_fast(&mut file, hash_buf)
                .map_err(|e| format!("hash read failed: {e}"))?;
            if got_sha != c.sha256 {
                return Err("bytes changed since hashed".into());
            }
            let st1 = file.metadata().map_err(|e| format!("fstat failed: {e}"))?;
            if stat_identity(&st1) != stat_identity(&st0) {
                return Err("changed while verified".into());
            }
            st1
        } else {
            let st0 = fs::symlink_metadata(&abs).map_err(|e| format!("lstat failed: {e}"))?;
            if st0.file_type().is_symlink() || !st0.is_file() {
                return Err("not a regular file".into());
            }
            if st0.size() != c.bytes || mtime_ns(&st0) != c.mtime_ns || st0.ino() != c.ino {
                return Err("changed since hashed".into());
            }
            st0
        };

        let stub = stub_path_for(&abs, suffix);
        if let Ok(sm) = fs::symlink_metadata(&stub) {
            if sm.file_type().is_symlink() {
                return Err("refused symlinked stub target".into());
            }
        }
        let fname = abs.file_name().and_then(|s| s.to_str()).unwrap_or("file");
        let staged = abs.with_file_name(format!(".{fname}.evicting.{pid}.{idx}"));
        if let Err(e) = fs::rename(&abs, &staged) {
            return Err(format!("stage rename failed: {e}"));
        }
        let moved_st = fs::symlink_metadata(&staged).map_err(|e| e.to_string());
        if moved_st.as_ref().map(stat_identity).ok() != Some(stat_identity(&st)) {
            let _ = fs::rename(&staged, &abs);
            return Err("replaced concurrently during rename".into());
        }

        let stub_body = OffloadStub {
            stub_version: 1,
            offloaded: format!(
                "The bytes of this file are in the private bucket, verified by sha256. Restore it with: cold pull {}",
                c.path
            ),
            path: c.path.clone(),
            bytes: c.bytes,
            sha256: c.sha256.clone(),
            blake3: c.blake3.clone(),
            mtime_ns: Some(c.mtime_ns),
            mode: Some(c.mode),
            key: c.key.clone(),
            encoding: c.encoding.clone(),
            member: c.member.clone(),
            pack_offset: c.pack_offset,
            pack_length: c.pack_length,
            pack_codec: c.pack_codec.clone(),
            offloaded_at: Some(ts_now.clone()),
            bucket: Some(bucket_name.clone()),
            dataset_id: None,
        };
        let tmp_stub = match write_unique_stub_tmp(&stub, &stub_body) {
            Ok(t) => t,
            Err(e) => {
                let _ = fs::rename(&staged, &abs);
                return Err(format!("cannot write temp stub: {e}"));
            }
        };
        Ok(StagedMember {
            cand: c.clone(),
            abs,
            staged,
            stub,
            tmp_stub: Some(tmp_stub),
            stub_body,
        })
    };

    let pool = if resolved.len() >= 16 { apfs_meta_pool() } else { None };
    let stage_results: Vec<std::result::Result<StagedMember, String>> = match &pool {
        Some(p) => p.install(|| resolved.into_par_iter().enumerate().map(stage_one).collect()),
        None => resolved.into_iter().enumerate().map(stage_one).collect(),
    };
    let mut staged_items: Vec<StagedMember> = Vec::with_capacity(stage_results.len());
    let mut first_err: Option<String> = None;
    for res in stage_results {
        match res {
            Ok(sm) => staged_items.push(sm),
            Err(e) if first_err.is_none() => first_err = Some(e),
            Err(_) => {}
        }
    }
    if let Some(why) = first_err {
        rollback_staged(&staged_items, &[]);
        return Err(why);
    }

    // 1. Durable fsynced WAL `offload-prepare` BEFORE placing stubs or deleting bytes.
    let members_json: Vec<serde_json::Value> = staged_items
        .iter()
        .map(|it| {
            serde_json::json!({
                "path": it.cand.path,
                "staged": it.staged.strip_prefix(root).unwrap_or(&it.staged).to_string_lossy().replace('\\', "/"),
                "tmp_stub": it.tmp_stub.as_ref().map(|t| t.strip_prefix(root).unwrap_or(t).to_string_lossy().replace('\\', "/")),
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
        rollback_staged(&staged_items, &[]);
        return Err(format!("cannot write WAL offload-prepare: {e}"));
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
    let unlink_one = |it: &StagedMember| -> OffloadedRow {
        let freed = match fs::symlink_metadata(&it.staged) {
            Ok(md) => {
                let b = if md.nlink() > 1 {
                    0
                } else {
                    private_bytes(&it.staged, &md, tiny)
                };
                if fs::remove_file(&it.staged).is_ok() {
                    b
                } else {
                    0
                }
            }
            Err(_) => 0,
        };
        OffloadedRow {
            path: it.cand.path.clone(),
            bytes: it.cand.bytes,
            freed_bytes: freed,
            key: it.cand.key.clone(),
            encoding: it.cand.encoding.clone(),
        }
    };
    let rows: Vec<OffloadedRow> = match &pool {
        Some(p) => p.install(|| staged_items.par_iter().map(unlink_one).collect()),
        None => staged_items.iter().map(unlink_one).collect(),
    };

    let total_freed: u64 = rows.iter().map(|r| r.freed_bytes).sum();
    let _ = append_journal(
        &journal_path,
        &serde_json::json!({
            "at": now_iso(),
            "op": "offload-commit",
            "tx_id": tx_id,
            "freed_bytes": total_freed,
        }),
    );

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
    pub packed_files: usize,
    pub already_remote: usize,
    pub evict_offloaded: Vec<OffloadedRow>,
    pub evict_refused: Vec<RefusedRow>,
    pub failed: Vec<RefusedRow>,
    pub elapsed_ms: f64,
}

fn remote_key_for(cfg: &SwapConfig, rel_path: &str, sha256: &str) -> String {
    let pfx = cfg.normalized_prefix();
    match cfg.layout.mode {
        LayoutMode::Readable | LayoutMode::Hybrid => format!("{pfx}{rel_path}"),
        LayoutMode::Cas => format!("{pfx}cas/{sha256}"),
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
    )
    .await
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
) -> Result<PushReport> {
    let t0 = Instant::now();
    if execute && cfg.is_stop_present(root) {
        return Err(SwapError::refused("STOP file is present; refusing push"));
    }

    let _lock = if execute && !already_locked {
        Some(acquire_drive_lock(
            root,
            cfg,
            if record_mirror_all { "sync" } else { "push" },
        )?)
    } else {
        None
    };

    let normalized_targets = normalize_targets(root, targets)?;
    let scan = scan_drive_targets(root, cfg, &normalized_targets, true, false, 0)?;
    let mut selected: Vec<ScannedFile> = scan.files;
    let matched_files_raw = selected.len();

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

    if only_mirror_policy {
        selected.retain(|f| {
            policy_guard.policy_for(root, &f.rel_path, f.logical_bytes).action
                == PolicyAction::Mirror
        });
    }
    let matched_files = if only_mirror_policy {
        selected.len()
    } else {
        matched_files_raw
    };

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
    let secret_re = BytesRegex::new(&cfg.scan.secret_content_regex)?;
    let secret_max = cfg.scan.secret_content_scan_max_bytes.as_usize();
    let skip_cached = cfg.hash.skip_unchanged_stat;
    let now_s = now_epoch_secs();
    let settle = cfg.budget.settle_seconds as f64;

    let mut reused = 0usize;
    let mut to_hash: Vec<&ScannedFile> = Vec::new();
    let mut ready_hashes: Vec<(&ScannedFile, HashRecord)> = Vec::new();
    let mut failed: Vec<RefusedRow> = Vec::new();

    for f in &selected {
        if skip_cached {
            if let Some(prev) = cached_hashes.get(&f.rel_path) {
                if prev.size == f.logical_bytes && prev.mtime_ns == f.mtime_ns && prev.ino == f.ino {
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
    let pool = rayon::ThreadPoolBuilder::new().num_threads(workers).build()?;
    let ts_hash = now_iso();
    let hashed_results: Vec<std::result::Result<(&ScannedFile, HashRecord), RefusedRow>> = pool
        .install(|| {
            to_hash
                .par_iter()
                .map(|f| {
                    let mut file = open_nofollow_readonly(&f.abs_path).map_err(|e| RefusedRow {
                        path: f.rel_path.clone(),
                        why: e.to_string(),
                    })?;
                    let st_before = file.metadata().map_err(|e| RefusedRow {
                        path: f.rel_path.clone(),
                        why: e.to_string(),
                    })?;
                    let out = hash_reader_full(
                        &mut file,
                        buf_bytes,
                        want_blake3,
                        Some(&secret_re),
                        secret_max,
                    )
                    .map_err(|e| RefusedRow {
                        path: f.rel_path.clone(),
                        why: e.to_string(),
                    })?;
                    let st_after = file.metadata().map_err(|e| RefusedRow {
                        path: f.rel_path.clone(),
                        why: e.to_string(),
                    })?;
                    if stat_identity(&st_before) != stat_identity(&st_after) {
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

    let mut skipped_sec_sql = 0usize;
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
    let remote_cap = cfg.transfer.remote_cap_bytes.as_u64();
    let indexed_remote_bytes = if remote_cap > 0 {
        match &db {
            Some(d) => d.remote_summary().map(|(_, b)| b).unwrap_or(0),
            None => 0,
        }
    } else {
        0
    };

    for (f, hr) in upload_candidates {
        let existing = match &db {
            Some(d) => d.find_remote_for_path_or_sha(&f.rel_path, &hr.sha256, require_exact)?,
            None => None,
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
            uploaded_objects: standalone_list.len() + pack_obj_est,
            uploaded_bytes: up_bytes,
            packed_files: pack_pool.len(),
            already_remote,
            evict_offloaded: Vec::new(),
            evict_refused: Vec::new(),
            failed,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    let client = RemoteClient::connect_rw(root, cfg)?;
    let mut uploaded_objects = 0usize;
    let mut uploaded_bytes = 0u64;
    let mut packed_files = 0usize;
    let mut fresh_remote_sizes: HashMap<String, u64> = HashMap::new();

    // Upload standalone files concurrently using bounded semaphore.
    let standalone_total = standalone_list.len();
    let sem = Arc::new(Semaphore::new(cfg.transfer.upload_concurrency.clamp(1, 64)));
    let mut tasks = FuturesUnordered::new();

    let max_run_secs = cfg.transfer.max_run_seconds;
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
        let permit = sem.clone().acquire_owned().await?;
        let cli = client.clone();
        let abs = f.abs_path.clone();
        let rel = f.rel_path.clone();
        let sha = hr.sha256.clone();
        let b3 = hr.blake3.clone();
        let sz = f.logical_bytes;
        let ctype = content_type_for(cfg, &rel);
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let res = cli.put_file(&abs, &key, &sha, sz, &ctype).await;
            (rel, sha, b3, sz, key, res)
        }));
    }

    let mut standalone_done = 0usize;
    let mut pending_db_recs: Vec<RemoteRecord> = Vec::new();
    while let Some(joined) = tasks.try_next().await? {
        standalone_done += 1;
        let (rel, sha, b3, sz, key, res) = joined;
        match res {
            Ok(receipt) => {
                let rec = RemoteRecord {
                    object_key: key,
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
                    verified_at: now_iso(),
                    verify_mode: receipt.verified_mode,
                };
                pending_db_recs.push(rec.clone());
                if pending_db_recs.len() >= 16 {
                    if let Some(ref mut d) = db {
                        d.upsert_remotes(&pending_db_recs)?;
                    }
                    pending_db_recs.clear();
                }
                if let Some(dups) = sha_dups.remove(&sha) {
                    for (df, dhr) in dups {
                        let mut drec = rec.clone();
                        drec.rel_path = Some(df.rel_path.clone());
                        drec.blake3 = dhr.blake3;
                        drec.verify_mode = "dedup".into();
                        remote_map.insert(df.rel_path.clone(), drec);
                    }
                }
                fresh_remote_sizes.insert(rec.object_key.clone(), receipt.bytes);
                remote_map.insert(rel, rec);
                uploaded_objects += 1;
                uploaded_bytes = uploaded_bytes.saturating_add(receipt.bytes);
            }
            Err(e) => {
                let msg = e.to_string();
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
            d.upsert_remotes(&pending_db_recs)?;
        }
        pending_db_recs.clear();
    }

    // Build and upload packed tar archives for small/archival files.
    if !pack_pool.is_empty() {
        let staging = cfg.staging_dir_path(root);
        fs::create_dir_all(&staging)?;
        let free = host_free_bytes(root).unwrap_or(0);
        if free < cfg.budget.min_host_free_bytes.as_u64() {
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
            let mut groups: Vec<Vec<(&ScannedFile, HashRecord)>> = Vec::new();
            let mut cur: Vec<(&ScannedFile, HashRecord)> = Vec::new();
            let mut cur_sz = 0u64;
            for item in pack_pool {
                if !cur.is_empty() && cur_sz.saturating_add(item.0.logical_bytes) > max_pack {
                    groups.push(std::mem::take(&mut cur));
                    cur_sz = 0;
                }
                cur_sz = cur_sz.saturating_add(item.0.logical_bytes);
                cur.push(item);
            }
            if !cur.is_empty() {
                groups.push(cur);
            }

            let pfx = cfg.normalized_prefix();
            let total_groups = groups.len();
            for (gidx, group) in groups.into_iter().enumerate() {
                if cfg.is_stop_present(root)
                    || (max_run_secs > 0 && t0.elapsed().as_secs() >= max_run_secs)
                {
                    let why = if cfg.is_stop_present(root) {
                        "STOP file set"
                    } else {
                        "deferred by transfer.max_run_seconds"
                    };
                    for (f, hr) in group {
                        if let Some(dups) = sha_dups.remove(&hr.sha256) {
                            for (df, _) in dups {
                                failed.push(RefusedRow {
                                    path: df.rel_path.clone(),
                                    why: why.into(),
                                });
                            }
                        }
                        failed.push(RefusedRow {
                            path: f.rel_path.clone(),
                            why: why.into(),
                        });
                    }
                    break;
                }
                let all_incompressible = group.iter().all(|(f, _)| cfg.is_never_compress(&f.rel_path));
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
                let tmp_pack = staging.join(format!("pack-{}.{ext}", Uuid::new_v4().simple()));
                let inputs: Vec<PackMemberInput> = group
                    .iter()
                    .map(|(f, hr)| PackMemberInput {
                        rel_path: f.rel_path.clone(),
                        abs_path: f.abs_path.clone(),
                        member_name: hr.sha256.clone(),
                        expected_bytes: f.logical_bytes,
                        expected_sha256: hr.sha256.clone(),
                    })
                    .collect();
                let lvl = cfg.layout.pack_compression_level;
                let tp = tmp_pack.clone();
                let built = tokio::task::spawn_blocking(move || {
                    build_verified_pack(&tp, inputs, comp, lvl)
                })
                .await??;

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
                if !built.included.is_empty() {
                    let key = format!("{pfx}packs/{}.{ext}", built.archive_sha256);
                    let res = client
                        .put_file(
                            &built.archive_path,
                            &key,
                            &built.archive_sha256,
                            built.archive_bytes,
                            built.content_type,
                        )
                        .await;
                    let _ = fs::remove_file(&built.archive_path);
                    match res {
                        Ok(receipt) => {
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
                                d.upsert_remotes(&pack_db_recs)?;
                            }
                            fresh_remote_sizes.insert(key.clone(), receipt.bytes);
                            uploaded_objects += 1;
                            uploaded_bytes = uploaded_bytes.saturating_add(receipt.bytes);
                            if total_groups > 1 {
                                eprintln!(
                                    "[swapdrive] pack {}/{total_groups} ({} members, {}, total {} uploaded, {:.1}s)",
                                    gidx + 1,
                                    built.included.len(),
                                    crate::size::ByteSize::format_binary(receipt.bytes),
                                    crate::size::ByteSize::format_binary(uploaded_bytes),
                                    t0.elapsed().as_secs_f64()
                                );
                            }
                        }
                        Err(e) => {
                            let msg = e.to_string();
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
                } else {
                    let _ = fs::remove_file(&tmp_pack);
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
                    synced_at: sync_ts.clone(),
                });
            }
        }
        if !mrows.is_empty() {
            if let Some(ref mut d) = db {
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
        // HEAD only pre-existing keys concurrently (or LIST if >200 distinct pre-existing keys).
        let mut listed = fresh_remote_sizes;
        let mut unverified_keys: Vec<String> = remote_map
            .values()
            .map(|r| r.object_key.clone())
            .filter(|k| !listed.contains_key(k))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if unverified_keys.len() > 200 {
            for o in client.list_prefix(&cfg.normalized_prefix()).await? {
                listed.insert(o.key, o.size);
            }
        } else if !unverified_keys.is_empty() {
            let hsem = Arc::new(Semaphore::new(cfg.transfer.download_concurrency.clamp(1, 32)));
            let mut htasks = FuturesUnordered::new();
            for k in unverified_keys.drain(..) {
                let p = hsem.clone().acquire_owned().await?;
                let cli = client.clone();
                htasks.push(tokio::spawn(async move {
                    let _p = p;
                    let meta = cli.head(&k).await?;
                    Ok::<_, anyhow::Error>((k, meta))
                }));
            }
            while let Some(res) = htasks.try_next().await? {
                if let (k, Some(m)) = res? {
                    listed.insert(k, m.size);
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
        packed_files,
        already_remote,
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
        });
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
            reconciled: Vec::new(),
            would_offload: Vec::new(),
            offloaded: Vec::new(),
            refused: Vec::new(),
            kept_bytes_by_reason: plan.kept_bytes_by_reason,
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
        });
    }

    if cfg.is_stop_present(root) {
        return Err(SwapError::refused("STOP is set; nothing offloaded"));
    }
    let _lock = if !already_locked {
        Some(acquire_drive_lock(root, cfg, "enforce")?)
    } else {
        None
    };

    let reconciled = reconcile_journal(
        root,
        &cfg.journal_file_path(root),
        &cfg.drive.stub_suffix,
        false,
    )?;

    let client = RemoteClient::connect_ro(root, cfg)?;
    let remote_sizes: HashMap<String, u64> = client
        .list_prefix(&cfg.normalized_prefix())
        .await?
        .into_iter()
        .map(|o| (o.key, o.size))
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

    let after = scan_drive(root, cfg, false, false, 0)?.total_private_bytes;
    Ok(EnforceReport {
        drive: cfg.drive.name.clone(),
        execute: true,
        skipped: None,
        budget_bytes: cap,
        low_water_bytes: low,
        used_before,
        used_after: after,
        freed_bytes: freed,
        reconciled,
        would_offload: Vec::new(),
        offloaded,
        refused,
        kept_bytes_by_reason: plan.kept_bytes_by_reason,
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

pub(crate) fn collect_pull_stubs(root: &Path, cfg: &SwapConfig, targets: &[String]) -> Vec<PathBuf> {
    let suffix = &cfg.drive.stub_suffix;
    let mut stubs = Vec::new();
    let mut seen = HashSet::new();
    for raw in targets {
        let p = if Path::new(raw).is_absolute() {
            PathBuf::from(raw)
        } else {
            root.join(raw)
        };
        let found = if p.is_dir() {
            stubs_under(&p, suffix)
        } else if p
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n.ends_with(suffix))
            .unwrap_or(false)
        {
            vec![p]
        } else {
            vec![stub_path_for(&p, suffix)]
        };
        for s in found {
            if seen.insert(s.clone()) {
                stubs.push(s);
            }
        }
    }
    stubs
}

pub async fn run_pull(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    concurrency_override: Option<usize>,
) -> Result<PullReport> {
    let t0 = Instant::now();
    let stubs = collect_pull_stubs(root, cfg, targets);

    if stubs.is_empty() {
        return Err(SwapError::refused(
            "nothing to pull: no .offloaded stub found under the given paths",
        ));
    }

    // Check host free-disk floor using unique sha256 bytes (clones share blocks via clonefile/FICLONE)
    // and partition duplicate stubs so each unique sha256 is fetched once then CoW-cloned to siblings.
    let mut need_bytes = 0u64;
    let mut seen_sha_floor: HashSet<String> = HashSet::new();
    let mut pack_counts_map: HashMap<String, usize> = HashMap::new();
    let mut primary_stubs: Vec<PathBuf> = Vec::with_capacity(stubs.len());
    let mut dup_stubs_by_sha: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for s in stubs {
        if let Some(parsed) = OffloadStub::read(&s) {
            if seen_sha_floor.insert(parsed.sha256.clone()) {
                need_bytes = need_bytes.saturating_add(parsed.bytes);
                if parsed.encoding == "pack" {
                    *pack_counts_map.entry(parsed.key).or_insert(0) += 1;
                }
                primary_stubs.push(s);
            } else {
                dup_stubs_by_sha.entry(parsed.sha256).or_default().push(s);
            }
        } else {
            primary_stubs.push(s);
        }
    }
    let free = host_free_bytes(root).unwrap_or(0);
    let floor = cfg.budget.min_host_free_bytes.as_u64();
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

    let conc = concurrency_override
        .unwrap_or(cfg.transfer.download_concurrency)
        .clamp(1, 64);
    let sem = Arc::new(Semaphore::new(conc));
    type PackCache = HashMap<String, (PathBuf, Arc<fs::File>)>;
    let pack_cache: Arc<Mutex<PackCache>> = Arc::new(Mutex::new(HashMap::new()));
    let pack_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>> = Arc::new(Mutex::new(HashMap::new()));
    let pack_counts = Arc::new(pack_counts_map);
    let cfg_arc = Arc::new(cfg.clone());
    let root_arc = Arc::new(root.to_path_buf());
    let work_arc = Arc::new(work_dir.clone());

    let mut tasks = FuturesUnordered::new();
    for stub in primary_stubs {
        let permit = sem.clone().acquire_owned().await?;
        let cli = client.clone();
        let c = cfg_arc.clone();
        let r = root_arc.clone();
        let wd = work_arc.clone();
        let pc = pack_cache.clone();
        let pl = pack_locks.clone();
        let pcnt = pack_counts.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            pull_one(&r, &c, &cli, &stub, &wd, &pc, &pl, &pcnt).await
        }));
    }

    let mut items = Vec::new();
    let mut restored_hashes = Vec::new();
    let mut restored_parents: HashSet<PathBuf> = HashSet::new();
    let mut fetch_journal_rows: Vec<serde_json::Value> = Vec::new();
    let mut verified_source_by_sha: HashMap<String, PathBuf> = HashMap::new();
    let fetch_ts = now_iso();
    while let Some((it, hrec, parent_opt)) = tasks.try_next().await? {
        if it.status == "restored" || it.status == "present" {
            if let Some(ref sha) = it.sha256 {
                if !verified_source_by_sha.contains_key(sha) {
                    if let Some((_, abs)) = safe_rel_path(root, &it.path) {
                        if abs.is_file() {
                            verified_source_by_sha.insert(sha.clone(), abs);
                        }
                    }
                }
            }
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
        let mut clone_jobs: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (sha, dup_list) in dup_stubs_by_sha {
            if let Some(src_abs) = verified_source_by_sha.get(&sha) {
                for dst_stub in dup_list {
                    clone_jobs.push((src_abs.clone(), dst_stub));
                }
            } else {
                fallback_stubs.extend(dup_list);
            }
        }
        if !clone_jobs.is_empty() {
            let root_c = root.to_path_buf();
            let suffix = cfg.drive.stub_suffix.clone();
            let buf_b = cfg.hash.buffer_bytes.as_usize();
            let ts_c = fetch_ts.clone();
            let cloned_results = tokio::task::spawn_blocking(move || {
                clone_jobs
                    .into_par_iter()
                    .map(|(src_abs, stub_path)| {
                        pull_clone_from_verified(&root_c, &suffix, buf_b, &ts_c, &src_abs, &stub_path)
                    })
                    .collect::<Vec<_>>()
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
            let mut fb_tasks = FuturesUnordered::new();
            for stub in fallback_stubs {
                let permit = sem.clone().acquire_owned().await?;
                let cli = client.clone();
                let c = cfg_arc.clone();
                let r = root_arc.clone();
                let wd = work_arc.clone();
                let pc = pack_cache.clone();
                let pl = pack_locks.clone();
                let pcnt = pack_counts.clone();
                fb_tasks.push(tokio::spawn(async move {
                    let _permit = permit;
                    pull_one(&r, &c, &cli, &stub, &wd, &pc, &pl, &pcnt).await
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
    if !restored_hashes.is_empty() {
        if let Ok(mut db) = StateDb::open(&cfg.state_dir_path(root)) {
            let _ = db.upsert_hashes(&restored_hashes);
        }
    }
    drop(pack_cache);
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

fn pull_clone_from_verified(
    root: &Path,
    suffix: &str,
    buf_bytes: usize,
    updated_at: &str,
    src_abs: &Path,
    stub_path: &Path,
) -> (PullItem, Option<HashRecord>, Option<PathBuf>) {
    let real_guess = real_path_from_stub(stub_path, suffix).unwrap_or_else(|| stub_path.to_path_buf());
    let rel_guess = real_guess
        .strip_prefix(root)
        .unwrap_or(&real_guess)
        .to_string_lossy()
        .replace('\\', "/");

    let stub_lock = match FileLock::lock_existing_exclusive(stub_path) {
        Ok(l) => l,
        Err(_) => {
            if real_guess.is_file() {
                return (
                    PullItem {
                        path: rel_guess,
                        status: "present".into(),
                        bytes: fs::metadata(&real_guess).map(|m| m.len()).unwrap_or(0),
                        sha256: None,
                        detail: Some("already present on disk".into()),
                    },
                    None,
                    None,
                );
            }
            return (
                PullItem {
                    path: rel_guess,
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
    let Some(s) = OffloadStub::read(stub_path) else {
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
    };
    let Some((norm_rel, dest)) = safe_rel_path(root, &s.path) else {
        return (
            PullItem {
                path: s.path,
                status: "failed".into(),
                bytes: 0,
                sha256: None,
                detail: Some("stub path escapes drive root or traverses symlink".into()),
            },
            None,
            None,
        );
    };
    if dest.is_file() {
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
    if let Err(e) = reflink_or_copy(src_abs, &part) {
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
    if let Some(ns) = s.mtime_ns {
        let _ = set_mtime_ns(&part, ns);
    }
    if let Some(mode) = s.mode {
        let _ = fs::set_permissions(&part, fs::Permissions::from_mode(mode & 0o7777));
    }
    if let Err(e) = fs::rename(&part, &dest) {
        let _ = fs::remove_file(&part);
        return (
            PullItem {
                path: norm_rel,
                status: "failed".into(),
                bytes: s.bytes,
                sha256: Some(s.sha256),
                detail: Some(format!("atomic rename failed: {e}")),
            },
            None,
            None,
        );
    }
    let parent_opt = dest.parent().map(|p| p.to_path_buf());
    let _ = fs::remove_file(stub_path);
    drop(stub_lock);

    let hrec = fs::symlink_metadata(&dest).ok().map(|md| HashRecord {
        rel_path: norm_rel.clone(),
        size: md.size(),
        mtime_ns: mtime_ns(&md),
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
    client: &RemoteClient,
    stub_path: &Path,
    work_dir: &Path,
    pack_cache: &Mutex<HashMap<String, (PathBuf, Arc<fs::File>)>>,
    pack_locks: &Mutex<HashMap<String, Arc<Mutex<()>>>>,
    pack_counts: &HashMap<String, usize>,
) -> (PullItem, Option<HashRecord>, Option<PathBuf>) {
    let real_guess = real_path_from_stub(stub_path, &cfg.drive.stub_suffix)
        .unwrap_or_else(|| stub_path.to_path_buf());
    let rel_guess = real_guess
        .strip_prefix(root)
        .unwrap_or(&real_guess)
        .to_string_lossy()
        .replace('\\', "/");

    let stub_lock = match FileLock::lock_existing_exclusive(stub_path) {
        Ok(l) => l,
        Err(_) => {
            if real_guess.is_file() {
                return (
                    PullItem {
                        path: rel_guess,
                        status: "present".into(),
                        bytes: fs::metadata(&real_guess).map(|m| m.len()).unwrap_or(0),
                        sha256: None,
                        detail: Some("already present on disk".into()),
                    },
                    None,
                    None,
                );
            }
            return (
                PullItem {
                    path: rel_guess,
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

    if !stub_path.exists() {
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

    let Some(s) = OffloadStub::read(stub_path) else {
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
    };

    let Some((norm_rel, dest)) = safe_rel_path(root, &s.path) else {
        return (
            PullItem {
                path: s.path,
                status: "failed".into(),
                bytes: 0,
                sha256: None,
                detail: Some("stub path escapes drive root or traverses symlink".into()),
            },
            None,
            None,
        );
    };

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
            let (got_sha, got_len) = client.get_to_part(&s.key, &part, Some(s.bytes)).await?;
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
            let _ = client.get_to_part(&s.key, &raw_part, None).await?;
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
                        let data = client.get_exact_range(&s.key, off, len).await?;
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
                    let _ = client.get_to_part(&s.key, &dst, None).await?;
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
                    extract_range_verified_file(&cached_fd, off, len, &part_c, &want_sha)?;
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
        let _ = fs::set_permissions(&part, fs::Permissions::from_mode(mode & 0o7777));
    }
    if let Err(e) = fs::rename(&part, &dest) {
        let _ = fs::remove_file(&part);
        return (
            PullItem {
                path: norm_rel,
                status: "failed".into(),
                bytes: s.bytes,
                sha256: Some(s.sha256),
                detail: Some(format!("atomic rename failed: {e}")),
            },
            None,
            None,
        );
    }
    let parent_opt = dest.parent().map(|p| p.to_path_buf());
    let _ = fs::remove_file(stub_path);
    drop(stub_lock);

    let hrec = fs::symlink_metadata(&dest).ok().map(|md| HashRecord {
        rel_path: norm_rel.clone(),
        size: md.size(),
        mtime_ns: mtime_ns(&md),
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
                    t == "."
                        || st.target_rel == *t
                        || st.rel_path == *t
                        || st.target_rel.starts_with(&format!("{t}/"))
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

    // Deduplicate remote object keys and resolve sizes in parallel (or single LIST when >200 keys)
    // so verifying 100k packed stubs issues ~50 HEAD calls instead of 100k serial HEAD calls.
    let mut remote_sizes: HashMap<String, Option<u64>> = HashMap::new();
    let mut remote_errs: HashMap<String, String> = HashMap::new();
    if let Some(ref cli) = client {
        let uniq_keys: Vec<String> = stubs
            .iter()
            .filter_map(|st| st.stub.as_ref().map(|s| s.key.clone()))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if uniq_keys.len() > 200 {
            let listed = cli.list_prefix(&cfg.normalized_prefix()).await?;
            let lmap: HashMap<String, u64> = listed.into_iter().map(|o| (o.key, o.size)).collect();
            for k in uniq_keys {
                remote_sizes.insert(k.clone(), lmap.get(&k).copied());
            }
        } else if !uniq_keys.is_empty() {
            let hsem = Arc::new(Semaphore::new(cfg.transfer.download_concurrency.clamp(1, 32)));
            let mut htasks = FuturesUnordered::new();
            for k in uniq_keys {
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
    }

    let mut stubs_ok = 0usize;
    let mut stubs_relocated = Vec::new();
    let mut stubs_bad = Vec::new();
    for st in &stubs {
        let Some(ref s) = st.stub else {
            stubs_bad.push(RefusedRow {
                path: st.rel_path.clone(),
                why: "unreadable or missing required v1 stub fields".into(),
            });
            continue;
        };
        if s.path != st.target_rel {
            let row = RefusedRow {
                path: st.rel_path.clone(),
                why: format!("stub path {:?} != expected {:?}", s.path, st.target_rel),
            };
            if warn_relocated {
                stubs_relocated.push(row);
            } else {
                stubs_bad.push(row);
            }
            continue;
        }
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
                        match cli.readback_sha256(&s.key, Some(s.bytes)).await {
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum ManifestFormat {
    Standard,
    #[value(alias = "clips")]
    MediaCatalog,
}

/// Export a zero-LIST JSON manifest merging the local SQLite `remote_index` with on-disk `.offloaded` stubs.
pub fn export_manifest(
    root: &Path,
    cfg: &SwapConfig,
    format: ManifestFormat,
) -> Result<serde_json::Value> {
    let scan = scan_drive(root, cfg, false, true, 0)?;
    let mut entries: BTreeMap<String, serde_json::Value> = BTreeMap::new();

    if let Some(db) = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))? {
        for r in db.load_all_remotes()? {
            let rel = r.rel_path.clone().unwrap_or_else(|| r.object_key.clone());
            let local_present = root.join(&rel).is_file();
            let stub_present = stub_path_for(&root.join(&rel), &cfg.drive.stub_suffix).is_file();
            let state = if local_present {
                "present"
            } else if stub_present {
                "offloaded"
            } else {
                "remote_only"
            };
            entries.insert(
                rel.clone(),
                serde_json::json!({
                    "path": rel,
                    "bytes": r.bytes,
                    "stored_bytes": r.stored_bytes,
                    "sha256": r.sha256,
                    "blake3": r.blake3,
                    "key": r.object_key,
                    "encoding": r.encoding,
                    "member": r.member,
                    "verified_at": r.verified_at,
                    "local_state": state,
                }),
            );
        }
    }

    for st in &scan.stubs {
        if let Some(ref s) = st.stub {
            let local_present = root.join(&s.path).is_file();
            entries.entry(s.path.clone()).or_insert_with(|| {
                serde_json::json!({
                    "path": s.path,
                    "bytes": s.bytes,
                    "stored_bytes": s.bytes,
                    "sha256": s.sha256,
                    "blake3": s.blake3,
                    "key": s.key,
                    "encoding": s.encoding,
                    "member": s.member,
                    "verified_at": s.offloaded_at,
                    "local_state": if local_present { "present" } else { "offloaded" },
                })
            });
        }
    }

    match format {
        ManifestFormat::Standard => Ok(serde_json::json!({
            "version": 1,
            "drive": cfg.drive.name,
            "bucket": cfg.backend.bucket,
            "prefix": cfg.normalized_prefix(),
            "generated_at": now_iso(),
            "count": entries.len(),
            "entries": entries.into_values().collect::<Vec<_>>(),
        })),
        ManifestFormat::MediaCatalog => {
            let list: Vec<serde_json::Value> = entries
                .into_values()
                .map(|e| {
                    let p = e["path"].as_str().unwrap_or("");
                    let clip_id = Path::new(p)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(p);
                    serde_json::json!({
                        "clipId": clip_id,
                        "path": p,
                        "sha256": e["sha256"],
                        "r2Key": e["key"],
                        "r2VerifiedBytes": e["bytes"],
                        "r2UploadedAt": e["verified_at"],
                        "encoding": e["encoding"],
                        "localState": e["local_state"],
                    })
                })
                .collect();
            Ok(serde_json::Value::Array(list))
        }
    }
}

/// Resolve a raw object key, local relative path, or `.offloaded` stub path into its remote object key.
pub fn resolve_remote_key(root: &Path, cfg: &SwapConfig, target: &str) -> Result<String> {
    let as_path = if Path::new(target).is_absolute() {
        PathBuf::from(target)
    } else {
        root.join(target)
    };
    if as_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|n| n.ends_with(&cfg.drive.stub_suffix))
        .unwrap_or(false)
    {
        if let Some(s) = OffloadStub::read(&as_path) {
            return Ok(s.key);
        }
    }
    let cand_stub = stub_path_for(&as_path, &cfg.drive.stub_suffix);
    if let Some(s) = OffloadStub::read(&cand_stub) {
        return Ok(s.key);
    }
    if let Some(db) = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))? {
        let norm = target.trim_start_matches("./");
        if let Some(key) = db.find_remote_key_by_path_or_key(norm)? {
            return Ok(key);
        }
    }
    Ok(target.trim_start_matches('/').to_string())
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
        label = cfg.schedule.launchd_label,
        bin = bin_path.display(),
        cfg = cfg_path.display(),
        interval = cfg.schedule.interval_seconds,
        run_at_load = if cfg.schedule.run_at_load { "true" } else { "false" },
        log = log_out.display(),
    )
}

pub(crate) fn normalize_targets(root: &Path, raw: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(raw.len());
    for t in raw {
        if t == "." || t.is_empty() {
            out.push(".".to_string());
            continue;
        }
        let p = Path::new(t);
        let rel = if p.is_absolute() {
            let can = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
            can.strip_prefix(root)
                .with_context(|| format!("target {} is outside drive root {}", t, root.display()))?
                .to_string_lossy()
                .replace('\\', "/")
        } else {
            t.trim_start_matches("./").trim_end_matches('/').replace('\\', "/")
        };
        if rel.is_empty() {
            out.push(".".to_string());
        } else {
            out.push(rel);
        }
    }
    Ok(out)
}
