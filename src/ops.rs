use crate::apfs::{
    ctime_ns, fsync_dir, host_free_bytes, mtime_ns, place_file_no_clobber, private_bytes,
    reflink_or_copy, safe_rel_path, set_mtime_ns, FileLock,
};
use crate::config::{EvictionOrder, LayoutMode, SwapConfig};
use crate::db::{HashRecord, MirrorRecord, StateDb};
use crate::engine::{
    acquire_read_lock, acquire_write_lease, build_plan, collect_pull_stubs, normalize_targets,
    reconcile_upload_intents, run_enforce_inner, run_push_inner, EnforceReport, Guard, PushReport,
    RefusedRow,
};
use crate::error::SwapError;
use crate::hash::sha256_path;
use crate::pack::{extract_member_verified, extract_range_verified_file};
use crate::remote::RemoteClient;
use crate::scan::{build_globset, scan_drive, scan_drive_targets, ScannedFile};
use crate::size::ByteSize;
use crate::stub::{
    append_journal, now_iso, real_path_from_stub, recent_fetches, reconcile_journal, stub_path_for,
    write_unique_stub_tmp, OffloadStub, ReconcileAction,
};
use anyhow::{Context, Result};
use futures::stream::FuturesUnordered;
use futures::TryStreamExt;
use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

// ---------- Mirror Backup Sync (`cold sync` / `cold mirror`) ----------

#[derive(Clone, Debug, Serialize)]
pub struct SyncRestoreSummary {
    pub missing_found: usize,
    pub restored: usize,
    pub restored_bytes: u64,
    pub unique_sha_bytes: u64,
    pub failed: Vec<RefusedRow>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SyncReport {
    pub drive: String,
    pub execute: bool,
    pub note: Option<String>,
    pub push: Option<PushReport>,
    pub restore: Option<SyncRestoreSummary>,
    pub elapsed_ms: f64,
}

fn path_matches_targets(rel: &str, normalized_targets: &[String]) -> bool {
    if normalized_targets.is_empty() || normalized_targets.iter().any(|t| t == ".") {
        return true;
    }
    normalized_targets
        .iter()
        .any(|t| rel == t || rel.starts_with(&format!("{t}/")))
}

pub async fn run_sync(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    execute: bool,
    restore_missing: bool,
    concurrency_override: Option<usize>,
    create_only: bool,
) -> Result<SyncReport> {
    run_sync_inner(
        root,
        cfg,
        targets,
        execute,
        restore_missing,
        concurrency_override,
        create_only,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_sync_inner(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    execute: bool,
    restore_missing: bool,
    concurrency_override: Option<usize>,
    create_only: bool,
    already_locked: bool,
) -> Result<SyncReport> {
    let t0 = Instant::now();
    if execute && cfg.is_stop_present(root) {
        return Err(SwapError::stopped(format!(
            "STOP file is present at {}; refusing sync",
            cfg.stop_file_display()
        )));
    }
    let lease_scope = if targets.is_empty() {
        "mirrors".to_string()
    } else {
        targets.join(",")
    };
    let _lock = if execute && !already_locked {
        Some(acquire_write_lease(root, cfg, "sync", &lease_scope)?)
    } else {
        None
    };

    let only_mirror_policy = targets.is_empty();
    if !only_mirror_policy && !restore_missing {
        let norm_targets = normalize_targets(root, targets)?;
        for t in &norm_targets {
            if t == "." {
                continue;
            }
            let abs = root.join(t);
            let stub_abs = stub_path_for(&abs, &cfg.drive.stub_suffix);
            let abs_md = check_path_accessible(&abs, t)?;
            let stub_md = check_path_accessible(&stub_abs, t)?;
            if abs_md.is_none() && stub_md.is_none() {
                return Err(SwapError::missing(format!(
                    "no file, directory, or stub at {t}"
                )));
            }
        }
    }
    if only_mirror_policy && !cfg.has_mirror_config() && !restore_missing {
        let cfg_name = if root.join("swapdrive.toml").is_file() {
            "swapdrive.toml"
        } else if root.join("cold.toml").is_file() {
            "cold.toml"
        } else {
            "swapdrive.toml"
        };
        return Ok(SyncReport {
            drive: cfg.drive.name.clone(),
            execute,
            note: Some(format!(
                "no budget.mirror_paths or policy.rules with action=\"mirror\" configured; pass explicit paths or add mirror_paths in {cfg_name}"
            )),
            push: None,
            restore: None,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    let push_report = if !only_mirror_policy || cfg.has_mirror_config() {
        Some(
            run_push_inner(
                root,
                cfg,
                targets,
                execute,
                false, // mirror NEVER evicts
                false,
                false,
                false,
                only_mirror_policy,
                true, // record every synced file in mirror_index
                true, // lock already held when execute=true
                create_only,
            )
            .await?,
        )
    } else {
        None
    };

    let restore = if restore_missing {
        Some(restore_missing_mirrors(root, cfg, targets, execute, concurrency_override).await?)
    } else {
        None
    };

    Ok(SyncReport {
        drive: cfg.drive.name.clone(),
        execute,
        note: None,
        push: push_report,
        restore,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

async fn restore_missing_mirrors(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    execute: bool,
    concurrency_override: Option<usize>,
) -> Result<SyncRestoreSummary> {
    let norm_targets = normalize_targets(root, targets)?;
    let db_opt = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))?;
    let backend_id = cfg.backend_identity_key(root);
    let all_mirrors = match db_opt {
        Some(d) if d.remote_matches_backend(&backend_id) => d.load_all_mirrors()?,
        _ => Vec::new(),
    };
    let suffix = &cfg.drive.stub_suffix;
    let mut missing: Vec<MirrorRecord> = Vec::new();
    for m in all_mirrors {
        if !path_matches_targets(&m.rel_path, &norm_targets) {
            continue;
        }
        let Some((_, dest)) = safe_rel_path(root, &m.rel_path) else {
            continue;
        };
        let stub = stub_path_for(&dest, suffix);
        if !dest.exists() && !stub.exists() {
            missing.push(m);
        }
    }

    let mut seen_sha: HashSet<String> = HashSet::new();
    let mut unique_bytes = 0u64;
    let mut primary: Vec<MirrorRecord> = Vec::new();
    let mut dups_by_sha: HashMap<String, Vec<MirrorRecord>> = HashMap::new();
    for m in missing {
        if seen_sha.insert(m.sha256.clone()) {
            unique_bytes = unique_bytes.saturating_add(m.bytes);
            primary.push(m);
        } else {
            dups_by_sha.entry(m.sha256.clone()).or_default().push(m);
        }
    }
    let missing_found = primary.len() + dups_by_sha.values().map(|v| v.len()).sum::<usize>();
    if !execute || missing_found == 0 {
        return Ok(SyncRestoreSummary {
            missing_found,
            restored: 0,
            restored_bytes: 0,
            unique_sha_bytes: unique_bytes,
            failed: Vec::new(),
        });
    }

    let free = host_free_bytes(root).unwrap_or(0);
    let floor = cfg.effective_min_host_free_bytes(root);
    if free.saturating_sub(unique_bytes) < floor {
        return Err(SwapError::disk_floor(format!(
            "{} free, mirror restore needs {} unique, floor is {}",
            ByteSize::format_binary(free),
            ByteSize::format_binary(unique_bytes),
            ByteSize::format_binary(floor),
        )));
    }

    let client = RemoteClient::connect_ro(root, cfg)?;
    let work_dir = cfg.state_dir_path(root).join(format!(
        "fetch-work-mirror-{}-{}",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..6]
    ));
    fs::create_dir_all(&work_dir)?;
    let _work_lock = FileLock::try_exclusive(&work_dir.join(".active.lock"))?;

    let conc = concurrency_override
        .unwrap_or(client.effective_tuning().download_concurrency)
        .clamp(1, 64);
    let sem = Arc::new(Semaphore::new(conc));
    type PackCache = HashMap<String, (PathBuf, Arc<fs::File>)>;
    let pack_cache: Arc<Mutex<PackCache>> = Arc::new(Mutex::new(HashMap::new()));
    let pack_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut pack_counts: HashMap<String, usize> = HashMap::new();
    for m in &primary {
        if m.encoding == "pack" {
            *pack_counts.entry(m.object_key.clone()).or_insert(0) += 1;
        }
    }
    let pack_keys: Vec<String> = pack_counts.keys().cloned().collect();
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
    let pack_counts = Arc::new(pack_counts);
    let root_arc = Arc::new(root.to_path_buf());
    let work_arc = Arc::new(work_dir.clone());

    let mut tasks = FuturesUnordered::new();
    for rec in primary {
        let permit = sem.clone().acquire_owned().await?;
        let cli = client.clone();
        let r = root_arc.clone();
        let wd = work_arc.clone();
        let pc = pack_cache.clone();
        let pl = pack_locks.clone();
        let pcnt = pack_counts.clone();
        let phints = pack_size_hints.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let res = restore_one_mirror(&r, &cli, &rec, &wd, &pc, &pl, &pcnt, &phints).await;
            (rec, res)
        }));
    }

    let mut restored = 0usize;
    let mut restored_bytes = 0u64;
    let mut failed: Vec<RefusedRow> = Vec::new();
    let mut verified_src: HashMap<String, PathBuf> = HashMap::new();
    let mut parents: HashSet<PathBuf> = HashSet::new();
    let mut hash_rows: Vec<HashRecord> = Vec::new();
    let ts = now_iso();

    while let Some((rec, res)) = tasks.try_next().await? {
        match res {
            Ok((dest, hrec)) => {
                restored += 1;
                restored_bytes = restored_bytes.saturating_add(rec.bytes);
                if let Some(p) = dest.parent() {
                    parents.insert(p.to_path_buf());
                }
                verified_src.entry(rec.sha256.clone()).or_insert(dest);
                if let Some(h) = hrec {
                    hash_rows.push(h);
                }
            }
            Err(e) => {
                failed.push(RefusedRow {
                    path: rec.rel_path,
                    why: e.to_string(),
                });
            }
        }
    }

    let mut clone_jobs: Vec<(MirrorRecord, PathBuf)> = Vec::new();
    for (sha, siblings) in dups_by_sha {
        let Some(src) = verified_src.get(&sha) else {
            for s in siblings {
                failed.push(RefusedRow {
                    path: s.rel_path,
                    why: "primary copy for this sha256 failed to restore".into(),
                });
            }
            continue;
        };
        for s in siblings {
            clone_jobs.push((s, src.clone()));
        }
    }
    if !clone_jobs.is_empty() {
        let root_c = root.to_path_buf();
        let ts_c = ts.clone();
        type CloneOutcome = std::result::Result<(u64, Option<PathBuf>, Option<HashRecord>), RefusedRow>;
        let outcomes: Vec<CloneOutcome> =
            tokio::task::spawn_blocking(move || {
                clone_jobs
                    .into_par_iter()
                    .map(|(s, src)| {
                        let Some((norm_rel, dest)) = safe_rel_path(&root_c, &s.rel_path) else {
                            return Err(RefusedRow {
                                path: s.rel_path,
                                why: "path escapes drive root".into(),
                            });
                        };
                        if let Some(parent) = dest.parent() {
                            if let Err(e) = fs::create_dir_all(parent) {
                                return Err(RefusedRow {
                                    path: norm_rel,
                                    why: e.to_string(),
                                });
                            }
                        }
                        let part = dest.with_file_name(format!(
                            ".mirror.{}.{}.part",
                            std::process::id(),
                            &Uuid::new_v4().simple().to_string()[..8]
                        ));
                        let ok = reflink_or_copy(&src, &part).and_then(|_| {
                            let _ = set_mtime_ns(&part, s.mtime_ns);
                            let _ = fs::set_permissions(
                                &part,
                                fs::Permissions::from_mode(s.mode & 0o777),
                            );
                            if !place_file_no_clobber(&part, &dest)? {
                                let _ = fs::remove_file(&part);
                                return Err(SwapError::refused(
                                    "file appeared at path during mirror restore; kept local file",
                                ));
                            }
                            Ok(())
                        });
                        match ok {
                            Ok(()) => {
                                let h = fs::symlink_metadata(&dest).ok().map(|md| HashRecord {
                                    rel_path: norm_rel,
                                    size: md.size(),
                                    mtime_ns: mtime_ns(&md),
                                    ctime_ns: ctime_ns(&md),
                                    ino: md.ino(),
                                    dev: md.dev(),
                                    sha256: s.sha256,
                                    blake3: None,
                                    is_secret: false,
                                    is_sqlite: false,
                                    updated_at: ts_c.clone(),
                                });
                                Ok((s.bytes, dest.parent().map(|p| p.to_path_buf()), h))
                            }
                            Err(e) => {
                                let _ = fs::remove_file(&part);
                                Err(RefusedRow {
                                    path: norm_rel,
                                    why: e.to_string(),
                                })
                            }
                        }
                    })
                    .collect()
            })
            .await?;
        for res in outcomes {
            match res {
                Ok((bytes, parent_opt, h_opt)) => {
                    restored += 1;
                    restored_bytes = restored_bytes.saturating_add(bytes);
                    if let Some(p) = parent_opt {
                        parents.insert(p);
                    }
                    if let Some(h) = h_opt {
                        hash_rows.push(h);
                    }
                }
                Err(row) => failed.push(row),
            }
        }
    }

    for p in parents {
        let _ = fsync_dir(&p);
    }
    drop(_work_lock);
    let _ = fs::remove_dir_all(&work_dir);

    if !hash_rows.is_empty() {
        let mut db = StateDb::open(&cfg.state_dir_path(root))?;
        db.upsert_hashes(&hash_rows)?;
    }

    Ok(SyncRestoreSummary {
        missing_found,
        restored,
        restored_bytes,
        unique_sha_bytes: unique_bytes,
        failed,
    })
}

#[allow(clippy::too_many_arguments)]
async fn restore_one_mirror(
    root: &Path,
    client: &RemoteClient,
    rec: &MirrorRecord,
    work_dir: &Path,
    pack_cache: &Mutex<HashMap<String, (PathBuf, Arc<fs::File>)>>,
    pack_locks: &Mutex<HashMap<String, Arc<Mutex<()>>>>,
    pack_counts: &HashMap<String, usize>,
    pack_size_hints: &HashMap<String, u64>,
) -> Result<(PathBuf, Option<HashRecord>)> {
    let (norm_rel, dest) = safe_rel_path(root, &rec.rel_path)
        .ok_or_else(|| SwapError::refused("mirror path escapes drive root"))?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let part = dest.with_file_name(format!(
        ".mirror.{}.{}.part",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));

    let dl_res: Result<()> = match rec.encoding.as_str() {
        "identity" => {
            let (got_sha, got_len) = client
                .get_to_part_on_profile(
                    &rec.object_key,
                    &part,
                    Some(rec.bytes),
                    rec.gdrive_profile.as_deref(),
                )
                .await?;
            if got_len != rec.bytes || got_sha != rec.sha256 {
                Err(SwapError::remote(format!(
                    "integrity mismatch for {norm_rel}: got {got_len}B != {}B",
                    rec.bytes
                )))
            } else {
                Ok(())
            }
        }
        "pack" => {
            let cnt = pack_counts.get(&rec.object_key).copied().unwrap_or(1);
            let direct_range = cnt <= 8
                && client.supports_range_read()
                && rec.pack_codec.as_deref().unwrap_or("none") == "none"
                && rec.pack_offset.is_some()
                && rec.pack_length == Some(rec.bytes);
            if direct_range {
                let off = rec.pack_offset.unwrap();
                let bytes = client
                    .get_exact_range_on_profile(
                        &rec.object_key,
                        off,
                        rec.bytes,
                        rec.gdrive_profile.as_deref(),
                    )
                    .await?;
                let got_sha = hex::encode(Sha256::digest(&bytes));
                if got_sha != rec.sha256 {
                    Err(SwapError::remote(format!(
                        "range sha256 mismatch for {norm_rel}"
                    )))
                } else {
                    let mut f = fs::File::create(&part)?;
                    f.write_all(&bytes)?;
                    f.flush()?;
                    Ok(())
                }
            } else {
                let is_uncompressed = rec.pack_codec.as_deref().unwrap_or("none") == "none";
                let member = rec
                    .member
                    .as_deref()
                    .ok_or_else(|| SwapError::remote("pack mirror entry missing member"))?
                    .to_string();
                let (cached_path, cached_fd) = {
                    let existing = pack_cache.lock().await.get(&rec.object_key).cloned();
                    if let Some(entry) = existing {
                        entry
                    } else {
                        let kl = {
                            let mut g = pack_locks.lock().await;
                            g.entry(rec.object_key.clone())
                                .or_insert_with(|| Arc::new(Mutex::new(())))
                                .clone()
                        };
                        let _guard = kl.lock().await;
                        let existing2 = pack_cache.lock().await.get(&rec.object_key).cloned();
                        if let Some(entry) = existing2 {
                            entry
                        } else {
                            let lp = work_dir.join(format!("pack-{}.bin", Uuid::new_v4().simple()));
                            let size_hint = pack_size_hints.get(&rec.object_key).copied();
                            let _ = client
                                .get_to_part_on_profile(
                                    &rec.object_key,
                                    &lp,
                                    size_hint,
                                    rec.gdrive_profile.as_deref(),
                                )
                                .await?;
                            let fd = Arc::new(fs::File::open(&lp)?);
                            let entry = (lp, fd);
                            pack_cache
                                .lock()
                                .await
                                .insert(rec.object_key.clone(), entry.clone());
                            entry
                        }
                    }
                };
                let p_c = part.clone();
                let want_sha = rec.sha256.clone();
                if let (true, Some(off), Some(len)) =
                    (is_uncompressed, rec.pack_offset, rec.pack_length)
                {
                    tokio::task::spawn_blocking(move || {
                        extract_range_verified_file(&cached_fd, off, len, &p_c, &want_sha)?;
                        Ok::<_, anyhow::Error>(())
                    })
                    .await??;
                } else {
                    let key_c = rec.object_key.clone();
                    tokio::task::spawn_blocking(move || {
                        extract_member_verified(&cached_path, &key_c, &member, &p_c, &want_sha)?;
                        Ok::<_, anyhow::Error>(())
                    })
                    .await??;
                }
                Ok(())
            }
        }
        other => Err(SwapError::remote(format!(
            "unsupported mirror encoding {other:?} for {norm_rel}"
        ))),
    };

    if let Err(e) = dl_res {
        let _ = fs::remove_file(&part);
        return Err(e);
    }

    let _ = set_mtime_ns(&part, rec.mtime_ns);
    let _ = fs::set_permissions(&part, fs::Permissions::from_mode(rec.mode & 0o777));
    match place_file_no_clobber(&part, &dest) {
        Ok(true) => {}
        Ok(false) => {
            let _ = fs::remove_file(&part);
            return Err(SwapError::refused(
                "file appeared at path during mirror restore; kept local file",
            ));
        }
        Err(e) => {
            let _ = fs::remove_file(&part);
            return Err(e).context("atomic mirror restore failed");
        }
    }

    let hrec = fs::symlink_metadata(&dest).ok().map(|md| HashRecord {
        rel_path: norm_rel,
        size: md.size(),
        mtime_ns: mtime_ns(&md),
        ctime_ns: ctime_ns(&md),
        ino: md.ino(),
        dev: md.dev(),
        sha256: rec.sha256.clone(),
        blake3: None,
        is_secret: false,
        is_sqlite: false,
        updated_at: now_iso(),
    });
    Ok((dest, hrec))
}

// ---------- Local GC Housekeeping (`cold gc`) ----------

#[derive(Clone, Debug, Serialize)]
pub struct GcReport {
    pub drive: String,
    pub execute: bool,
    pub expired_pins: usize,
    pub stale_temp_entries: usize,
    pub reclaimed_temp_bytes: u64,
    pub orphan_hash_rows: usize,
    pub wal_checkpointed: bool,
    pub journal_before_bytes: u64,
    pub journal_after_bytes: u64,
    pub journal_dropped_lines: usize,
    pub catalog_before_bytes: u64,
    pub catalog_after_bytes: u64,
    pub catalog_compacted: bool,
    pub elapsed_ms: f64,
}

fn dir_or_file_size(p: &Path) -> u64 {
    let Ok(md) = fs::symlink_metadata(p) else {
        return 0;
    };
    if md.file_type().is_symlink() {
        return 0;
    }
    if md.is_file() {
        return md.len();
    }
    if md.is_dir() {
        let mut total = 0u64;
        if let Ok(rd) = fs::read_dir(p) {
            for e in rd.flatten() {
                total = total.saturating_add(dir_or_file_size(&e.path()));
            }
        }
        return total;
    }
    0
}

pub fn run_gc(root: &Path, cfg: &SwapConfig, execute: bool, stale_secs: u64) -> Result<GcReport> {
    run_gc_inner(root, cfg, execute, stale_secs, false)
}

pub(crate) fn run_gc_inner(
    root: &Path,
    cfg: &SwapConfig,
    execute: bool,
    stale_secs: u64,
    already_locked: bool,
) -> Result<GcReport> {
    let t0 = Instant::now();
    if execute && cfg.is_stop_present(root) {
        return Err(SwapError::stopped(format!(
            "STOP file is present at {}; refusing gc",
            cfg.stop_file_display()
        )));
    }
    let _lock = if execute && !already_locked {
        Some(acquire_write_lease(root, cfg, "gc", "housekeeping")?)
    } else {
        None
    };

    let now_sys = SystemTime::now();
    let is_stale = |p: &Path| -> bool {
        if stale_secs == 0 {
            return true;
        }
        fs::symlink_metadata(p)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mt| now_sys.duration_since(mt).ok())
            .map(|d| d.as_secs() >= stale_secs)
            .unwrap_or(false)
    };

    let mut stale_paths: Vec<(PathBuf, bool, u64)> = Vec::new();
    let staging = cfg.staging_dir_path(root);
    if staging.is_dir() {
        if let Ok(rd) = fs::read_dir(&staging) {
            for e in rd.flatten() {
                let p = e.path();
                let name = e.file_name();
                let ns = name.to_string_lossy();
                if ns.starts_with("pack-") && is_stale(&p) {
                    let is_dir = p.is_dir();
                    stale_paths.push((p.clone(), is_dir, dir_or_file_size(&p)));
                }
            }
        }
    }
    let state_dir = cfg.state_dir_path(root);
    if state_dir.is_dir() {
        if let Ok(rd) = fs::read_dir(&state_dir) {
            for e in rd.flatten() {
                let p = e.path();
                let name = e.file_name();
                let ns = name.to_string_lossy();
                if ns.starts_with("fetch-work-")
                    && is_stale(&p)
                    && !FileLock::is_exclusively_locked(&p.join(".active.lock"))
                {
                    let is_dir = p.is_dir();
                    stale_paths.push((p.clone(), is_dir, dir_or_file_size(&p)));
                }
            }
        }
    }

    let stale_temp_entries = stale_paths.len();
    let reclaimed_temp_bytes: u64 = stale_paths.iter().map(|(_, _, b)| *b).sum();
    if execute {
        for (p, is_dir, _) in &stale_paths {
            if *is_dir {
                let _ = fs::remove_dir_all(p);
            } else {
                let _ = fs::remove_file(p);
            }
        }
    }

    let now_str = now_iso();
    let now_ep = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    let suffix = &cfg.drive.stub_suffix;
    let mut expired_pins = 0usize;
    let mut orphan_paths: Vec<String> = Vec::new();
    let mut wal_checkpointed = false;
    let mut catalog_before_bytes = 0u64;
    let mut catalog_after_bytes = 0u64;
    let mut catalog_compacted = false;

    if execute {
        if StateDb::exists_in(&state_dir) {
            let mut db = StateDb::open(&state_dir)?;
            expired_pins = db.pin_gc(&now_str)?;
            for h in db.load_all_hashes()? {
                let abs = root.join(&h.rel_path);
                let stub = stub_path_for(&abs, suffix);
                if !abs.exists() && !stub.exists() {
                    orphan_paths.push(h.rel_path);
                }
            }
            let deleted = db.delete_hashes(&orphan_paths)?;
            orphan_paths.truncate(deleted);
            db.wal_checkpoint_truncate()?;
            wal_checkpointed = true;
            let should_compact = db.needs_auto_compact();
            drop(db);
            if should_compact {
                if let Ok(crep) = crate::catalog::compact_state_db_in_dir(&state_dir, true) {
                    catalog_before_bytes = crep.before_bytes;
                    catalog_after_bytes = crep.after_bytes;
                    catalog_compacted = true;
                }
            } else {
                let db_sz = fs::metadata(StateDb::db_path(&state_dir))
                    .map(|m| m.len())
                    .unwrap_or(0);
                catalog_before_bytes = db_sz;
                catalog_after_bytes = db_sz;
            }
        }
    } else if let Some(db) = StateDb::open_readonly_if_exists(&state_dir)? {
        expired_pins = db.count_expired_pins(&now_str)?;
        for h in db.load_all_hashes()? {
            let abs = root.join(&h.rel_path);
            let stub = stub_path_for(&abs, suffix);
            if !abs.exists() && !stub.exists() {
                orphan_paths.push(h.rel_path);
            }
        }
        let db_sz = fs::metadata(StateDb::db_path(&state_dir))
            .map(|m| m.len())
            .unwrap_or(0);
        catalog_before_bytes = db_sz;
        catalog_after_bytes = db_sz;
    }

    let jrep = crate::stub::compact_journal(
        &cfg.journal_file_path(root),
        cfg.budget.refetch_hold_hours,
        now_ep,
        !execute,
    )?;

    Ok(GcReport {
        drive: cfg.drive.name.clone(),
        execute,
        expired_pins,
        stale_temp_entries,
        reclaimed_temp_bytes,
        orphan_hash_rows: orphan_paths.len(),
        wal_checkpointed,
        journal_before_bytes: jrep.before_bytes,
        journal_after_bytes: jrep.after_bytes,
        journal_dropped_lines: jrep.dropped_lines,
        catalog_before_bytes,
        catalog_after_bytes,
        catalog_compacted,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

// ---------- Autopilot Cold Push + Idempotent Auto Maintenance (`swapdrive auto`) ----------

#[derive(Clone, Debug, Serialize)]
pub struct PushColdReport {
    pub enabled: bool,
    pub execute: bool,
    pub skipped: Option<String>,
    pub hot_used_bytes: u64,
    pub hot_cap_bytes: u64,
    pub low_water_bytes: u64,
    pub shortfall_bytes: u64,
    pub selected_files: usize,
    pub selected_bytes: u64,
    pub selected_private_bytes: u64,
    pub est_monthly_usd_before: f64,
    pub projected_monthly_usd_after: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_monthly_usd: Option<f64>,
    pub upload_cap_reached: bool,
    pub remote_cap_reached: bool,
    pub circuit_breaker_tripped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub circuit_breaker_reason: Option<String>,
    pub push: Option<PushReport>,
    pub deferred: Vec<RefusedRow>,
    pub would_push_sample: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AutoReport {
    pub drive: String,
    pub execute: bool,
    pub reconciled: Vec<ReconcileAction>,
    pub sync: Option<SyncReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub push_cold: Option<PushColdReport>,
    pub enforce: EnforceReport,
    pub gc: GcReport,
    pub elapsed_ms: f64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unreadable_paths: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn round_usd_4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn estimate_monthly_usd(cfg: &SwapConfig, storage_bytes: u64, new_objects: usize) -> f64 {
    let storage_usd = (storage_bytes as f64 / 1e9) * cfg.effective_storage_usd_per_gb_month();
    let put_usd = (new_objects as f64 / 1_000_000.0) * cfg.backend.class_a_usd_per_million;
    storage_usd + put_usd
}

struct ColdUnit {
    score: f64,
    sort_key: String,
    paths: Vec<String>,
    reclaim_bytes: u64,
    upload_bytes: u64,
    logical_bytes: u64,
    standalone_objs: usize,
    pack_bytes: u64,
}

async fn run_push_cold_inner(
    root: &Path,
    cfg: &SwapConfig,
    execute: bool,
    max_bytes_override: Option<u64>,
) -> Result<PushColdReport> {
    let cap = cfg.budget.hot_cap_bytes.as_u64();
    let low = cfg.budget.low_water_bytes.as_u64();
    if !cfg.budget.enabled {
        return Ok(PushColdReport {
            enabled: true,
            execute,
            skipped: Some("budget.enabled is false".into()),
            hot_used_bytes: 0,
            hot_cap_bytes: cap,
            low_water_bytes: low,
            shortfall_bytes: 0,
            selected_files: 0,
            selected_bytes: 0,
            selected_private_bytes: 0,
            est_monthly_usd_before: 0.0,
            projected_monthly_usd_after: 0.0,
            max_monthly_usd: cfg.budget.max_monthly_usd,
            upload_cap_reached: false,
            remote_cap_reached: false,
            circuit_breaker_tripped: false,
            circuit_breaker_reason: None,
            push: None,
            deferred: Vec::new(),
            would_push_sample: Vec::new(),
        });
    }

    let plan = build_plan(root, cfg, 0)?;
    let used = plan.used_private_bytes;
    let need = plan.need_to_free_bytes;
    let shortfall = need.saturating_sub(plan.plannable_private_bytes);

    let db_opt = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))?;
    let backend_matches = db_opt
        .as_ref()
        .is_some_and(|d| d.remote_matches_backend(&cfg.backend_identity_key(root)));
    let indexed_remote_bytes = if backend_matches {
        match &db_opt {
            Some(d) => d.remote_summary().map(|(_, b)| b).unwrap_or(0),
            None => 0,
        }
    } else {
        0
    };

    if used <= cap {
        let usd = round_usd_4(estimate_monthly_usd(cfg, indexed_remote_bytes, 0));
        return Ok(PushColdReport {
            enabled: true,
            execute,
            skipped: Some("within hot budget".into()),
            hot_used_bytes: used,
            hot_cap_bytes: cap,
            low_water_bytes: low,
            shortfall_bytes: 0,
            selected_files: 0,
            selected_bytes: 0,
            selected_private_bytes: 0,
            est_monthly_usd_before: usd,
            projected_monthly_usd_after: usd,
            max_monthly_usd: cfg.budget.max_monthly_usd,
            upload_cap_reached: false,
            remote_cap_reached: false,
            circuit_breaker_tripped: false,
            circuit_breaker_reason: None,
            push: None,
            deferred: Vec::new(),
            would_push_sample: Vec::new(),
        });
    }

    if shortfall == 0 {
        let usd = round_usd_4(estimate_monthly_usd(cfg, indexed_remote_bytes, 0));
        return Ok(PushColdReport {
            enabled: true,
            execute,
            skipped: Some("existing verified remote files already cover hot cap shortfall".into()),
            hot_used_bytes: used,
            hot_cap_bytes: cap,
            low_water_bytes: low,
            shortfall_bytes: 0,
            selected_files: 0,
            selected_bytes: 0,
            selected_private_bytes: 0,
            est_monthly_usd_before: usd,
            projected_monthly_usd_after: usd,
            max_monthly_usd: cfg.budget.max_monthly_usd,
            upload_cap_reached: false,
            remote_cap_reached: false,
            circuit_breaker_tripped: false,
            circuit_breaker_reason: None,
            push: None,
            deferred: Vec::new(),
            would_push_sample: Vec::new(),
        });
    }

    let scan = scan_drive(root, cfg, true, true, 0)?;
    let base_remote_bytes = indexed_remote_bytes.max(scan.offloaded_bytes);
    let usd_before = estimate_monthly_usd(cfg, base_remote_bytes, 0);

    if let Some(max_usd) = cfg.budget.max_monthly_usd {
        if usd_before > max_usd {
            let reason = format!(
                "current estimated monthly spend ${usd_before:.4} already exceeds budget.max_monthly_usd (${max_usd:.4})"
            );
            return Ok(PushColdReport {
                enabled: true,
                execute,
                skipped: Some(reason.clone()),
                hot_used_bytes: used,
                hot_cap_bytes: cap,
                low_water_bytes: low,
                shortfall_bytes: shortfall,
                selected_files: 0,
                selected_bytes: 0,
                selected_private_bytes: 0,
                est_monthly_usd_before: round_usd_4(usd_before),
                projected_monthly_usd_after: round_usd_4(usd_before),
                max_monthly_usd: Some(max_usd),
                upload_cap_reached: false,
                remote_cap_reached: false,
                circuit_breaker_tripped: true,
                circuit_breaker_reason: Some(reason),
                push: None,
                deferred: Vec::new(),
                would_push_sample: Vec::new(),
            });
        }
    }

    let pins = match &db_opt {
        Some(d) => d.pins_list(true)?,
        None => Vec::new(),
    };
    let guard = Guard::build(root, cfg, &pins)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    let held = recent_fetches(&cfg.journal_file_path(root), cfg.budget.refetch_hold_hours, now);
    let settle = cfg.budget.settle_seconds as f64;
    let tiers: Vec<(u64, f64)> = cfg
        .budget
        .tiers
        .iter()
        .map(|t| (t.min_file_bytes.as_u64(), t.min_idle_hours * 3600.0))
        .collect();
    let tier_floor = tiers.iter().map(|t| t.0).min().unwrap_or(0);
    let require_exact = matches!(cfg.layout.mode, LayoutMode::Readable);

    let planned_paths: HashSet<&str> = plan.candidates.iter().map(|c| c.path.as_str()).collect();
    let mut hash_map: HashMap<String, HashRecord> = HashMap::new();
    if let Some(ref db) = db_opt {
        for h in db.load_all_hashes()? {
            hash_map.insert(h.rel_path.clone(), h);
        }
    }

    let pack_globs = build_globset(&cfg.layout.pack_globs)?;
    let standalone_min = cfg.layout.standalone_min_bytes.as_u64();
    let pack_on =
        cfg.layout.pack_enabled && matches!(cfg.layout.mode, LayoutMode::Hybrid | LayoutMode::Cas);
    let wants_pack_for = |f: &ScannedFile| -> bool {
        let rule_pack = guard.policy_for(root, &f.rel_path, f.logical_bytes).pack;
        if let Some(rp) = rule_pack {
            rp
        } else if !pack_on {
            false
        } else if !cfg.layout.pack_globs.is_empty() {
            pack_globs.is_match(&f.rel_path) && f.logical_bytes < standalone_min
        } else {
            f.logical_bytes < standalone_min
        }
    };

    let age_cap = (cfg.budget.age_cap_days.max(1) * 86400) as f64;
    let score_for = |bytes: u64, age: f64| -> f64 {
        match cfg.budget.eviction_order {
            EvictionOrder::ColdestLargest => -(bytes as f64) * age.min(age_cap),
            EvictionOrder::Lru | EvictionOrder::Oldest => -age,
            EvictionOrder::Largest => -(bytes as f64),
        }
    };

    let mut ino_total: HashMap<(u64, u64), u64> = HashMap::new();
    let mut ino_nlink: HashMap<(u64, u64), u64> = HashMap::new();
    let mut ino_blocked: HashSet<(u64, u64)> = HashSet::new();
    let mut blocked_zero_priv_idx_by_size: HashMap<u64, Vec<usize>> = HashMap::new();

    let mut units: Vec<ColdUnit> = Vec::new();
    let mut hardlink_elig: HashMap<(u64, u64), Vec<(&ScannedFile, f64)>> = HashMap::new();
    let mut clone_elig_by_size: HashMap<u64, Vec<(&ScannedFile, f64)>> = HashMap::new();

    for (f_idx, f) in scan.files.iter().enumerate() {
        let ino_key = (f.dev, f.ino);
        *ino_total.entry(ino_key).or_insert(0) += 1;
        ino_nlink.insert(ino_key, f.nlink);

        let mut note_blocked = || {
            ino_blocked.insert(ino_key);
            if f.private_bytes == 0 && f.logical_bytes > 0 {
                blocked_zero_priv_idx_by_size
                    .entry(f.logical_bytes)
                    .or_default()
                    .push(f_idx);
            }
        };

        if planned_paths.contains(f.rel_path.as_str()) {
            note_blocked();
            continue;
        }
        if guard
            .why_keep_sized(root, &f.rel_path, f.logical_bytes)
            .is_some()
        {
            note_blocked();
            continue;
        }
        let pm = guard.policy_for(root, &f.rel_path, f.logical_bytes);
        if pm.min_idle_hours.is_none() && f.logical_bytes < tier_floor {
            note_blocked();
            continue;
        }
        if settle > 0.0 && (now - f.mtime_secs as f64) < settle {
            note_blocked();
            continue;
        }
        let latest_ts = f.mtime_secs.max(f.ctime_secs) as f64;
        let age = (now - latest_ts).max(0.0);
        let idle_ok = match pm.min_idle_hours {
            Some(hrs) => age >= hrs.max(0.0) * 3600.0,
            None => tiers
                .iter()
                .any(|&(min_b, min_s)| f.logical_bytes >= min_b && age >= min_s),
        };
        if !idle_ok || held.contains(&f.rel_path) {
            note_blocked();
            continue;
        }

        if let Some(h) = hash_map.get(&f.rel_path) {
            if h.matches_stat(f.logical_bytes, f.mtime_ns, f.ctime_ns, f.ino, f.dev) {
                if h.is_secret || (cfg.scan.skip_sqlite && h.is_sqlite) {
                    note_blocked();
                    continue;
                }
                if backend_matches {
                    if let Some(ref db) = db_opt {
                        if let Some(loc) =
                            db.find_remote_for_path_or_sha(&f.rel_path, &h.sha256, require_exact)?
                        {
                            if loc.bytes == f.logical_bytes {
                                // Already in remote_index; enforce handles eviction without re-uploading.
                                continue;
                            }
                        }
                    }
                }
            }
        }

        if f.private_bytes == 0 && f.logical_bytes > 0 {
            if cfg.budget.allow_clone_groups {
                clone_elig_by_size
                    .entry(f.logical_bytes)
                    .or_default()
                    .push((f, age));
            }
        } else if f.nlink > 1 && f.logical_bytes > 0 {
            hardlink_elig.entry(ino_key).or_default().push((f, age));
        } else if f.private_bytes > 0 {
            let wp = wants_pack_for(f);
            units.push(ColdUnit {
                score: score_for(f.private_bytes, age),
                sort_key: f.rel_path.clone(),
                paths: vec![f.rel_path.clone()],
                reclaim_bytes: f.private_bytes,
                upload_bytes: f.logical_bytes,
                logical_bytes: f.logical_bytes,
                standalone_objs: usize::from(!wp),
                pack_bytes: if wp { f.logical_bytes } else { 0 },
            });
        }
    }

    // Complete hardlink groups (all links eligible).
    for (ik, mut entries) in hardlink_elig {
        let nl = ino_nlink.get(&ik).copied().unwrap_or(1);
        if ino_blocked.contains(&ik)
            || ino_total.get(&ik).copied().unwrap_or(0) != nl
            || entries.len() as u64 != nl
        {
            continue;
        }
        entries.sort_by(|a, b| a.0.rel_path.cmp(&b.0.rel_path));
        let first = entries[0].0;
        let reclaim = if first.private_bytes > 0 {
            first.logical_bytes.min(first.private_bytes)
        } else {
            first.logical_bytes
        };
        let group_age = entries.iter().map(|(_, a)| *a).fold(f64::INFINITY, f64::min);
        let upload_bytes = if require_exact {
            entries.iter().map(|(f, _)| f.logical_bytes).sum()
        } else {
            first.logical_bytes
        };
        let wp = wants_pack_for(first);
        let standalone_objs = if wp {
            0
        } else if require_exact {
            entries.len()
        } else {
            1
        };
        units.push(ColdUnit {
            score: score_for(reclaim, group_age),
            sort_key: first.rel_path.clone(),
            paths: entries.iter().map(|(f, _)| f.rel_path.clone()).collect(),
            reclaim_bytes: reclaim,
            upload_bytes,
            logical_bytes: entries.iter().map(|(f, _)| f.logical_bytes).sum(),
            standalone_objs,
            pack_bytes: if wp { upload_bytes } else { 0 },
        });
    }

    // Complete APFS zero-private clone groups (only if regular units alone do not cover shortfall).
    let regular_reclaim: u64 = units.iter().map(|u| u.reclaim_bytes).sum();
    if cfg.budget.allow_clone_groups && regular_reclaim < shortfall && !clone_elig_by_size.is_empty()
    {
        let buf_bytes = cfg.hash.buffer_bytes.as_usize();
        let hash_for = |f: &ScannedFile| -> Option<String> {
            if let Some(h) = hash_map.get(&f.rel_path) {
                if h.matches_stat(f.logical_bytes, f.mtime_ns, f.ctime_ns, f.ino, f.dev) {
                    return Some(h.sha256.clone());
                }
            }
            sha256_path(&f.abs_path, buf_bytes).ok()
        };

        for (sz, entries) in clone_elig_by_size {
            if entries.len() < 2 {
                continue;
            }
            let mut blocked_shas: HashSet<String> = HashSet::new();
            if let Some(bf_indices) = blocked_zero_priv_idx_by_size.get(&sz) {
                for &bf_idx in bf_indices {
                    if let Some(s) = hash_for(&scan.files[bf_idx]) {
                        blocked_shas.insert(s);
                    }
                }
            }
            let mut by_sha: HashMap<String, Vec<(&ScannedFile, f64)>> = HashMap::new();
            for (f, age) in entries {
                if let Some(s) = hash_for(f) {
                    if !blocked_shas.contains(&s) {
                        by_sha.entry(s).or_default().push((f, age));
                    }
                }
            }
            for (_, mut grp) in by_sha {
                if grp.len() < 2 {
                    continue;
                }
                grp.sort_by(|a, b| a.0.rel_path.cmp(&b.0.rel_path));
                let first = grp[0].0;
                let group_age = grp.iter().map(|(_, a)| *a).fold(f64::INFINITY, f64::min);
                let upload_bytes = if require_exact {
                    grp.iter().map(|(f, _)| f.logical_bytes).sum()
                } else {
                    first.logical_bytes
                };
                let wp = wants_pack_for(first);
                let standalone_objs = if wp {
                    0
                } else if require_exact {
                    grp.len()
                } else {
                    1
                };
                units.push(ColdUnit {
                    score: score_for(sz, group_age),
                    sort_key: first.rel_path.clone(),
                    paths: grp.iter().map(|(f, _)| f.rel_path.clone()).collect(),
                    reclaim_bytes: sz,
                    upload_bytes,
                    logical_bytes: grp.iter().map(|(f, _)| f.logical_bytes).sum(),
                    standalone_objs,
                    pack_bytes: if wp { upload_bytes } else { 0 },
                });
            }
        }
    }

    units.sort_by(|a, b| {
        a.score
            .partial_cmp(&b.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.sort_key.cmp(&b.sort_key))
    });

    let run_cap = cfg.transfer.per_run_upload_cap_bytes.as_u64();
    let remote_cap = cfg.transfer.remote_cap_bytes.as_u64();
    let offload_limit =
        max_bytes_override.unwrap_or_else(|| cfg.budget.max_offload_bytes_per_run.as_u64());
    let pack_max = cfg.layout.pack_max_bytes.as_u64().max(1);

    let mut selected_paths: Vec<String> = Vec::new();
    let mut selected_reclaim = 0u64;
    let mut selected_upload = 0u64;
    let mut selected_logical = 0u64;
    let mut selected_standalone_objs = 0usize;
    let mut selected_pack_bytes = 0u64;
    let mut upload_cap_reached = false;
    let mut remote_cap_reached = false;
    let mut circuit_breaker_tripped = false;
    let mut circuit_breaker_reason: Option<String> = None;
    let mut deferred: Vec<RefusedRow> = Vec::new();

    for u in units {
        if selected_reclaim >= shortfall
            || (offload_limit > 0 && selected_logical >= offload_limit)
        {
            break;
        }
        if offload_limit > 0
            && selected_logical > 0
            && selected_logical.saturating_add(u.logical_bytes) > offload_limit
        {
            continue;
        }
        if run_cap > 0 && selected_upload.saturating_add(u.upload_bytes) > run_cap {
            upload_cap_reached = true;
            for p in u.paths {
                deferred.push(RefusedRow {
                    path: p,
                    why: "deferred by transfer.per_run_upload_cap_bytes".into(),
                });
            }
            continue;
        }
        if remote_cap > 0
            && base_remote_bytes
                .saturating_add(selected_upload)
                .saturating_add(u.upload_bytes)
                > remote_cap
        {
            remote_cap_reached = true;
            for p in u.paths {
                deferred.push(RefusedRow {
                    path: p,
                    why: "deferred by transfer.remote_cap_bytes".into(),
                });
            }
            continue;
        }
        let next_upload = selected_upload.saturating_add(u.upload_bytes);
        let next_pack_bytes = selected_pack_bytes.saturating_add(u.pack_bytes);
        let next_pack_objs = if next_pack_bytes == 0 {
            0
        } else {
            ((next_pack_bytes / pack_max) + 1) as usize
        };
        let next_objs = selected_standalone_objs + u.standalone_objs + next_pack_objs;
        let next_proj_usd =
            estimate_monthly_usd(cfg, base_remote_bytes.saturating_add(next_upload), next_objs);
        if let Some(max_usd) = cfg.budget.max_monthly_usd {
            if next_proj_usd > max_usd {
                let reason = format!(
                    "projected monthly spend ${next_proj_usd:.4} exceeds budget.max_monthly_usd (${max_usd:.4})"
                );
                circuit_breaker_tripped = true;
                circuit_breaker_reason = Some(reason.clone());
                for p in u.paths {
                    deferred.push(RefusedRow {
                        path: p,
                        why: reason.clone(),
                    });
                }
                break;
            }
        }

        selected_upload = next_upload;
        selected_reclaim = selected_reclaim.saturating_add(u.reclaim_bytes);
        selected_logical = selected_logical.saturating_add(u.logical_bytes);
        selected_standalone_objs += u.standalone_objs;
        selected_pack_bytes = next_pack_bytes;
        selected_paths.extend(u.paths);
    }

    let final_pack_objs = if selected_pack_bytes == 0 {
        0
    } else {
        ((selected_pack_bytes / pack_max) + 1) as usize
    };
    let projected_usd_after = estimate_monthly_usd(
        cfg,
        base_remote_bytes.saturating_add(selected_upload),
        selected_standalone_objs + final_pack_objs,
    );

    let would_push_sample: Vec<String> = selected_paths.iter().take(25).cloned().collect();
    let selected_files = selected_paths.len();

    let push = if execute && !selected_paths.is_empty() {
        if cfg.is_stop_present(root) {
            return Err(SwapError::stopped(format!(
                "STOP file is present at {}; refusing auto --push-cold",
                cfg.stop_file_display()
            )));
        }
        Some(
            run_push_inner(
                root,
                cfg,
                &selected_paths,
                true,
                false, // eviction runs cleanly via run_enforce_inner right after
                false,
                false,
                true,  // always respect keep_local, mirror_paths, pins
                false,
                false,
                true,  // auto holds write.lock
                false,
            )
            .await?,
        )
    } else {
        None
    };

    let skipped = if selected_files == 0 && !circuit_breaker_tripped {
        if upload_cap_reached {
            Some("deferred by transfer.per_run_upload_cap_bytes".into())
        } else if remote_cap_reached {
            Some("deferred by transfer.remote_cap_bytes".into())
        } else {
            Some("no eligible cold un-uploaded files found".into())
        }
    } else {
        None
    };

    Ok(PushColdReport {
        enabled: true,
        execute,
        skipped,
        hot_used_bytes: used,
        hot_cap_bytes: cap,
        low_water_bytes: low,
        shortfall_bytes: shortfall,
        selected_files,
        selected_bytes: selected_upload,
        selected_private_bytes: selected_reclaim,
        est_monthly_usd_before: round_usd_4(usd_before),
        projected_monthly_usd_after: round_usd_4(projected_usd_after),
        max_monthly_usd: cfg.budget.max_monthly_usd,
        upload_cap_reached,
        remote_cap_reached,
        circuit_breaker_tripped,
        circuit_breaker_reason,
        push,
        deferred,
        would_push_sample,
    })
}

pub async fn run_auto(
    root: &Path,
    cfg: &SwapConfig,
    execute: bool,
    push_cold_flag: bool,
    max_bytes_override: Option<u64>,
    stale_secs: u64,
) -> Result<AutoReport> {
    let t0 = Instant::now();
    if execute && cfg.is_stop_present(root) {
        return Err(SwapError::stopped(format!(
            "STOP file is present at {}; refusing auto",
            cfg.stop_file_display()
        )));
    }
    let _lock = if execute {
        Some(acquire_write_lease(root, cfg, "auto", "*")?)
    } else {
        None
    };

    let mut reconciled = reconcile_journal(
        root,
        &cfg.journal_file_path(root),
        &cfg.drive.stub_suffix,
        !execute,
    )?;
    if let Ok(up_rec) = reconcile_upload_intents(root, cfg, !execute).await {
        reconciled.extend(up_rec);
    }

    let sync = if cfg.has_mirror_config() {
        Some(run_sync_inner(root, cfg, &[], execute, false, None, false, true).await?)
    } else {
        None
    };

    let push_cold = if push_cold_flag || cfg.budget.auto_push_cold {
        Some(run_push_cold_inner(root, cfg, execute, max_bytes_override).await?)
    } else {
        None
    };

    let enforce = run_enforce_inner(root, cfg, execute, max_bytes_override, true).await?;
    let gc = run_gc_inner(root, cfg, execute, stale_secs, true)?;
    let unreadable_paths = enforce.unreadable_paths;

    Ok(AutoReport {
        drive: cfg.drive.name.clone(),
        execute,
        reconciled,
        sync,
        push_cold,
        enforce,
        gc,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        unreadable_paths,
    })
}

// ---------- Pull Dry-Run (`cold pull --dry-run`) ----------

#[derive(Clone, Debug, Serialize)]
pub struct PullDryItem {
    pub path: String,
    pub bytes: u64,
    pub encoding: String,
    pub range_ready: bool,
    pub duplicate_in_batch: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct PullDryRunReport {
    pub drive: String,
    pub dry_run: bool,
    pub stub_count: usize,
    pub invalid_stubs: usize,
    pub already_present: usize,
    pub total_logical_bytes: u64,
    pub unique_sha_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub unique_packs: usize,
    pub range_pull_stubs: usize,
    pub standard_ia_stubs: usize,
    pub standard_ia_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ia_restore_bytes: Option<u64>,
    pub within_ia_cap: bool,
    pub host_free_bytes: u64,
    pub min_host_free_bytes: u64,
    pub free_after_bytes: u64,
    pub within_floor: bool,
    pub sample_items: Vec<PullDryItem>,
}

pub async fn run_pull_dry_run(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    max_ia_bytes_override: Option<u64>,
) -> Result<PullDryRunReport> {
    let stubs = collect_pull_stubs(root, cfg, targets)?;
    if stubs.is_empty() {
        return Err(SwapError::refused(
            "nothing to pull: no .offloaded stub found under the given paths",
        ));
    }

    let dp = crate::paths::DrivePaths::from_config(root, cfg);
    enum DryReadOutcome {
        AlreadyPresent,
        Invalid,
        Refused(String),
        Parsed(Box<OffloadStub>),
    }
    let read_one = |sp: &PathBuf| -> DryReadOutcome {
        if !sp.is_file() {
            if let Some(real) = real_path_from_stub(sp, &cfg.drive.stub_suffix) {
                if real.is_file() {
                    return DryReadOutcome::AlreadyPresent;
                }
            }
            return DryReadOutcome::Invalid;
        }
        let Some(s) = OffloadStub::read(sp) else {
            return DryReadOutcome::Invalid;
        };
        if let Err(why) = dp.validate_stub_restore_target(cfg, sp, &s.path, Some(&s.key)) {
            let disp = sp
                .strip_prefix(root)
                .map(|r| r.display().to_string())
                .unwrap_or_else(|_| sp.display().to_string());
            return DryReadOutcome::Refused(format!(
                "refusing pull of invalid stub {disp}: {why}"
            ));
        }
        if let Err(why) = crate::engine::check_stub_bucket_match(cfg, &s) {
            let disp = sp
                .strip_prefix(root)
                .map(|r| r.display().to_string())
                .unwrap_or_else(|_| sp.display().to_string());
            return DryReadOutcome::Refused(format!(
                "refusing pull of foreign-bucket stub {disp}: {why}"
            ));
        }
        DryReadOutcome::Parsed(Box::new(s))
    };
    let outcomes: Vec<DryReadOutcome> = if stubs.len() >= 16 {
        let pool = crate::paths::shared_rayon_pool(cfg.effective_walk_threads())?;
        pool.install(|| stubs.par_iter().map(read_one).collect())
    } else {
        stubs.iter().map(read_one).collect()
    };

    let mut invalid_stubs = 0usize;
    let mut already_present = 0usize;
    let mut total_logical_bytes = 0u64;
    let mut unique_sha_bytes = 0u64;
    let mut seen_sha: HashSet<String> = HashSet::new();
    let mut pack_counts: HashMap<String, usize> = HashMap::new();
    let mut parsed_list: Vec<(OffloadStub, bool)> = Vec::with_capacity(stubs.len());

    for outcome in outcomes {
        match outcome {
            DryReadOutcome::AlreadyPresent => already_present += 1,
            DryReadOutcome::Invalid => invalid_stubs += 1,
            DryReadOutcome::Refused(msg) => return Err(SwapError::refused(msg)),
            DryReadOutcome::Parsed(s) => {
                let s = *s;
                total_logical_bytes = total_logical_bytes.saturating_add(s.bytes);
                let is_dup = !seen_sha.insert(s.sha256.clone());
                if !is_dup {
                    unique_sha_bytes = unique_sha_bytes.saturating_add(s.bytes);
                    if s.encoding == "pack" {
                        *pack_counts.entry(s.key.clone()).or_insert(0) += 1;
                    }
                }
                parsed_list.push((s, is_dup));
            }
        }
    }

    let ia_probe_items: Vec<(String, String, u64, Option<String>)> = parsed_list
        .iter()
        .map(|(s, _)| (s.key.clone(), s.sha256.clone(), s.bytes, s.storage_class.clone()))
        .collect();
    let ia_check = crate::archive::resolve_authoritative_ia_bytes(
        root,
        cfg,
        &ia_probe_items,
        max_ia_bytes_override,
    )
    .await?;

    let mut range_pull_stubs = 0usize;
    let mut sample_items = Vec::new();
    for (s, is_dup) in &parsed_list {
        let rr = s.encoding == "pack"
            && s.pack_codec.as_deref().unwrap_or("none") == "none"
            && s.pack_offset.is_some()
            && s.pack_length == Some(s.bytes)
            && pack_counts.get(&s.key).copied().unwrap_or(0) <= 8;
        if rr {
            range_pull_stubs += 1;
        }
        if sample_items.len() < 50 {
            sample_items.push(PullDryItem {
                path: s.path.clone(),
                bytes: s.bytes,
                encoding: s.encoding.clone(),
                range_ready: rr,
                duplicate_in_batch: *is_dup,
            });
        }
    }

    let free = host_free_bytes(root).unwrap_or(0);
    let floor = cfg.effective_min_host_free_bytes(root);
    let free_after = free.saturating_sub(unique_sha_bytes);

    Ok(PullDryRunReport {
        drive: cfg.drive.name.clone(),
        dry_run: true,
        stub_count: parsed_list.len(),
        invalid_stubs,
        already_present,
        total_logical_bytes,
        unique_sha_bytes,
        dedup_saved_bytes: total_logical_bytes.saturating_sub(unique_sha_bytes),
        unique_packs: pack_counts.len(),
        range_pull_stubs,
        standard_ia_stubs: ia_check.ia_entries,
        standard_ia_bytes: ia_check.ia_bytes,
        max_ia_restore_bytes: ia_check.effective_cap,
        within_ia_cap: ia_check.within_cap,
        host_free_bytes: free,
        min_host_free_bytes: floor,
        free_after_bytes: free_after,
        within_floor: free_after >= floor,
        sample_items,
    })
}

// ---------- Inspect & Safe Stub Ops (`ls`, `info`, `mv`, `rm`) ----------

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, clap::ValueEnum)]
pub enum LsSort {
    #[default]
    Path,
    Size,
    Private,
}

#[derive(Clone, Debug, Default)]
pub struct LsFilter {
    pub stubs_only: bool,
    pub state: Option<String>,
    pub policy: Option<String>,
    pub globs: Vec<String>,
    pub min_bytes: Option<u64>,
    pub max_bytes: Option<u64>,
    pub sort: LsSort,
    pub desc: Option<bool>,
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct LsEntry {
    pub path: String,
    pub state: String,
    pub policy: String,
    pub bytes: u64,
    pub private_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    pub range_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LsReport {
    pub drive: String,
    pub total_entries: usize,
    pub shown_entries: usize,
    pub hot_count: usize,
    pub mirrored_count: usize,
    pub offloaded_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub bad_stub_count: usize,
    pub entries: Vec<LsEntry>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unreadable_paths: u64,
}

pub fn run_ls_filtered(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    filter: &LsFilter,
) -> Result<LsReport> {
    let _read_lock = acquire_read_lock(root, cfg);
    let norm_targets = normalize_targets(root, targets)?;
    let glob_filter = if filter.globs.is_empty() {
        None
    } else {
        Some(build_globset(&filter.globs)?)
    };
    let only_stubs = filter.stubs_only
        || matches!(
            filter.state.as_deref(),
            Some("offloaded") | Some("corrupt_stub")
        );
    let db_opt = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))?;
    let backend_id = cfg.backend_identity_key(root);
    let mirrors: HashMap<String, MirrorRecord> = match &db_opt {
        Some(d) if d.remote_matches_backend(&backend_id) => d
            .load_all_mirrors()?
            .into_iter()
            .map(|m| (m.rel_path.clone(), m))
            .collect(),
        _ => HashMap::new(),
    };
    if !norm_targets.is_empty() && !norm_targets.iter().any(|t| t == ".") {
        for t in &norm_targets {
            let abs = root.join(t);
            let stub_abs = stub_path_for(&abs, &cfg.drive.stub_suffix);
            let abs_md = check_path_accessible(&abs, t)?;
            let stub_md = check_path_accessible(&stub_abs, t)?;
            let in_mirrors = mirrors
                .keys()
                .any(|k| k == t || k.starts_with(&format!("{t}/")));
            if abs_md.is_none() && stub_md.is_none() && !in_mirrors {
                return Err(SwapError::missing(format!(
                    "no file, directory, or stub at {t}"
                )));
            }
        }
    }
    let scan = scan_drive_targets(root, cfg, &norm_targets, !only_stubs, true, 0)?;
    let pins = match &db_opt {
        Some(d) => d.pins_list(true)?,
        None => Vec::new(),
    };
    let guard = Guard::build_with_open(root, cfg, &pins, false)?;

    let mut by_path: BTreeMap<String, LsEntry> = BTreeMap::new();
    let mut hot_count = 0usize;
    let mut mirrored_count = 0usize;
    let mut offloaded_count = 0usize;
    let mut bad_stub_count = 0usize;

    if !only_stubs {
        for f in scan.files {
            let pm = guard.policy_for(root, &f.rel_path, f.logical_bytes);
            let m = mirrors.get(&f.rel_path);
            let state = if m.is_some() {
                mirrored_count += 1;
                "mirrored"
            } else {
                hot_count += 1;
                "hot"
            };
            let range_ready = m
                .map(|mr| {
                    mr.encoding == "pack"
                        && mr.pack_codec.as_deref().unwrap_or("none") == "none"
                        && mr.pack_offset.is_some()
                        && mr.pack_length == Some(mr.bytes)
                })
                .unwrap_or(false);
            by_path.insert(
                f.rel_path.clone(),
                LsEntry {
                    path: f.rel_path,
                    state: state.into(),
                    policy: pm.action.as_str().into(),
                    bytes: f.logical_bytes,
                    private_bytes: f.private_bytes,
                    encoding: m.map(|mr| mr.encoding.clone()),
                    range_ready,
                    key: m.map(|mr| mr.object_key.clone()),
                    error: None,
                },
            );
        }
    }

    for st in scan.stubs {
        let parsed = st.stub;
        let stub_err: Option<String> = if let Some(ref s) = parsed {
            let stub_abs = root.join(&st.rel_path);
            match guard
                .drive_paths
                .validate_stub_restore_target(cfg, &stub_abs, &s.path, Some(&s.key))
            {
                Ok(_) => crate::engine::check_stub_bucket_match(cfg, s).err(),
                Err(why) => Some(why.to_string()),
            }
        } else {
            Some("unreadable or invalid stub JSON".to_string())
        };
        if let Some(why) = stub_err {
            bad_stub_count += 1;
            by_path.insert(
                st.rel_path.clone(),
                LsEntry {
                    path: st.rel_path,
                    state: "corrupt_stub".into(),
                    policy: "keep".into(),
                    bytes: parsed.as_ref().map(|s| s.bytes).unwrap_or(0),
                    private_bytes: 0,
                    encoding: parsed.as_ref().map(|s| s.encoding.clone()),
                    range_ready: false,
                    key: parsed.map(|s| s.key),
                    error: Some(why),
                },
            );
            continue;
        }
        let rel = parsed
            .as_ref()
            .map(|s| s.path.clone())
            .unwrap_or(st.target_rel);
        let bytes = parsed.as_ref().map(|s| s.bytes).unwrap_or(0);
        let pm = guard.policy_for(root, &rel, bytes);
        let rr = parsed
            .as_ref()
            .map(|s| {
                s.encoding == "pack"
                    && s.pack_codec.as_deref().unwrap_or("none") == "none"
                    && s.pack_offset.is_some()
                    && s.pack_length == Some(s.bytes)
            })
            .unwrap_or(false);
        if let Some(existing) = by_path.get_mut(&rel) {
            existing.state = "both".into();
            existing.encoding = parsed.as_ref().map(|s| s.encoding.clone());
            existing.range_ready = rr;
            existing.key = parsed.map(|s| s.key);
        } else {
            offloaded_count += 1;
            by_path.insert(
                rel.clone(),
                LsEntry {
                    path: rel,
                    state: "offloaded".into(),
                    policy: pm.action.as_str().into(),
                    bytes,
                    private_bytes: 0,
                    encoding: parsed.as_ref().map(|s| s.encoding.clone()),
                    range_ready: rr,
                    key: parsed.map(|s| s.key),
                    error: None,
                },
            );
        }
    }

    let mut filtered: Vec<LsEntry> = by_path
        .into_values()
        .filter(|e| {
            if let Some(ref want_state) = filter.state {
                if !e.state.eq_ignore_ascii_case(want_state) {
                    return false;
                }
            }
            if let Some(ref want_pol) = filter.policy {
                if !e.policy.eq_ignore_ascii_case(want_pol) {
                    return false;
                }
            }
            if let Some(min_b) = filter.min_bytes {
                if e.bytes < min_b {
                    return false;
                }
            }
            if let Some(max_b) = filter.max_bytes {
                if e.bytes > max_b {
                    return false;
                }
            }
            if let Some(ref gs) = glob_filter {
                let fname = Path::new(&e.path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&e.path);
                if !gs.is_match(&e.path) && !gs.is_match(fname) {
                    return false;
                }
            }
            true
        })
        .collect();

    let descending = filter
        .desc
        .unwrap_or(matches!(filter.sort, LsSort::Size | LsSort::Private));
    match filter.sort {
        LsSort::Path => {
            if descending {
                filtered.sort_by(|a, b| b.path.cmp(&a.path));
            }
        }
        LsSort::Size => filtered.sort_by(|a, b| {
            let ord = a.bytes.cmp(&b.bytes);
            let ord = if descending { ord.reverse() } else { ord };
            ord.then_with(|| a.path.cmp(&b.path))
        }),
        LsSort::Private => filtered.sort_by(|a, b| {
            let ord = a.private_bytes.cmp(&b.private_bytes);
            let ord = if descending { ord.reverse() } else { ord };
            ord.then_with(|| a.path.cmp(&b.path))
        }),
    }

    let total_entries = filtered.len();
    if filter.limit > 0 && filtered.len() > filter.limit {
        filtered.truncate(filter.limit);
    }

    Ok(LsReport {
        drive: cfg.drive.name.clone(),
        total_entries,
        shown_entries: filtered.len(),
        hot_count,
        mirrored_count,
        offloaded_count,
        bad_stub_count,
        entries: filtered,
        unreadable_paths: scan.excluded.unreadable,
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct InfoReport {
    pub drive: String,
    pub path: String,
    pub state: String,
    pub policy: String,
    pub policy_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why_keep: Option<String>,
    pub logical_bytes: u64,
    pub private_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_codec: Option<String>,
    pub range_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offloaded_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synced_at: Option<String>,
}

pub(crate) fn content_protection_reason(
    cfg: &SwapConfig,
    abs: &Path,
    logical_bytes: u64,
    secret_re: Option<&regex::bytes::Regex>,
) -> Option<&'static str> {
    use std::io::Read;
    let want_default_secret = secret_re.is_none()
        && !cfg.scan.secret_content_regex.trim().is_empty()
        && cfg.scan.secret_content_scan_max_bytes.0 > 0
        && cfg.scan.secret_content_regex == crate::config::DEFAULT_SECRET_CONTENT_REGEX;
    let want_custom_secret = secret_re.is_none()
        && !want_default_secret
        && !cfg.scan.secret_content_regex.trim().is_empty()
        && cfg.scan.secret_content_scan_max_bytes.0 > 0;
    if !cfg.scan.skip_sqlite && secret_re.is_none() && !want_default_secret && !want_custom_secret {
        return None;
    }
    let max_scan = cfg.scan.secret_content_scan_max_bytes.as_usize().max(16);
    let to_read = max_scan.min(logical_bytes as usize);
    if to_read == 0 {
        return None;
    }
    let mut f = crate::apfs::open_nofollow_readonly(abs).ok()?;
    // Probe first 512 bytes first: detect SQLite magic immediately and skip regex compilation &
    // 1 MiB scans on binary media (`.mp4`, `.png`, `.parquet`, etc.) during metadata-oriented `info`.
    let mut probe = [0u8; 512];
    let probe_len = to_read.min(probe.len());
    let pn = f.read(&mut probe[..probe_len]).ok()?;
    let pslice = &probe[..pn];
    if cfg.scan.skip_sqlite && pslice.starts_with(crate::hash::SQLITE_MAGIC) {
        return Some("SQLite database (scan.skip_sqlite=true)");
    }
    if secret_re.is_none() && !want_default_secret && !want_custom_secret {
        return None;
    }
    if (want_default_secret || secret_re.is_some()) && crate::hash::is_likely_binary_header(pslice)
    {
        return None;
    }
    let compiled_holder = if secret_re.is_none() {
        crate::config::compile_secret_content_regex(&cfg.scan.secret_content_regex).ok()
    } else {
        None
    };
    let re = secret_re.or(compiled_holder.as_deref())?;
    if to_read <= pn {
        return re
            .is_match(pslice)
            .then_some("secret content excluded (scan.secret_content_regex)");
    }
    let mut buf = Vec::with_capacity(to_read);
    buf.extend_from_slice(pslice);
    let mut rem = vec![0u8; to_read - pn];
    let rn = f.read(&mut rem).ok()?;
    buf.extend_from_slice(&rem[..rn]);
    if re.is_match(&buf) {
        return Some("secret content excluded (scan.secret_content_regex)");
    }
    None
}

/// Case-insensitive suffix stripper so macOS APFS case-folding (`.OFFLOADED`) never bypasses
/// stub recognition, locking, or protected control-path checks.
pub(crate) fn strip_suffix_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    if suffix.is_empty() || s.len() < suffix.len() {
        return None;
    }
    let split = s.len() - suffix.len();
    if !s.is_char_boundary(split) {
        return None;
    }
    if s[split..].eq_ignore_ascii_case(suffix) {
        Some(&s[..split])
    } else {
        None
    }
}

fn strip_suffix_rel(rel: &str, suffix: &str) -> String {
    strip_suffix_ci(rel, suffix).unwrap_or(rel).to_string()
}

pub fn run_info(root: &Path, cfg: &SwapConfig, raw_target: &str) -> Result<InfoReport> {
    let _read_lock = acquire_read_lock(root, cfg);
    let norm_vec = normalize_targets(root, &[raw_target.to_string()])?;
    let rel_raw = norm_vec
        .into_iter()
        .next()
        .unwrap_or_else(|| raw_target.to_string());
    let base_rel = strip_suffix_rel(&rel_raw, &cfg.drive.stub_suffix);
    let (norm_rel, abs) = safe_rel_path(root, &base_rel)
        .ok_or_else(|| SwapError::refused("target path escapes drive root or traverses symlink"))?;
    let stub_abs = stub_path_for(&abs, &cfg.drive.stub_suffix);
    let abs_md = check_path_accessible(&abs, &norm_rel)?;
    let stub_md = check_path_accessible(&stub_abs, &norm_rel)?;
    let has_file = abs_md.as_ref().is_some_and(|m| m.is_file());
    let is_dir = !has_file && abs_md.as_ref().is_some_and(|m| m.is_dir());
    let stub_opt = if stub_md.as_ref().is_some_and(|m| m.is_file()) {
        let s = OffloadStub::read(&stub_abs);
        if let Some(ref st) = s {
            if let Err(why) = crate::engine::validate_stub_restore_target(
                root,
                Some(cfg),
                &cfg.drive.stub_suffix,
                &stub_abs,
                &st.path,
                Some(&st.key),
                None,
            ) {
                return Err(SwapError::refused(why));
            }
        }
        s
    } else {
        None
    };
    // Resolve canonical on-disk casing when targeting a healthy stub via APFS case-folding
    // (e.g. `DATA.BIN.OFFLOADED` -> `data.bin`) so DB lookups and reported path match on-disk state.
    let norm_rel = stub_opt
        .as_ref()
        .map(|s| s.path.clone())
        .unwrap_or(norm_rel);

    let db_opt = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))?;
    let hash_opt = match &db_opt {
        Some(d) => d.find_hash(&norm_rel)?,
        None => None,
    };
    let backend_id = cfg.backend_identity_key(root);
    let mirror_opt = match &db_opt {
        Some(d) if d.remote_matches_backend(&backend_id) => d.find_mirror(&norm_rel)?,
        _ => None,
    };
    let pins = match &db_opt {
        Some(d) => d.pins_list(true)?,
        None => Vec::new(),
    };
    let guard = Guard::build_with_open(root, cfg, &pins, false)?;

    let local_md = if has_file {
        Some(fs::symlink_metadata(&abs)?)
    } else {
        None
    };
    let valid_hash_opt = match (&hash_opt, &local_md) {
        (Some(h), Some(md))
            if h.matches_stat(
                md.len(),
                crate::apfs::mtime_ns(md),
                crate::apfs::ctime_ns(md),
                md.ino(),
                md.dev(),
            ) =>
        {
            Some(h.clone())
        }
        (Some(h), None) => Some(h.clone()),
        _ => None,
    };
    let remote_opt = match &db_opt {
        Some(d) if d.remote_matches_backend(&backend_id) => {
            let by_path = d.find_remote_by_rel_path(&norm_rel)?;
            if by_path.is_some() || matches!(cfg.layout.mode, LayoutMode::Readable) {
                by_path
            } else if let Some(ref h) = valid_hash_opt {
                d.find_remote_for_path_or_sha(&norm_rel, &h.sha256, false)?
            } else {
                None
            }
        }
        _ => None,
    };

    let (logical_bytes, priv_bytes) = if let Some(ref md) = local_md {
        let pb = private_bytes(&abs, md, cfg.scan.tiny_file_delayed_alloc_bytes.as_u64());
        (md.len(), pb)
    } else if is_dir {
        if let Err(e) = fs::read_dir(&abs) {
            return Err(anyhow::Error::new(e).context(format!("cannot read directory {norm_rel}")));
        }
        let sub = scan_drive_targets(root, cfg, std::slice::from_ref(&norm_rel), false, false, 0)?;
        (sub.total_logical_bytes, sub.total_private_bytes)
    } else if let Some(ref s) = stub_opt {
        (s.bytes, 0)
    } else if let Some(ref m) = mirror_opt {
        (m.bytes, 0)
    } else {
        (0, 0)
    };

    let state = match (has_file, is_dir, stub_opt.is_some(), mirror_opt.is_some()) {
        (true, _, true, _) => "both",
        (true, _, false, true) => "mirrored",
        (true, _, false, false) => "hot",
        (false, true, _, _) => "directory",
        (false, false, true, _) => "offloaded",
        (false, false, false, true) => "mirror_missing_local",
        (false, false, false, false) => "missing",
    };

    let pm = guard.policy_for(root, &norm_rel, logical_bytes);
    let mut policy_str = pm.action.as_str().to_string();
    let mut policy_reason = pm.reason.to_string();
    let mut why_keep = guard
        .why_keep_sized(root, &norm_rel, logical_bytes)
        .map(String::from);

    let segs: Vec<&str> = norm_rel.split('/').collect();
    if guard.is_hardcoded(root, &norm_rel) {
        policy_str = "keep".to_string();
        policy_reason = "hardcoded never-offload control file".to_string();
        why_keep = Some(policy_reason.clone());
    } else if segs
        .iter()
        .any(|seg| cfg.scan.exclude_dir_names.iter().any(|d| d.eq_ignore_ascii_case(seg)))
    {
        policy_str = "keep".to_string();
        policy_reason = "excluded directory (scan.exclude_dir_names)".to_string();
        why_keep = Some(policy_reason.clone());
    } else if cfg.scan.exclude_paths.iter().any(|ep| {
        let n = ep.trim_start_matches("./").trim_end_matches('/').to_ascii_lowercase();
        let rl = norm_rel.to_ascii_lowercase();
        !n.is_empty() && (rl == n || rl.starts_with(&format!("{n}/")))
    }) {
        policy_str = "keep".to_string();
        policy_reason = "excluded by scan.exclude_paths".to_string();
        why_keep = Some(policy_reason.clone());
    } else if has_file {
        let fname = abs.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let scanner_why = if !cfg.scan.secret_name_regex.trim().is_empty()
            && crate::config::SecretNameMatcher::compile(&cfg.scan.secret_name_regex)
                .map(|m| m.is_match_path(&norm_rel))
                .unwrap_or(false)
        {
            Some("excluded by scan.secret_name_regex")
        } else if !cfg.scan.volatile_name_regex.trim().is_empty()
            && crate::config::VolatileNameMatcher::compile(&cfg.scan.volatile_name_regex)
                .map(|m| m.is_match(fname))
                .unwrap_or(false)
        {
            Some("excluded by scan.volatile_name_regex")
        } else if let Some(ref h) = valid_hash_opt {
            if cfg.scan.skip_sqlite && h.is_sqlite {
                Some("SQLite database (scan.skip_sqlite=true)")
            } else if h.is_secret {
                Some("secret content excluded (scan.secret_content_regex)")
            } else {
                None
            }
        } else {
            content_protection_reason(cfg, &abs, logical_bytes, None)
        };
        if let Some(why) = scanner_why {
            policy_str = "keep".to_string();
            policy_reason = why.to_string();
            why_keep = Some(why.to_string());
        }
    }

    let (sha256, object_key, encoding, member, pack_offset, pack_length, pack_codec, offloaded_at) =
        if let Some(s) = stub_opt {
            (
                Some(s.sha256),
                Some(s.key),
                Some(s.encoding),
                s.member,
                s.pack_offset,
                s.pack_length,
                s.pack_codec,
                s.offloaded_at,
            )
        } else if let Some(ref m) = mirror_opt {
            (
                Some(m.sha256.clone()),
                Some(m.object_key.clone()),
                Some(m.encoding.clone()),
                m.member.clone(),
                m.pack_offset,
                m.pack_length,
                m.pack_codec.clone(),
                None,
            )
        } else if let Some(ref h) = valid_hash_opt {
            if let Some(r) = remote_opt.as_ref().filter(|r| r.sha256 == h.sha256) {
                (
                    Some(h.sha256.clone()),
                    Some(r.object_key.clone()),
                    Some(r.encoding.clone()),
                    r.member.clone(),
                    r.pack_offset,
                    r.pack_length,
                    r.pack_codec.clone(),
                    None,
                )
            } else {
                (
                    Some(h.sha256.clone()),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
            }
        } else {
            (None, None, None, None, None, None, None, None)
        };

    let range_ready = encoding.as_deref() == Some("pack")
        && pack_codec.as_deref().unwrap_or("none") == "none"
        && pack_offset.is_some()
        && pack_length == Some(logical_bytes);

    let report_path = if state == "missing" {
        crate::error::redact_sensitive(&norm_rel)
    } else {
        norm_rel
    };

    Ok(InfoReport {
        drive: cfg.drive.name.clone(),
        path: report_path,
        state: state.into(),
        policy: policy_str,
        policy_reason,
        why_keep,
        logical_bytes,
        private_bytes: priv_bytes,
        sha256,
        object_key,
        encoding,
        member,
        pack_offset,
        pack_length,
        pack_codec,
        range_ready,
        offloaded_at,
        synced_at: mirror_opt.map(|m| m.synced_at),
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct MvReport {
    pub drive: String,
    pub from: String,
    pub to: String,
    pub moved_file: bool,
    pub moved_stub: bool,
}

/// Best-effort path normalization for security boundary checks:
/// resolves symlinks (such as macOS `/tmp` -> `/private/tmp`) and collapses `.`/`..`
/// even when trailing leaf components do not exist yet.
pub(crate) fn normalize_path_best_effort(p: &Path) -> PathBuf {
    use std::path::Component;
    if let Ok(can) = fs::canonicalize(p) {
        return can;
    }
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match stack.last() {
                Some(Component::Normal(_)) => {
                    stack.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                _ => stack.push(Component::ParentDir),
            },
            other => stack.push(other),
        }
    }
    let mut cleaned = PathBuf::new();
    for comp in stack {
        cleaned.push(comp.as_os_str());
    }
    if cleaned.as_os_str().is_empty() {
        cleaned.push(".");
    }
    if let Ok(can) = fs::canonicalize(&cleaned) {
        return can;
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = cleaned.as_path();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        match cur.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                if let Ok(mut base) = fs::canonicalize(parent) {
                    for seg in tail.into_iter().rev() {
                        base.push(seg);
                    }
                    return base;
                }
                cur = parent;
            }
            _ => break,
        }
    }
    cleaned
}

/// Check `fs::symlink_metadata(p)` and surface `PermissionDenied` (`EACCES`) explicitly
/// instead of silently folding it into `false`/`None` ("not found").
pub(crate) fn check_path_accessible(p: &Path, display_rel: &str) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(p) {
        Ok(md) => Ok(Some(md)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(anyhow::Error::new(e).context(format!("cannot access {display_rel}")))
        }
        Err(_) => Ok(None),
    }
}

/// Returns true if any path component is `.git`, `.swapdrive`, or `.cold` (case-insensitive).
pub(crate) fn path_has_protected_dir_component(p: &Path) -> bool {
    p.components().any(|c| {
        if let std::path::Component::Normal(seg) = c {
            let s = seg.to_string_lossy();
            s.eq_ignore_ascii_case(".git")
                || s.eq_ignore_ascii_case(".swapdrive")
                || s.eq_ignore_ascii_case(".cold")
        } else {
            false
        }
    })
}

fn leaf_is_unconditionally_protected(p: &Path, extra_stub_suffix: Option<&str>) -> bool {
    let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if name.eq_ignore_ascii_case("swapdrive.toml")
        || name.eq_ignore_ascii_case("cold.toml")
        || name.eq_ignore_ascii_case("stop")
        || strip_suffix_ci(name, crate::config::DEFAULT_STUB_SUFFIX).is_some()
    {
        return true;
    }
    if let Some(sfx) = extra_stub_suffix {
        if strip_suffix_ci(name, sfx).is_some() {
            return true;
        }
    }
    false
}

/// Check whether an arbitrary output path targets a protected SwapDrive filename, stub,
/// symlink, or `.git`/`.swapdrive`/`.cold` directory even without a loaded drive config.
pub(crate) fn is_unconditionally_protected_output_path(
    target: &Path,
    extra_stub_suffix: Option<&str>,
) -> bool {
    if let Ok(md) = fs::symlink_metadata(target) {
        if md.file_type().is_symlink() {
            return true;
        }
    }
    let abs_target = if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(target)
    };
    let norm_target = normalize_path_best_effort(&abs_target);
    path_has_protected_dir_component(&norm_target)
        || path_has_protected_dir_component(target)
        || leaf_is_unconditionally_protected(target, extra_stub_suffix)
        || leaf_is_unconditionally_protected(&norm_target, extra_stub_suffix)
}

/// Case-insensitive path prefix check (`candidate == base` or `candidate` is inside `base`)
/// after resolving symlinks (e.g. `/tmp` -> `/private/tmp`) and `.`/`..` segments,
/// so macOS APFS / Windows NTFS case folding and path aliases can never bypass control-plane protections.
pub(crate) fn path_eq_or_within_ci(candidate: &Path, base: &Path) -> bool {
    let norm_c = normalize_path_best_effort(candidate);
    let norm_b = normalize_path_best_effort(base);
    let c_comps: Vec<String> = norm_c
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let b_comps: Vec<String> = norm_b
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    if b_comps.is_empty() || c_comps.len() < b_comps.len() {
        return false;
    }
    c_comps[..b_comps.len()] == b_comps[..]
}

/// Returns true if an offloaded stub (`<target>.offloaded` or `<target><stub_suffix>`,
/// checked case-insensitively) already exists alongside `target`, meaning writing a report or
/// artifact to `target` would collide with `swapdrive pull`'s restore slot.
pub(crate) fn companion_stub_exists(target: &Path, extra_stub_suffix: Option<&str>) -> bool {
    let mut suffixes: Vec<&str> = vec![".offloaded"];
    if let Some(sfx) = extra_stub_suffix {
        if !sfx.is_empty() && !sfx.eq_ignore_ascii_case(".offloaded") {
            suffixes.push(sfx);
        }
    }
    for sfx in &suffixes {
        let cand = stub_path_for(target, sfx);
        if fs::symlink_metadata(&cand).is_ok() {
            return true;
        }
    }
    if let (Some(parent), Some(fname)) = (target.parent(), target.file_name().and_then(|s| s.to_str())) {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                if let Some(ename) = ent.file_name().to_str() {
                    for sfx in &suffixes {
                        if let Some(base) = strip_suffix_ci(ename, sfx) {
                            if base.eq_ignore_ascii_case(fname) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

/// Guard user-specified CLI output paths (`--html`, `-o/--output`, `--receipt`, `--out`) against
/// overwriting existing files without `--force`, colliding with an existing `.offloaded` stub's
/// restore slot, targeting a directory, or traversing a symlink.
pub(crate) fn check_output_file_writable(
    out_path: &Path,
    force: bool,
    label: &str,
    extra_stub_suffix: Option<&str>,
) -> Result<()> {
    if crate::apfs::has_windows_drive_prefix(&out_path.to_string_lossy()) {
        return Err(SwapError::refused(format!(
            "refusing {label}: output path {} uses a drive-letter prefix",
            out_path.display()
        )));
    }
    if let Ok(md) = fs::symlink_metadata(out_path) {
        if md.file_type().is_symlink() {
            return Err(SwapError::refused(format!(
                "refusing {label} on symlinked path: {}",
                out_path.display()
            )));
        }
        if md.is_dir() {
            return Err(SwapError::refused(format!(
                "refusing {label}: {} is a directory",
                out_path.display()
            )));
        }
        if !force {
            return Err(SwapError::refused(format!(
                "refusing {label}: {} already exists; pass --force to overwrite",
                out_path.display()
            )));
        }
    }
    if companion_stub_exists(out_path, extra_stub_suffix) {
        return Err(SwapError::refused(format!(
            "refusing {label}: an offloaded stub exists for {} (writing here would collide with `swapdrive pull`)",
            out_path.display()
        )));
    }
    Ok(())
}

/// Check whether an arbitrary CLI output path (`-o`, `--dest`, `--receipt`, `--html`, `--out`)
/// would write into or overwrite a protected SwapDrive control/metadata file, `.offloaded` stub,
/// symlink, or `.git`/`.swapdrive`/`.cold` directory (including via APFS case-folding, `..`,
/// or `/tmp` -> `/private/tmp` symlinks).
pub(crate) fn is_protected_output_path(root: &Path, cfg: &SwapConfig, target: &Path) -> bool {
    if is_unconditionally_protected_output_path(target, Some(&cfg.drive.stub_suffix)) {
        return true;
    }
    let abs_target = if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| root.to_path_buf())
            .join(target)
    };
    let norm_target = normalize_path_best_effort(&abs_target);
    let norm_root = normalize_path_best_effort(root);

    if let Some(ref cp) = cfg.loaded_config_path {
        if path_eq_or_within_ci(&norm_target, cp) {
            return true;
        }
    }
    for ex in cfg.hardcoded_exclude_abs(root) {
        if path_eq_or_within_ci(&norm_target, &ex) {
            return true;
        }
    }
    if path_eq_or_within_ci(&norm_target, &norm_root) {
        let r_comps: Vec<_> = norm_root.components().collect();
        let t_comps: Vec<_> = norm_target.components().collect();
        if t_comps.len() > r_comps.len() {
            let mut rel = PathBuf::new();
            for c in &t_comps[r_comps.len()..] {
                rel.push(c.as_os_str());
            }
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if is_protected_control_path(root, cfg, &rel_str) {
                return true;
            }
        }
    }
    false
}

fn normalize_rel_for_protection(rel: &str) -> String {
    crate::apfs::strip_leading_dot_slashes(rel)
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

pub(crate) fn is_protected_control_rel(rel: &str) -> bool {
    let low = normalize_rel_for_protection(rel).to_ascii_lowercase();
    low == "swapdrive.toml"
        || low == "cold.toml"
        || low == ".swapdrive"
        || low.starts_with(".swapdrive/")
        || low == ".cold"
        || low.starts_with(".cold/")
        || low.split('/').any(|s| s == ".git")
}

pub(crate) fn is_protected_control_path(root: &Path, cfg: &SwapConfig, rel: &str) -> bool {
    let norm = normalize_rel_for_protection(rel);
    if is_protected_control_rel(&norm) {
        return true;
    }
    let rel_low = norm.to_ascii_lowercase();
    let non_root = !rel_low.is_empty() && rel_low != ".";
    if let Some(active_cfg) = cfg.active_config_rel(root) {
        let active_low = active_cfg.to_ascii_lowercase();
        if active_low == rel_low || (non_root && active_low.starts_with(&format!("{rel_low}/"))) {
            return true;
        }
    }
    let abs = root.join(&norm);
    cfg.hardcoded_exclude_abs(root).iter().any(|p| {
        path_eq_or_within_ci(&abs, p) || (non_root && path_eq_or_within_ci(p, &abs))
    })
}

pub fn run_mv(root: &Path, cfg: &SwapConfig, raw_src: &str, raw_dst: &str) -> Result<MvReport> {
    if cfg.is_stop_present(root) {
        return Err(SwapError::stopped(format!(
            "STOP file is present at {}; refusing mv",
            cfg.stop_file_display()
        )));
    }
    let _lock = acquire_write_lease(root, cfg, "mv", raw_src)?;

    let suffix = &cfg.drive.stub_suffix;
    let norm_src_raw = normalize_targets(root, &[raw_src.to_string()])?
        .into_iter()
        .next()
        .unwrap_or_default();
    let norm_dst_raw = normalize_targets(root, &[raw_dst.to_string()])?
        .into_iter()
        .next()
        .unwrap_or_default();
    let src_base = strip_suffix_rel(&norm_src_raw, suffix);
    let dst_base = strip_suffix_rel(&norm_dst_raw, suffix);

    let (src_rel, src_abs) = safe_rel_path(root, &src_base)
        .ok_or_else(|| SwapError::refused("source path escapes drive root or traverses symlink"))?;
    let (dst_rel, dst_abs) = safe_rel_path(root, &dst_base)
        .ok_or_else(|| SwapError::refused("destination path escapes drive root or traverses symlink"))?;
    if src_rel == dst_rel {
        return Err(SwapError::refused("source and destination are identical"));
    }
    if is_protected_control_path(root, cfg, &src_rel) {
        return Err(SwapError::refused(format!(
            "refusing mv on protected control/metadata path: {src_rel}"
        )));
    }
    if is_protected_control_path(root, cfg, &dst_rel) {
        return Err(SwapError::refused(format!(
            "refusing mv into protected control/metadata path: {dst_rel}"
        )));
    }

    let src_stub = stub_path_for(&src_abs, suffix);
    let dst_stub = stub_path_for(&dst_abs, suffix);
    let src_md = check_path_accessible(&src_abs, &src_rel)?;
    let src_stub_md = check_path_accessible(&src_stub, &src_rel)?;
    let dst_md = check_path_accessible(&dst_abs, &dst_rel)?;
    let dst_stub_md = check_path_accessible(&dst_stub, &dst_rel)?;
    let has_file = src_md.as_ref().is_some_and(|m| m.is_file());
    let has_stub = src_stub_md.as_ref().is_some_and(|m| m.is_file());
    if !has_file && !has_stub {
        if src_md.as_ref().is_some_and(|m| m.is_dir()) {
            return Err(SwapError::invalid_arg(format!(
                "{src_rel}: is a directory (`swapdrive mv` moves files and stubs, not directories)"
            )));
        }
        return Err(SwapError::missing(format!("no file or stub at {src_rel}")));
    }
    if dst_md.is_some() || dst_stub_md.is_some() {
        return Err(SwapError::refused(format!(
            "destination already exists: {dst_rel}"
        )));
    }
    if let Some(parent) = dst_abs.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut src_rel = src_rel;
    if has_stub {
        let Some(_stub_lock) = FileLock::try_lock_existing_exclusive(&src_stub)? else {
            return Err(SwapError::refused(format!(
                "stub {src_rel}{suffix} is currently locked by a concurrent pull"
            )));
        };
        let mut s = OffloadStub::read(&src_stub)
            .ok_or_else(|| SwapError::refused(format!("unreadable stub at {src_rel}{suffix}")))?;
        if let Err(why) = crate::engine::validate_stub_restore_target(
            root,
            Some(cfg),
            suffix,
            &src_stub,
            &s.path,
            Some(&s.key),
            None,
        ) {
            return Err(SwapError::refused(why));
        }
        // Normalize canonical on-disk path (e.g. APFS `DATA.BIN.OFFLOADED` -> `data.bin`)
        // so `MvReport.from` and `StateDb::rename_tracked_path` match the real tracked entry.
        src_rel = s.path.clone();
        s.path = dst_rel.clone();
        let tmp = write_unique_stub_tmp(&dst_stub, &s)?;
        if let Err(e) = fs::rename(&tmp, &dst_stub) {
            let _ = fs::remove_file(&tmp);
            return Err(e).context("atomic stub mv rename failed");
        }
        fs::remove_file(&src_stub).context("failed removing source stub after rewrite")?;
    }
    if has_file {
        fs::rename(&src_abs, &dst_abs).context("failed renaming hot file")?;
    }
    if let Some(p) = dst_abs.parent() {
        let _ = fsync_dir(p);
    }
    if let Some(p) = src_abs.parent() {
        let _ = fsync_dir(p);
    }

    if StateDb::exists_in(&cfg.state_dir_path(root)) {
        let mut db = StateDb::open(&cfg.state_dir_path(root))?;
        db.rename_tracked_path(&src_rel, &dst_rel)?;
    }
    let _ = append_journal(
        &cfg.journal_file_path(root),
        &serde_json::json!({
            "at": now_iso(),
            "op": "mv",
            "agent": cfg.drive.agent,
            "from": src_rel,
            "to": dst_rel,
            "moved_file": has_file,
            "moved_stub": has_stub,
        }),
    );

    Ok(MvReport {
        drive: cfg.drive.name.clone(),
        from: src_rel,
        to: dst_rel,
        moved_file: has_file,
        moved_stub: has_stub,
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct RmReport {
    pub drive: String,
    pub execute: bool,
    pub remote_objects_deleted: usize,
    pub removed_files: Vec<String>,
    pub removed_stubs: Vec<String>,
    pub missing: Vec<String>,
}

pub fn run_rm(
    root: &Path,
    cfg: &SwapConfig,
    targets: &[String],
    execute: bool,
) -> Result<RmReport> {
    if execute && cfg.is_stop_present(root) {
        return Err(SwapError::stopped(format!(
            "STOP file is present at {}; refusing rm",
            cfg.stop_file_display()
        )));
    }
    let _lock = if execute {
        Some(acquire_write_lease(root, cfg, "rm", &targets.join(","))?)
    } else {
        None
    };

    let suffix = &cfg.drive.stub_suffix;
    let norm = normalize_targets(root, targets)?;
    let mut removed_files = Vec::new();
    let mut removed_stubs = Vec::new();
    let mut missing = Vec::new();
    let mut parents: HashSet<PathBuf> = HashSet::new();
    let mut db = if execute && StateDb::exists_in(&cfg.state_dir_path(root)) {
        Some(StateDb::open(&cfg.state_dir_path(root))?)
    } else {
        None
    };

    for raw in norm {
        let explicit_stub = strip_suffix_ci(&raw, suffix).is_some();
        let base_rel = strip_suffix_rel(&raw, suffix);
        let (rel, abs) = safe_rel_path(root, &base_rel)
            .ok_or_else(|| SwapError::refused(format!("path escapes drive root: {raw}")))?;
        if is_protected_control_path(root, cfg, &rel) {
            return Err(SwapError::refused(format!(
                "refusing rm on protected control/metadata path: {rel}"
            )));
        }
        let stub = stub_path_for(&abs, suffix);
        let abs_md = if explicit_stub {
            None
        } else {
            check_path_accessible(&abs, &rel)?
        };
        let stub_md = check_path_accessible(&stub, &rel)?;
        let hf = !explicit_stub && abs_md.as_ref().is_some_and(|m| m.is_file());
        let hs = stub_md.as_ref().is_some_and(|m| m.is_file());
        if !hf && !hs {
            if !explicit_stub && abs_md.as_ref().is_some_and(|m| m.is_dir()) {
                return Err(SwapError::invalid_arg(format!(
                    "{rel}: is a directory (`swapdrive rm` removes files and stubs, not directories)"
                )));
            }
            if explicit_stub && stub_md.as_ref().is_some_and(|m| m.is_dir()) {
                return Err(SwapError::invalid_arg(format!(
                    "{raw}: is a directory (`swapdrive rm` removes files and stubs, not directories)"
                )));
            }
            let miss_label = if explicit_stub { &raw } else { &rel };
            missing.push(crate::error::redact_sensitive(miss_label));
            continue;
        }
        if execute {
            let _stub_lock = if hs {
                match FileLock::try_lock_existing_exclusive(&stub)? {
                    Some(l) => Some(l),
                    None => {
                        return Err(SwapError::refused(format!(
                            "stub {rel}{suffix} is currently locked by a concurrent pull"
                        )));
                    }
                }
            } else {
                None
            };
            if hf {
                fs::remove_file(&abs)?;
            }
            if hs {
                fs::remove_file(&stub)?;
            }
            if let Some(p) = abs.parent() {
                parents.insert(p.to_path_buf());
            }
            if !abs.is_file() {
                if let Some(ref mut d) = db {
                    d.delete_tracked_path(&rel)?;
                }
            }
            let _ = append_journal(
                &cfg.journal_file_path(root),
                &serde_json::json!({
                    "at": now_iso(),
                    "op": "rm",
                    "agent": cfg.drive.agent,
                    "path": rel,
                    "removed_file": hf,
                    "removed_stub": hs,
                    "remote_retained": true,
                }),
            );
        }
        if hf {
            removed_files.push(rel.clone());
        }
        if hs {
            removed_stubs.push(format!("{rel}{suffix}"));
        }
    }
    if execute {
        for p in parents {
            let _ = fsync_dir(&p);
        }
    }

    Ok(RmReport {
        drive: cfg.drive.name.clone(),
        execute,
        remote_objects_deleted: 0,
        removed_files,
        removed_stubs,
        missing,
    })
}

// ---------- Drop-in Agent Docs (`swapdrive agent setup`) ----------

pub fn render_agent_docs(cfg: &SwapConfig) -> (String, String) {
    let name = &cfg.drive.name;
    let bucket = &cfg.backend.bucket;
    let suffix = &cfg.drive.stub_suffix;
    let cap = ByteSize::format_binary(cfg.budget.hot_cap_bytes.as_u64());
    let floor = ByteSize::format_binary(cfg.budget.min_host_free_bytes.as_u64());
    let mirror_line = if cfg.budget.mirror_paths.is_empty() {
        "none configured (add `budget.mirror_paths` or `[[policy.rules]]` in `swapdrive.toml`)"
            .to_string()
    } else {
        cfg.budget
            .mirror_paths
            .iter()
            .map(|p| format!("`{p}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let keep_preview = cfg
        .budget
        .keep_local
        .iter()
        .take(10)
        .map(|p| format!("`{p}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let keep_wrapped = format!("- Kept local: {keep_preview}");
    let mirror_wrapped = format!("- Mirror backup paths (never evicted): {mirror_line}");
    let mirror_bullet = format!(
        "- Mirror backup without eviction ({mirror_line}): `swapdrive sync --execute` (restore missing with `--restore-missing`)"
    );
    let snippet_hdr = format!("## SwapDrive Storage (`swapdrive` CLI, drive `{name}`)");
    let snippet_intro = format!(
        "Heavy archival files in this repo may be replaced with tiny `{suffix}` JSON stubs backed by `{bucket}`. Always check for `<path>{suffix}` before assuming a file is missing."
    );
    let stop_display = cfg.stop_file_display();
    let stop_bullet = format!(
        "- Kill switch: if `{stop_display}` (or `.cold/STOP`) exists, `swapdrive` refuses writes (exit `2`). Do not delete it."
    );
    let snippet = format!(
        "{snippet_hdr}\n\
\n\
{snippet_intro}\n\
\n\
- Inspect usage: `swapdrive status --json`\n\
- Preview restore size before pulling: `swapdrive pull <path> --dry-run --json`\n\
- Restore stub(s) with SHA-256 check: `swapdrive pull <path>` (uses HTTP Range for single packed files and APFS/reflink clones for duplicates)\n\
- Inspect files/stubs: `swapdrive ls [path] --json` and `swapdrive info <path> --json`\n\
- Rename/remove stubs safely (never `mv`/`rm` `{suffix}` by hand): `swapdrive mv <src> <dst>`, `swapdrive rm <path> --execute`\n\
{mirror_bullet}\n\
- Full maintenance (reconcile + mirror sync + enforce {cap} cap + gc): `swapdrive auto --execute`\n\
- Protect active paths temporarily: `swapdrive pin add <id> <path> --ttl-hours 72 --reason \"why\"`\n\
{stop_bullet}\n\
- Free-disk floor: `{floor}` (exit `4` if a pull would breach it).\n\
- Never print secrets, API tokens, presigned URLs, or Cloudflare account IDs.\n"
    );

    let skill_desc = format!(
        "description: Manage {suffix} stubs, restores, and hot disk budgets for drive {name}."
    );
    let skill_intro = format!(
        "Drive `{name}` stores offloaded objects in `{bucket}` with hot cap `{cap}` and host free-disk floor `{floor}`."
    );
    let skill_title = format!("# {name} SwapDrive Storage");
    let skill = format!(
        "---\n\
name: {name}-swapdrive\n\
{skill_desc}\n\
---\n\
\n\
{skill_title}\n\
\n\
{skill_intro}\n\
\n\
{keep_wrapped}\n\
{mirror_wrapped}\n\
\n\
## Rules\n\
\n\
1. Check `<path>{suffix}` whenever an expected file is absent locally.\n\
2. Run `swapdrive pull <path> --dry-run --json` before pulling an unfamiliar folder to\n\
   verify `unique_sha_bytes` and `within_floor`.\n\
3. Pull targeted paths with `swapdrive pull <path>` (single packed files use HTTP `Range`\n\
   requests; duplicates share blocks via CoW reflink).\n\
4. Never manually edit, move, or delete `{suffix}` files. Use `swapdrive mv` or\n\
   `swapdrive rm --execute`.\n\
5. Run `swapdrive sync --execute` to back up mirrored folders without eviction. Run\n\
   `swapdrive sync --restore-missing --execute` to recover deleted mirrored copies.\n\
6. Run `swapdrive auto --execute` for one-shot reconcile, mirror sync, hot-cap\n\
   enforcement, and local GC.\n\
7. Exit codes: `0` ok, `1` transient/missing/remote error, `2` refused or\n\
   `{stop_display}` active, `3` auth error, `4` free-disk floor exceeded.\n\
8. Never log or paste presigned URLs (`swapdrive url`), credentials, or 32-hex account IDs.\n"
    );
    (snippet, skill)
}
