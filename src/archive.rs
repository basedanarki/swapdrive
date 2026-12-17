use crate::apfs::{
    copy_file_atomic_nofollow, create_unique_in_dir, fsync_dir_fd, host_free_bytes, mtime_ns,
    open_dir_nofollow_walk, open_file_in_dir_nofollow, open_file_nofollow_walk,
    open_nofollow_readonly, open_rel_dir_nofollow_create, place_file_no_clobber_in_dir,
    reflink_or_copy_fd_into_dir, safe_rel_path, unlink_in_dir, write_file_atomic_nofollow,
    FileLock,
};
use crate::config::{BackendKind, LayoutMode, StorageClass, SwapConfig, TransferEngine, WriteMode};
use crate::db::{MirrorRecord, RemoteRecord, StateDb};
use crate::engine::{
    acquire_read_lock, acquire_write_lease, remote_key_for, Guard, ManifestFormat, PullReport,
};
use crate::error::SwapError;
use crate::hash::{hash_reader_full, hash_reader_full_fast, sha256_file_fast, SecretContentScan, SQLITE_MAGIC};
use crate::pack::extract_member_verified;
use crate::remote::{content_type_for, ConflictPolicy, RemoteClient, UploadSpec};
use crate::scan::{build_globset, scan_drive};
use crate::stub::{append_journal, now_iso, stub_path_for, OffloadStub, UploadIntentMember};
use anyhow::{Context, Result};
use futures::stream::FuturesUnordered;
use futures::TryStreamExt;
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

pub const MAX_MANIFEST_BYTES: u64 = 256 << 20;
pub const MAX_MANIFEST_DECOMPRESSED_BYTES: u64 = 512 << 20;

#[derive(Clone, Debug, Default)]
pub struct ManifestOptions {
    pub prefix: Option<String>,
    pub since: Option<String>,
    pub after: Option<String>,
    pub limit: Option<usize>,
    pub index_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManifestEntry {
    #[serde(alias = "logical_path")]
    pub path: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_bytes: Option<u64>,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    pub key: String,
    #[serde(default = "default_identity_encoding")]
    pub encoding: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_state: Option<String>,
}

fn default_identity_encoding() -> String {
    "identity".to_string()
}

#[derive(Clone, Debug, Serialize)]
pub struct CanonicalManifestDoc {
    pub kind: String,
    pub version: u32,
    pub drive: String,
    pub bucket: String,
    pub prefix: String,
    pub manifest_sha256: String,
    pub generated_at: String,
    pub filtered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub count: usize,
    pub total_count: usize,
    pub ignored_stubs: usize,
    pub entries: Vec<ManifestEntry>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ManifestVerifyReport {
    pub source: String,
    pub kind: String,
    pub valid: bool,
    pub manifest_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    pub entry_count: usize,
    pub remote_checked: bool,
    pub remote_ok: usize,
    pub storage_class_counts: BTreeMap<String, usize>,
    pub issues: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RestoreReceiptItem {
    pub path: String,
    pub destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    pub status: String,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RestoreReceipt {
    pub kind: String,
    pub version: u32,
    pub drive: String,
    pub bucket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    pub restored_at: String,
    pub ok: usize,
    pub failed: usize,
    pub restored_bytes: u64,
    pub items: Vec<RestoreReceiptItem>,
    pub receipt_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ManifestPullDryRun {
    pub drive: String,
    pub dry_run: bool,
    pub manifest_sha256: String,
    pub entry_count: usize,
    pub unique_sha_count: usize,
    pub total_logical_bytes: u64,
    pub unique_sha_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub standard_ia_entries: usize,
    pub standard_ia_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ia_restore_bytes: Option<u64>,
    pub within_ia_cap: bool,
    pub host_free_bytes: u64,
    pub min_host_free_bytes: u64,
    pub free_after_bytes: u64,
    pub within_floor: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct AuthoritativeIaCheck {
    pub ia_entries: usize,
    pub ia_bytes: u64,
    pub unknown_entries: usize,
    pub effective_cap: Option<u64>,
    pub within_cap: bool,
}

/// Evaluate `STANDARD_IA` retrieval volume and enforce `max_ia_restore_bytes`.
/// When a cap is active on S3/R2, resolves authoritative live remote storage class via read-only
/// `HEAD`/`LIST` for every key not already known to be IA, and treats unknown/unresolvable
/// classes fail-closed as IA so untrusted manifests or stubs cannot bypass `--deny-ia`.
pub(crate) async fn resolve_authoritative_ia_bytes(
    root: &Path,
    cfg: &SwapConfig,
    items: &[(String, String, u64, Option<String>)],
    max_ia_bytes_override: Option<u64>,
) -> Result<AuthoritativeIaCheck> {
    let effective_cap = max_ia_bytes_override
        .or_else(|| cfg.budget.max_ia_restore_bytes.map(|b| b.as_u64()));

    let mut live_class: HashMap<String, Option<String>> = HashMap::new();
    let check_remote = effective_cap.is_some()
        && matches!(cfg.backend.kind, BackendKind::R2 | BackendKind::S3);

    if check_remote {
        let keys_to_check: Vec<String> = items
            .iter()
            .filter(|(_, _, _, sc)| !sc.as_deref().map(StorageClass::is_ia_label).unwrap_or(false))
            .map(|(k, _, _, _)| k.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if !keys_to_check.is_empty() {
            let probe_fut = async {
                let mut found: HashMap<String, Option<String>> = HashMap::new();
                let client = RemoteClient::connect_ro(root, cfg)?;
                if keys_to_check.len() > 200 {
                    if let Ok(listed) = client.list_prefix(&cfg.normalized_prefix()).await {
                        for o in listed {
                            found.insert(o.key, o.storage_class);
                        }
                    }
                }
                let need_head: Vec<String> = keys_to_check
                    .into_iter()
                    .filter(|k| !found.contains_key(k))
                    .collect();
                let sem = Arc::new(Semaphore::new(16));
                let mut tasks = FuturesUnordered::new();
                for k in need_head {
                    let permit = sem.clone().acquire_owned().await?;
                    let cli = client.clone();
                    tasks.push(tokio::spawn(async move {
                        let _p = permit;
                        let res = cli.head(&k).await;
                        (k, res)
                    }));
                }
                while let Some((k, res)) = tasks.try_next().await? {
                    match res {
                        Ok(Some(o)) => {
                            found.insert(k, o.storage_class);
                        }
                        Ok(None) | Err(_) => {
                            found.insert(k, None);
                        }
                    }
                }
                Ok::<_, anyhow::Error>(found)
            };
            live_class = if tokio::runtime::Handle::try_current().is_ok() {
                probe_fut.await?
            } else {
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()?
                    .block_on(probe_fut)?
            };
        }
    }

    let mut ia_entries = 0usize;
    let mut ia_bytes = 0u64;
    let mut unknown_entries = 0usize;
    let mut seen_ia_sha: HashSet<String> = HashSet::new();

    for (key, sha, bytes, declared_sc) in items {
        let already_ia = declared_sc
            .as_deref()
            .map(StorageClass::is_ia_label)
            .unwrap_or(false);
        let (is_ia, is_unknown) = if already_ia {
            (true, false)
        } else if check_remote {
            match live_class.get(key) {
                Some(Some(sc)) => (StorageClass::is_ia_label(sc), false),
                _ => (true, true), // fail-closed: unknown/unresolvable class treated as IA
            }
        } else {
            (false, false)
        };
        if is_unknown {
            unknown_entries += 1;
        }
        if is_ia {
            ia_entries += 1;
            if seen_ia_sha.insert(sha.clone()) {
                ia_bytes = ia_bytes.saturating_add(*bytes);
            }
        }
    }

    let within_cap = effective_cap.map(|cap| ia_bytes <= cap).unwrap_or(true);
    Ok(AuthoritativeIaCheck {
        ia_entries,
        ia_bytes,
        unknown_entries,
        effective_cap,
        within_cap,
    })
}

/// Recursively sort JSON object keys and emit compact UTF-8 JSON bytes
/// (matching `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).
pub fn canonical_json_bytes(value: &serde_json::Value) -> Result<Vec<u8>> {
    fn sort_val(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(map) => {
                let mut sorted: Vec<(&String, &serde_json::Value)> = map.iter().collect();
                sorted.sort_by(|a, b| a.0.cmp(b.0));
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, val) in sorted {
                    out.insert(k.clone(), sort_val(val));
                }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(sort_val).collect())
            }
            other => other.clone(),
        }
    }
    Ok(serde_json::to_vec(&sort_val(value))?)
}

pub fn sha256_canonical_json(value: &serde_json::Value) -> Result<String> {
    let bytes = canonical_json_bytes(value)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

struct Sha256Writer(Sha256);

impl Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Strictly alphabetical-field projection of `ManifestEntry` excluding machine-local `local_state`
/// so `serde_json::to_writer` streams canonical compact JSON directly into SHA-256 with zero
/// intermediate `serde_json::Value` allocations.
#[derive(Serialize)]
struct CanonicalEntryRef<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    blake3: &'a Option<String>,
    bytes: u64,
    encoding: &'a str,
    key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    member: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pack_codec: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pack_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pack_offset: Option<u64>,
    path: &'a str,
    sha256: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    storage_class: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stored_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_at: &'a Option<String>,
}

impl<'a> From<&'a ManifestEntry> for CanonicalEntryRef<'a> {
    fn from(e: &'a ManifestEntry) -> Self {
        Self {
            blake3: &e.blake3,
            bytes: e.bytes,
            encoding: &e.encoding,
            key: &e.key,
            member: &e.member,
            pack_codec: &e.pack_codec,
            pack_length: e.pack_length,
            pack_offset: e.pack_offset,
            path: &e.path,
            sha256: &e.sha256,
            storage_class: &e.storage_class,
            stored_bytes: e.stored_bytes,
            verified_at: &e.verified_at,
        }
    }
}

struct CanonicalEntriesSlice<'a>(&'a [ManifestEntry]);

impl Serialize for CanonicalEntriesSlice<'_> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for e in self.0 {
            seq.serialize_element(&CanonicalEntryRef::from(e))?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct CanonicalManifestBodyRef<'a> {
    bucket: &'a str,
    drive: &'a str,
    entries: CanonicalEntriesSlice<'a>,
    kind: &'static str,
    prefix: &'a str,
    version: u32,
}

fn compute_swapdrive_manifest_sha256(
    drive: &str,
    bucket: &str,
    prefix: &str,
    entries: &[ManifestEntry],
) -> Result<String> {
    let body = CanonicalManifestBodyRef {
        bucket,
        drive,
        entries: CanonicalEntriesSlice(entries),
        kind: "swapdrive_manifest",
        prefix,
        version: 1,
    };
    let mut hasher = Sha256Writer(Sha256::new());
    serde_json::to_writer(&mut hasher, &body)?;
    Ok(hex::encode(hasher.0.finalize()))
}

fn serialize_canonical_swapdrive_manifest_bytes(
    drive: &str,
    bucket: &str,
    prefix: &str,
    entries: &[ManifestEntry],
) -> Result<Vec<u8>> {
    let body = CanonicalManifestBodyRef {
        bucket,
        drive,
        entries: CanonicalEntriesSlice(entries),
        kind: "swapdrive_manifest",
        prefix,
        version: 1,
    };
    let mut out = Vec::with_capacity(entries.len().saturating_mul(256) + 256);
    serde_json::to_writer(&mut out, &body)?;
    Ok(out)
}

fn compute_view_sha256(entries: &[ManifestEntry]) -> Result<String> {
    let mut hasher = Sha256Writer(Sha256::new());
    serde_json::to_writer(&mut hasher, &CanonicalEntriesSlice(entries))?;
    Ok(hex::encode(hasher.0.finalize()))
}

#[inline]
fn has_component_prefix(path: &str, pfx_trimmed: &str) -> bool {
    if pfx_trimmed.is_empty() {
        return true;
    }
    path == pfx_trimmed
        || (path.starts_with(pfx_trimmed) && path.as_bytes().get(pfx_trimmed.len()) == Some(&b'/'))
}

#[inline]
fn matches_cas_identity_key(cfg: &SwapConfig, prefix: &str, sha256: &str, key: &str) -> bool {
    let Some(rest) = key.strip_prefix(prefix) else {
        return false;
    };
    let Some(after_cas) = rest.strip_prefix("cas/") else {
        return false;
    };
    if cfg.layout.cas_prefix_shard == 2 && sha256.len() >= 2 {
        let Some(after_shard) = after_cas.strip_prefix(&sha256[..2]) else {
            return false;
        };
        after_shard
            .strip_prefix('/')
            .map(|s| s == sha256)
            .unwrap_or(false)
    } else {
        after_cas == sha256
    }
}

fn apply_manifest_filters(
    all_entries: Vec<ManifestEntry>,
    opts: &ManifestOptions,
) -> (Vec<ManifestEntry>, bool, Option<String>) {
    let norm_pfx = opts
        .prefix
        .as_deref()
        .map(|s| s.trim().trim_start_matches("./").trim_end_matches('/'))
        .filter(|s| !s.is_empty());
    let since = opts
        .since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let after = opts
        .after
        .as_deref()
        .map(|s| s.trim().trim_start_matches("./"))
        .filter(|s| !s.is_empty());
    let filtered = norm_pfx.is_some() || since.is_some() || after.is_some() || opts.limit.is_some();

    let iter = all_entries.into_iter().filter(|e| {
        if let Some(pfx) = norm_pfx {
            if !has_component_prefix(&e.path, pfx) {
                return false;
            }
        }
        if let Some(s) = since {
            match e.verified_at.as_deref() {
                Some(va) if va >= s => {}
                _ => return false,
            }
        }
        if let Some(cur) = after {
            if e.path.as_str() <= cur {
                return false;
            }
        }
        true
    });

    let mut next_cursor = None;
    let matched: Vec<ManifestEntry> = if let Some(lim) = opts.limit {
        let mut v: Vec<ManifestEntry> = iter.take(lim.saturating_add(1)).collect();
        if v.len() > lim {
            v.truncate(lim);
            next_cursor = v.last().map(|e| e.path.clone());
        }
        v
    } else {
        iter.collect()
    };
    (matched, filtered, next_cursor)
}

/// Create a restore root without following symlinks in ANY path component (existing or newly
/// created), using descriptor-pinned `openat(..., O_DIRECTORY | O_NOFOLLOW)` + `mkdirat`.
fn ensure_directory_nofollow(path: &Path) -> Result<PathBuf> {
    open_dir_nofollow_walk(path, true).map(|(_, clean)| clean)
}

/// Build a zero-LIST canonical manifest document directly (avoiding intermediate `serde_json::Value`
/// DOM allocations and SQLite temp B-tree sorting so 132+ concurrent swarm readers stay fast).
pub fn export_manifest_standard_doc(
    root: &Path,
    cfg: &SwapConfig,
    opts: &ManifestOptions,
) -> Result<CanonicalManifestDoc> {
    let _read_lock = acquire_read_lock(root, cfg);
    let has_ignores = !cfg.scan.ignore_stub_globs.is_empty();
    let ignore_set = if has_ignores {
        Some(build_globset(&cfg.scan.ignore_stub_globs)?)
    } else {
        None
    };
    let mut ignored_stubs = 0usize;

    let all_entries: Vec<ManifestEntry> = if opts.index_only {
        let mut list: Vec<(usize, ManifestEntry)> = Vec::new();
        let mut seq = 0usize;
        if let Some(db) = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))? {
            if db.remote_matches_backend(&cfg.backend_identity_key(root)) {
                let remotes = db.load_all_remotes_by_id()?;
                list.reserve(remotes.len());
                for r in remotes {
                    let rel = r.rel_path.unwrap_or(r.object_key.clone());
                    if let Some(ref ig) = ignore_set {
                        let stub_rel = format!("{rel}{}", cfg.drive.stub_suffix);
                        if ig.is_match(&rel) || ig.is_match(&stub_rel) {
                            ignored_stubs += 1;
                            continue;
                        }
                    }
                    list.push((
                        seq,
                        ManifestEntry {
                            path: rel,
                            bytes: r.bytes,
                            stored_bytes: Some(r.stored_bytes),
                            sha256: r.sha256,
                            blake3: r.blake3,
                            key: r.object_key,
                            encoding: r.encoding,
                            member: r.member,
                            pack_offset: r.pack_offset,
                            pack_length: r.pack_length,
                            pack_codec: r.pack_codec,
                            storage_class: r.storage_class,
                            verified_at: Some(r.verified_at),
                            local_state: None,
                        },
                    ));
                    seq += 1;
                }
                for m in db.load_mirrors_missing_from_remotes()? {
                    if validate_logical_rel_path(&m.rel_path).is_err() {
                        continue;
                    }
                    if let Some(ref ig) = ignore_set {
                        let stub_rel = format!("{}{}", m.rel_path, cfg.drive.stub_suffix);
                        if ig.is_match(&m.rel_path) || ig.is_match(&stub_rel) {
                            ignored_stubs += 1;
                            continue;
                        }
                    }
                    list.push((
                        usize::MAX, // lower priority than remote_index if a keyless remote_index row collides
                        ManifestEntry {
                            path: m.rel_path,
                            bytes: m.bytes,
                            stored_bytes: Some(m.pack_length.unwrap_or(m.bytes)),
                            sha256: m.sha256,
                            blake3: None,
                            key: m.object_key,
                            encoding: m.encoding,
                            member: m.member,
                            pack_offset: m.pack_offset,
                            pack_length: m.pack_length,
                            pack_codec: m.pack_codec,
                            storage_class: m.storage_class,
                            verified_at: Some(m.synced_at),
                            local_state: None,
                        },
                    ));
                }
            }
        }
        // Sort by (path, priority) so for any duplicate remote_index paths the latest row wins,
        // while remote_index always beats fallback mirror_index rows (matching BTreeMap semantics).
        list.sort_unstable_by(|a, b| {
            a.1.path.cmp(&b.1.path).then_with(|| match (a.0 == usize::MAX, b.0 == usize::MAX) {
                (false, true) => std::cmp::Ordering::Less,
                (true, false) => std::cmp::Ordering::Greater,
                (false, false) => b.0.cmp(&a.0), // higher id first
                (true, true) => std::cmp::Ordering::Equal,
            })
        });
        let mut deduped: Vec<ManifestEntry> = Vec::with_capacity(list.len());
        for (_, e) in list {
            if deduped.last().map(|p| p.path == e.path).unwrap_or(false) {
                continue;
            }
            deduped.push(e);
        }
        deduped
    } else {
        let mut entries_map: BTreeMap<String, ManifestEntry> = BTreeMap::new();
        if let Some(db) = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))? {
            if db.remote_matches_backend(&cfg.backend_identity_key(root)) {
                for r in db.load_all_remotes_by_id()? {
                    let rel = r.rel_path.clone().unwrap_or_else(|| r.object_key.clone());
                    if validate_logical_rel_path(&rel).is_err() {
                        continue;
                    }
                    if let Some(ref ig) = ignore_set {
                        let stub_rel = format!("{rel}{}", cfg.drive.stub_suffix);
                        if ig.is_match(&rel) || ig.is_match(&stub_rel) {
                            ignored_stubs += 1;
                            continue;
                        }
                    }
                    let (local_present, stub_present) = match safe_rel_path(root, &rel) {
                        Some((_, local_abs)) => (
                            local_abs.is_file(),
                            stub_path_for(&local_abs, &cfg.drive.stub_suffix).is_file(),
                        ),
                        None => (false, false),
                    };
                    let local_state = Some(
                        if local_present {
                            "present"
                        } else if stub_present {
                            "offloaded"
                        } else {
                            "remote_only"
                        }
                        .to_string(),
                    );
                    entries_map.insert(
                        rel.clone(),
                        ManifestEntry {
                            path: rel,
                            bytes: r.bytes,
                            stored_bytes: Some(r.stored_bytes),
                            sha256: r.sha256,
                            blake3: r.blake3,
                            key: r.object_key,
                            encoding: r.encoding,
                            member: r.member,
                            pack_offset: r.pack_offset,
                            pack_length: r.pack_length,
                            pack_codec: r.pack_codec,
                            storage_class: r.storage_class,
                            verified_at: Some(r.verified_at),
                            local_state,
                        },
                    );
                }
                for m in db.load_mirrors_missing_from_remotes()? {
                    if validate_logical_rel_path(&m.rel_path).is_err() {
                        continue;
                    }
                    if let Some(ref ig) = ignore_set {
                        let stub_rel = format!("{}{}", m.rel_path, cfg.drive.stub_suffix);
                        if ig.is_match(&m.rel_path) || ig.is_match(&stub_rel) {
                            ignored_stubs += 1;
                            continue;
                        }
                    }
                    entries_map.entry(m.rel_path.clone()).or_insert_with(|| {
                        let (local_present, stub_present) = match safe_rel_path(root, &m.rel_path) {
                            Some((_, local_abs)) => (
                                local_abs.is_file(),
                                stub_path_for(&local_abs, &cfg.drive.stub_suffix).is_file(),
                            ),
                            None => (false, false),
                        };
                        let local_state = Some(
                            if local_present {
                                "present"
                            } else if stub_present {
                                "offloaded"
                            } else {
                                "remote_only"
                            }
                            .to_string(),
                        );
                        ManifestEntry {
                            path: m.rel_path,
                            bytes: m.bytes,
                            stored_bytes: Some(m.pack_length.unwrap_or(m.bytes)),
                            sha256: m.sha256,
                            blake3: None,
                            key: m.object_key,
                            encoding: m.encoding,
                            member: m.member,
                            pack_offset: m.pack_offset,
                            pack_length: m.pack_length,
                            pack_codec: m.pack_codec,
                            storage_class: m.storage_class,
                            verified_at: Some(m.synced_at),
                            local_state,
                        }
                    });
                }
            }
        }
        let scan = scan_drive(root, cfg, false, true, 0)?;
        for st in &scan.stubs {
            if let Some(ref ig) = ignore_set {
                if ig.is_match(&st.rel_path) || ig.is_match(&st.target_rel) {
                    ignored_stubs += 1;
                    continue;
                }
            }
            if let Some(ref s) = st.stub {
                if let Some(ref sb) = s.bucket {
                    if !sb.is_empty() && sb != &cfg.backend.bucket {
                        ignored_stubs += 1;
                        continue;
                    }
                }
                if let Some(ref ig) = ignore_set {
                    if ig.is_match(&s.path) {
                        ignored_stubs += 1;
                        continue;
                    }
                }
                let (norm_rel, local_abs) = crate::engine::validate_stub_restore_target(
                    root,
                    Some(cfg),
                    &cfg.drive.stub_suffix,
                    &root.join(&st.rel_path),
                    &s.path,
                    Some(&s.key),
                    None,
                )
                .map_err(|why| {
                    SwapError::refused(format!(
                        "refusing manifest export: invalid stub {}: {why}",
                        st.rel_path
                    ))
                })?;
                let local_present = local_abs.is_file();
                let stored_bytes = s.pack_length.unwrap_or(s.bytes);
                entries_map.entry(norm_rel.clone()).or_insert_with(|| ManifestEntry {
                    path: norm_rel,
                    bytes: s.bytes,
                    stored_bytes: Some(stored_bytes),
                    sha256: s.sha256.clone(),
                    blake3: s.blake3.clone(),
                    key: s.key.clone(),
                    encoding: s.encoding.clone(),
                    member: s.member.clone(),
                    pack_offset: s.pack_offset,
                    pack_length: s.pack_length,
                    pack_codec: s.pack_codec.clone(),
                    storage_class: s.storage_class.clone(),
                    verified_at: s.offloaded_at.clone(),
                    local_state: Some(if local_present { "present" } else { "offloaded" }.into()),
                });
            }
        }
        entries_map.into_values().collect()
    };

    let total_count = all_entries.len();
    let prefix = cfg.normalized_prefix();
    let manifest_sha256 =
        compute_swapdrive_manifest_sha256(&cfg.drive.name, &cfg.backend.bucket, &prefix, &all_entries)?;
    let (entries, filtered, next_cursor) = apply_manifest_filters(all_entries, opts);
    let view_sha256 = if filtered {
        Some(compute_view_sha256(&entries)?)
    } else {
        None
    };
    Ok(CanonicalManifestDoc {
        kind: "swapdrive_manifest".into(),
        version: 1,
        drive: cfg.drive.name.clone(),
        bucket: cfg.backend.bucket.clone(),
        prefix,
        manifest_sha256,
        generated_at: now_iso(),
        filtered,
        view_sha256,
        next_cursor,
        count: entries.len(),
        total_count,
        ignored_stubs,
        entries,
    })
}

/// Export a zero-LIST canonical JSON manifest under shared `read.lock`.
/// When `opts.index_only` is true, reads only SQLite `remote_index` with zero filesystem walk
/// so high-concurrency agent swarms (100+ readers) finish in milliseconds.
pub fn export_manifest_with_opts(
    root: &Path,
    cfg: &SwapConfig,
    format: ManifestFormat,
    opts: &ManifestOptions,
) -> Result<serde_json::Value> {
    let doc = export_manifest_standard_doc(root, cfg, opts)?;
    match format {
        ManifestFormat::Standard => Ok(serde_json::to_value(doc)?),
        ManifestFormat::MediaCatalog => {
            let list: Vec<serde_json::Value> = doc
                .entries
                .into_iter()
                .map(|e| {
                    let clip_id = Path::new(&e.path)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&e.path)
                        .to_string();
                    serde_json::json!({
                        "clipId": clip_id,
                        "path": e.path,
                        "sha256": e.sha256,
                        "r2Key": e.key,
                        "r2VerifiedBytes": e.bytes,
                        "r2UploadedAt": e.verified_at,
                        "encoding": e.encoding,
                        "storageClass": e.storage_class,
                        "localState": e.local_state,
                    })
                })
                .collect();
            Ok(serde_json::Value::Array(list))
        }
    }
}

struct ParsedManifest {
    kind: String,
    drive: String,
    bucket: String,
    prefix: String,
    computed_sha256: String,
    raw_entry_count: usize,
    entries: Vec<ManifestEntry>,
    issues: Vec<String>,
}

#[derive(Deserialize)]
struct RawSwapdriveManifest {
    kind: String,
    version: u64,
    drive: String,
    bucket: String,
    prefix: String,
    #[serde(default)]
    manifest_sha256: Option<String>,
    #[serde(default)]
    filtered: bool,
    #[serde(default)]
    view_sha256: Option<String>,
    #[serde(default)]
    count: Option<usize>,
    entries: Vec<ManifestEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictCachedSwapdriveManifest {
    bucket: String,
    drive: String,
    entries: Vec<ManifestEntry>,
    kind: String,
    prefix: String,
    version: u32,
}

/// Transparently decompress `.json.zst` manifests (detected via zstd frame magic `28 B5 2F FD`)
/// with a strict decompressed byte ceiling to prevent zip-bombs while supporting >100k-entry drives.
fn maybe_decompress_manifest(raw: Vec<u8>, label: &str) -> Result<Vec<u8>> {
    if raw.len() >= 4 && raw[0] == 0x28 && raw[1] == 0xB5 && raw[2] == 0x2F && raw[3] == 0xFD {
        let mut dec = zstd::stream::Decoder::new(raw.as_slice())
            .with_context(|| format!("invalid zstd stream in manifest {label}"))?;
        let mut out = Vec::new();
        dec.by_ref()
            .take(MAX_MANIFEST_DECOMPRESSED_BYTES + 1)
            .read_to_end(&mut out)
            .with_context(|| format!("failed decompressing zstd manifest {label}"))?;
        if (out.len() as u64) > MAX_MANIFEST_DECOMPRESSED_BYTES {
            return Err(SwapError::refused(format!(
                "decompressed manifest {label} exceeds max limit ({MAX_MANIFEST_DECOMPRESSED_BYTES} B)"
            )));
        }
        return Ok(out);
    }
    Ok(raw)
}

fn read_regular_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let (f, _) = open_file_nofollow_walk(path).context("failed opening manifest")?;
    read_open_file_bounded(f, &path.display().to_string(), max_bytes)
}

fn read_open_file_bounded(f: File, label: &str, max_bytes: u64) -> Result<Vec<u8>> {
    let md = f.metadata()?;
    if !md.is_file() {
        return Err(SwapError::refused(format!(
            "manifest path is not a regular file: {label}"
        )));
    }
    if md.len() > max_bytes {
        return Err(SwapError::refused(format!(
            "manifest {label} ({} B) exceeds max limit ({max_bytes} B)",
            md.len()
        )));
    }
    let mut buf = Vec::with_capacity(md.len() as usize);
    f.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(SwapError::refused(format!(
            "manifest {label} exceeds max limit ({max_bytes} B)"
        )));
    }
    Ok(buf)
}

fn try_populate_manifest_cache_in_dir(dir_fd: &File, cache_name: &str, raw: &[u8]) {
    let tmp_name = format!(
        ".manifest-cache-{}-{}.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let written = (|| -> Result<()> {
        let mut f = create_unique_in_dir(dir_fd, &tmp_name, 0o644)?;
        f.write_all(raw)?;
        f.flush()?;
        Ok(())
    })();
    if written.is_ok() {
        if matches!(place_file_no_clobber_in_dir(dir_fd, &tmp_name, cache_name), Ok(true)) {
            let _ = fsync_dir_fd(dir_fd);
        } else {
            let _ = unlink_in_dir(dir_fd, &tmp_name);
        }
    } else {
        let _ = unlink_in_dir(dir_fd, &tmp_name);
    }
}

fn try_replace_manifest_cache_in_dir(dir_fd: &File, cache_name: &str, raw: &[u8]) {
    let tmp_name = format!(
        ".manifest-cache-upgrade-{}-{}.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let written = (|| -> Result<()> {
        let mut f = create_unique_in_dir(dir_fd, &tmp_name, 0o644)?;
        f.write_all(raw)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    if written.is_err() {
        let _ = unlink_in_dir(dir_fd, &tmp_name);
        return;
    }
    let (Ok(c_tmp), Ok(c_dst)) = (
        std::ffi::CString::new(tmp_name.as_str()),
        std::ffi::CString::new(cache_name),
    ) else {
        let _ = unlink_in_dir(dir_fd, &tmp_name);
        return;
    };
    use std::os::unix::io::AsRawFd;
    let rc = unsafe {
        libc::renameat(
            dir_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            dir_fd.as_raw_fd(),
            c_dst.as_ptr(),
        )
    };
    if rc == 0 {
        let _ = fsync_dir_fd(dir_fd);
    } else {
        let _ = unlink_in_dir(dir_fd, &tmp_name);
    }
}

fn entries_canonical_eq(a: &ManifestEntry, b: &ManifestEntry) -> bool {
    a.sha256 == b.sha256
        && a.bytes == b.bytes
        && a.stored_bytes == b.stored_bytes
        && a.blake3 == b.blake3
        && a.key == b.key
        && a.encoding == b.encoding
        && a.member == b.member
        && a.pack_offset == b.pack_offset
        && a.pack_length == b.pack_length
        && a.pack_codec == b.pack_codec
        && a.storage_class == b.storage_class
}

fn validate_and_dedup_sorted_entries(
    kind: &str,
    prefix: &str,
    mut entries: Vec<ManifestEntry>,
    cfg: &SwapConfig,
    root: Option<&Path>,
    issues: &mut Vec<String>,
) -> Vec<ManifestEntry> {
    if !entries.windows(2).all(|w| w[0].path <= w[1].path) {
        entries.sort_by(|a, b| a.path.cmp(&b.path));
    }
    let cfg_prefix = cfg.normalized_prefix();
    let mut deduped: Vec<ManifestEntry> = Vec::with_capacity(entries.len());
    for e in entries {
        if e.path.is_empty() || e.key.is_empty() {
            issues.push(format!("entry {:?} missing path or key", e.path));
            continue;
        }
        let clean_path = match validate_logical_rel_path(&e.path) {
            Ok(p) => p,
            Err(_) => {
                issues.push(format!(
                    "entry {:?} has invalid or escaping path (must be relative with no '..' or leading '/')",
                    e.path
                ));
                continue;
            }
        };
        if crate::ops::strip_suffix_ci(&clean_path, &cfg.drive.stub_suffix).is_some()
            || crate::ops::strip_suffix_ci(&clean_path, crate::config::DEFAULT_STUB_SUFFIX)
                .is_some()
        {
            issues.push(format!(
                "entry {:?} targets an offloaded stub filename (manifests must list logical paths, not stubs)",
                e.path
            ));
            continue;
        }
        let is_ctrl = match root {
            Some(r) => crate::ops::is_protected_control_path(r, cfg, &clean_path),
            None => crate::ops::is_protected_control_rel(&clean_path),
        };
        if is_ctrl {
            issues.push(format!(
                "entry {:?} targets a protected control/metadata path (.git, .swapdrive, config, stop_file)",
                e.path
            ));
            continue;
        }
        if validate_strict_remote_key(&e.key).is_err() {
            issues.push(format!(
                "entry {:?} has invalid or escaping remote key {:?}",
                e.path, e.key
            ));
            continue;
        }
        if !is_valid_sha256_hex(&e.sha256) {
            issues.push(format!(
                "entry {:?} has invalid sha256 {:?}",
                e.path, e.sha256
            ));
            continue;
        }
        if let Some(prev) = deduped.last() {
            if prev.path == e.path {
                if !entries_canonical_eq(prev, &e) {
                    issues.push(format!(
                        "conflicting duplicate entry for logical path {:?}",
                        e.path
                    ));
                } else {
                    issues.push(format!("duplicate entry for logical path {:?}", e.path));
                }
                continue;
            }
        }
        if kind == "archive_manifest" {
            let ok = e
                .key
                .strip_prefix(prefix)
                .unwrap_or(e.key.as_str())
                .strip_prefix("cas/")
                .and_then(|s| s.strip_prefix(&e.sha256[..2]))
                .and_then(|s| s.strip_prefix('/'))
                .map(|s| s == e.sha256)
                .unwrap_or(false);
            if !ok {
                issues.push(format!(
                    "archive_manifest entry {:?} key {:?} does not match content hash {}",
                    e.path, e.key, e.sha256
                ));
            }
        } else if cfg.layout.mode == LayoutMode::Cas
            && e.encoding == "identity"
            && !matches_cas_identity_key(cfg, &cfg_prefix, &e.sha256, &e.key)
        {
            let expected_key = remote_key_for(cfg, &e.path, &e.sha256);
            issues.push(format!(
                "CAS entry {:?} key {:?} != expected {:?}",
                e.path, e.key, expected_key
            ));
        }
        deduped.push(e);
    }
    deduped
}

/// Fast cryptographic warm-cache loader: when the cached file stores exact canonical SwapDrive
/// body bytes (`StrictCachedSwapdriveManifest` with `deny_unknown_fields`, required headers,
/// strictly sorted unique entries, and both raw SHA-256 and recomputed canonical SHA-256 equal to
/// `expected_sha`), parses directly into typed structs without building a `serde_json::Value` DOM.
/// Returns `(ParsedManifest, true)` for a canonical cache hit (or external `archive_manifest`), or
/// `(ParsedManifest, false)` for a valid legacy `swapdrive_manifest` that should be upgraded under
/// the digest lock.
#[allow(dead_code)]
fn try_parse_cached_canonical_manifest(
    raw: &[u8],
    expected_sha: &str,
    cfg: &SwapConfig,
) -> Option<(ParsedManifest, bool)> {
    try_parse_cached_canonical_manifest_for_root(raw, expected_sha, cfg, None)
}

fn try_parse_cached_canonical_manifest_for_root(
    raw: &[u8],
    expected_sha: &str,
    cfg: &SwapConfig,
    root: Option<&Path>,
) -> Option<(ParsedManifest, bool)> {
    let raw_sha = hex::encode(Sha256::digest(raw));
    if raw_sha.eq_ignore_ascii_case(expected_sha) {
        if let Ok(fast) = serde_json::from_slice::<StrictCachedSwapdriveManifest>(raw) {
            if fast.kind == "swapdrive_manifest"
                && fast.version == 1
                && fast.entries.windows(2).all(|w| w[0].path < w[1].path)
            {
                let mut issues = Vec::new();
                let raw_entry_count = fast.entries.len();
                let entries = validate_and_dedup_sorted_entries(
                    &fast.kind,
                    &fast.prefix,
                    fast.entries,
                    cfg,
                    root,
                    &mut issues,
                );
                if issues.is_empty() {
                    if let Ok(computed) = compute_swapdrive_manifest_sha256(
                        &fast.drive,
                        &fast.bucket,
                        &fast.prefix,
                        &entries,
                    ) {
                        if computed.eq_ignore_ascii_case(expected_sha) {
                            return Some((
                                ParsedManifest {
                                    kind: fast.kind,
                                    drive: fast.drive,
                                    bucket: fast.bucket,
                                    prefix: fast.prefix,
                                    computed_sha256: computed,
                                    raw_entry_count,
                                    entries,
                                    issues,
                                },
                                true,
                            ));
                        }
                    }
                }
            }
        }
    }
    parse_manifest_bytes_for_root(raw, Some(expected_sha), cfg, root)
        .ok()
        .filter(|p| p.issues.is_empty())
        .map(|p| {
            let canonical_ready = p.kind != "swapdrive_manifest";
            (p, canonical_ready)
        })
}

/// Load and canonically parse a local or remote manifest.
/// When `from_remote` is true and `expected_sha256` is pinned, reads/populates the single shared
/// content-addressed cache at `<state_dir>/manifests/<sha256>.json` under a per-digest cross-process
/// single-flight advisory lock (`flock(LOCK_EX)`), storing verified canonical JSON body bytes so
/// 132+ concurrent swarm agents perform at most 1 cold R2 GET and verify warm hits without a
/// `serde_json::Value` DOM or any remote requests.
async fn load_and_parse_manifest(
    root: &Path,
    cfg: &SwapConfig,
    source: &str,
    from_remote: bool,
    expected_sha256: Option<&str>,
) -> Result<ParsedManifest> {
    if !from_remote {
        let path = if Path::new(source).is_absolute() {
            PathBuf::from(source)
        } else {
            root.join(source)
        };
        let raw = maybe_decompress_manifest(
            read_regular_bounded(&path, MAX_MANIFEST_BYTES)?,
            &path.display().to_string(),
        )?;
        return parse_manifest_bytes_for_root(&raw, expected_sha256, cfg, Some(root));
    }

    let pinned_sha = expected_sha256
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_valid_sha256_hex(s));
    let cache_dir = cfg.state_dir_path(root).join("manifests");
    let mut legacy_warm_hit: Option<ParsedManifest> = None;

    // Fast lock-free warm-cache path.
    if let Some(ref sha) = pinned_sha {
        let cache_name = format!("{sha}.json");
        if let Ok((dir_fd, _)) = open_dir_nofollow_walk(&cache_dir, false) {
            if let Ok(Some(f)) = open_file_in_dir_nofollow(&dir_fd, &cache_name) {
                if let Ok(raw) = read_open_file_bounded(f, &cache_name, MAX_MANIFEST_BYTES) {
                    if let Some((parsed, canonical_ready)) =
                        try_parse_cached_canonical_manifest_for_root(&raw, sha, cfg, Some(root))
                    {
                        if canonical_ready {
                            return Ok(parsed);
                        }
                        legacy_warm_hit = Some(parsed);
                    }
                }
            }
        }
    }

    // Cold-cache single-flight coordination per digest so 132 concurrent readers do 1 GET, not 132.
    let singleflight_ctx = if let Some(ref sha) = pinned_sha {
        let cache_dir_c = cache_dir.clone();
        let lock_name = format!(".{sha}.lock");
        let cache_name = format!("{sha}.json");
        tokio::task::spawn_blocking(move || -> Option<(File, FileLock, String)> {
            let (dir_fd, _) = open_dir_nofollow_walk(&cache_dir_c, true).ok()?;
            let guard = FileLock::acquire_exclusive_blocking_in_dir(&dir_fd, &lock_name).ok()?;
            Some((dir_fd, guard, cache_name))
        })
        .await
        .ok()
        .flatten()
    } else {
        None
    };

    if let (Some(ref sha), Some((ref dir_fd, _, ref cache_name))) = (&pinned_sha, &singleflight_ctx) {
        if let Ok(Some(f)) = open_file_in_dir_nofollow(dir_fd, cache_name) {
            if let Ok(raw) = read_open_file_bounded(f, cache_name, MAX_MANIFEST_BYTES) {
                if let Some((parsed, canonical_ready)) =
                    try_parse_cached_canonical_manifest_for_root(&raw, sha, cfg, Some(root))
                {
                    if !canonical_ready && parsed.kind == "swapdrive_manifest" {
                        if let Ok(canon) = serialize_canonical_swapdrive_manifest_bytes(
                            &parsed.drive,
                            &parsed.bucket,
                            &parsed.prefix,
                            &parsed.entries,
                        ) {
                            try_replace_manifest_cache_in_dir(dir_fd, cache_name, &canon);
                        }
                    }
                    return Ok(parsed);
                }
            }
        }
    }
    if let Some(parsed) = legacy_warm_hit {
        return Ok(parsed);
    }

    let client = RemoteClient::connect_ro(root, cfg)?;
    let data = maybe_decompress_manifest(
        client
            .get_bytes_bounded(source, MAX_MANIFEST_BYTES, None)
            .await?
            .to_vec(),
        source,
    )?;
    let parsed = parse_manifest_bytes_for_root(&data, expected_sha256, cfg, Some(root))?;
    if parsed.issues.is_empty() {
        let cache_payload = if parsed.kind == "swapdrive_manifest" {
            serialize_canonical_swapdrive_manifest_bytes(
                &parsed.drive,
                &parsed.bucket,
                &parsed.prefix,
                &parsed.entries,
            )
            .ok()
        } else {
            None
        };
        let to_store: &[u8] = cache_payload.as_deref().unwrap_or(&data);
        if let Some((ref dir_fd, _, ref cache_name)) = singleflight_ctx {
            try_populate_manifest_cache_in_dir(dir_fd, cache_name, to_store);
        } else if let Some(ref sha) = pinned_sha {
            if let Ok((dir_fd, _)) = open_dir_nofollow_walk(&cache_dir, true) {
                try_populate_manifest_cache_in_dir(&dir_fd, &format!("{sha}.json"), to_store);
            }
        }
    }
    Ok(parsed)
}

#[allow(dead_code)]
fn parse_manifest_bytes(
    raw: &[u8],
    expected_sha256: Option<&str>,
    cfg: &SwapConfig,
) -> Result<ParsedManifest> {
    parse_manifest_bytes_for_root(raw, expected_sha256, cfg, None)
}

fn parse_manifest_bytes_for_root(
    raw: &[u8],
    expected_sha256: Option<&str>,
    cfg: &SwapConfig,
    root: Option<&Path>,
) -> Result<ParsedManifest> {
    // Fast zero-DOM path for SwapDrive canonical manifests (avoids cloning every entry through serde_json::Value).
    let (kind, drive, bucket, prefix, embedded_sha, entries, mut issues, computed_sha256) =
        if let Ok(fast) = serde_json::from_slice::<RawSwapdriveManifest>(raw) {
            if fast.kind == "swapdrive_manifest" {
                if fast.version != 1 {
                    return Err(SwapError::refused(format!(
                        "unsupported manifest version {}; expected 1",
                        fast.version
                    )));
                }
                let mut entries = fast.entries;
                if !entries.windows(2).all(|w| w[0].path <= w[1].path) {
                    entries.sort_by(|a, b| a.path.cmp(&b.path));
                }
                // Filtered `--prefix` / paged exports embed `filtered: true` + `view_sha256`
                // alongside the full-drive `manifest_sha256`; verify the view digest directly so
                // sub-manifests are self-verifiable with `manifest verify` and `pull --manifest`.
                let (emb_sha, computed) = if fast.filtered {
                    if let Some(ref vsha) = fast.view_sha256 {
                        (Some(vsha.clone()), compute_view_sha256(&entries)?)
                    } else {
                        (
                            fast.manifest_sha256,
                            compute_swapdrive_manifest_sha256(
                                &fast.drive,
                                &fast.bucket,
                                &fast.prefix,
                                &entries,
                            )?,
                        )
                    }
                } else {
                    (
                        fast.manifest_sha256,
                        compute_swapdrive_manifest_sha256(
                            &fast.drive,
                            &fast.bucket,
                            &fast.prefix,
                            &entries,
                        )?,
                    )
                };
                let mut header_issues = Vec::new();
                if let Some(hdr_count) = fast.count {
                    if hdr_count != entries.len() {
                        header_issues.push(format!(
                            "manifest header count ({hdr_count}) does not match entries length ({})",
                            entries.len()
                        ));
                    }
                }
                (
                    fast.kind,
                    fast.drive,
                    fast.bucket,
                    fast.prefix,
                    emb_sha,
                    entries,
                    header_issues,
                    computed,
                )
            } else {
                parse_generic_manifest_value(raw, cfg)?
            }
        } else {
            parse_generic_manifest_value(raw, cfg)?
        };

    if let Some(ref emb) = embedded_sha {
        if !emb.eq_ignore_ascii_case(&computed_sha256) {
            issues.push(format!(
                "manifest_sha256 mismatch: embedded {emb} != computed {computed_sha256}"
            ));
        }
    }
    if let Some(exp) = expected_sha256 {
        let exp_trim = exp.trim();
        if !exp_trim.eq_ignore_ascii_case(&computed_sha256) {
            issues.push(format!(
                "expected manifest_sha256 {exp_trim} != computed {computed_sha256}"
            ));
        }
    }

    let raw_entry_count = entries.len();
    let deduped = validate_and_dedup_sorted_entries(&kind, &prefix, entries, cfg, root, &mut issues);
    Ok(ParsedManifest {
        kind,
        drive,
        bucket,
        prefix,
        computed_sha256,
        raw_entry_count,
        entries: deduped,
        issues,
    })
}

fn require_str_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<String> {
    match obj.get(field) {
        Some(serde_json::Value::String(s)) => Ok(s.clone()),
        Some(other) => Err(SwapError::refused(format!(
            "manifest field {field:?} must be a string, got {other}"
        ))),
        None => Err(SwapError::refused(format!(
            "manifest missing required string field {field:?}"
        ))),
    }
}

fn require_optional_str_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<String>> {
    match obj.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        Some(other) => Err(SwapError::refused(format!(
            "manifest field {field:?} must be a string, got {other}"
        ))),
    }
}

#[allow(clippy::type_complexity)]
fn parse_generic_manifest_value(
    raw: &[u8],
    cfg: &SwapConfig,
) -> Result<(
    String,
    String,
    String,
    String,
    Option<String>,
    Vec<ManifestEntry>,
    Vec<String>,
    String,
)> {
    let val: serde_json::Value =
        serde_json::from_slice(raw).context("manifest is not valid JSON")?;
    let Some(obj) = val.as_object() else {
        return Err(SwapError::refused("manifest root must be a JSON object"));
    };
    let kind = require_str_field(obj, "kind")?;
    if kind != "swapdrive_manifest" && kind != "archive_manifest" {
        return Err(SwapError::refused(format!(
            "unsupported manifest kind {kind:?} (expected swapdrive_manifest or archive_manifest)"
        )));
    }
    let version = match obj.get("version") {
        Some(v) => v.as_u64().ok_or_else(|| {
            SwapError::refused(format!("manifest field \"version\" must be an integer, got {v}"))
        })?,
        None => 0,
    };
    if version != 1 {
        return Err(SwapError::refused(format!(
            "unsupported manifest version {version}; expected 1"
        )));
    }
    let (drive, bucket, prefix) = if kind == "swapdrive_manifest" {
        (
            require_str_field(obj, "drive")?,
            require_str_field(obj, "bucket")?,
            require_str_field(obj, "prefix")?,
        )
    } else {
        (
            require_optional_str_field(obj, "drive")?
                .unwrap_or_else(|| cfg.drive.name.clone()),
            require_optional_str_field(obj, "bucket")?
                .unwrap_or_else(|| cfg.backend.bucket.clone()),
            require_optional_str_field(obj, "prefix")?
                .unwrap_or_else(|| cfg.normalized_prefix()),
        )
    };
    let embedded_sha = require_optional_str_field(obj, "manifest_sha256")?;

    let Some(entries_arr) = obj.get("entries").and_then(|v| v.as_array()) else {
        return Err(SwapError::refused("manifest missing entries array"));
    };
    let mut entries: Vec<ManifestEntry> = Vec::with_capacity(entries_arr.len());
    let mut issues: Vec<String> = Vec::new();
    if let Some(hdr_count_v) = obj.get("count") {
        match hdr_count_v.as_u64() {
            Some(c) if (c as usize) == entries_arr.len() => {}
            Some(c) => issues.push(format!(
                "manifest header count ({c}) does not match entries length ({})",
                entries_arr.len()
            )),
            None => issues.push(format!(
                "manifest header count ({hdr_count_v}) must be a non-negative integer"
            )),
        }
    }
    for (idx, item) in entries_arr.iter().enumerate() {
        match serde_json::from_value::<ManifestEntry>(item.clone()) {
            Ok(e) => entries.push(e),
            Err(err) => issues.push(format!("entries[{idx}] invalid schema: {err}")),
        }
    }

    let computed_sha256 = if kind == "archive_manifest" {
        let mut body = obj.clone();
        body.remove("manifest_sha256");
        sha256_canonical_json(&serde_json::Value::Object(body))?
    } else {
        let mut sorted_for_hash = entries.clone();
        sorted_for_hash.sort_by(|a, b| a.path.cmp(&b.path));
        compute_swapdrive_manifest_sha256(&drive, &bucket, &prefix, &sorted_for_hash)?
    };
    Ok((
        kind,
        drive,
        bucket,
        prefix,
        embedded_sha,
        entries,
        issues,
        computed_sha256,
    ))
}

/// Strictly read-only filtered view over a local or remote manifest file.
/// Verifies canonical `manifest_sha256` before returning any entries.
pub async fn view_manifest(
    root: &Path,
    cfg: &SwapConfig,
    source: &str,
    from_remote: bool,
    expected_sha256: Option<&str>,
    opts: &ManifestOptions,
) -> Result<CanonicalManifestDoc> {
    let _read_lock = acquire_read_lock(root, cfg);
    let parsed = load_and_parse_manifest(root, cfg, source, from_remote, expected_sha256).await?;
    if !parsed.issues.is_empty() {
        return Err(SwapError::refused(format!(
            "manifest verification failed: {}",
            parsed.issues.join("; ")
        )));
    }
    let total_count = parsed.entries.len();
    let (entries, filtered, next_cursor) = apply_manifest_filters(parsed.entries, opts);
    let view_sha256 = if filtered {
        Some(compute_view_sha256(&entries)?)
    } else {
        None
    };
    Ok(CanonicalManifestDoc {
        kind: parsed.kind,
        version: 1,
        drive: parsed.drive,
        bucket: parsed.bucket,
        prefix: parsed.prefix,
        manifest_sha256: parsed.computed_sha256,
        generated_at: now_iso(),
        filtered,
        view_sha256,
        next_cursor,
        count: entries.len(),
        total_count,
        ignored_stubs: 0,
        entries,
    })
}

/// Read-only verification of a local or remote manifest (schema, digest, path conflicts, CAS keys,
/// and optional read-only remote HEAD/LIST check with live storage-class counts).
pub async fn verify_manifest(
    root: &Path,
    cfg: &SwapConfig,
    source: &str,
    from_remote: bool,
    expected_sha256: Option<&str>,
    remote_check: bool,
) -> Result<ManifestVerifyReport> {
    let _read_lock = acquire_read_lock(root, cfg);
    let mut parsed =
        load_and_parse_manifest(root, cfg, source, from_remote, expected_sha256).await?;
    let mut storage_class_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut remote_ok = 0usize;

    if remote_check {
        let client = RemoteClient::connect_ro(root, cfg)?;
        let uniq_keys: Vec<String> = parsed
            .entries
            .iter()
            .map(|e| e.key.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut live_meta: HashMap<String, (u64, Option<String>)> = HashMap::new();
        let mut live_errs: HashMap<String, String> = HashMap::new();

        if uniq_keys.len() > 200 {
            match client.list_prefix(&parsed.prefix).await {
                Ok(listed) => {
                    for o in listed {
                        live_meta.insert(o.key, (o.size, o.storage_class));
                    }
                }
                Err(e) => {
                    parsed.issues.push(format!("remote list failed: {e}"));
                }
            }
        }
        let need_head: Vec<String> = uniq_keys
            .into_iter()
            .filter(|k| !live_meta.contains_key(k))
            .collect();
        let sem = Arc::new(Semaphore::new(16));
        let mut tasks = FuturesUnordered::new();
        for k in need_head {
            let permit = sem.clone().acquire_owned().await?;
            let cli = client.clone();
            tasks.push(tokio::spawn(async move {
                let _p = permit;
                let res = cli.head(&k).await;
                (k, res)
            }));
        }
        while let Some((k, res)) = tasks.try_next().await? {
            match res {
                Ok(Some(o)) => {
                    live_meta.insert(k, (o.size, o.storage_class));
                }
                Ok(None) => {}
                Err(e) => {
                    live_errs.insert(k, e.to_string());
                }
            }
        }

        for e in &parsed.entries {
            if let Some(err) = live_errs.get(&e.key) {
                parsed.issues.push(format!("remote HEAD {} failed: {err}", e.key));
                continue;
            }
            match live_meta.get(&e.key) {
                None => parsed
                    .issues
                    .push(format!("remote object missing for {}: {}", e.path, e.key)),
                Some((rsize, rsc)) => {
                    if e.encoding == "identity" && *rsize != e.bytes {
                        parsed.issues.push(format!(
                            "remote size mismatch for {}: got {rsize} != expected {}",
                            e.path, e.bytes
                        ));
                    } else {
                        remote_ok += 1;
                    }
                    let sc_label = rsc
                        .as_deref()
                        .or(e.storage_class.as_deref())
                        .unwrap_or("UNKNOWN")
                        .to_string();
                    *storage_class_counts.entry(sc_label).or_insert(0) += 1;
                }
            }
        }
    } else {
        for e in &parsed.entries {
            let sc_label = e
                .storage_class
                .as_deref()
                .unwrap_or("UNSPECIFIED")
                .to_string();
            *storage_class_counts.entry(sc_label).or_insert(0) += 1;
        }
    }

    Ok(ManifestVerifyReport {
        source: source.to_string(),
        kind: parsed.kind,
        valid: parsed.issues.is_empty(),
        manifest_sha256: parsed.computed_sha256,
        expected_sha256: expected_sha256.map(String::from),
        entry_count: parsed.raw_entry_count,
        remote_checked: remote_check,
        remote_ok,
        storage_class_counts,
        issues: parsed.issues,
    })
}

fn filter_manifest_targets(entries: Vec<ManifestEntry>, targets: &[String]) -> Vec<ManifestEntry> {
    if targets.is_empty() {
        return entries;
    }
    let norm: Vec<String> = targets
        .iter()
        .map(|t| t.trim().trim_start_matches("./").trim_end_matches('/').to_string())
        .filter(|t| !t.is_empty())
        .collect();
    if norm.iter().any(|t| t == ".") {
        return entries;
    }
    entries
        .into_iter()
        .filter(|e| norm.iter().any(|t| has_component_prefix(&e.path, t)))
        .collect()
}

fn manifest_issues_are_policy(issues: &[String]) -> bool {
    issues.iter().any(|i| {
        let low = i.to_ascii_lowercase();
        low.contains("escaping")
            || low.contains("protected control")
            || low.contains("offloaded stub")
            || low.contains("invalid schema")
            || low.contains("missing path or key")
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run_pull_from_manifest_dry_run(
    root: &Path,
    cfg: &SwapConfig,
    source: &str,
    from_remote: bool,
    expected_manifest_sha256: Option<&str>,
    targets: &[String],
    dest_override: Option<&Path>,
    max_ia_bytes_override: Option<u64>,
) -> Result<ManifestPullDryRun> {
    let _read_lock = acquire_read_lock(root, cfg);
    let parsed =
        load_and_parse_manifest(root, cfg, source, from_remote, expected_manifest_sha256).await?;
    if !parsed.issues.is_empty() {
        let msg = format!("manifest verification failed: {}", parsed.issues.join("; "));
        if manifest_issues_are_policy(&parsed.issues) {
            return Err(SwapError::refused(msg));
        }
        return Err(anyhow::anyhow!(msg));
    }
    let selected = filter_manifest_targets(parsed.entries, targets);
    if selected.is_empty() {
        return Err(SwapError::refused(
            "no manifest entries matched the requested paths",
        ));
    }
    if let Some(d) = dest_override {
        if crate::apfs::has_windows_drive_prefix(&d.to_string_lossy()) {
            return Err(SwapError::refused(format!(
                "refusing manifest pull --dest with drive-letter prefix: {}",
                d.display()
            )));
        }
        if crate::ops::is_protected_output_path(root, cfg, d) {
            return Err(SwapError::refused(format!(
                "refusing manifest pull --dest into protected control/metadata path: {}",
                d.display()
            )));
        }
    }
    let dest_root = dest_override.unwrap_or(root);
    let dest_exists = dest_root.exists();
    for e in &selected {
        let clean_rel = validate_logical_rel_path(&e.path).map_err(|_| {
            SwapError::refused(format!(
                "manifest entry {:?} escapes restore root or is not a valid relative path",
                e.path
            ))
        })?;
        if dest_exists && safe_rel_path(dest_root, &clean_rel).is_none() {
            return Err(SwapError::refused(format!(
                "manifest entry {:?} escapes restore root or traverses a symlink",
                e.path
            )));
        }
        if crate::ops::is_protected_control_path(dest_root, cfg, &clean_rel)
            || crate::ops::is_protected_output_path(root, cfg, &dest_root.join(&clean_rel))
        {
            return Err(SwapError::refused(format!(
                "manifest entry {:?} targets a protected control/metadata path",
                e.path
            )));
        }
    }
    let mut seen_sha: HashSet<String> = HashSet::new();
    let mut total_logical_bytes = 0u64;
    let mut unique_sha_bytes = 0u64;
    let mut ia_probe_items: Vec<(String, String, u64, Option<String>)> =
        Vec::with_capacity(selected.len());
    for e in &selected {
        total_logical_bytes = total_logical_bytes.saturating_add(e.bytes);
        if seen_sha.insert(e.sha256.clone()) {
            unique_sha_bytes = unique_sha_bytes.saturating_add(e.bytes);
        }
        ia_probe_items.push((
            e.key.clone(),
            e.sha256.clone(),
            e.bytes,
            e.storage_class.clone(),
        ));
    }
    let ia_check =
        resolve_authoritative_ia_bytes(root, cfg, &ia_probe_items, max_ia_bytes_override).await?;
    let free = host_free_bytes(dest_root)
        .or_else(|_| host_free_bytes(root))
        .unwrap_or(0);
    let floor = cfg.effective_min_host_free_bytes(root);
    let free_after = free.saturating_sub(unique_sha_bytes);

    Ok(ManifestPullDryRun {
        drive: cfg.drive.name.clone(),
        dry_run: true,
        manifest_sha256: parsed.computed_sha256,
        entry_count: selected.len(),
        unique_sha_count: seen_sha.len(),
        total_logical_bytes,
        unique_sha_bytes,
        dedup_saved_bytes: total_logical_bytes.saturating_sub(unique_sha_bytes),
        standard_ia_entries: ia_check.ia_entries,
        standard_ia_bytes: ia_check.ia_bytes,
        max_ia_restore_bytes: ia_check.effective_cap,
        within_ia_cap: ia_check.within_cap,
        host_free_bytes: free,
        min_host_free_bytes: floor,
        free_after_bytes: free_after,
        within_floor: free_after >= floor,
    })
}

fn split_rel_parent_leaf(norm_rel: &str) -> (&str, &str) {
    match norm_rel.rsplit_once('/') {
        Some((p, l)) => (p, l),
        None => ("", norm_rel),
    }
}

/// Restore files directly from a verified local or remote manifest (strictly RO `auth.ro`)
/// using descriptor-pinned `openat`/`mkdirat`/`renameatx_np` (zero path-TOCTOU inside `dest`)
/// and return a deterministic `RestoreReceipt` bound to `manifest_sha256` and verified SHA-256.
#[allow(clippy::too_many_arguments)]
pub async fn run_pull_from_manifest(
    root: &Path,
    cfg: &SwapConfig,
    source: &str,
    from_remote: bool,
    expected_manifest_sha256: Option<&str>,
    targets: &[String],
    dest_override: Option<&Path>,
    concurrency_override: Option<usize>,
    max_ia_bytes_override: Option<u64>,
) -> Result<RestoreReceipt> {
    let _read_lock = acquire_read_lock(root, cfg);
    let parsed =
        load_and_parse_manifest(root, cfg, source, from_remote, expected_manifest_sha256).await?;
    if !parsed.issues.is_empty() {
        let msg = format!("manifest verification failed: {}", parsed.issues.join("; "));
        if manifest_issues_are_policy(&parsed.issues) {
            return Err(SwapError::refused(msg));
        }
        return Err(anyhow::anyhow!(msg));
    }
    let selected = filter_manifest_targets(parsed.entries, targets);
    if selected.is_empty() {
        return Err(SwapError::refused(
            "no manifest entries matched the requested paths",
        ));
    }

    if let Some(d) = dest_override {
        if crate::apfs::has_windows_drive_prefix(&d.to_string_lossy()) {
            return Err(SwapError::refused(format!(
                "refusing manifest pull --dest with drive-letter prefix: {}",
                d.display()
            )));
        }
        if crate::ops::is_protected_output_path(root, cfg, d) {
            return Err(SwapError::refused(format!(
                "refusing manifest pull --dest into protected control/metadata path: {}",
                d.display()
            )));
        }
    }
    let (dest_root_fd_raw, dest_root) = match dest_override {
        Some(d) => open_dir_nofollow_walk(d, true)?,
        None => open_dir_nofollow_walk(root, false)?,
    };
    let dest_root_fd = Arc::new(dest_root_fd_raw);

    for e in &selected {
        let Some((norm_rel, _)) = safe_rel_path(&dest_root, &e.path) else {
            return Err(SwapError::refused(format!(
                "manifest entry {:?} escapes restore root or traverses a symlink",
                e.path
            )));
        };
        if crate::ops::is_protected_control_path(&dest_root, cfg, &norm_rel)
            || crate::ops::is_protected_output_path(root, cfg, &dest_root.join(&norm_rel))
        {
            return Err(SwapError::refused(format!(
                "manifest entry {:?} targets a protected control/metadata path",
                e.path
            )));
        }
    }
    let mut seen_sha: HashSet<String> = HashSet::new();
    let mut need_bytes = 0u64;
    let mut primary: Vec<ManifestEntry> = Vec::new();
    let mut dups_by_sha: HashMap<String, Vec<ManifestEntry>> = HashMap::new();
    let mut ia_probe_items: Vec<(String, String, u64, Option<String>)> =
        Vec::with_capacity(selected.len());
    for e in selected {
        ia_probe_items.push((
            e.key.clone(),
            e.sha256.clone(),
            e.bytes,
            e.storage_class.clone(),
        ));
        if seen_sha.insert(e.sha256.clone()) {
            need_bytes = need_bytes.saturating_add(e.bytes);
            primary.push(e);
        } else {
            dups_by_sha.entry(e.sha256.clone()).or_default().push(e);
        }
    }

    let ia_check =
        resolve_authoritative_ia_bytes(root, cfg, &ia_probe_items, max_ia_bytes_override).await?;
    if !ia_check.within_cap {
        let cap = ia_check.effective_cap.unwrap_or(0);
        return Err(SwapError::refused(format!(
            "manifest pull would retrieve {} from STANDARD_IA ({} unknown-class objects treated as IA), exceeding max_ia_restore_bytes cap {} (pass --max-ia-bytes to override)",
            crate::size::ByteSize::format_binary(ia_check.ia_bytes),
            ia_check.unknown_entries,
            crate::size::ByteSize::format_binary(cap),
        )));
    }

    let free = host_free_bytes(&dest_root)
        .or_else(|_| host_free_bytes(root))
        .unwrap_or(0);
    let floor = cfg.effective_min_host_free_bytes(root);
    if free.saturating_sub(need_bytes) < floor {
        return Err(SwapError::disk_floor(format!(
            "{} free, manifest pull needs {} unique, floor is {}",
            crate::size::ByteSize::format_binary(free),
            crate::size::ByteSize::format_binary(need_bytes),
            crate::size::ByteSize::format_binary(floor),
        )));
    }

    let client = RemoteClient::connect_ro(root, cfg)?;
    let work_dir = cfg.state_dir_path(root).join(format!(
        "fetch-manifest-{}-{}",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..6]
    ));
    ensure_directory_nofollow(&work_dir)?;
    let _work_lock = FileLock::try_exclusive(&work_dir.join(".active.lock"))?;

    let conc = concurrency_override
        .unwrap_or(client.effective_tuning().download_concurrency)
        .clamp(1, 32);
    let sem = Arc::new(Semaphore::new(conc));
    let pack_cache: Arc<Mutex<HashMap<String, PathBuf>>> = Arc::new(Mutex::new(HashMap::new()));
    let pack_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let dest_arc = Arc::new(dest_root.clone());
    let cfg_arc = Arc::new(cfg.clone());
    let work_arc = Arc::new(work_dir.clone());
    let buf_bytes = cfg.hash.buffer_bytes.as_u64().clamp(64 << 10, 8 << 20) as usize;

    let mut tasks = FuturesUnordered::new();
    for entry in primary {
        let permit = sem.clone().acquire_owned().await?;
        let cli = client.clone();
        let droot = dest_arc.clone();
        let dfd = dest_root_fd.clone();
        let c = cfg_arc.clone();
        let wdir = work_arc.clone();
        let pc = pack_cache.clone();
        let pl = pack_locks.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            restore_manifest_entry(&droot, &dfd, &c, &cli, &entry, &wdir, &pc, &pl, buf_bytes).await
        }));
    }

    let mut items: Vec<RestoreReceiptItem> = Vec::new();
    let mut verified_src: HashMap<String, File> = HashMap::new();

    while let Some((item, file_opt)) = tasks.try_next().await? {
        if item.verified {
            if let (Some(ref sha), Some(opened)) = (&item.sha256, file_opt) {
                verified_src.entry(sha.clone()).or_insert(opened);
            }
        }
        items.push(item);
    }

    // CoW-clone deduplicated sibling entries sharing the same verified sha256 using pinned fds.
    for (sha, siblings) in dups_by_sha {
        for entry in siblings {
            let Some((norm_rel, dest)) = safe_rel_path(&dest_root, &entry.path) else {
                items.push(RestoreReceiptItem {
                    path: entry.path,
                    destination: String::new(),
                    key: Some(entry.key),
                    bytes: entry.bytes,
                    expected_sha256: Some(entry.sha256),
                    sha256: None,
                    storage_class: entry.storage_class,
                    status: "failed".into(),
                    verified: false,
                    detail: Some("path escapes restore root or traverses symlink".into()),
                });
                continue;
            };
            if crate::ops::is_protected_control_path(&dest_root, cfg, &norm_rel) {
                items.push(RestoreReceiptItem {
                    path: norm_rel,
                    destination: String::new(),
                    key: Some(entry.key),
                    bytes: entry.bytes,
                    expected_sha256: Some(entry.sha256),
                    sha256: None,
                    storage_class: entry.storage_class,
                    status: "failed".into(),
                    verified: false,
                    detail: Some("manifest target is a protected control/metadata path".into()),
                });
                continue;
            }
            if let Some(src_file) = verified_src.get(&sha) {
                let (parent_rel, leaf_name) = split_rel_parent_leaf(&norm_rel);
                let parent_fd = match open_rel_dir_nofollow_create(&dest_root_fd, parent_rel) {
                    Ok(fd) => fd,
                    Err(e) => {
                        items.push(RestoreReceiptItem {
                            path: norm_rel,
                            destination: dest.display().to_string(),
                            key: Some(entry.key),
                            bytes: entry.bytes,
                            expected_sha256: Some(entry.sha256),
                            sha256: None,
                            storage_class: entry.storage_class,
                            status: "failed".into(),
                            verified: false,
                            detail: Some(e.to_string()),
                        });
                        continue;
                    }
                };
                match open_file_in_dir_nofollow(&parent_fd, leaf_name) {
                    Ok(Some(existing_f)) => {
                        match verify_existing_open_file(existing_f, &dest, &entry, &norm_rel, buf_bytes) {
                            Ok((it, _)) => items.push(it),
                            Err(e) => items.push(RestoreReceiptItem {
                                path: norm_rel,
                                destination: dest.display().to_string(),
                                key: Some(entry.key),
                                bytes: entry.bytes,
                                expected_sha256: Some(entry.sha256),
                                sha256: None,
                                storage_class: entry.storage_class,
                                status: "failed".into(),
                                verified: false,
                                detail: Some(e.to_string()),
                            }),
                        }
                        continue;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        items.push(RestoreReceiptItem {
                            path: norm_rel,
                            destination: dest.display().to_string(),
                            key: Some(entry.key),
                            bytes: entry.bytes,
                            expected_sha256: Some(entry.sha256),
                            sha256: None,
                            storage_class: entry.storage_class,
                            status: "failed".into(),
                            verified: false,
                            detail: Some(e.to_string()),
                        });
                        continue;
                    }
                }
                let part_name = format!(
                    ".{leaf_name}.{}.part",
                    &Uuid::new_v4().simple().to_string()[..8]
                );
                match reflink_or_copy_fd_into_dir(src_file, &parent_fd, &part_name)
                    .and_then(|_| place_file_no_clobber_in_dir(&parent_fd, &part_name, leaf_name))
                {
                    Ok(true) => {
                        if let Err(e) = fsync_dir_fd(&parent_fd) {
                            items.push(RestoreReceiptItem {
                                path: norm_rel,
                                destination: dest.display().to_string(),
                                key: Some(entry.key),
                                bytes: entry.bytes,
                                expected_sha256: Some(entry.sha256),
                                sha256: None,
                                storage_class: entry.storage_class,
                                status: "failed".into(),
                                verified: false,
                                detail: Some(format!("fsync parent directory failed: {e}")),
                            });
                        } else {
                            items.push(RestoreReceiptItem {
                                path: norm_rel,
                                destination: dest.display().to_string(),
                                key: Some(entry.key),
                                bytes: entry.bytes,
                                expected_sha256: Some(entry.sha256.clone()),
                                sha256: Some(entry.sha256),
                                storage_class: entry.storage_class,
                                status: "restored".into(),
                                verified: true,
                                detail: Some("cloned from verified sibling".into()),
                            });
                        }
                    }
                    Ok(false) => {
                        let _ = unlink_in_dir(&parent_fd, &part_name);
                        match open_file_in_dir_nofollow(&parent_fd, leaf_name)
                            .and_then(|opt| {
                                opt.ok_or_else(|| SwapError::refused("existing target disappeared"))
                            })
                            .and_then(|f| verify_existing_open_file(f, &dest, &entry, &norm_rel, buf_bytes))
                        {
                            Ok((it, _)) => items.push(it),
                            Err(e) => items.push(RestoreReceiptItem {
                                path: norm_rel,
                                destination: dest.display().to_string(),
                                key: Some(entry.key),
                                bytes: entry.bytes,
                                expected_sha256: Some(entry.sha256),
                                sha256: None,
                                storage_class: entry.storage_class,
                                status: "failed".into(),
                                verified: false,
                                detail: Some(e.to_string()),
                            }),
                        }
                    }
                    Err(e) => {
                        let _ = unlink_in_dir(&parent_fd, &part_name);
                        items.push(RestoreReceiptItem {
                            path: norm_rel,
                            destination: dest.display().to_string(),
                            key: Some(entry.key),
                            bytes: entry.bytes,
                            expected_sha256: Some(entry.sha256),
                            sha256: None,
                            storage_class: entry.storage_class,
                            status: "failed".into(),
                            verified: false,
                            detail: Some(e.to_string()),
                        });
                    }
                }
            } else {
                let (it, _) = restore_manifest_entry(
                    &dest_root,
                    &dest_root_fd,
                    cfg,
                    &client,
                    &entry,
                    &work_dir,
                    &pack_cache,
                    &pack_locks,
                    buf_bytes,
                )
                .await;
                items.push(it);
            }
        }
    }

    drop(_work_lock);
    let _ = fs::remove_dir_all(&work_dir);

    finalize_restore_receipt(
        parsed.drive,
        parsed.bucket,
        Some(parsed.computed_sha256),
        items,
    )
}

fn verify_existing_open_file(
    mut file: File,
    dest: &Path,
    entry: &ManifestEntry,
    norm_rel: &str,
    buf_bytes: usize,
) -> Result<(RestoreReceiptItem, Option<File>)> {
    let md = file.metadata()?;
    if !md.is_file() {
        return Ok((
            RestoreReceiptItem {
                path: norm_rel.to_string(),
                destination: dest.display().to_string(),
                key: Some(entry.key.clone()),
                bytes: entry.bytes,
                expected_sha256: Some(entry.sha256.clone()),
                sha256: None,
                storage_class: entry.storage_class.clone(),
                status: "failed".into(),
                verified: false,
                detail: Some("destination is not a regular file".into()),
            },
            None,
        ));
    }
    let got_len = md.len();
    let got_sha = sha256_file_fast(&mut file, buf_bytes)?;
    if got_len == entry.bytes && got_sha.eq_ignore_ascii_case(&entry.sha256) {
        Ok((
            RestoreReceiptItem {
                path: norm_rel.to_string(),
                destination: dest.display().to_string(),
                key: Some(entry.key.clone()),
                bytes: got_len,
                expected_sha256: Some(entry.sha256.clone()),
                sha256: Some(got_sha),
                storage_class: entry.storage_class.clone(),
                status: "present".into(),
                verified: true,
                detail: Some("already present locally and verified against manifest".into()),
            },
            Some(file),
        ))
    } else {
        Ok((
            RestoreReceiptItem {
                path: norm_rel.to_string(),
                destination: dest.display().to_string(),
                key: Some(entry.key.clone()),
                bytes: got_len,
                expected_sha256: Some(entry.sha256.clone()),
                sha256: Some(got_sha),
                storage_class: entry.storage_class.clone(),
                status: "hash_mismatch".into(),
                verified: false,
                detail: Some(format!(
                    "existing local file differs from manifest (got {got_len}B vs expected {}B); refused clobber",
                    entry.bytes
                )),
            },
            None,
        ))
    }
}

type PackLockMap = Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>;

#[allow(clippy::too_many_arguments)]
async fn restore_manifest_entry(
    dest_root: &Path,
    dest_root_fd: &File,
    cfg: &SwapConfig,
    client: &RemoteClient,
    entry: &ManifestEntry,
    work_dir: &Path,
    pack_cache: &Arc<Mutex<HashMap<String, PathBuf>>>,
    pack_locks: &PackLockMap,
    buf_bytes: usize,
) -> (RestoreReceiptItem, Option<File>) {
    let fail_item = |path: String, dest_s: String, detail: String| {
        (
            RestoreReceiptItem {
                path,
                destination: dest_s,
                key: Some(entry.key.clone()),
                bytes: entry.bytes,
                expected_sha256: Some(entry.sha256.clone()),
                sha256: None,
                storage_class: entry.storage_class.clone(),
                status: "failed".into(),
                verified: false,
                detail: Some(detail),
            },
            None,
        )
    };

    let Some((norm_rel, dest)) = safe_rel_path(dest_root, &entry.path) else {
        return fail_item(
            entry.path.clone(),
            String::new(),
            "manifest path escapes restore root or traverses symlink".into(),
        );
    };
    if crate::ops::is_protected_control_path(dest_root, cfg, &norm_rel) {
        return fail_item(
            norm_rel,
            String::new(),
            "manifest target is a protected control/metadata path".into(),
        );
    }
    let dest_s = dest.display().to_string();
    let (parent_rel, leaf_name) = split_rel_parent_leaf(&norm_rel);
    let parent_fd = match open_rel_dir_nofollow_create(dest_root_fd, parent_rel) {
        Ok(fd) => fd,
        Err(e) => return fail_item(norm_rel, dest_s, e.to_string()),
    };

    match open_file_in_dir_nofollow(&parent_fd, leaf_name) {
        Ok(Some(existing_f)) => {
            return match verify_existing_open_file(existing_f, &dest, entry, &norm_rel, buf_bytes) {
                Ok(res) => res,
                Err(e) => fail_item(norm_rel, dest_s, e.to_string()),
            };
        }
        Ok(None) => {}
        Err(e) => return fail_item(norm_rel, dest_s, e.to_string()),
    }

    let part_name = format!(
        ".{leaf_name}.{}.{}.part",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    );

    let dl_res: Result<String> = async {
        if entry.encoding == "pack" {
            let can_range = entry.pack_codec.as_deref().unwrap_or("none") == "none"
                && entry.pack_offset.is_some()
                && entry.pack_length == Some(entry.bytes)
                && client.supports_range_read();
            if can_range {
                let off = entry.pack_offset.unwrap();
                let data = client
                    .get_exact_range_on_profile(&entry.key, off, entry.bytes, None)
                    .await?;
                let got_sha = hex::encode(Sha256::digest(&data));
                if !got_sha.eq_ignore_ascii_case(&entry.sha256) {
                    return Err(SwapError::remote(format!(
                        "range sha256 mismatch on {}: got {}",
                        entry.path,
                        &got_sha[..12]
                    )));
                }
                let mut f = create_unique_in_dir(&parent_fd, &part_name, 0o644)?;
                f.write_all(&data)?;
                f.flush()?;
                Ok(got_sha)
            } else {
                let member = entry
                    .member
                    .clone()
                    .unwrap_or_else(|| entry.sha256.clone());
                let lock = {
                    let mut g = pack_locks.lock().await;
                    g.entry(entry.key.clone())
                        .or_insert_with(|| Arc::new(Mutex::new(())))
                        .clone()
                };
                let _guard = lock.lock().await;
                let cached = { pack_cache.lock().await.get(&entry.key).cloned() };
                let pack_file = if let Some(p) = cached {
                    p
                } else {
                    let dst_pack = work_dir.join(format!("pack-{}.bin", Uuid::new_v4().simple()));
                    client
                        .get_to_part_on_profile(&entry.key, &dst_pack, None, None)
                        .await?;
                    pack_cache
                        .lock()
                        .await
                        .insert(entry.key.clone(), dst_pack.clone());
                    dst_pack
                };
                let work_member =
                    work_dir.join(format!("member-{}.part", Uuid::new_v4().simple()));
                let wm_c = work_member.clone();
                let key_hint = entry.key.clone();
                let exp_sha = entry.sha256.clone();
                tokio::task::spawn_blocking(move || {
                    extract_member_verified(&pack_file, &key_hint, &member, &wm_c, &exp_sha)
                })
                .await??;
                let (extracted_f, _) = open_file_nofollow_walk(&work_member)?;
                reflink_or_copy_fd_into_dir(&extracted_f, &parent_fd, &part_name)?;
                let _ = fs::remove_file(&work_member);
                Ok(entry.sha256.clone())
            }
        } else {
            let part_file = create_unique_in_dir(&parent_fd, &part_name, 0o644)?;
            let (got_sha, got_len) = client
                .get_to_open_file_on_profile(
                    &entry.key,
                    part_file,
                    Some(entry.bytes),
                    work_dir,
                    None,
                )
                .await?;
            if got_len != entry.bytes || !got_sha.eq_ignore_ascii_case(&entry.sha256) {
                return Err(SwapError::remote(format!(
                    "sha256/size mismatch on {}",
                    entry.path
                )));
            }
            Ok(got_sha)
        }
    }
    .await;

    let verified_sha = match dl_res {
        Ok(s) => s,
        Err(e) => {
            let _ = unlink_in_dir(&parent_fd, &part_name);
            return fail_item(norm_rel, dest_s, e.to_string());
        }
    };

    match place_file_no_clobber_in_dir(&parent_fd, &part_name, leaf_name) {
        Ok(true) => {
            if let Err(e) = fsync_dir_fd(&parent_fd) {
                return fail_item(norm_rel, dest_s, format!("fsync parent directory failed: {e}"));
            }
            let opened = open_file_in_dir_nofollow(&parent_fd, leaf_name).ok().flatten();
            (
                RestoreReceiptItem {
                    path: norm_rel,
                    destination: dest_s,
                    key: Some(entry.key.clone()),
                    bytes: entry.bytes,
                    expected_sha256: Some(entry.sha256.clone()),
                    sha256: Some(verified_sha),
                    storage_class: entry.storage_class.clone(),
                    status: "restored".into(),
                    verified: true,
                    detail: None,
                },
                opened,
            )
        }
        Ok(false) => {
            let _ = unlink_in_dir(&parent_fd, &part_name);
            match open_file_in_dir_nofollow(&parent_fd, leaf_name)
                .and_then(|opt| opt.ok_or_else(|| SwapError::refused("existing target disappeared")))
                .and_then(|f| verify_existing_open_file(f, &dest, entry, &norm_rel, buf_bytes))
            {
                Ok(res) => res,
                Err(e) => fail_item(norm_rel, dest_s, e.to_string()),
            }
        }
        Err(e) => {
            let _ = unlink_in_dir(&parent_fd, &part_name);
            fail_item(norm_rel, dest_s, e.to_string())
        }
    }
}

pub fn finalize_restore_receipt(
    drive: String,
    bucket: String,
    manifest_sha256: Option<String>,
    mut items: Vec<RestoreReceiptItem>,
) -> Result<RestoreReceipt> {
    items.sort_by(|a, b| a.path.cmp(&b.path));
    let ok = items
        .iter()
        .filter(|i| (i.status == "restored" || i.status == "present") && i.verified)
        .count();
    let failed = items.len().saturating_sub(ok);
    let restored_bytes = items
        .iter()
        .filter(|i| i.status == "restored" && i.verified)
        .map(|i| i.bytes)
        .sum();
    let restored_at = now_iso();
    let body = serde_json::json!({
        "kind": "swapdrive_restore_receipt",
        "version": 1,
        "drive": drive,
        "bucket": bucket,
        "manifest_sha256": manifest_sha256,
        "restored_at": restored_at,
        "ok": ok,
        "failed": failed,
        "restored_bytes": restored_bytes,
        "items": items,
    });
    let receipt_sha256 = sha256_canonical_json(&body)?;
    Ok(RestoreReceipt {
        kind: "swapdrive_restore_receipt".into(),
        version: 1,
        drive,
        bucket,
        manifest_sha256,
        restored_at,
        ok,
        failed,
        restored_bytes,
        items,
        receipt_sha256,
    })
}

/// Convert a stub-based `PullReport` into a deterministic `RestoreReceipt`, enriching each item
/// with `key`, `storage_class`, and any `manifest_sha256` from the SQLite index or stub metadata.
pub fn receipt_from_pull_report(
    root: &Path,
    cfg: &SwapConfig,
    rep: &PullReport,
    explicit_manifest_sha256: Option<String>,
) -> Result<RestoreReceipt> {
    let db = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))?;
    let backend_id = cfg.backend_identity_key(root);
    let mut remote_by_path: HashMap<String, (String, Option<String>, String)> = HashMap::new();
    if let Some(d) = db {
        if d.remote_matches_backend(&backend_id) {
            if let Ok(all) = d.load_all_remotes() {
                for r in all {
                    if let Some(p) = r.rel_path {
                        remote_by_path.insert(p, (r.object_key, r.storage_class, r.sha256));
                    }
                }
            }
            if let Ok(mirrors) = d.load_all_mirrors() {
                for m in mirrors {
                    remote_by_path
                        .entry(m.rel_path)
                        .or_insert((m.object_key, m.storage_class, m.sha256));
                }
            }
        }
    }
    let mut items = Vec::with_capacity(rep.items.len());
    for it in &rep.items {
        let (key, sc, indexed_sha) = remote_by_path
            .get(&it.path)
            .map(|(k, sc, sha)| (Some(k.clone()), sc.clone(), Some(sha.clone())))
            .unwrap_or((None, None, None));
        let (expected_sha, actual_sha, verified, status, detail) = if it.status == "present" {
            let stub_verified = it
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("sha256 verified"));
            let local_sha = it
                .sha256
                .clone()
                .or_else(|| crate::hash::sha256_path(&root.join(&it.path), 1 << 20).ok());
            let expected = if stub_verified {
                it.sha256.clone().or(indexed_sha)
            } else {
                indexed_sha
            };
            match (&expected, &local_sha) {
                (Some(exp), Some(act)) if exp == act => (
                    expected,
                    local_sha,
                    true,
                    "present".to_string(),
                    it.detail.clone(),
                ),
                (Some(_), Some(_)) => (
                    expected,
                    local_sha,
                    false,
                    "modified".to_string(),
                    Some("local file sha256 differs from expected indexed/remote sha256".to_string()),
                ),
                (None, Some(_)) => (
                    None,
                    local_sha,
                    false,
                    "present".to_string(),
                    Some("no indexed/remote sha256 available to verify present local file".to_string()),
                ),
                _ => (expected, local_sha, false, it.status.clone(), it.detail.clone()),
            }
        } else {
            let v = it.status == "restored" && it.sha256.is_some();
            (
                it.sha256.clone(),
                it.sha256.clone(),
                v,
                it.status.clone(),
                it.detail.clone(),
            )
        };
        items.push(RestoreReceiptItem {
            path: it.path.clone(),
            destination: root.join(&it.path).display().to_string(),
            key,
            bytes: it.bytes,
            expected_sha256: expected_sha,
            sha256: actual_sha,
            storage_class: sc,
            status,
            verified,
            detail,
        });
    }
    finalize_restore_receipt(
        rep.drive.clone(),
        cfg.backend.bucket.clone(),
        explicit_manifest_sha256,
        items,
    )
}

/// Write a `RestoreReceipt` atomically using descriptor-pinned no-follow traversal.
pub fn write_receipt_atomic(path: &Path, receipt: &RestoreReceipt) -> Result<()> {
    let mut text = serde_json::to_string_pretty(receipt)?;
    text.push('\n');
    write_file_atomic_nofollow(path, text.as_bytes())
}

/// Check whether a local stub has an optional `manifest_sha256` embedded.
#[allow(dead_code)]
pub fn stub_manifest_sha256(stub_path: &Path) -> Option<String> {
    OffloadStub::read(stub_path).and_then(|s| s.manifest_sha256)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManifestDiffItem {
    pub kind: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<ManifestEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<ManifestEntry>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ManifestDiffReport {
    pub kind: String,
    pub version: u32,
    pub old_source: String,
    pub new_source: String,
    pub old_manifest_sha256: String,
    pub new_manifest_sha256: String,
    pub identical: bool,
    pub filtered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub added_count: usize,
    pub changed_count: usize,
    pub removed_count: usize,
    pub total_changes: usize,
    pub count: usize,
    pub diff_sha256: String,
    pub changes: Vec<ManifestDiffItem>,
}

#[derive(Clone, Debug, Default)]
pub struct ManifestDiffOptions {
    pub old_from_remote: bool,
    pub new_from_remote: bool,
    pub old_expected_sha256: Option<String>,
    pub new_expected_sha256: Option<String>,
    pub prefix: Option<String>,
    pub after: Option<String>,
    pub limit: Option<usize>,
}

fn manifest_entry_changed(old: &ManifestEntry, new: &ManifestEntry) -> bool {
    old.sha256 != new.sha256
        || old.bytes != new.bytes
        || old.key != new.key
        || old.encoding != new.encoding
        || old.member != new.member
        || old.pack_offset != new.pack_offset
        || old.pack_length != new.pack_length
        || old.pack_codec != new.pack_codec
        || old.storage_class != new.storage_class
}

fn matches_component_prefix(path: &str, prefix: &str) -> bool {
    let pfx = prefix.trim().trim_start_matches("./").trim_end_matches('/');
    has_component_prefix(path, pfx)
}

/// Strictly read-only deterministic delta between two verified manifests (local or remote).
/// Uses the shared content-addressed manifest cache when remote digests are pinned so swarm
/// agents catch up on bounded deltas without re-fetching full snapshots or keeping per-agent state.
pub async fn diff_manifests(
    root: &Path,
    cfg: &SwapConfig,
    old_source: &str,
    new_source: &str,
    opts: &ManifestDiffOptions,
) -> Result<ManifestDiffReport> {
    let _read_lock = acquire_read_lock(root, cfg);
    let (old_parsed, new_parsed) = tokio::try_join!(
        load_and_parse_manifest(
            root,
            cfg,
            old_source,
            opts.old_from_remote,
            opts.old_expected_sha256.as_deref(),
        ),
        load_and_parse_manifest(
            root,
            cfg,
            new_source,
            opts.new_from_remote,
            opts.new_expected_sha256.as_deref(),
        ),
    )?;
    if !old_parsed.issues.is_empty() {
        return Err(SwapError::refused(format!(
            "old manifest verification failed: {}",
            old_parsed.issues.join("; ")
        )));
    }
    if !new_parsed.issues.is_empty() {
        return Err(SwapError::refused(format!(
            "new manifest verification failed: {}",
            new_parsed.issues.join("; ")
        )));
    }

    let norm_pfx = opts
        .prefix
        .as_deref()
        .map(|s| s.trim().trim_start_matches("./").trim_end_matches('/'))
        .filter(|s| !s.is_empty());
    let after = opts
        .after
        .as_deref()
        .map(|s| s.trim().trim_start_matches("./"))
        .filter(|s| !s.is_empty());
    let filtered = norm_pfx.is_some() || after.is_some() || opts.limit.is_some();

    let mut all_changes: Vec<ManifestDiffItem> = Vec::new();
    let mut added_count = 0usize;
    let mut changed_count = 0usize;
    let mut removed_count = 0usize;

    let identical = old_parsed.computed_sha256 == new_parsed.computed_sha256;
    if !identical {
        let mut oi = 0usize;
        let mut ni = 0usize;
        let old_e = &old_parsed.entries;
        let new_e = &new_parsed.entries;
        while oi < old_e.len() || ni < new_e.len() {
            match (old_e.get(oi), new_e.get(ni)) {
                (Some(o), Some(n)) => match o.path.cmp(&n.path) {
                    std::cmp::Ordering::Less => {
                        if norm_pfx.map(|p| matches_component_prefix(&o.path, p)).unwrap_or(true) {
                            removed_count += 1;
                            if after.map(|c| o.path.as_str() > c).unwrap_or(true) {
                                all_changes.push(ManifestDiffItem {
                                    kind: "removed".into(),
                                    path: o.path.clone(),
                                    old_sha256: Some(o.sha256.clone()),
                                    new_sha256: None,
                                    old_bytes: Some(o.bytes),
                                    new_bytes: None,
                                    old_key: Some(o.key.clone()),
                                    new_key: None,
                                    storage_class: o.storage_class.clone(),
                                    entry: None,
                                    previous: Some(o.clone()),
                                });
                            }
                        }
                        oi += 1;
                    }
                    std::cmp::Ordering::Greater => {
                        if norm_pfx.map(|p| matches_component_prefix(&n.path, p)).unwrap_or(true) {
                            added_count += 1;
                            if after.map(|c| n.path.as_str() > c).unwrap_or(true) {
                                all_changes.push(ManifestDiffItem {
                                    kind: "added".into(),
                                    path: n.path.clone(),
                                    old_sha256: None,
                                    new_sha256: Some(n.sha256.clone()),
                                    old_bytes: None,
                                    new_bytes: Some(n.bytes),
                                    old_key: None,
                                    new_key: Some(n.key.clone()),
                                    storage_class: n.storage_class.clone(),
                                    entry: Some(n.clone()),
                                    previous: None,
                                });
                            }
                        }
                        ni += 1;
                    }
                    std::cmp::Ordering::Equal => {
                        if manifest_entry_changed(o, n)
                            && norm_pfx.map(|p| matches_component_prefix(&n.path, p)).unwrap_or(true)
                        {
                            changed_count += 1;
                            if after.map(|c| n.path.as_str() > c).unwrap_or(true) {
                                all_changes.push(ManifestDiffItem {
                                    kind: "changed".into(),
                                    path: n.path.clone(),
                                    old_sha256: Some(o.sha256.clone()),
                                    new_sha256: Some(n.sha256.clone()),
                                    old_bytes: Some(o.bytes),
                                    new_bytes: Some(n.bytes),
                                    old_key: Some(o.key.clone()),
                                    new_key: Some(n.key.clone()),
                                    storage_class: n.storage_class.clone(),
                                    entry: Some(n.clone()),
                                    previous: Some(o.clone()),
                                });
                            }
                        }
                        oi += 1;
                        ni += 1;
                    }
                },
                (Some(o), None) => {
                    if norm_pfx.map(|p| matches_component_prefix(&o.path, p)).unwrap_or(true) {
                        removed_count += 1;
                        if after.map(|c| o.path.as_str() > c).unwrap_or(true) {
                            all_changes.push(ManifestDiffItem {
                                kind: "removed".into(),
                                path: o.path.clone(),
                                old_sha256: Some(o.sha256.clone()),
                                new_sha256: None,
                                old_bytes: Some(o.bytes),
                                new_bytes: None,
                                old_key: Some(o.key.clone()),
                                new_key: None,
                                storage_class: o.storage_class.clone(),
                                entry: None,
                                previous: Some(o.clone()),
                            });
                        }
                    }
                    oi += 1;
                }
                (None, Some(n)) => {
                    if norm_pfx.map(|p| matches_component_prefix(&n.path, p)).unwrap_or(true) {
                        added_count += 1;
                        if after.map(|c| n.path.as_str() > c).unwrap_or(true) {
                            all_changes.push(ManifestDiffItem {
                                kind: "added".into(),
                                path: n.path.clone(),
                                old_sha256: None,
                                new_sha256: Some(n.sha256.clone()),
                                old_bytes: None,
                                new_bytes: Some(n.bytes),
                                old_key: None,
                                new_key: Some(n.key.clone()),
                                storage_class: n.storage_class.clone(),
                                entry: Some(n.clone()),
                                previous: None,
                            });
                        }
                    }
                    ni += 1;
                }
                (None, None) => break,
            }
        }
    }

    let total_changes = added_count + changed_count + removed_count;
    let mut next_cursor = None;
    if let Some(lim) = opts.limit {
        if all_changes.len() > lim {
            all_changes.truncate(lim);
            next_cursor = all_changes.last().map(|c| c.path.clone());
        }
    }
    let count = all_changes.len();
    let digest_body = serde_json::json!({
        "kind": "swapdrive_manifest_diff",
        "version": 1,
        "old_manifest_sha256": old_parsed.computed_sha256,
        "new_manifest_sha256": new_parsed.computed_sha256,
        "prefix": norm_pfx,
        "after": after,
        "limit": opts.limit,
        "changes": all_changes,
    });
    let diff_sha256 = sha256_canonical_json(&digest_body)?;

    Ok(ManifestDiffReport {
        kind: "swapdrive_manifest_diff".into(),
        version: 1,
        old_source: old_source.to_string(),
        new_source: new_source.to_string(),
        old_manifest_sha256: old_parsed.computed_sha256,
        new_manifest_sha256: new_parsed.computed_sha256,
        identical,
        filtered,
        next_cursor,
        added_count,
        changed_count,
        removed_count,
        total_changes,
        count,
        diff_sha256,
        changes: all_changes,
    })
}

/// Strict authoritative remote object-key validator shared by `archive put --key`,
/// `validate_stub_restore_target`, `evict_batch_inner`, `manifest verify/view/pull`, and `url`.
/// Refuses empty keys, leading `/` or `./`, backslashes, control chars, `..`/`.`/empty segments,
/// Windows drive-letter prefixes (`C:/...`, `c:x`), and colon-terminated drive segments (`x:`, `ab:/c`).
pub(crate) fn validate_strict_remote_key(key: &str) -> Result<String> {
    if key.contains('\\') || key.chars().any(crate::apfs::is_unsafe_control_or_bidi) {
        return Err(SwapError::refused(format!(
            "invalid remote key {key:?}: control characters, bidi overrides, and backslashes are refused"
        )));
    }
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err(SwapError::refused("remote key must not be empty"));
    }
    if trimmed.starts_with('/') || crate::apfs::has_windows_drive_prefix(trimmed) {
        return Err(SwapError::refused(format!(
            "invalid remote key {trimmed:?}: must be a clean relative object key without drive-letter prefix"
        )));
    }
    for (idx, seg) in trimmed.split('/').enumerate() {
        let colon_drive = idx == 0 && seg.ends_with(':');
        if seg.is_empty() || seg == "." || seg == ".." || colon_drive {
            return Err(SwapError::refused(format!(
                "invalid remote key {trimmed:?}: empty, drive-prefix, or traversal path component"
            )));
        }
    }
    Ok(trimmed.to_string())
}

pub(crate) fn validate_remote_key_override(key: &str) -> Result<String> {
    if key.contains('\\') || key.chars().any(crate::apfs::is_unsafe_control_or_bidi) {
        return Err(SwapError::refused(format!(
            "invalid --key {key:?}: control characters, bidi overrides, and backslashes are refused"
        )));
    }
    if key.trim().is_empty() {
        return Err(SwapError::refused("--key must not be empty"));
    }
    validate_strict_remote_key(key)
}

pub(crate) fn validate_logical_rel_path(rel: &str) -> Result<String> {
    if rel.contains('\\') || rel.chars().any(crate::apfs::is_unsafe_control_or_bidi) {
        return Err(SwapError::refused(format!(
            "invalid logical path {rel:?}: control characters, bidi overrides, and backslashes are refused"
        )));
    }
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return Err(SwapError::refused("logical path must not be empty"));
    }
    if trimmed.starts_with('/') {
        return Err(SwapError::refused(format!(
            "invalid logical path {trimmed:?}"
        )));
    }
    let mut parts = Vec::new();
    for (idx, seg) in trimmed.split('/').enumerate() {
        let is_win_drive = idx == 0
            && ((seg.len() >= 2
                && seg.as_bytes()[0].is_ascii_alphabetic()
                && seg.as_bytes()[1] == b':')
                || seg.ends_with(':'));
        if seg.is_empty() || seg == "." || seg == ".." || is_win_drive {
            return Err(SwapError::refused(format!(
                "invalid logical path {trimmed:?}: empty, drive-prefix, or traversal component"
            )));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

fn check_secret_name(cfg: &SwapConfig, rel_or_name: &str) -> Result<()> {
    let re = Regex::new(&cfg.scan.secret_name_regex).context("invalid scan.secret_name_regex")?;
    if re.is_match(rel_or_name) {
        return Err(SwapError::refused(format!(
            "refused secret-like path {rel_or_name:?} (matches scan.secret_name_regex)"
        )));
    }
    for seg in rel_or_name.split('/') {
        if !seg.is_empty() && re.is_match(seg) {
            return Err(SwapError::refused(format!(
                "refused secret-like filename {seg:?} (matches scan.secret_name_regex)"
            )));
        }
    }
    Ok(())
}

fn resolve_input_file_nofollow(root: &Path, input: &Path) -> Result<(File, PathBuf, Option<String>)> {
    use std::path::Component;
    let raw_input = input.to_string_lossy();
    if raw_input.contains('\\')
        || raw_input
            .chars()
            .any(crate::apfs::is_unsafe_control_or_bidi)
    {
        return Err(SwapError::refused(format!(
            "input path {raw_input:?} contains backslashes, control characters, or bidi overrides which are refused"
        )));
    }
    for comp in input.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(SwapError::refused(format!(
                "input path {raw_input:?} contains parent traversal ('..' is refused)"
            )));
        }
    }
    let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let candidate = if input.is_absolute() {
        input.to_path_buf()
    } else if fs::symlink_metadata(root.join(input)).is_ok() {
        root.join(input)
    } else if fs::symlink_metadata(input).is_ok() {
        std::env::current_dir()?.join(input)
    } else {
        root.join(input)
    };
    let (file, clean_path) = open_file_nofollow_walk(&candidate)?;
    let rel_inside = clean_path
        .parent()
        .and_then(|p| p.canonicalize().ok())
        .and_then(|canon_parent| {
            let fname = clean_path.file_name()?;
            let full = canon_parent.join(fname);
            full.strip_prefix(&canon_root)
                .ok()
                .map(|rel| rel.to_string_lossy().into_owned())
        })
        .filter(|r| !r.is_empty());
    if let Some(ref rel) = rel_inside {
        if crate::apfs::has_invalid_rel_chars(rel) {
            return Err(SwapError::refused(format!(
                "input path {rel:?} contains backslashes, control characters, or bidi overrides which are refused"
            )));
        }
        if safe_rel_path(root, rel).is_none() {
            return Err(SwapError::refused(format!(
                "input path traverses a symlink inside drive root: {rel:?}"
            )));
        }
    }
    Ok((file, clean_path, rel_inside))
}

#[derive(Clone, Debug, Default)]
pub struct ArchivePutOptions {
    pub key_override: Option<String>,
    pub logical_path: Option<String>,
    pub storage_class: Option<StorageClass>,
    pub create_only: bool,
    pub execute: bool,
    pub no_index: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ArchivePutReceipt {
    pub kind: String,
    pub version: u32,
    pub drive: String,
    pub bucket: String,
    pub execute: bool,
    pub logical_path: String,
    pub key: String,
    pub bytes: u64,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    pub storage_class: String,
    pub create_only: bool,
    pub conflict_policy: String,
    pub already_existed: bool,
    pub verify_mode: String,
    pub indexed: bool,
    pub elapsed_ms: f64,
}

/// 1-RTT single-file immutable publish with zero repository walk and zero `lsof` scan.
/// Enforces STOP, symlink refusal, secret filename/content filters, SQLite refusal,
/// conditional-create (`If-None-Match: *`), storage class, and optional WAL + SQLite indexing.
pub async fn archive_put_single(
    root: &Path,
    cfg: &SwapConfig,
    file_path: &Path,
    opts: &ArchivePutOptions,
) -> Result<ArchivePutReceipt> {
    let t0 = std::time::Instant::now();
    if opts.execute && cfg.is_stop_present(root) {
        return Err(SwapError::stopped(format!(
            "STOP file is present at {}; refusing archive put",
            cfg.stop_file_display()
        )));
    }

    let (mut f, abs_path, inside_rel) = resolve_input_file_nofollow(root, file_path)?;
    if let Some(ref rel) = inside_rel {
        if crate::ops::is_protected_control_path(root, cfg, rel) {
            return Err(SwapError::refused(format!(
                "refusing archive put on protected control/metadata path: {rel}"
            )));
        }
    } else if crate::ops::is_unconditionally_protected_output_path(
        &abs_path,
        Some(&cfg.drive.stub_suffix),
    ) {
        return Err(SwapError::refused(format!(
            "refusing archive put on protected control/metadata or stub path: {}",
            abs_path.display()
        )));
    }
    let logical_path = if let Some(ref lp) = opts.logical_path {
        validate_logical_rel_path(lp)?
    } else if let Some(ref rel) = inside_rel {
        validate_logical_rel_path(rel)?
    } else {
        let fname = abs_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| SwapError::invalid_arg("input file has no valid UTF-8 filename"))?;
        validate_logical_rel_path(fname)?
    };
    if crate::ops::is_protected_control_path(root, cfg, &logical_path) {
        return Err(SwapError::refused(format!(
            "refusing archive put with protected control/metadata logical_path: {logical_path}"
        )));
    }
    check_secret_name(cfg, &logical_path)?;
    if let Some(fname) = abs_path.file_name().and_then(|s| s.to_str()) {
        check_secret_name(cfg, fname)?;
    }

    let md = f.metadata()?;
    if !md.is_file() {
        return Err(SwapError::refused(format!(
            "input path is not a regular file: {}",
            abs_path.display()
        )));
    }
    let bytes = md.len();
    let file_mtime_ns = mtime_ns(&md);
    let file_mode = md.permissions().mode() & 0o7777;
    let buf_bytes = cfg.hash.buffer_bytes.as_u64().clamp(64 << 10, 8 << 20) as usize;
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
    let secret_scan_max = cfg.scan.secret_content_scan_max_bytes.as_usize();
    let compute_b3 = cfg.hash.algorithm == crate::config::HashAlgorithm::Blake3;
    let hashed = hash_reader_full_fast(
        &mut f,
        buf_bytes,
        compute_b3,
        secret_scan,
        secret_scan_max,
    )?;
    if hashed.has_secret {
        return Err(SwapError::refused(format!(
            "refused file {}: matched scan.secret_content_regex",
            abs_path.display()
        )));
    }
    if cfg.scan.skip_sqlite && hashed.is_sqlite {
        return Err(SwapError::refused(format!(
            "refused live SQLite file {}: use `swapdrive archive snapshot-sqlite` for a consistent point-in-time snapshot",
            abs_path.display()
        )));
    }

    let policy_guard = Guard::build_with_open(root, cfg, &[], false)?;
    let create_only = opts.create_only
        || cfg.layout.write_mode == WriteMode::CreateOnly
        || policy_guard.is_immutable_for(root, &logical_path, bytes);
    if create_only
        && (cfg.backend.kind == BackendKind::Gdrive
            || cfg.transfer.engine == TransferEngine::Rclone)
    {
        return Err(SwapError::refused(
            "create_only / immutable conditional-create is only supported on native S3/R2/local backends (not gdrive or rclone)",
        ));
    }
    let storage_class = opts.storage_class.unwrap_or_else(|| {
        policy_guard.storage_class_for(root, &logical_path, bytes, cfg.backend.storage_class)
    });

    let (key, is_cas_key) = if let Some(ref k) = opts.key_override {
        let clean = validate_remote_key_override(k)?;
        let cas = cfg.layout.mode == LayoutMode::Cas && clean.contains(&hashed.sha256);
        (clean, cas)
    } else {
        let computed = validate_strict_remote_key(&remote_key_for(cfg, &logical_path, &hashed.sha256))?;
        let cas = cfg.layout.mode == LayoutMode::Cas;
        (computed, cas)
    };

    let conflict_policy = if !create_only {
        ConflictPolicy::Overwrite
    } else if is_cas_key && opts.key_override.is_none() {
        ConflictPolicy::VerifyCasIdempotent
    } else {
        ConflictPolicy::FailConflict
    };
    let conflict_policy_label = match conflict_policy {
        ConflictPolicy::Overwrite => "overwrite",
        ConflictPolicy::VerifyCasIdempotent => "verify_cas_idempotent",
        ConflictPolicy::FailConflict => "fail_conflict",
    };

    if !opts.execute {
        return Ok(ArchivePutReceipt {
            kind: "swapdrive_archive_put_receipt".into(),
            version: 1,
            drive: cfg.drive.name.clone(),
            bucket: cfg.backend.bucket.clone(),
            execute: false,
            logical_path,
            key,
            bytes,
            sha256: hashed.sha256,
            blake3: hashed.blake3,
            storage_class: storage_class.as_s3_str().into(),
            create_only,
            conflict_policy: conflict_policy_label.into(),
            already_existed: false,
            verify_mode: "dry_run".into(),
            indexed: false,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    let _write_lock = if !opts.no_index {
        Some(acquire_write_lease(root, cfg, "archive-put", &logical_path)?)
    } else {
        None
    };

    let client = RemoteClient::connect_rw(root, cfg)?;
    let journal_path = cfg.journal_file_path(root);
    let tx_id = format!("aput-{}", &Uuid::new_v4().simple().to_string()[..12]);
    if !opts.no_index {
        let intent_member = UploadIntentMember {
            rel_path: logical_path.clone(),
            sha256: hashed.sha256.clone(),
            blake3: hashed.blake3.clone(),
            bytes,
            encoding: "identity".into(),
            member: None,
            pack_sha256: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
        };
        append_journal(
            &journal_path,
            &serde_json::json!({
                "at": now_iso(),
                "op": "upload-intent",
                "tx_id": tx_id,
                "object_key": key,
                "expected_stored_bytes": bytes,
                "conflict_policy": conflict_policy_label,
                "is_cas_key": is_cas_key && opts.key_override.is_none(),
                "members": [intent_member],
            }),
        )?;
    }

    let ctype = content_type_for(cfg, &logical_path);
    let single_thresh = client.effective_tuning().multipart_threshold_bytes;
    let put_res = if bytes < single_thresh || bytes == 0 {
        f.seek(SeekFrom::Start(0))?;
        let mut buf = Vec::with_capacity(bytes as usize);
        f.read_to_end(&mut buf)?;
        let recheck_sha = hex::encode(Sha256::digest(&buf));
        if buf.len() as u64 != bytes || !recheck_sha.eq_ignore_ascii_case(&hashed.sha256) {
            Err(SwapError::remote(format!(
                "put {key}: file content changed before upload (sha256 mismatch)"
            )))
        } else {
            client
                .put_bytes_with_spec(
                    bytes::Bytes::from(buf),
                    &key,
                    &hashed.sha256,
                    &ctype,
                    UploadSpec {
                        pinned_profile: None,
                        conflict_policy,
                        storage_class,
                    },
                )
                .await
        }
    } else {
        client
            .put_file_with_spec(
                &abs_path,
                &key,
                &hashed.sha256,
                bytes,
                &ctype,
                UploadSpec {
                    pinned_profile: None,
                    conflict_policy,
                    storage_class,
                },
            )
            .await
    };

    let receipt = match put_res {
        Ok(r) => r,
        Err(e) => {
            if !opts.no_index {
                let is_conflict =
                    matches!(e.downcast_ref::<SwapError>(), Some(SwapError::Conflict(_)));
                if is_conflict || e.to_string().contains("file size changed before upload") {
                    let _ = append_journal(
                        &journal_path,
                        &serde_json::json!({
                            "at": now_iso(),
                            "op": "upload-abort",
                            "tx_id": tx_id,
                            "object_key": key,
                            "reason": e.to_string(),
                        }),
                    );
                }
            }
            return Err(e);
        }
    };

    let mut indexed = false;
    if !opts.no_index {
        let ts = now_iso();
        let mut db = StateDb::open(&cfg.state_dir_path(root))?;
        let rrec = RemoteRecord {
            object_key: key.clone(),
            rel_path: Some(logical_path.clone()),
            sha256: hashed.sha256.clone(),
            blake3: hashed.blake3.clone(),
            bytes,
            stored_bytes: receipt.bytes,
            encoding: "identity".into(),
            member: None,
            pack_sha256: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
            gdrive_profile: receipt.gdrive_profile.clone(),
            storage_class: receipt
                .storage_class
                .clone()
                .or_else(|| Some(storage_class.as_s3_str().into())),
            verified_at: ts.clone(),
            verify_mode: receipt.verified_mode.clone(),
        };
        let mrec = MirrorRecord {
            rel_path: logical_path.clone(),
            sha256: hashed.sha256.clone(),
            bytes,
            mtime_ns: file_mtime_ns,
            mode: file_mode,
            object_key: key.clone(),
            encoding: "identity".into(),
            member: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
            gdrive_profile: receipt.gdrive_profile.clone(),
            storage_class: rrec.storage_class.clone(),
            synced_at: ts.clone(),
        };
        db.prepare_remote_backend(&cfg.backend_identity_key(root))?;
        db.upsert_remotes(&[rrec])?;
        db.upsert_mirrors(&[mrec])?;
        append_journal(
            &journal_path,
            &serde_json::json!({
                "at": ts,
                "op": "upload-commit",
                "tx_id": tx_id,
                "object_key": key,
            }),
        )?;
        indexed = true;
    }

    Ok(ArchivePutReceipt {
        kind: "swapdrive_archive_put_receipt".into(),
        version: 1,
        drive: cfg.drive.name.clone(),
        bucket: cfg.backend.bucket.clone(),
        execute: true,
        logical_path,
        key,
        bytes: receipt.bytes,
        sha256: hashed.sha256,
        blake3: hashed.blake3,
        storage_class: receipt
            .storage_class
            .unwrap_or_else(|| storage_class.as_s3_str().into()),
        create_only,
        conflict_policy: conflict_policy_label.into(),
        already_existed: receipt.already_existed,
        verify_mode: receipt.verified_mode,
        indexed,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[derive(Clone, Debug, Default)]
pub struct SqliteSnapshotOptions {
    pub out_path: Option<PathBuf>,
    pub compress: bool,
    pub publish: bool,
    pub key_override: Option<String>,
    pub logical_path: Option<String>,
    pub storage_class: Option<StorageClass>,
    pub create_only: bool,
    pub execute: bool,
    pub no_index: bool,
    pub force: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct SqliteSnapshotReceipt {
    pub kind: String,
    pub version: u32,
    pub drive: String,
    pub bucket: String,
    pub execute: bool,
    pub source_path: String,
    pub compressed: bool,
    pub quick_check_ok: bool,
    pub raw_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_sqlite_sha256: Option<String>,
    pub stored_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    pub published: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logical_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    pub create_only: bool,
    pub already_existed: bool,
    pub verify_mode: String,
    pub indexed: bool,
    pub elapsed_ms: f64,
}

/// Produce a consistent, compacted point-in-time snapshot of a live SQLite database using
/// read-only `VACUUM INTO`, verify `PRAGMA quick_check == "ok"`, optionally compress with zstd,
/// write `--out` atomically, and/or publish immutably to the configured remote bucket.
pub async fn archive_snapshot_sqlite(
    root: &Path,
    cfg: &SwapConfig,
    db_path: &Path,
    opts: &SqliteSnapshotOptions,
) -> Result<SqliteSnapshotReceipt> {
    let t0 = std::time::Instant::now();
    if opts.out_path.is_none() && !opts.publish {
        return Err(SwapError::refused(
            "snapshot-sqlite requires --out <path>, --publish, or both",
        ));
    }
    if let Some(ref out_p) = opts.out_path {
        if crate::ops::is_protected_output_path(root, cfg, out_p) {
            return Err(SwapError::refused(format!(
                "refusing snapshot-sqlite --out on protected control/metadata path: {}",
                out_p.display()
            )));
        }
        crate::ops::check_output_file_writable(
            out_p,
            opts.force,
            "snapshot-sqlite --out",
            Some(&cfg.drive.stub_suffix),
        )?;
    }
    if opts.execute && cfg.is_stop_present(root) {
        return Err(SwapError::stopped(format!(
            "STOP file is present at {}; refusing snapshot-sqlite",
            cfg.stop_file_display()
        )));
    }

    let (mut header_f, abs_src, src_rel) = resolve_input_file_nofollow(root, db_path)?;
    if let Some(ref rel) = src_rel {
        if crate::ops::is_protected_control_path(root, cfg, rel) {
            return Err(SwapError::refused(format!(
                "refusing snapshot-sqlite on protected control/metadata path: {rel}"
            )));
        }
    } else if crate::ops::is_unconditionally_protected_output_path(
        &abs_src,
        Some(&cfg.drive.stub_suffix),
    ) {
        return Err(SwapError::refused(format!(
            "refusing snapshot-sqlite on protected control/metadata path: {}",
            abs_src.display()
        )));
    }
    let src_md = header_f.metadata()?;
    let src_bytes = src_md.len();
    let mut magic = [0u8; 16];
    if src_bytes < 16 || header_f.read_exact(&mut magic).is_err() || &magic != SQLITE_MAGIC {
        return Err(SwapError::refused(format!(
            "source file {} is not a SQLite 3 database",
            abs_src.display()
        )));
    }
    drop(header_f);

    let create_only = opts.create_only || cfg.layout.write_mode == WriteMode::CreateOnly;
    if opts.publish
        && create_only
        && (cfg.backend.kind == BackendKind::Gdrive
            || cfg.transfer.engine == TransferEngine::Rclone)
    {
        return Err(SwapError::refused(
            "create_only / immutable conditional-create is only supported on native S3/R2/local backends (not gdrive or rclone)",
        ));
    }
    if let Some(ref lp) = opts.logical_path {
        let clean_lp = validate_logical_rel_path(lp)?;
        if crate::ops::is_protected_control_path(root, cfg, &clean_lp) {
            return Err(SwapError::refused(format!(
                "refusing snapshot-sqlite with protected control/metadata logical_path: {clean_lp}"
            )));
        }
        check_secret_name(cfg, &clean_lp)?;
    }
    if let Some(ref k) = opts.key_override {
        validate_remote_key_override(k)?;
    }

    let storage_class = opts.storage_class.unwrap_or(cfg.backend.storage_class);
    if !opts.execute {
        return Ok(SqliteSnapshotReceipt {
            kind: "swapdrive_sqlite_snapshot_receipt".into(),
            version: 1,
            drive: cfg.drive.name.clone(),
            bucket: cfg.backend.bucket.clone(),
            execute: false,
            source_path: abs_src.display().to_string(),
            compressed: opts.compress,
            quick_check_ok: false,
            raw_bytes: src_bytes,
            raw_sqlite_sha256: None,
            stored_bytes: src_bytes,
            stored_sha256: None,
            blake3: None,
            output_path: opts.out_path.as_ref().map(|p| p.display().to_string()),
            published: false,
            logical_path: opts.logical_path.clone(),
            key: opts.key_override.clone(),
            storage_class: opts.publish.then(|| storage_class.as_s3_str().into()),
            create_only,
            already_existed: false,
            verify_mode: "dry_run".into(),
            indexed: false,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    let work_dir = cfg.state_dir_path(root).join(format!(
        "sqlite-snap-{}-{}",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    ensure_directory_nofollow(&work_dir)?;

    let res = archive_snapshot_sqlite_inner(root, cfg, &abs_src, &work_dir, opts, create_only, storage_class, t0).await;
    let _ = fs::remove_dir_all(&work_dir);
    res
}

#[allow(clippy::too_many_arguments)]
async fn archive_snapshot_sqlite_inner(
    root: &Path,
    cfg: &SwapConfig,
    abs_src: &Path,
    work_dir: &Path,
    opts: &SqliteSnapshotOptions,
    create_only: bool,
    storage_class: StorageClass,
    t0: std::time::Instant,
) -> Result<SqliteSnapshotReceipt> {
    let raw_snap = work_dir.join("snapshot.sqlite");
    let src_for_vac = abs_src.to_path_buf();
    let dst_for_vac = raw_snap.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let conn = Connection::open_with_flags(
            &src_for_vac,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| {
            format!(
                "failed opening SQLite database read-only: {}",
                src_for_vac.display()
            )
        })?;
        conn.busy_timeout(Duration::from_secs(30))?;
        let dst_str = dst_for_vac
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF8 snapshot work path"))?;
        conn.execute("VACUUM INTO ?1", rusqlite::params![dst_str])
            .with_context(|| {
                format!(
                    "VACUUM INTO failed on {} (if source is WAL without -shm, checkpoint or open once first)",
                    src_for_vac.display()
                )
            })?;
        drop(conn);

        let verify_conn = Connection::open_with_flags(
            &dst_for_vac,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let mut stmt = verify_conn.prepare("PRAGMA quick_check")?;
        let checks: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if checks != ["ok"] {
            return Err(SwapError::refused(format!(
                "SQLite snapshot failed PRAGMA quick_check: {checks:?}"
            )));
        }
        Ok(())
    })
    .await??;

    let buf_bytes = cfg.hash.buffer_bytes.as_u64().clamp(64 << 10, 8 << 20) as usize;
    let secret_content_re =
        crate::config::compile_secret_content_regex(&cfg.scan.secret_content_regex)?;
    let secret_scan_max = cfg.scan.secret_content_scan_max_bytes.as_usize();
    let compute_b3 = cfg.hash.algorithm == crate::config::HashAlgorithm::Blake3;

    let mut raw_f = open_nofollow_readonly(&raw_snap)?;
    let raw_bytes = raw_f.metadata()?.len();
    let raw_hashed = hash_reader_full(
        &mut raw_f,
        buf_bytes,
        compute_b3 && !opts.compress,
        Some(&secret_content_re),
        secret_scan_max,
    )?;
    if raw_hashed.has_secret {
        return Err(SwapError::refused(
            "refused SQLite snapshot: content matched scan.secret_content_regex",
        ));
    }
    drop(raw_f);

    let (artifact_path, stored_bytes, stored_sha256, blake3) = if opts.compress {
        let zst_path = work_dir.join("snapshot.sqlite.zst");
        let r_in = raw_snap.clone();
        let z_out = zst_path.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut src_f = open_nofollow_readonly(&r_in)?;
            let mut dst_f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&z_out)?;
            zstd::stream::copy_encode(&mut src_f, &mut dst_f, 3)?;
            dst_f.flush()?;
            dst_f.sync_all()?;
            Ok(())
        })
        .await??;
        let mut zf = open_nofollow_readonly(&zst_path)?;
        let zbytes = zf.metadata()?.len();
        let zhash = hash_reader_full(&mut zf, buf_bytes, compute_b3, None, 0)?;
        (zst_path, zbytes, zhash.sha256, zhash.blake3)
    } else {
        (raw_snap, raw_bytes, raw_hashed.sha256.clone(), raw_hashed.blake3)
    };

    let mut output_path = None;
    if let Some(ref out_p) = opts.out_path {
        let resolved_out = if out_p.is_absolute() {
            out_p.clone()
        } else {
            std::env::current_dir()?.join(out_p)
        };
        copy_file_atomic_nofollow(&artifact_path, &resolved_out)?;
        output_path = Some(resolved_out.display().to_string());
    }

    if !opts.publish {
        return Ok(SqliteSnapshotReceipt {
            kind: "swapdrive_sqlite_snapshot_receipt".into(),
            version: 1,
            drive: cfg.drive.name.clone(),
            bucket: cfg.backend.bucket.clone(),
            execute: true,
            source_path: abs_src.display().to_string(),
            compressed: opts.compress,
            quick_check_ok: true,
            raw_bytes,
            raw_sqlite_sha256: Some(raw_hashed.sha256),
            stored_bytes,
            stored_sha256: Some(stored_sha256),
            blake3,
            output_path,
            published: false,
            logical_path: None,
            key: None,
            storage_class: None,
            create_only,
            already_existed: false,
            verify_mode: "local_only".into(),
            indexed: false,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    let logical_path = if let Some(ref lp) = opts.logical_path {
        validate_logical_rel_path(lp)?
    } else {
        let stem = abs_src
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("db")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect::<String>();
        let ext = if opts.compress { "sqlite.zst" } else { "sqlite" };
        format!(
            "snapshots/{}-{}.{}",
            if stem.is_empty() { "db" } else { &stem },
            &raw_hashed.sha256[..12],
            ext
        )
    };
    check_secret_name(cfg, &logical_path)?;

    let policy_guard = Guard::build_with_open(root, cfg, &[], false)?;
    let eff_create_only = create_only || policy_guard.is_immutable_for(root, &logical_path, stored_bytes);
    let eff_storage_class = opts.storage_class.unwrap_or_else(|| {
        policy_guard.storage_class_for(root, &logical_path, stored_bytes, storage_class)
    });
    let (key, is_cas_key) = if let Some(ref k) = opts.key_override {
        let clean = validate_remote_key_override(k)?;
        let cas = cfg.layout.mode == LayoutMode::Cas && clean.contains(&stored_sha256);
        (clean, cas)
    } else {
        (
            validate_strict_remote_key(&remote_key_for(cfg, &logical_path, &stored_sha256))?,
            cfg.layout.mode == LayoutMode::Cas,
        )
    };
    let conflict_policy = if !eff_create_only {
        ConflictPolicy::Overwrite
    } else if is_cas_key && opts.key_override.is_none() {
        ConflictPolicy::VerifyCasIdempotent
    } else {
        ConflictPolicy::FailConflict
    };

    let conflict_policy_label = match conflict_policy {
        ConflictPolicy::Overwrite => "overwrite",
        ConflictPolicy::VerifyCasIdempotent => "verify_cas_idempotent",
        ConflictPolicy::FailConflict => "fail_conflict",
    };

    let _write_lock = if !opts.no_index {
        Some(acquire_write_lease(root, cfg, "snapshot-sqlite", &logical_path)?)
    } else {
        None
    };

    let client = RemoteClient::connect_rw(root, cfg)?;
    let journal_path = cfg.journal_file_path(root);
    let tx_id = format!("sqlsnap-{}", &Uuid::new_v4().simple().to_string()[..12]);
    if !opts.no_index {
        let intent_member = UploadIntentMember {
            rel_path: logical_path.clone(),
            sha256: stored_sha256.clone(),
            blake3: blake3.clone(),
            bytes: stored_bytes,
            encoding: "identity".into(),
            member: None,
            pack_sha256: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
        };
        append_journal(
            &journal_path,
            &serde_json::json!({
                "at": now_iso(),
                "op": "upload-intent",
                "tx_id": tx_id,
                "object_key": key,
                "expected_stored_bytes": stored_bytes,
                "conflict_policy": conflict_policy_label,
                "is_cas_key": is_cas_key && opts.key_override.is_none(),
                "members": [intent_member],
            }),
        )?;
    }

    let ctype = if opts.compress {
        "application/zstd"
    } else {
        "application/vnd.sqlite3"
    };
    let put_res = client
        .put_file_with_spec(
            &artifact_path,
            &key,
            &stored_sha256,
            stored_bytes,
            ctype,
            UploadSpec {
                pinned_profile: None,
                conflict_policy,
                storage_class: eff_storage_class,
            },
        )
        .await;

    let receipt = match put_res {
        Ok(r) => r,
        Err(e) => {
            if !opts.no_index {
                let is_conflict =
                    matches!(e.downcast_ref::<SwapError>(), Some(SwapError::Conflict(_)));
                if is_conflict {
                    let _ = append_journal(
                        &journal_path,
                        &serde_json::json!({
                            "at": now_iso(),
                            "op": "upload-abort",
                            "tx_id": tx_id,
                            "object_key": key,
                            "reason": e.to_string(),
                        }),
                    );
                }
            }
            return Err(e);
        }
    };

    let mut indexed = false;
    if !opts.no_index {
        let ts = now_iso();
        let art_md = fs::metadata(&artifact_path)?;
        let mut db = StateDb::open(&cfg.state_dir_path(root))?;
        let rrec = RemoteRecord {
            object_key: key.clone(),
            rel_path: Some(logical_path.clone()),
            sha256: stored_sha256.clone(),
            blake3: blake3.clone(),
            bytes: stored_bytes,
            stored_bytes: receipt.bytes,
            encoding: "identity".into(),
            member: None,
            pack_sha256: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
            gdrive_profile: receipt.gdrive_profile.clone(),
            storage_class: receipt
                .storage_class
                .clone()
                .or_else(|| Some(eff_storage_class.as_s3_str().into())),
            verified_at: ts.clone(),
            verify_mode: receipt.verified_mode.clone(),
        };
        let mrec = MirrorRecord {
            rel_path: logical_path.clone(),
            sha256: stored_sha256.clone(),
            bytes: stored_bytes,
            mtime_ns: mtime_ns(&art_md),
            mode: 0o644,
            object_key: key.clone(),
            encoding: "identity".into(),
            member: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
            gdrive_profile: receipt.gdrive_profile.clone(),
            storage_class: rrec.storage_class.clone(),
            synced_at: ts.clone(),
        };
        db.prepare_remote_backend(&cfg.backend_identity_key(root))?;
        db.upsert_remotes(&[rrec])?;
        db.upsert_mirrors(&[mrec])?;
        append_journal(
            &journal_path,
            &serde_json::json!({
                "at": ts,
                "op": "upload-commit",
                "tx_id": tx_id,
                "object_key": key,
            }),
        )?;
        indexed = true;
    }

    Ok(SqliteSnapshotReceipt {
        kind: "swapdrive_sqlite_snapshot_receipt".into(),
        version: 1,
        drive: cfg.drive.name.clone(),
        bucket: cfg.backend.bucket.clone(),
        execute: true,
        source_path: abs_src.display().to_string(),
        compressed: opts.compress,
        quick_check_ok: true,
        raw_bytes,
        raw_sqlite_sha256: Some(raw_hashed.sha256),
        stored_bytes: receipt.bytes,
        stored_sha256: Some(stored_sha256),
        blake3,
        output_path,
        published: true,
        logical_path: Some(logical_path),
        key: Some(key),
        storage_class: Some(
            receipt
                .storage_class
                .unwrap_or_else(|| eff_storage_class.as_s3_str().into()),
        ),
        create_only: eff_create_only,
        already_existed: receipt.already_existed,
        verify_mode: receipt.verified_mode,
        indexed,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_nested_keys_deterministically() {
        let a = serde_json::json!({"b": 1, "a": {"z": true, "m": [2, 1]}});
        let b = serde_json::json!({"a": {"m": [2, 1], "z": true}, "b": 1});
        assert_eq!(
            canonical_json_bytes(&a).unwrap(),
            canonical_json_bytes(&b).unwrap()
        );
        assert_eq!(
            sha256_canonical_json(&a).unwrap(),
            sha256_canonical_json(&b).unwrap()
        );
        assert_eq!(
            String::from_utf8(canonical_json_bytes(&a).unwrap()).unwrap(),
            r#"{"a":{"m":[2,1],"z":true},"b":1}"#
        );
    }

    #[test]
    fn swapdrive_manifest_digest_ignores_local_state() {
        let mut e1 = ManifestEntry {
            path: "events/0001.json".into(),
            bytes: 128,
            stored_bytes: Some(128),
            sha256: "a".repeat(64),
            blake3: None,
            key: format!("backup/cas/{}", "a".repeat(64)),
            encoding: "identity".into(),
            member: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
            storage_class: Some("STANDARD".into()),
            verified_at: Some("2026-12-12T00:00:00Z".into()),
            local_state: Some("present".into()),
        };
        let mut e2 = e1.clone();
        e2.local_state = Some("offloaded".into());
        let h1 = compute_swapdrive_manifest_sha256("d", "b", "backup/", &[e1.clone()]).unwrap();
        let h2 = compute_swapdrive_manifest_sha256("d", "b", "backup/", &[e2]).unwrap();
        assert_eq!(h1, h2);
        e1.bytes = 129;
        let h3 = compute_swapdrive_manifest_sha256("d", "b", "backup/", &[e1]).unwrap();
        assert_ne!(h1, h3);
    }

    #[test]
    fn manifest_prefix_filter_is_component_bounded() {
        let entry = |path: &str| ManifestEntry {
            path: path.into(),
            bytes: 1,
            stored_bytes: Some(1),
            sha256: "a".repeat(64),
            blake3: None,
            key: format!("cas/{}", "a".repeat(64)),
            encoding: "identity".into(),
            member: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
            storage_class: None,
            verified_at: None,
            local_state: None,
        };
        let (got, _, _) = apply_manifest_filters(
            vec![entry("events/1/archive/x"), entry("events/10/archive/x"), entry("events/archive/x")],
            &ManifestOptions {
                prefix: Some("events/1/".into()),
                ..Default::default()
            },
        );
        assert_eq!(got.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), vec!["events/1/archive/x"]);
    }

    #[test]
    fn restore_destination_rejects_symlinked_new_component() {
        let td = tempfile::tempdir().unwrap();
        let outside = td.path().join("outside");
        let root = td.path().join("restore");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("redirect")).unwrap();
        let err = ensure_directory_nofollow(&root.join("redirect/nested")).unwrap_err();
        assert!(err.to_string().contains("symlink"));
    }

    #[tokio::test]
    async fn s3_conditional_create_multipart_412_storage_class_and_ro_manifest_restore() {
        use crate::config::{AuthSource, AuthSpec, BackendKind, PolicyAction, PolicyRule, StorageClass, WriteMode};
        use crate::engine::{run_push, run_remote_inventory};
        use crate::remote::{ConflictPolicy, UploadSpec};
        use crate::s3mock::S3MockServer;
        use std::os::unix::fs::PermissionsExt;

        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("drive");
        fs::create_dir_all(root.join("events")).unwrap();
        fs::create_dir_all(root.join("archives/sealed")).unwrap();
        fs::create_dir_all(root.join("big")).unwrap();

        let mock_dir = td.path().join("s3mock");
        let server = S3MockServer::start(mock_dir.clone()).await.unwrap();

        let env_ro = td.path().join("ro.env");
        fs::write(
            &env_ro,
            format!(
                "R2_ACCESS_KEY_ID=test-ro\nR2_SECRET_ACCESS_KEY=secret-ro\nR2_ENDPOINT={}\n",
                server.endpoint()
            ),
        )
        .unwrap();
        fs::set_permissions(&env_ro, fs::Permissions::from_mode(0o600)).unwrap();

        let mut cfg = SwapConfig::default();
        cfg.drive.name = "swarm-archive".into();
        cfg.backend.kind = BackendKind::S3;
        cfg.backend.bucket = "archive-bkt".into();
        cfg.backend.prefix = "backup/".into();
        cfg.backend.endpoint = Some(server.endpoint());
        cfg.backend.storage_class = StorageClass::Standard;
        cfg.layout.mode = LayoutMode::Cas;
        cfg.layout.write_mode = WriteMode::CreateOnly;
        cfg.layout.cas_prefix_shard = 2;
        cfg.layout.pack_enabled = false;
        cfg.transfer.multipart_threshold_bytes = crate::size::ByteSize::mib(5);
        cfg.transfer.multipart_chunk_bytes = crate::size::ByteSize::mib(5);
        cfg.budget.min_host_free_bytes = crate::size::ByteSize(0);
        cfg.budget.settle_seconds = 0;
        cfg.auth.ro = AuthSpec {
            source: AuthSource::EnvFile,
            env_file: Some(env_ro.display().to_string()),
            ..AuthSpec::default()
        };
        cfg.auth.rw = cfg.auth.ro.clone();
        cfg.policy.rules.push(PolicyRule {
            patterns: vec!["events/**".into()],
            min_bytes: None,
            max_bytes: None,
            action: PolicyAction::Mirror,
            pack: Some(false),
            min_idle_hours: None,
            gdrive_profile: None,
            immutable: Some(true),
            storage_class: Some(StorageClass::Standard),
        });
        cfg.policy.rules.push(PolicyRule {
            patterns: vec!["archives/sealed/**".into()],
            min_bytes: None,
            max_bytes: None,
            action: PolicyAction::Offload,
            pack: Some(false),
            min_idle_hours: None,
            gdrive_profile: None,
            immutable: Some(true),
            storage_class: Some(StorageClass::StandardIa),
        });
        cfg.validate().unwrap();

        let ev1 = b"{\"id\":\"evt-1\",\"kind\":\"finding\",\"urgency\":\"urgent\"}\n";
        let ev2 = b"{\"id\":\"evt-2\",\"kind\":\"note\",\"urgency\":\"routine\"}\n";
        let cold = vec![0x5Au8; 64 * 1024];
        let big = vec![0xA5u8; (5 << 20) + 128 * 1024]; // > 5MiB -> exercises multipart If-None-Match: *
        fs::write(root.join("events/0001.json"), ev1).unwrap();
        fs::write(root.join("events/0002.json"), ev2).unwrap();
        fs::write(root.join("events/0001_dup.json"), ev1).unwrap();
        fs::write(root.join("archives/sealed/cold.bin"), &cold).unwrap();
        fs::write(root.join("big/multipart.bin"), &big).unwrap();

        // 1. Initial create-only push (single-part + multipart + STANDARD + STANDARD_IA + 2-hex CAS shard).
        let push1 = run_push(&root, &cfg, &[], true, false, false, false, false, true)
            .await
            .unwrap();
        assert_eq!(push1.failed.len(), 0, "failed={:?}", push1.failed);
        assert_eq!(push1.uploaded_objects, 4, "duplicate ev1 should dedup in batch");

        // 2. Verify live server storage classes via RO remote inventory (reads <StorageClass> XML).
        let inv = run_remote_inventory(&root, &cfg).await.unwrap();
        assert_eq!(inv.object_count, 4);
        let cold_sha = hex::encode(Sha256::digest(&cold));
        let cold_key = format!("backup/cas/{}/{cold_sha}", &cold_sha[..2]);
        let ev1_sha = hex::encode(Sha256::digest(ev1));
        let ev1_key = format!("backup/cas/{}/{ev1_sha}", &ev1_sha[..2]);
        let cold_obj = inv.objects.iter().find(|o| o.key == cold_key).unwrap();
        let ev1_obj = inv.objects.iter().find(|o| o.key == ev1_key).unwrap();
        assert_eq!(cold_obj.storage_class.as_deref(), Some("STANDARD_IA"));
        assert_eq!(ev1_obj.storage_class.as_deref(), Some("STANDARD"));

        // 3. Simulate a fresh concurrent swarm writer (wipe local SQLite) pushing identical bytes:
        //    both single-part AND >5MiB multipart hit 412 Precondition Failed, verify via HEAD/SHA,
        //    and succeed idempotently with 0 newly uploaded objects.
        fs::remove_dir_all(cfg.state_dir_path(&root)).unwrap();
        let push2 = run_push(&root, &cfg, &[], true, false, false, false, false, true)
            .await
            .unwrap();
        assert_eq!(push2.failed.len(), 0, "idempotent CAS 412 failed: {:?}", push2.failed);
        assert_eq!(push2.uploaded_objects, 0);
        assert_eq!(push2.already_remote, 4);

        // 4. Test FailConflict on non-CAS logical key (If-None-Match: * -> 412 -> SwapError::Conflict).
        let rw_cli = RemoteClient::connect_rw(&root, &cfg).unwrap();
        let manifest_val = export_manifest_with_opts(
            &root,
            &cfg,
            ManifestFormat::Standard,
            &ManifestOptions {
                index_only: true,
                ..ManifestOptions::default()
            },
        )
        .unwrap();
        let manifest_sha = manifest_val["manifest_sha256"].as_str().unwrap().to_string();
        let manifest_bytes = bytes::Bytes::from(serde_json::to_vec_pretty(&manifest_val).unwrap());
        let manifest_raw_sha = hex::encode(Sha256::digest(&manifest_bytes));
        let mkey = "backup/manifests/snap1.json";
        let mput = rw_cli
            .put_bytes_with_spec(
                manifest_bytes.clone(),
                mkey,
                &manifest_raw_sha,
                "application/json",
                UploadSpec {
                    pinned_profile: None,
                    conflict_policy: ConflictPolicy::FailConflict,
                    storage_class: StorageClass::Standard,
                },
            )
            .await
            .unwrap();
        assert!(!mput.already_existed);
        let conflict_err = rw_cli
            .put_bytes_with_spec(
                bytes::Bytes::from_static(b"{\"tampered\":true}"),
                mkey,
                &hex::encode(Sha256::digest(b"{\"tampered\":true}")),
                "application/json",
                UploadSpec {
                    pinned_profile: None,
                    conflict_policy: ConflictPolicy::FailConflict,
                    storage_class: StorageClass::Standard,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(crate::error::error_kind_for(&conflict_err), "conflict");
        assert_eq!(crate::error::exit_code_for(&conflict_err), 5);

        // 5. Break auth.rw and prove read-only agent manifest view, verify --remote, and
        //    manifest-bound restore + receipt all work strictly with auth.ro!
        cfg.auth.rw = AuthSpec {
            source: AuthSource::EnvFile,
            env_file: Some(td.path().join("missing-rw.env").display().to_string()),
            ..AuthSpec::default()
        };
        assert!(RemoteClient::connect_rw(&root, &cfg).is_err());

        let page1 = view_manifest(
            &root,
            &cfg,
            mkey,
            true,
            Some(&manifest_sha),
            &ManifestOptions {
                prefix: Some("events/".into()),
                limit: Some(1),
                ..ManifestOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(page1.manifest_sha256, manifest_sha);
        assert!(page1.filtered);
        assert_eq!(page1.count, 1);
        assert_eq!(page1.entries[0].path, "events/0001.json");
        assert_eq!(page1.next_cursor.as_deref(), Some("events/0001.json"));

        let page2 = view_manifest(
            &root,
            &cfg,
            mkey,
            true,
            Some(&manifest_sha),
            &ManifestOptions {
                prefix: Some("events/".into()),
                after: page1.next_cursor.clone(),
                limit: Some(10),
                ..ManifestOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(page2.count, 2);

        // Wrong expected_sha256 fails closed.
        assert!(view_manifest(
            &root,
            &cfg,
            mkey,
            true,
            Some(&"0".repeat(64)),
            &ManifestOptions::default(),
        )
        .await
        .is_err());

        let vrep = verify_manifest(&root, &cfg, mkey, true, Some(&manifest_sha), true)
            .await
            .unwrap();
        assert!(vrep.valid, "issues={:?}", vrep.issues);
        assert_eq!(vrep.remote_ok, 5);
        assert_eq!(vrep.storage_class_counts.get("STANDARD_IA").copied(), Some(1));
        assert_eq!(vrep.storage_class_counts.get("STANDARD").copied(), Some(4));

        // 6. Dry-run and real manifest restore into a fresh directory with portable receipt.
        let restore_dir = td.path().join("restored");
        let dry = run_pull_from_manifest_dry_run(
            &root,
            &cfg,
            mkey,
            true,
            Some(&manifest_sha),
            &[],
            Some(&restore_dir),
            None,
        )
        .await
        .unwrap();
        assert_eq!(dry.standard_ia_entries, 1);
        assert_eq!(dry.standard_ia_bytes, cold.len() as u64);
        assert!(dry.dedup_saved_bytes >= ev1.len() as u64);

        let receipt = run_pull_from_manifest(
            &root,
            &cfg,
            mkey,
            true,
            Some(&manifest_sha),
            &[],
            Some(&restore_dir),
            Some(4),
            None,
        )
        .await
        .unwrap();
        assert_eq!(receipt.ok, 5);
        assert_eq!(receipt.failed, 0);
        assert_eq!(receipt.manifest_sha256.as_deref(), Some(manifest_sha.as_str()));
        assert_eq!(receipt.receipt_sha256.len(), 64);
        assert_eq!(fs::read(restore_dir.join("events/0001.json")).unwrap(), ev1);
        assert_eq!(fs::read(restore_dir.join("events/0001_dup.json")).unwrap(), ev1);
        assert_eq!(fs::read(restore_dir.join("archives/sealed/cold.bin")).unwrap(), cold);
        assert_eq!(fs::read(restore_dir.join("big/multipart.bin")).unwrap(), big);

        // 7. Tamper with restored local file -> re-pulling fails closed with hash_mismatch & no clobber.
        fs::write(restore_dir.join("events/0001.json"), b"local-modified").unwrap();
        let rec2 = run_pull_from_manifest(
            &root,
            &cfg,
            mkey,
            true,
            Some(&manifest_sha),
            &["events/0001.json".into()],
            Some(&restore_dir),
            Some(2),
            None,
        )
        .await
        .unwrap();
        assert_eq!(rec2.ok, 0);
        assert_eq!(rec2.failed, 1);
        assert_eq!(rec2.items[0].status, "hash_mismatch");
        assert!(!rec2.items[0].verified);
        assert_eq!(
            fs::read(restore_dir.join("events/0001.json")).unwrap(),
            b"local-modified",
            "must never clobber existing local bytes on hash mismatch"
        );

        // 8. Tamper with a remote CAS object on disk -> fresh conditional-create push detects integrity conflict!
        let bad_obj = mock_dir.join("archive-bkt").join(&ev1_key);
        fs::write(&bad_obj, b"corrupted-remote-bytes-different-len").unwrap();
        cfg.auth.rw = cfg.auth.ro.clone();
        fs::remove_dir_all(cfg.state_dir_path(&root)).unwrap();
        let push_tamper = run_push(
            &root,
            &cfg,
            &["events/0001.json".into()],
            true,
            true,
            false,
            false,
            false,
            true,
        )
        .await
        .unwrap();
        assert_eq!(push_tamper.failed.len(), 1);
        assert!(push_tamper.evict_offloaded.is_empty());
        assert!(root.join("events/0001.json").is_file(), "must never evict on CAS conflict");

        server.stop();
    }

    #[test]
    fn restore_destination_rejects_ancestor_symlink_even_when_leaf_exists() {
        let td = tempfile::tempdir().unwrap();
        let outside = td.path().join("outside");
        let existing_leaf = outside.join("already_there");
        let root = td.path().join("restore");
        fs::create_dir_all(&existing_leaf).unwrap();
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("redirect")).unwrap();
        let err = ensure_directory_nofollow(&root.join("redirect/already_there")).unwrap_err();
        assert!(err.to_string().contains("symlink"), "got err: {err}");
    }

    #[test]
    fn streaming_manifest_sha256_matches_generic_canonical_json_bit_for_bit() {
        let entries = vec![
            ManifestEntry {
                path: "a/file.json".into(),
                bytes: 42,
                stored_bytes: Some(42),
                sha256: "1".repeat(64),
                blake3: Some("2".repeat(64)),
                key: format!("pfx/cas/11/{}", "1".repeat(64)),
                encoding: "identity".into(),
                member: None,
                pack_offset: None,
                pack_length: None,
                pack_codec: None,
                storage_class: Some("STANDARD".into()),
                verified_at: Some("2026-12-12T00:00:00Z".into()),
                local_state: Some("present".into()),
            },
            ManifestEntry {
                path: "b/packed.bin".into(),
                bytes: 99,
                stored_bytes: Some(120),
                sha256: "3".repeat(64),
                blake3: None,
                key: "pfx/packs/p1.tar".into(),
                encoding: "pack".into(),
                member: Some("b/packed.bin".into()),
                pack_offset: Some(512),
                pack_length: Some(99),
                pack_codec: Some("none".into()),
                storage_class: Some("STANDARD_IA".into()),
                verified_at: Some("2026-12-12T01:00:00Z".into()),
                local_state: Some("offloaded".into()),
            },
        ];
        let streaming = compute_swapdrive_manifest_sha256("drv", "bkt", "pfx/", &entries).unwrap();
        let mut clean_entries = entries.clone();
        for e in &mut clean_entries {
            e.local_state = None;
        }
        let body = serde_json::json!({
            "kind": "swapdrive_manifest",
            "version": 1,
            "drive": "drv",
            "bucket": "bkt",
            "prefix": "pfx/",
            "entries": clean_entries,
        });
        let generic = sha256_canonical_json(&body).unwrap();
        assert_eq!(streaming, generic);

        let streaming_view = compute_view_sha256(&entries).unwrap();
        let generic_view = sha256_canonical_json(&serde_json::to_value(&clean_entries).unwrap()).unwrap();
        assert_eq!(streaming_view, generic_view);
    }

    #[tokio::test]
    async fn latent_demand_cache_diff_archive_put_sqlite_snapshot_and_ia_cap() {
        use crate::config::{AuthSource, AuthSpec, BackendKind, StorageClass, WriteMode};
        use crate::s3mock::S3MockServer;
        use std::os::unix::fs::PermissionsExt;

        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("drive");
        fs::create_dir_all(root.join("events")).unwrap();
        fs::create_dir_all(root.join("cold")).unwrap();
        let mock_dir = td.path().join("s3mock");
        let server = S3MockServer::start(mock_dir).await.unwrap();

        let env_file = td.path().join("creds.env");
        fs::write(
            &env_file,
            format!(
                "R2_ACCESS_KEY_ID=k1\nR2_SECRET_ACCESS_KEY=s1\nR2_ENDPOINT={}\n",
                server.endpoint()
            ),
        )
        .unwrap();
        fs::set_permissions(&env_file, fs::Permissions::from_mode(0o600)).unwrap();

        let mut cfg = SwapConfig::default();
        cfg.drive.name = "swarm-board".into();
        cfg.backend.kind = BackendKind::S3;
        cfg.backend.bucket = "board-bkt".into();
        cfg.backend.prefix = "board/".into();
        cfg.backend.endpoint = Some(server.endpoint());
        cfg.layout.mode = LayoutMode::Cas;
        cfg.layout.write_mode = WriteMode::CreateOnly;
        cfg.layout.cas_prefix_shard = 2;
        cfg.budget.min_host_free_bytes = crate::size::ByteSize(0);
        cfg.auth.ro = AuthSpec {
            source: AuthSource::EnvFile,
            env_file: Some(env_file.display().to_string()),
            ..AuthSpec::default()
        };
        cfg.auth.rw = cfg.auth.ro.clone();
        cfg.validate().unwrap();

        // 1. 1-RTT archive_put_single: dry-run, secret refusal, SQLite refusal, real CAS create + idempotent 412 + logical conflict 412.
        let ev1 = root.join("events/e001.json");
        fs::write(&ev1, b"{\"id\":1,\"msg\":\"hello swarm\"}\n").unwrap();
        let dry = archive_put_single(
            &root,
            &cfg,
            &ev1,
            &ArchivePutOptions {
                create_only: true,
                execute: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(!dry.execute);
        assert_eq!(dry.verify_mode, "dry_run");

        let sec_file = root.join("events/leak.txt");
        fs::write(&sec_file, b"-----BEGIN RSA PRIVATE KEY-----\nabc\n").unwrap();
        let sec_err = archive_put_single(
            &root,
            &cfg,
            &sec_file,
            &ArchivePutOptions {
                execute: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(sec_err.to_string().contains("secret"));

        let put1 = archive_put_single(
            &root,
            &cfg,
            &ev1,
            &ArchivePutOptions {
                create_only: true,
                execute: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(!put1.already_existed);
        assert!(put1.indexed);
        assert_eq!(put1.storage_class, "STANDARD");

        // Second put with same CAS bytes hits 412 -> VerifyCasIdempotent succeeds!
        let put1_dup = archive_put_single(
            &root,
            &cfg,
            &ev1,
            &ArchivePutOptions {
                create_only: true,
                execute: true,
                no_index: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(put1_dup.already_existed);
        assert!(!put1_dup.indexed);

        // Explicit logical key + create_only -> 412 FailConflict!
        let put_logical = archive_put_single(
            &root,
            &cfg,
            &ev1,
            &ArchivePutOptions {
                key_override: Some("board/heads/latest.json".into()),
                create_only: true,
                execute: true,
                no_index: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(!put_logical.already_existed);
        let conflict = archive_put_single(
            &root,
            &cfg,
            &ev1,
            &ArchivePutOptions {
                key_override: Some("board/heads/latest.json".into()),
                create_only: true,
                execute: true,
                no_index: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(crate::error::error_kind_for(&conflict), "conflict");
        assert_eq!(crate::error::exit_code_for(&conflict), 5);

        // Export manifest M1 and upload it to remote.
        let m1_val = export_manifest_with_opts(
            &root,
            &cfg,
            ManifestFormat::Standard,
            &ManifestOptions {
                index_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        let m1_sha = m1_val["manifest_sha256"].as_str().unwrap().to_string();
        fs::create_dir_all(root.join("manifests")).unwrap();
        let m1_file = root.join("manifests/m1.json");
        fs::write(&m1_file, serde_json::to_vec_pretty(&m1_val).unwrap()).unwrap();
        archive_put_single(
            &root,
            &cfg,
            &m1_file,
            &ArchivePutOptions {
                key_override: Some("board/manifests/m1.json".into()),
                create_only: true,
                execute: true,
                no_index: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // 2. Shared manifest cache: 1st remote view does 1 GET; 2nd does 0 GETs!
        server.counters.reset();
        let v1 = view_manifest(
            &root,
            &cfg,
            "board/manifests/m1.json",
            true,
            Some(&m1_sha),
            &ManifestOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(v1.manifest_sha256, m1_sha);
        assert_eq!(server.counters.snapshot().get, 1);

        let v2 = view_manifest(
            &root,
            &cfg,
            "board/manifests/m1.json",
            true,
            Some(&m1_sha),
            &ManifestOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(v2.manifest_sha256, m1_sha);
        assert_eq!(
            server.counters.snapshot().get,
            1,
            "second pinned view must hit shared local manifest cache with zero R2 GETs"
        );

        // 3. Publish a STANDARD_IA cold file and a new event, export M2, diff M1 -> M2.
        let cold_file = root.join("cold/sealed.bin");
        fs::write(&cold_file, vec![0x77u8; 4096]).unwrap();
        let put_ia = archive_put_single(
            &root,
            &cfg,
            &cold_file,
            &ArchivePutOptions {
                storage_class: Some(StorageClass::StandardIa),
                create_only: true,
                execute: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(put_ia.storage_class, "STANDARD_IA");

        let ev2 = root.join("events/e002.json");
        fs::write(&ev2, b"{\"id\":2,\"msg\":\"delta\"}\n").unwrap();
        archive_put_single(
            &root,
            &cfg,
            &ev2,
            &ArchivePutOptions {
                create_only: true,
                execute: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let m2_val = export_manifest_with_opts(
            &root,
            &cfg,
            ManifestFormat::Standard,
            &ManifestOptions {
                index_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        let m2_sha = m2_val["manifest_sha256"].as_str().unwrap().to_string();
        let m2_file = root.join("manifests/m2.json");
        fs::write(&m2_file, serde_json::to_vec_pretty(&m2_val).unwrap()).unwrap();
        archive_put_single(
            &root,
            &cfg,
            &m2_file,
            &ArchivePutOptions {
                key_override: Some("board/manifests/m2.json".into()),
                create_only: true,
                execute: true,
                no_index: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let diff_all = diff_manifests(
            &root,
            &cfg,
            "board/manifests/m1.json",
            "board/manifests/m2.json",
            &ManifestDiffOptions {
                old_from_remote: true,
                new_from_remote: true,
                old_expected_sha256: Some(m1_sha.clone()),
                new_expected_sha256: Some(m2_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(!diff_all.identical);
        assert_eq!(diff_all.added_count, 2);
        assert_eq!(diff_all.changed_count, 0);
        assert_eq!(diff_all.removed_count, 0);

        let diff_events = diff_manifests(
            &root,
            &cfg,
            "board/manifests/m1.json",
            "board/manifests/m2.json",
            &ManifestDiffOptions {
                old_from_remote: true,
                new_from_remote: true,
                old_expected_sha256: Some(m1_sha.clone()),
                new_expected_sha256: Some(m2_sha.clone()),
                prefix: Some("events/".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(diff_events.count, 1);
        assert_eq!(diff_events.changes[0].path, "events/e002.json");

        // 4. Hard IA retrieval cap refuses STANDARD_IA download with 0 remote GETs!
        let restore_ia_dir = td.path().join("restore_ia");
        server.counters.reset();
        let ia_err = run_pull_from_manifest(
            &root,
            &cfg,
            "board/manifests/m2.json",
            true,
            Some(&m2_sha),
            &["cold/sealed.bin".into()],
            Some(&restore_ia_dir),
            Some(2),
            Some(0),
        )
        .await
        .unwrap_err();
        assert!(ia_err.to_string().contains("STANDARD_IA"));
        assert_eq!(
            server.counters.snapshot().get,
            0,
            "deny-ia refusal must issue 0 R2 GETs (m2 already cached)"
        );

        // Allowing cap >= 4096 succeeds cleanly.
        let ia_ok = run_pull_from_manifest(
            &root,
            &cfg,
            "board/manifests/m2.json",
            true,
            Some(&m2_sha),
            &["cold/sealed.bin".into()],
            Some(&restore_ia_dir),
            Some(2),
            Some(4096),
        )
        .await
        .unwrap();
        assert_eq!(ia_ok.ok, 1);
        assert_eq!(ia_ok.failed, 0);

        // 5. archive_snapshot_sqlite under active uncommitted WAL write transaction!
        let live_db_path = root.join("live_board.sqlite");
        let writer = Connection::open(&live_db_path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE posts(id INTEGER PRIMARY KEY, body TEXT);
                 INSERT INTO posts VALUES (1, 'committed-a'), (2, 'committed-b');",
            )
            .unwrap();
        // Hold an active uncommitted write transaction while snapshotting!
        writer.execute_batch("BEGIN IMMEDIATE; INSERT INTO posts VALUES (3, 'uncommitted-c');").unwrap();

        // Raw archive_put_single refuses live SQLite.
        let raw_sqlite_err = archive_put_single(
            &root,
            &cfg,
            &live_db_path,
            &ArchivePutOptions {
                execute: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(raw_sqlite_err.to_string().contains("snapshot-sqlite"));

        // snapshot-sqlite captures a consistent, zstd-compressed, quick_check-verified snapshot!
        let local_snap_out = td.path().join("out/board.sqlite.zst");
        let snap_rec = archive_snapshot_sqlite(
            &root,
            &cfg,
            &live_db_path,
            &SqliteSnapshotOptions {
                out_path: Some(local_snap_out.clone()),
                compress: true,
                publish: true,
                create_only: true,
                execute: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        writer.execute_batch("ROLLBACK;").unwrap();
        drop(writer);

        assert!(snap_rec.quick_check_ok);
        assert!(snap_rec.compressed);
        assert!(snap_rec.published);
        assert!(snap_rec.indexed);
        assert!(local_snap_out.is_file());

        // Decompress local snapshot and confirm committed rows present, uncommitted row absent!
        let restored_sqlite = td.path().join("decompressed.sqlite");
        {
            let mut zf = fs::File::open(&local_snap_out).unwrap();
            let mut out = fs::File::create(&restored_sqlite).unwrap();
            zstd::stream::copy_decode(&mut zf, &mut out).unwrap();
        }
        assert_eq!(
            crate::hash::sha256_path(&restored_sqlite, 64 << 10).unwrap(),
            snap_rec.raw_sqlite_sha256.unwrap()
        );
        let check_conn = Connection::open_with_flags(&restored_sqlite, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let rows: Vec<(i64, String)> = check_conn
            .prepare("SELECT id, body FROM posts ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(
            rows,
            vec![
                (1, "committed-a".to_string()),
                (2, "committed-b".to_string()),
            ]
        );

        server.stop();
    }

    #[tokio::test]
    async fn adversarial_hardening_corrupt_cas_fail_conflict_reconcile_authoritative_ia_schema_and_symlink() {
        use crate::config::{AuthSource, AuthSpec, BackendKind, StorageClass, WriteMode};
        use crate::s3mock::S3MockServer;
        use std::os::unix::fs::PermissionsExt;

        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("drive");
        fs::create_dir_all(root.join("events")).unwrap();
        let mock_dir = td.path().join("s3mock");
        let server = S3MockServer::start(mock_dir.clone()).await.unwrap();

        let env_file = td.path().join("creds.env");
        fs::write(
            &env_file,
            format!(
                "R2_ACCESS_KEY_ID=k1\nR2_SECRET_ACCESS_KEY=s1\nR2_ENDPOINT={}\n",
                server.endpoint()
            ),
        )
        .unwrap();
        fs::set_permissions(&env_file, fs::Permissions::from_mode(0o600)).unwrap();

        let mut cfg = SwapConfig::default();
        cfg.drive.name = "hardened".into();
        cfg.backend.kind = BackendKind::S3;
        cfg.backend.bucket = "hard-bkt".into();
        cfg.backend.prefix = "p/".into();
        cfg.backend.endpoint = Some(server.endpoint());
        cfg.layout.mode = LayoutMode::Cas;
        cfg.layout.write_mode = WriteMode::CreateOnly;
        cfg.layout.cas_prefix_shard = 2;
        cfg.budget.min_host_free_bytes = crate::size::ByteSize(0);
        cfg.auth.ro = AuthSpec {
            source: AuthSource::EnvFile,
            env_file: Some(env_file.display().to_string()),
            ..AuthSpec::default()
        };
        cfg.auth.rw = cfg.auth.ro.clone();
        cfg.validate().unwrap();

        // 1. Corrupt same-size CAS object with spoofed `x-amz-meta-sha256` MUST fail
        //    with Conflict (readback SHA verification, never trusting mutable metadata header).
        let f1 = root.join("events/a.bin");
        let orig = b"0123456789abcdef0123456789abcdef";
        let evil = b"XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
        assert_eq!(orig.len(), evil.len());
        fs::write(&f1, orig).unwrap();
        let p1 = archive_put_single(
            &root,
            &cfg,
            &f1,
            &ArchivePutOptions {
                create_only: true,
                execute: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // Corrupt the stored object bytes in place with IDENTICAL length (server still holds original x-amz-meta-sha256!).
        fs::write(mock_dir.join("hard-bkt").join(&p1.key), evil).unwrap();
        let corrupt_err = archive_put_single(
            &root,
            &cfg,
            &f1,
            &ArchivePutOptions {
                create_only: true,
                execute: true,
                no_index: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(crate::error::error_kind_for(&corrupt_err), "conflict");
        // Restore good bytes for downstream checks.
        fs::write(mock_dir.join("hard-bkt").join(&p1.key), orig).unwrap();

        // 2. Crashed `fail_conflict` upload-intent MUST NOT be indexed by reconcile_upload_intents.
        let journal = cfg.journal_file_path(&root);
        let peer_f = root.join("events/peer.json");
        fs::write(&peer_f, b"{\"peer\":true}\n").unwrap();
        let peer_rec = archive_put_single(
            &root,
            &cfg,
            &peer_f,
            &ArchivePutOptions {
                key_override: Some("p/logical/head.json".into()),
                create_only: true,
                execute: true,
                no_index: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        append_journal(
            &journal,
            &serde_json::json!({
                "at": now_iso(),
                "op": "upload-intent",
                "tx_id": "tx-fail-conflict-1",
                "object_key": peer_rec.key,
                "expected_stored_bytes": peer_rec.bytes,
                "conflict_policy": "fail_conflict",
                "is_cas_key": false,
                "members": [UploadIntentMember {
                    rel_path: "events/peer.json".into(),
                    sha256: peer_rec.sha256.clone(),
                    blake3: None,
                    bytes: peer_rec.bytes,
                    encoding: "identity".into(),
                    member: None,
                    pack_sha256: None,
                    pack_offset: None,
                    pack_length: None,
                    pack_codec: None,
                }],
            }),
        )
        .unwrap();
        let rec_actions = crate::engine::reconcile_upload_intents(&root, &cfg, false)
            .await
            .unwrap();
        assert!(
            rec_actions
                .iter()
                .any(|a| a.tx_id == "tx-fail-conflict-1" && a.action == "upload_fail_conflict_aborted"),
            "actions={rec_actions:?}"
        );
        let db = StateDb::open_readonly_if_exists(&cfg.state_dir_path(&root))
            .unwrap()
            .unwrap();
        assert!(
            !db.load_all_remotes()
                .unwrap()
                .iter()
                .any(|r| r.object_key == peer_rec.key),
            "fail_conflict intent must never be indexed on recovery"
        );

        // 3. Authoritative live-HEAD IA check blocks `--deny-ia` on BOTH dry-run
        //    and execute even when an untrusted manifest omits `storage_class` or lies `"STANDARD"`.
        let cold_f = root.join("events/hidden_ia.bin");
        let cold_data = vec![0x99u8; 4096];
        fs::write(&cold_f, &cold_data).unwrap();
        let cold_put = archive_put_single(
            &root,
            &cfg,
            &cold_f,
            &ArchivePutOptions {
                storage_class: Some(StorageClass::StandardIa),
                create_only: true,
                execute: true,
                no_index: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // Craft a valid manifest whose entry LIES (`storage_class: "STANDARD"`) about the IA object!
        let lying_entry = ManifestEntry {
            path: "events/hidden_ia.bin".into(),
            bytes: cold_put.bytes,
            stored_bytes: Some(cold_put.bytes),
            sha256: cold_put.sha256.clone(),
            blake3: None,
            key: cold_put.key.clone(),
            encoding: "identity".into(),
            member: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
            storage_class: Some("STANDARD".into()),
            verified_at: Some("2026-12-12T00:00:00Z".into()),
            local_state: None,
        };
        let lying_sha =
            compute_swapdrive_manifest_sha256("hardened", "hard-bkt", "p/", std::slice::from_ref(&lying_entry))
                .unwrap();
        let lying_doc = CanonicalManifestDoc {
            kind: "swapdrive_manifest".into(),
            version: 1,
            drive: "hardened".into(),
            bucket: "hard-bkt".into(),
            prefix: "p/".into(),
            manifest_sha256: lying_sha.clone(),
            generated_at: now_iso(),
            filtered: false,
            view_sha256: None,
            next_cursor: None,
            count: 1,
            total_count: 1,
            ignored_stubs: 0,
            entries: vec![lying_entry],
        };
        let lying_m = td.path().join("lying.json");
        fs::write(&lying_m, serde_json::to_vec_pretty(&lying_doc).unwrap()).unwrap();
        let dry_ia = run_pull_from_manifest_dry_run(
            &root,
            &cfg,
            lying_m.to_str().unwrap(),
            false,
            Some(&lying_sha),
            &[],
            None,
            Some(0),
        )
        .await
        .unwrap();
        assert!(!dry_ia.within_ia_cap, "dry-run must detect real STANDARD_IA via live HEAD");
        assert_eq!(dry_ia.standard_ia_bytes, cold_put.bytes);
        let exec_ia_err = run_pull_from_manifest(
            &root,
            &cfg,
            lying_m.to_str().unwrap(),
            false,
            Some(&lying_sha),
            &[],
            Some(&td.path().join("out_ia")),
            Some(2),
            Some(0),
        )
        .await
        .unwrap_err();
        assert!(exec_ia_err.to_string().contains("STANDARD_IA"));

        // 4. Malformed field types & conflicting duplicate logical paths rejected fail-closed.
        let bad_type = br#"{"kind":123,"version":1,"entries":[]}"#;
        assert!(parse_manifest_bytes(bad_type, None, &cfg).is_err());

        let dup_a = ManifestEntry {
            path: "events/dup.bin".into(),
            bytes: cold_put.bytes,
            stored_bytes: Some(cold_put.bytes),
            sha256: cold_put.sha256.clone(),
            blake3: None,
            key: cold_put.key.clone(),
            encoding: "identity".into(),
            member: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
            storage_class: Some("STANDARD".into()),
            verified_at: None,
            local_state: None,
        };
        let mut dup_b = dup_a.clone();
        dup_b.storage_class = Some("STANDARD_IA".into());
        let dup_raw = serde_json::to_vec(&serde_json::json!({
            "kind": "swapdrive_manifest",
            "version": 1,
            "drive": "hardened",
            "bucket": "hard-bkt",
            "prefix": "p/",
            "entries": [dup_a, dup_b],
        }))
        .unwrap();
        let dup_parsed = parse_manifest_bytes(&dup_raw, None, &cfg).unwrap();
        assert!(
            dup_parsed
                .issues
                .iter()
                .any(|i| i.contains("conflicting duplicate")),
            "issues={:?}",
            dup_parsed.issues
        );

        // 5. `write_file_atomic_nofollow` refuses nested symlinked parent.
        let outside = td.path().join("outside_write");
        fs::create_dir_all(&outside).unwrap();
        let sym_parent = td.path().join("sym_parent");
        std::os::unix::fs::symlink(&outside, &sym_parent).unwrap();
        let sym_err = write_file_atomic_nofollow(&sym_parent.join("nested/out.json"), b"{}").unwrap_err();
        assert!(sym_err.to_string().contains("symlink"), "got {sym_err}");

        // 6. Streaming download refuses object larger than declared `hint_bytes`.
        let ro_cli = RemoteClient::connect_ro(&root, &cfg).unwrap();
        let tmp_dl = td.path().join("small_hint.part");
        let over_err = ro_cli
            .get_to_part_on_profile(&cold_put.key, &tmp_dl, Some(16), None)
            .await
            .unwrap_err();
        assert!(over_err.to_string().contains("exceeds expected"), "got {over_err}");
        assert!(!tmp_dl.exists(), "failed download part must be cleaned up");

        server.stop();
    }

    #[tokio::test]
    async fn round2_strict_manifest_headers_identical_dups_and_legacy_cache_upgrade() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("drive");
        fs::create_dir_all(&root).unwrap();
        let mut cfg =
            SwapConfig::from_preset(crate::config::Preset::Archive, "hardened", "hard-bkt");
        cfg.backend.prefix = "p/".into();
        cfg.layout.mode = LayoutMode::Cas;
        cfg.layout.cas_prefix_shard = 2;

        let sha = hex::encode(Sha256::digest(b"hello-round2"));
        let key = format!("p/cas/{}/{sha}", &sha[..2]);
        let entry = ManifestEntry {
            path: "events/0001.json".into(),
            bytes: 12,
            stored_bytes: Some(12),
            sha256: sha.clone(),
            blake3: None,
            key: key.clone(),
            encoding: "identity".into(),
            member: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
            storage_class: Some("STANDARD".into()),
            verified_at: None,
            local_state: None,
        };

        // 1. Identical duplicate logical paths must be rejected fail-closed.
        let ident_dup_raw = serde_json::to_vec(&serde_json::json!({
            "kind": "swapdrive_manifest",
            "version": 1,
            "drive": "hardened",
            "bucket": "hard-bkt",
            "prefix": "p/",
            "entries": [entry.clone(), entry.clone()],
        }))
        .unwrap();
        let ident_parsed = parse_manifest_bytes(&ident_dup_raw, None, &cfg).unwrap();
        assert!(
            ident_parsed
                .issues
                .iter()
                .any(|i| i.contains("duplicate entry")),
            "expected identical duplicate rejection, got {:?}",
            ident_parsed.issues
        );

        // 2. Missing required headers on swapdrive_manifest must fail closed (both direct & cache fast path).
        for bad in [
            br#"{"version":1,"drive":"hardened","bucket":"hard-bkt","prefix":"p/","entries":[]}"#.as_slice(),
            br#"{"kind":"swapdrive_manifest","version":1,"bucket":"hard-bkt","prefix":"p/","entries":[]}"#.as_slice(),
            br#"{"kind":"swapdrive_manifest","version":1,"drive":"hardened","prefix":"p/","entries":[]}"#.as_slice(),
            br#"{"kind":"swapdrive_manifest","version":1,"drive":"hardened","bucket":"hard-bkt","entries":[]}"#.as_slice(),
        ] {
            assert!(
                parse_manifest_bytes(bad, None, &cfg).is_err(),
                "expected missing header refusal for {}",
                String::from_utf8_lossy(bad)
            );
            let bad_raw_sha = hex::encode(Sha256::digest(bad));
            assert!(
                try_parse_cached_canonical_manifest(bad, &bad_raw_sha, &cfg).is_none(),
                "cache fast path must reject missing headers even if raw sha matches"
            );
        }

        // 3. Non-canonical pretty-printed JSON or unknown field whose raw sha matches an untrusted digest
        //    must be rejected by `try_parse_cached_canonical_manifest`.
        let extra_field = br#"{"bucket":"hard-bkt","drive":"hardened","entries":[],"extra":1,"kind":"swapdrive_manifest","prefix":"p/","version":1}"#;
        let extra_sha = hex::encode(Sha256::digest(extra_field));
        assert!(
            try_parse_cached_canonical_manifest(extra_field, &extra_sha, &cfg).is_none(),
            "cache fast path must reject unknown fields even when raw sha matches"
        );
        let spaced = b"{ \"bucket\":\"hard-bkt\",\"drive\":\"hardened\",\"entries\":[],\"kind\":\"swapdrive_manifest\",\"prefix\":\"p/\",\"version\":1 }";
        let spaced_sha = hex::encode(Sha256::digest(spaced));
        assert!(
            try_parse_cached_canonical_manifest(spaced, &spaced_sha, &cfg).is_none(),
            "cache fast path must reject non-canonical whitespace digest spoofing"
        );

        // 4. Legacy pretty-printed cached swapdrive_manifest gets upgraded to compact canonical bytes under lock.
        let canon_sha = compute_swapdrive_manifest_sha256(
            "hardened",
            "hard-bkt",
            "p/",
            std::slice::from_ref(&entry),
        )
        .unwrap();
        let legacy_doc = serde_json::to_vec_pretty(&serde_json::json!({
            "kind": "swapdrive_manifest",
            "version": 1,
            "drive": "hardened",
            "bucket": "hard-bkt",
            "prefix": "p/",
            "manifest_sha256": canon_sha,
            "generated_at": "2026-12-12T00:00:00Z",
            "entries": [entry],
        }))
        .unwrap();
        let cache_dir = cfg.state_dir_path(&root).join("manifests");
        fs::create_dir_all(&cache_dir).unwrap();
        let cache_file = cache_dir.join(format!("{canon_sha}.json"));
        fs::write(&cache_file, &legacy_doc).unwrap();
        assert_ne!(
            hex::encode(Sha256::digest(&legacy_doc)),
            canon_sha,
            "legacy cache file should start non-canonical"
        );

        let loaded = load_and_parse_manifest(
            &root,
            &cfg,
            "p/manifests/ignored-because-cached.json",
            true,
            Some(&canon_sha),
        )
        .await
        .unwrap();
        assert!(loaded.issues.is_empty());
        assert_eq!(loaded.computed_sha256, canon_sha);

        let upgraded = fs::read(&cache_file).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&upgraded)),
            canon_sha,
            "legacy cached manifest should be upgraded to exact canonical bytes"
        );
        let (_, is_canonical_hit) =
            try_parse_cached_canonical_manifest(&upgraded, &canon_sha, &cfg)
                .expect("upgraded cache should hit canonical fast path");
        assert!(is_canonical_hit);
    }
}
