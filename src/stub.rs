use crate::apfs::{create_unique_nofollow, fsync_dir, safe_rel_path};
use crate::error::SwapError;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// `.offloaded` stub v1 JSON record.
/// Core fields:
/// `path`, `bytes`, `sha256`, `key`, `encoding` (plus optional `mtime_ns`, `mode`, `member`, `offloaded_at`, `dataset_id`).
// Fields are kept in strict alphabetical order so direct serde_json::to_string_pretty emits
// deterministic sorted-key JSON with zero intermediate serde_json::Value / BTreeMap allocations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OffloadStub {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    pub bytes: u64,
    #[serde(default)]
    pub dataset_id: Option<String>,
    pub encoding: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_profile: Option<String>,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    #[serde(default)]
    pub member: Option<String>,
    #[serde(default)]
    pub mode: Option<u32>,
    #[serde(default)]
    pub mtime_ns: Option<i64>,
    #[serde(default)]
    pub offloaded: String,
    #[serde(default)]
    pub offloaded_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_offset: Option<u64>,
    pub path: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(default = "default_stub_version")]
    pub stub_version: u32,
}

fn default_stub_version() -> u32 {
    1
}

impl OffloadStub {
    const MAX_STUB_BYTES: usize = 256 * 1024;

    fn parse_bytes(raw: &[u8]) -> Option<Self> {
        let s: Self = serde_json::from_slice(raw).ok()?;
        if s.path.is_empty() || s.sha256.is_empty() || s.key.is_empty() || s.encoding.is_empty() {
            return None;
        }
        Some(s)
    }

    pub fn read(path: &Path) -> Option<Self> {
        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        let md = f.metadata().ok()?;
        if !md.is_file() || md.len() > Self::MAX_STUB_BYTES as u64 {
            return None;
        }
        let len = md.len() as usize;
        if len <= 4096 {
            let mut buf = [0u8; 4096];
            let mut got = 0usize;
            while got < len {
                let n = f.read(&mut buf[got..len]).ok()?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            return Self::parse_bytes(&buf[..got]);
        }
        let mut buf = Vec::with_capacity(len);
        f.take(Self::MAX_STUB_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .ok()?;
        if buf.len() > Self::MAX_STUB_BYTES {
            return None;
        }
        Self::parse_bytes(&buf)
    }

    /// Fast path for callers that already verified `VREG` and `expected_len` via `getattrlistbulk`.
    /// Eliminates `lstat`, `fstat`, EOF `read`, and heap allocation for standard <=4 KiB stubs.
    pub fn read_regular_known_size(path: &Path, expected_len: u64) -> Option<Self> {
        if expected_len == 0 || expected_len > Self::MAX_STUB_BYTES as u64 {
            return None;
        }
        let len = expected_len as usize;
        if len < 4096 {
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .ok()?;
            let mut buf = [0u8; 4096];
            let n = f.read(&mut buf[..len + 1]).ok()?;
            if n == len {
                if let Some(parsed) = Self::parse_bytes(&buf[..n]) {
                    return Some(parsed);
                }
            }
        }
        Self::read(path)
    }

    /// Read and parse a stub directly from an already-locked `File` descriptor (e.g. `FileLock::lock_existing_exclusive`).
    /// Returns `Ok(None)` if the stub was unlinked concurrently while waiting for the lock (`nlink == 0`),
    /// `Err(())` if the file is unreadable or contains invalid JSON, or `Ok(Some(stub))` on success.
    pub fn read_from_locked_file(file: &mut File) -> std::result::Result<Option<Self>, ()> {
        let md = file.metadata().map_err(|_| ())?;
        if md.nlink() == 0 {
            return Ok(None);
        }
        if !md.is_file() || md.len() > Self::MAX_STUB_BYTES as u64 {
            return Err(());
        }
        file.seek(SeekFrom::Start(0)).map_err(|_| ())?;
        let len = md.len() as usize;
        if len <= 4096 {
            let mut buf = [0u8; 4096];
            let mut got = 0usize;
            while got < len {
                let n = file.read(&mut buf[got..len]).map_err(|_| ())?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            return Self::parse_bytes(&buf[..got]).map(Some).ok_or(());
        }
        let mut buf = Vec::with_capacity(len);
        file.take(Self::MAX_STUB_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| ())?;
        if buf.len() > Self::MAX_STUB_BYTES {
            return Err(());
        }
        Self::parse_bytes(&buf).map(Some).ok_or(())
    }

    pub fn to_pretty_json(&self) -> Result<String> {
        let mut s = serde_json::to_string_pretty(self)?;
        s.push('\n');
        Ok(s)
    }
}

pub fn stub_path_for(real_path: &Path, suffix: &str) -> PathBuf {
    let mut name = real_path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(suffix);
    real_path.with_file_name(name)
}

pub fn real_path_from_stub(stub_path: &Path, suffix: &str) -> Option<PathBuf> {
    let name = stub_path.file_name()?.to_str()?;
    let stripped = crate::ops::strip_suffix_ci(name, suffix)?;
    if stripped.is_empty() {
        return None;
    }
    Some(stub_path.with_file_name(stripped))
}

/// Compute a brand-new unique temporary stub path in the same directory as `stub_target`.
pub fn unique_stub_tmp_path(stub_target: &Path) -> Result<PathBuf> {
    if let Ok(md) = fs::symlink_metadata(stub_target) {
        if md.file_type().is_symlink() {
            return Err(SwapError::refused("refused symlinked stub target"));
        }
    }
    let parent = stub_target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("stub target has no parent"))?;
    if fs::symlink_metadata(parent)?.file_type().is_symlink() {
        return Err(SwapError::refused("refused symlinked stub parent directory"));
    }
    let stub_name = stub_target
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("non-utf8 stub filename"))?;
    Ok(parent.join(format!(
        ".{stub_name}.{}.{}.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..10]
    )))
}

/// Write a temporary stub strictly at `tmp` via `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`
/// and flush its data blocks (`fsync(2)` on macOS / `fdatasync` on Unix). Batch callers must
/// issue a volume write barrier (`fsync_dir` / `F_BARRIERFSYNC`) before renaming temp stubs.
pub fn write_unique_stub_tmp_at(tmp: &Path, stub: &OffloadStub) -> Result<()> {
    let text = stub.to_pretty_json()?;
    let mut f = create_unique_nofollow(tmp, 0o644)?;
    let res = (|| -> Result<()> {
        f.write_all(text.as_bytes())?;
        f.flush()?;
        crate::apfs::sync_file_for_barrier(&f)?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(tmp);
        return Err(e);
    }
    Ok(())
}

/// Write a single brand-new unique temporary stub via `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`
/// with an immediate ordered write barrier (`F_BARRIERFSYNC` on macOS / `fdatasync` on Unix).
pub fn write_unique_stub_tmp(stub_target: &Path, stub: &OffloadStub) -> Result<PathBuf> {
    let tmp = unique_stub_tmp_path(stub_target)?;
    let text = stub.to_pretty_json()?;
    let mut f = create_unique_nofollow(&tmp, 0o644)?;
    let res = (|| -> Result<()> {
        f.write_all(text.as_bytes())?;
        f.flush()?;
        crate::apfs::sync_file_ordered(&f)?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(tmp)
}

/// Append one fsynced sorted-key JSONL record to the WAL journal (`O_NOFOLLOW`).
pub fn append_journal(journal_path: &Path, record: &serde_json::Value) -> Result<()> {
    append_journal_batch(journal_path, std::slice::from_ref(record))
}

/// Append a batch of sorted-key JSONL records to the WAL journal (`O_NOFOLLOW`) with one full `sync_all`.
pub fn append_journal_batch(journal_path: &Path, records: &[serde_json::Value]) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    if let Some(parent) = journal_path.parent() {
        if let Ok(md) = fs::symlink_metadata(parent) {
            if md.file_type().is_symlink() {
                return Err(SwapError::refused(format!(
                    "refused symlinked journal parent: {}",
                    parent.display()
                )));
            }
        }
        fs::create_dir_all(parent)?;
    }
    if let Ok(md) = fs::symlink_metadata(journal_path) {
        if md.file_type().is_symlink() {
            return Err(SwapError::refused(format!(
                "refused symlinked journal file: {}",
                journal_path.display()
            )));
        }
    }
    let mut buf = Vec::with_capacity(records.len() * 256);
    for record in records {
        let sorted_line = match record {
            serde_json::Value::Object(map) => {
                let ordered: BTreeMap<_, _> = map.iter().collect();
                serde_json::to_string(&ordered)?
            }
            other => serde_json::to_string(other)?,
        };
        buf.extend_from_slice(sorted_line.as_bytes());
        buf.push(b'\n');
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(journal_path)
        .with_context(|| format!("failed opening journal {}", journal_path.display()))?;
    f.write_all(&buf)?;
    f.flush()?;
    f.sync_all()?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReconcileAction {
    pub tx_id: String,
    pub action: String,
    pub members: usize,
}

#[derive(Clone, Debug, Deserialize)]
struct PrepareMember {
    path: String,
    staged: String,
    #[serde(default)]
    tmp_stub: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    bytes: Option<u64>,
    #[serde(default)]
    key: Option<String>,
}

fn stub_matches_member(stub: &OffloadStub, m: &PrepareMember) -> bool {
    if stub.path != m.path {
        return false;
    }
    if let Some(ref want_sha) = m.sha256 {
        if !want_sha.is_empty() && stub.sha256 != *want_sha {
            return false;
        }
    }
    if let Some(ref want_key) = m.key {
        if !want_key.is_empty() && stub.key != *want_key {
            return false;
        }
    }
    if let Some(want_bytes) = m.bytes {
        if stub.bytes != want_bytes {
            return false;
        }
    }
    true
}

/// Recover any incomplete `offload-prepare` transactions left behind by a crash.
/// - If every member's `.offloaded` stub exists and parses cleanly -> remove temp/staged files and log `offload-commit`.
/// - Otherwise -> rename staged files back to their original paths, remove partial stubs/temps, and log `offload-rollback`.
pub fn reconcile_journal(
    root: &Path,
    journal_path: &Path,
    stub_suffix: &str,
    dry_run: bool,
) -> Result<Vec<ReconcileAction>> {
    let Ok(md) = fs::symlink_metadata(journal_path) else {
        return Ok(Vec::new());
    };
    if md.file_type().is_symlink() || !md.is_file() {
        return Ok(Vec::new());
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(journal_path)?;
    let mut reader = BufReader::with_capacity(256 * 1024, f);
    let mut prepared: Vec<(String, Vec<PrepareMember>)> = Vec::new();
    let mut seen_tx: HashMap<String, usize> = HashMap::new();
    let mut finished: HashSet<String> = HashSet::new();

    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim_end()) else {
            continue;
        };
        let Some(tx) = v.get("tx_id").and_then(|x| x.as_str()) else {
            continue;
        };
        match v.get("op").and_then(|x| x.as_str()) {
            Some("offload-prepare") => {
                if let Some(mval) = v.get("members") {
                    if let Ok(members) = serde_json::from_value::<Vec<PrepareMember>>(mval.clone()) {
                        if let Some(&idx) = seen_tx.get(tx) {
                            prepared[idx].1 = members;
                        } else {
                            seen_tx.insert(tx.to_string(), prepared.len());
                            prepared.push((tx.to_string(), members));
                        }
                    }
                }
            }
            Some("offload-commit" | "offload-rollback") => {
                finished.insert(tx.to_string());
            }
            _ => {}
        }
    }

    let mut actions = Vec::new();
    for (tx, members) in prepared {
        if finished.contains(&tx) || members.is_empty() {
            continue;
        }
        let mut resolved = Vec::with_capacity(members.len());
        let mut all_safe = true;
        for m in &members {
            let Some((_, p)) = safe_rel_path(root, &m.path) else {
                all_safe = false;
                break;
            };
            let Some((_, sp)) = safe_rel_path(root, &m.staged) else {
                all_safe = false;
                break;
            };
            let tp = match m.tmp_stub.as_deref() {
                Some(ts) if !ts.is_empty() => match safe_rel_path(root, ts) {
                    Some((_, path)) => Some(path),
                    None => {
                        all_safe = false;
                        break;
                    }
                },
                _ => None,
            };
            let stub = stub_path_for(&p, stub_suffix);
            resolved.push((p, sp, tp, stub, m));
        }
        if !all_safe {
            actions.push(ReconcileAction {
                tx_id: tx,
                action: "skipped_unsafe_path".to_string(),
                members: members.len(),
            });
            continue;
        }

        let all_stubs_ready = resolved.iter().all(|(_, _, _, stub, m)| {
            fs::symlink_metadata(stub)
                .map(|md| md.is_file() && !md.file_type().is_symlink())
                .unwrap_or(false)
                && OffloadStub::read(stub)
                    .map(|s| stub_matches_member(&s, m))
                    .unwrap_or(false)
        });

        if all_stubs_ready {
            let mut all_unlinked = true;
            if !dry_run {
                for (_, sp, tp, _, _) in &resolved {
                    if let Some(t) = tp {
                        let _ = remove_non_symlink(t);
                    }
                    if !remove_non_symlink(sp) {
                        all_unlinked = false;
                    }
                }
                if all_unlinked {
                    append_journal(
                        journal_path,
                        &serde_json::json!({
                            "at": now_iso(),
                            "op": "offload-commit",
                            "tx_id": tx,
                            "reconciled": true,
                        }),
                    )?;
                }
            }
            actions.push(ReconcileAction {
                tx_id: tx,
                action: if dry_run {
                    "would_commit"
                } else if all_unlinked {
                    "committed"
                } else {
                    "commit_incomplete"
                }
                .to_string(),
                members: resolved.len(),
            });
        } else {
            let mut all_cleaned = true;
            if !dry_run {
                for (p, sp, tp, stub, m) in &resolved {
                    if let Some(t) = tp {
                        let _ = remove_non_symlink(t);
                    }
                    let sp_ok = fs::symlink_metadata(sp)
                        .map(|md| md.is_file() && !md.file_type().is_symlink())
                        .unwrap_or(false);
                    if sp_ok {
                        match crate::apfs::place_file_no_clobber(sp, p)? {
                            true => {
                                if let Some(parent) = p.parent() {
                                    let _ = fsync_dir(parent);
                                }
                            }
                            false => {
                                // `p` already exists (restored by concurrent pull or rewritten by user);
                                // never clobber `p`, and remove the redundant staged `.evicting` copy.
                                if !remove_non_symlink(sp) {
                                    all_cleaned = false;
                                }
                            }
                        }
                    }
                    let p_ok = fs::symlink_metadata(p)
                        .map(|md| md.is_file() && !md.file_type().is_symlink())
                        .unwrap_or(false);
                    if p_ok {
                        // Only remove stub if it belongs to this rolled-back transaction (never delete an unrelated stub).
                        let should_rm_stub = OffloadStub::read(stub)
                            .map(|s| stub_matches_member(&s, m))
                            .unwrap_or(true);
                        if should_rm_stub {
                            let _ = remove_non_symlink(stub);
                        }
                    }
                }
                if all_cleaned {
                    append_journal(
                        journal_path,
                        &serde_json::json!({
                            "at": now_iso(),
                            "op": "offload-rollback",
                            "tx_id": tx,
                            "reconciled": true,
                        }),
                    )?;
                }
            }
            actions.push(ReconcileAction {
                tx_id: tx,
                action: if dry_run {
                    "would_rollback"
                } else if all_cleaned {
                    "rolled_back"
                } else {
                    "rollback_incomplete"
                }
                .to_string(),
                members: resolved.len(),
            });
        }
    }
    Ok(actions)
}

fn remove_non_symlink(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(md) if !md.file_type().is_symlink() => match fs::remove_file(path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        },
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadIntentMember {
    pub rel_path: String,
    pub sha256: String,
    #[serde(default)]
    pub blake3: Option<String>,
    pub bytes: u64,
    pub encoding: String,
    #[serde(default)]
    pub member: Option<String>,
    #[serde(default)]
    pub pack_sha256: Option<String>,
    #[serde(default)]
    pub pack_offset: Option<u64>,
    #[serde(default)]
    pub pack_length: Option<u64>,
    #[serde(default)]
    pub pack_codec: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadIntentRecord {
    pub tx_id: String,
    pub object_key: String,
    pub expected_stored_bytes: u64,
    #[serde(default)]
    pub conflict_policy: Option<String>,
    #[serde(default)]
    pub is_cas_key: Option<bool>,
    pub members: Vec<UploadIntentMember>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingMultipartAbort {
    pub object_key: String,
    pub upload_id: String,
}

/// Return any `multipart-abort-failed` journal records that lack a matching `multipart-abort-resolved`.
pub fn pending_multipart_aborts(journal_path: &Path) -> Result<Vec<PendingMultipartAbort>> {
    let Ok(md) = fs::symlink_metadata(journal_path) else {
        return Ok(Vec::new());
    };
    if md.file_type().is_symlink() || !md.is_file() {
        return Ok(Vec::new());
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(journal_path)?;
    let mut reader = BufReader::with_capacity(256 * 1024, f);
    let mut pending: Vec<PendingMultipartAbort> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut resolved: HashSet<(String, String)> = HashSet::new();

    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        if !line.contains("multipart-abort-") {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim_end()) else {
            continue;
        };
        let Some(op) = v.get("op").and_then(|x| x.as_str()) else {
            continue;
        };
        let (Some(key), Some(uid)) = (
            v.get("object_key").and_then(|x| x.as_str()),
            v.get("upload_id").and_then(|x| x.as_str()),
        ) else {
            continue;
        };
        match op {
            "multipart-abort-failed" => {
                let k = (key.to_string(), uid.to_string());
                if seen.insert(k.clone()) {
                    pending.push(PendingMultipartAbort {
                        object_key: k.0,
                        upload_id: k.1,
                    });
                }
            }
            "multipart-abort-resolved" => {
                resolved.insert((key.to_string(), uid.to_string()));
            }
            _ => {}
        }
    }
    Ok(pending
        .into_iter()
        .filter(|p| !resolved.contains(&(p.object_key.clone(), p.upload_id.clone())))
        .collect())
}

/// Return any `upload-intent` journal records that lack a matching `upload-commit` or `upload-abort`.
pub fn pending_upload_intents(journal_path: &Path) -> Result<Vec<UploadIntentRecord>> {
    let Ok(md) = fs::symlink_metadata(journal_path) else {
        return Ok(Vec::new());
    };
    if md.file_type().is_symlink() || !md.is_file() {
        return Ok(Vec::new());
    }
    // Pass 1 (O(tx_ids) memory): collect all committed/aborted tx_ids without parsing multi-MB member arrays.
    let mut finished: HashSet<String> = HashSet::new();
    {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(journal_path)?;
        let mut reader = BufReader::with_capacity(256 * 1024, f);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if !line.contains("\"upload-commit\"") && !line.contains("\"upload-abort\"") {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim_end()) {
                if let (Some("upload-commit" | "upload-abort"), Some(tx)) = (
                    v.get("op").and_then(|x| x.as_str()),
                    v.get("tx_id").and_then(|x| x.as_str()),
                ) {
                    finished.insert(tx.to_string());
                }
            }
        }
    }
    // Pass 2 (streaming): deserialize ONLY unfinished `upload-intent` lines!
    let mut intents: Vec<UploadIntentRecord> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(journal_path)?;
        let mut reader = BufReader::with_capacity(256 * 1024, f);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if !line.contains("\"upload-intent\"") {
                continue;
            }
            if let Ok(rec) = serde_json::from_str::<UploadIntentRecord>(line.trim_end()) {
                if finished.contains(&rec.tx_id) || rec.members.is_empty() {
                    continue;
                }
                if let Some(&idx) = seen.get(&rec.tx_id) {
                    intents[idx] = rec;
                } else {
                    seen.insert(rec.tx_id.clone(), intents.len());
                    intents.push(rec);
                }
            }
        }
    }
    Ok(intents)
}

/// Relative paths fetched back within `hold_hours` so eviction does not immediately re-offload them.
pub fn recent_fetches(journal_path: &Path, hold_hours: f64, now_epoch_secs: f64) -> HashSet<String> {
    let mut out = HashSet::new();
    if hold_hours <= 0.0 {
        return out;
    }
    let Ok(f) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(journal_path)
    else {
        return out;
    };
    let mut reader = BufReader::with_capacity(256 * 1024, f);
    let window = hold_hours * 3600.0;
    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else {
            break;
        };
        if n == 0 {
            break;
        }
        if !line.contains("\"fetch\"") {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim_end()) else {
            continue;
        };
        if v.get("op").and_then(|x| x.as_str()) != Some("fetch") {
            continue;
        }
        let Some(at) = v.get("at").and_then(|x| x.as_str()) else {
            continue;
        };
        let Some(path) = v.get("path").and_then(|x| x.as_str()) else {
            continue;
        };
        if let Ok(dt) = DateTime::parse_from_rfc3339(at) {
            let ts = dt.timestamp() as f64 + (dt.timestamp_subsec_nanos() as f64) * 1e-9;
            if now_epoch_secs - ts < window {
                out.insert(path.to_string());
            }
        }
    }
    out
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct JournalCompactReport {
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub kept_lines: usize,
    pub dropped_lines: usize,
}

/// Crash-safe streaming WAL journal compaction: drops committed/rolled-back/resolved pairs and
/// expired `fetch` entries while preserving 100% of uncommitted `offload-prepare`, `upload-intent`,
/// `multipart-abort-failed`, and active `refetch_hold_hours` `fetch` entries.
pub fn compact_journal(
    journal_path: &Path,
    hold_hours: f64,
    now_epoch_secs: f64,
    dry_run: bool,
) -> Result<JournalCompactReport> {
    let Ok(md) = fs::symlink_metadata(journal_path) else {
        return Ok(JournalCompactReport::default());
    };
    if md.file_type().is_symlink() || !md.is_file() {
        return Ok(JournalCompactReport::default());
    }
    let before_bytes = md.len();
    if before_bytes == 0 {
        return Ok(JournalCompactReport::default());
    }

    // Pass 1 (streaming): identify every finished transaction / resolved multipart abort.
    let mut finished_offload: HashSet<String> = HashSet::new();
    let mut finished_upload: HashSet<String> = HashSet::new();
    let mut resolved_multipart: HashSet<(String, String)> = HashSet::new();
    {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(journal_path)?;
        let mut reader = BufReader::with_capacity(256 * 1024, f);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trim = line.trim_end();
            if trim.is_empty() {
                continue;
            }
            // Fast substring prefilter: skip giant `upload-intent` lines in Pass 1!
            if !trim.contains("-commit\"")
                && !trim.contains("-rollback\"")
                && !trim.contains("-abort\"")
                && !trim.contains("-resolved\"")
            {
                continue;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(trim) else {
                continue;
            };
            match v.get("op").and_then(|x| x.as_str()) {
                Some("offload-commit" | "offload-rollback") => {
                    if let Some(tx) = v.get("tx_id").and_then(|x| x.as_str()) {
                        finished_offload.insert(tx.to_string());
                    }
                }
                Some("upload-commit" | "upload-abort") => {
                    if let Some(tx) = v.get("tx_id").and_then(|x| x.as_str()) {
                        finished_upload.insert(tx.to_string());
                    }
                }
                Some("multipart-abort-resolved") => {
                    if let (Some(k), Some(u)) = (
                        v.get("object_key").and_then(|x| x.as_str()),
                        v.get("upload_id").and_then(|x| x.as_str()),
                    ) {
                        resolved_multipart.insert((k.to_string(), u.to_string()));
                    }
                }
                _ => {}
            }
        }
    }

    // Pass 2 (streaming): retain ONLY active/uncommitted records and in-window fetch records.
    let parent = journal_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("journal path has no parent"))?;
    let tmp_path = parent.join(format!(
        ".offload-journal.compact.{}.{}.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let mut out_file = if dry_run {
        None
    } else {
        Some(create_unique_nofollow(&tmp_path, 0o644)?)
    };

    let window = hold_hours.max(0.0) * 3600.0;
    let mut kept_lines = 0usize;
    let mut dropped_lines = 0usize;
    let mut after_bytes = 0u64;

    let pass2_res: Result<()> = (|| {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(journal_path)?;
        let mut reader = BufReader::with_capacity(256 * 1024, f);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trim = line.trim_end();
            if trim.is_empty() {
                dropped_lines += 1;
                continue;
            }
            let mut keep = false;
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(trim) {
                match v.get("op").and_then(|x| x.as_str()) {
                    Some("offload-prepare") => {
                        if let Some(tx) = v.get("tx_id").and_then(|x| x.as_str()) {
                            keep = !finished_offload.contains(tx);
                        }
                    }
                    Some("upload-intent") => {
                        if let Some(tx) = v.get("tx_id").and_then(|x| x.as_str()) {
                            keep = !finished_upload.contains(tx);
                        }
                    }
                    Some("multipart-abort-failed") => {
                        if let (Some(k), Some(u)) = (
                            v.get("object_key").and_then(|x| x.as_str()),
                            v.get("upload_id").and_then(|x| x.as_str()),
                        ) {
                            keep = !resolved_multipart.contains(&(k.to_string(), u.to_string()));
                        }
                    }
                    Some("fetch") if window > 0.0 => {
                        if let Some(at) = v.get("at").and_then(|x| x.as_str()) {
                            if let Ok(dt) = DateTime::parse_from_rfc3339(at) {
                                let ts = dt.timestamp() as f64
                                    + (dt.timestamp_subsec_nanos() as f64) * 1e-9;
                                keep = now_epoch_secs - ts < window;
                            }
                        }
                    }
                    _ => {
                        // Committed/rolled-back/resolved markers & informational records are droppable.
                        keep = false;
                    }
                }
            } else {
                // Preserve unparseable lines conservatively rather than silently discarding unknown state.
                keep = true;
            }

            if keep {
                kept_lines += 1;
                after_bytes += (trim.len() as u64) + 1;
                if let Some(ref mut of) = out_file {
                    of.write_all(trim.as_bytes())?;
                    of.write_all(b"\n")?;
                }
            } else {
                dropped_lines += 1;
            }
        }
        if let Some(mut of) = out_file.take() {
            of.flush()?;
            of.sync_all()?;
        }
        Ok(())
    })();

    if let Err(e) = pass2_res {
        if !dry_run {
            let _ = fs::remove_file(&tmp_path);
        }
        return Err(e);
    }

    if !dry_run {
        if dropped_lines == 0 {
            let _ = fs::remove_file(&tmp_path);
            after_bytes = before_bytes;
        } else {
            fs::rename(&tmp_path, journal_path)?;
            let _ = fsync_dir(parent);
        }
    }

    Ok(JournalCompactReport {
        before_bytes,
        after_bytes,
        kept_lines,
        dropped_lines,
    })
}

pub fn now_iso() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parses_v1_stub_verbatim() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("big.parquet.offloaded");
        let stub_json = r#"{
 "bytes": 123456,
 "dataset_id": "ds-1",
 "encoding": "identity",
 "key": "backup/cas/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
 "member": null,
 "mode": 420,
 "mtime_ns": 1700000000000000000,
 "offloaded": "The bytes of this file are in the private bucket...",
 "offloaded_at": "2026-11-12T10:00:00Z",
 "path": "runs/data/big.parquet",
 "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}"#;
        fs::write(&p, stub_json).unwrap();
        let s = OffloadStub::read(&p).unwrap();
        assert_eq!(s.path, "runs/data/big.parquet");
        assert_eq!(s.bytes, 123456);
        assert_eq!(s.encoding, "identity");
        assert_eq!(s.dataset_id.as_deref(), Some("ds-1"));
    }

    #[test]
    fn reconcile_rolls_back_when_stub_missing_and_commits_when_ready() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let j = root.join(".swapdrive/journal.jsonl");
        let staged = root.join(".a.bin.evicting.1");
        fs::write(&staged, b"original-bytes").unwrap();
        append_journal(
            &j,
            &serde_json::json!({
                "at": now_iso(),
                "op": "offload-prepare",
                "tx_id": "tx-rb",
                "members": [{"path": "a.bin", "staged": ".a.bin.evicting.1", "tmp_stub": null}]
            }),
        )
        .unwrap();

        let actions = reconcile_journal(&root, &j, ".offloaded", false).unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].action, "rolled_back");
        assert_eq!(fs::read(root.join("a.bin")).unwrap(), b"original-bytes");
        assert!(!staged.exists());

        // Now test commit when stub IS present.
        let staged2 = root.join(".b.bin.evicting.2");
        fs::write(&staged2, b"gone").unwrap();
        let stub = OffloadStub {
            stub_version: 1,
            offloaded: "ok".into(),
            path: "b.bin".into(),
            bytes: 4,
            sha256: "0".repeat(64),
            blake3: None,
            mtime_ns: None,
            mode: Some(0o644),
            key: "b.bin".into(),
            manifest_sha256: None,
            encoding: "identity".into(),
            gdrive_profile: None,
            member: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
            offloaded_at: Some(now_iso()),
            bucket: Some("test".into()),
            dataset_id: None,
            storage_class: None,
        };
        fs::write(root.join("b.bin.offloaded"), stub.to_pretty_json().unwrap()).unwrap();
        append_journal(
            &j,
            &serde_json::json!({
                "at": now_iso(),
                "op": "offload-prepare",
                "tx_id": "tx-cm",
                "members": [{"path": "b.bin", "staged": ".b.bin.evicting.2", "tmp_stub": null}]
            }),
        )
        .unwrap();
        let actions2 = reconcile_journal(&root, &j, ".offloaded", false).unwrap();
        assert_eq!(actions2.len(), 1);
        assert_eq!(actions2[0].action, "committed");
        assert!(!staged2.exists());
        assert!(root.join("b.bin.offloaded").is_file());
    }

    #[test]
    fn compact_journal_drops_committed_and_preserves_uncommitted_and_recent_fetches() {
        let dir = TempDir::new().unwrap();
        let j = dir.path().join("offload-journal.jsonl");
        let now_str = now_iso();
        let now_ep = Utc::now().timestamp() as f64;
        append_journal_batch(
            &j,
            &[
                serde_json::json!({"at": now_str, "op": "upload-intent", "tx_id": "tx-done", "object_key": "k1", "expected_stored_bytes": 10, "members": [{"rel_path":"a","sha256":"00","bytes":10,"encoding":"identity"}]}),
                serde_json::json!({"at": now_str, "op": "upload-commit", "tx_id": "tx-done"}),
                serde_json::json!({"at": now_str, "op": "upload-intent", "tx_id": "tx-open", "object_key": "k2", "expected_stored_bytes": 20, "members": [{"rel_path":"b","sha256":"11","bytes":20,"encoding":"identity"}]}),
                serde_json::json!({"at": "2020-01-01T00:00:00Z", "op": "fetch", "path": "old_fetch.bin"}),
                serde_json::json!({"at": now_str, "op": "fetch", "path": "fresh_fetch.bin"}),
            ],
        )
        .unwrap();

        let dry = compact_journal(&j, 24.0, now_ep, true).unwrap();
        assert_eq!(dry.kept_lines, 2);
        assert_eq!(dry.dropped_lines, 3);

        let done = compact_journal(&j, 24.0, now_ep, false).unwrap();
        assert_eq!(done.kept_lines, 2);
        assert_eq!(done.dropped_lines, 3);
        assert!(done.after_bytes < done.before_bytes);

        let pending = pending_upload_intents(&j).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].tx_id, "tx-open");
        let fetches = recent_fetches(&j, 24.0, now_ep);
        assert!(fetches.contains("fresh_fetch.bin"));
        assert!(!fetches.contains("old_fetch.bin"));
    }
}
