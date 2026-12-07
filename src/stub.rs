use crate::apfs::{create_unique_nofollow, fsync_dir, safe_rel_path};
use crate::error::SwapError;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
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
    pub key: String,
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
    #[serde(default = "default_stub_version")]
    pub stub_version: u32,
}

fn default_stub_version() -> u32 {
    1
}

impl OffloadStub {
    pub fn read(path: &Path) -> Option<Self> {
        let md = fs::symlink_metadata(path).ok()?;
        if md.file_type().is_symlink() || !md.is_file() || md.len() > 256 * 1024 {
            return None;
        }
        let text = fs::read_to_string(path).ok()?;
        let s: Self = serde_json::from_str(&text).ok()?;
        if s.path.is_empty() || s.sha256.is_empty() || s.key.is_empty() || s.encoding.is_empty() {
            return None;
        }
        Some(s)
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
    let stripped = name.strip_suffix(suffix)?;
    if stripped.is_empty() {
        return None;
    }
    Some(stub_path.with_file_name(stripped))
}

/// Write a brand-new unique temporary stub via `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` + `fsync`.
pub fn write_unique_stub_tmp(stub_target: &Path, stub: &OffloadStub) -> Result<PathBuf> {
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
    let tmp = parent.join(format!(
        ".{stub_name}.{}.{}.tmp",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    let text = stub.to_pretty_json()?;
    let mut f = create_unique_nofollow(&tmp, 0o644)?;
    let res = (|| -> Result<()> {
        f.write_all(text.as_bytes())?;
        f.flush()?;
        // Ordered onto disk by the subsequent F_FULLFSYNC WAL `offload-prepare` barrier in `evict_batch`
        // before any temp stub is renamed into place or any payload file is unlinked.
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
        .write(true)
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
    let content = fs::read_to_string(journal_path)?;
    let mut prepared: Vec<(String, Vec<PrepareMember>)> = Vec::new();
    let mut seen_tx: HashMap<String, usize> = HashMap::new();
    let mut finished: HashSet<String> = HashSet::new();

    for line in content.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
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
            resolved.push((p, sp, tp, stub));
        }
        if !all_safe {
            actions.push(ReconcileAction {
                tx_id: tx,
                action: "skipped_unsafe_path".to_string(),
                members: members.len(),
            });
            continue;
        }

        let all_stubs_ready = resolved.iter().all(|(_, _, _, stub)| {
            fs::symlink_metadata(stub)
                .map(|m| m.is_file() && !m.file_type().is_symlink())
                .unwrap_or(false)
                && OffloadStub::read(stub).is_some()
        });

        if all_stubs_ready {
            if !dry_run {
                for (_, sp, tp, _) in &resolved {
                    if let Some(t) = tp {
                        remove_non_symlink(t);
                    }
                    remove_non_symlink(sp);
                }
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
            actions.push(ReconcileAction {
                tx_id: tx,
                action: if dry_run { "would_commit" } else { "committed" }.to_string(),
                members: resolved.len(),
            });
        } else {
            if !dry_run {
                for (p, sp, tp, stub) in &resolved {
                    if let Some(t) = tp {
                        remove_non_symlink(t);
                    }
                    let sp_ok = fs::symlink_metadata(sp)
                        .map(|m| m.is_file() && !m.file_type().is_symlink())
                        .unwrap_or(false);
                    if sp_ok && fs::symlink_metadata(p).is_err() {
                        fs::rename(sp, p)?;
                        if let Some(parent) = p.parent() {
                            let _ = fsync_dir(parent);
                        }
                    }
                    let p_ok = fs::symlink_metadata(p)
                        .map(|m| m.is_file() && !m.file_type().is_symlink())
                        .unwrap_or(false);
                    if p_ok {
                        remove_non_symlink(stub);
                    }
                }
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
            actions.push(ReconcileAction {
                tx_id: tx,
                action: if dry_run {
                    "would_rollback"
                } else {
                    "rolled_back"
                }
                .to_string(),
                members: resolved.len(),
            });
        }
    }
    Ok(actions)
}

fn remove_non_symlink(path: &Path) {
    if let Ok(md) = fs::symlink_metadata(path) {
        if !md.file_type().is_symlink() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Relative paths fetched back within `hold_hours` so eviction does not immediately re-offload them.
pub fn recent_fetches(journal_path: &Path, hold_hours: f64, now_epoch_secs: f64) -> HashSet<String> {
    let mut out = HashSet::new();
    if hold_hours <= 0.0 {
        return out;
    }
    let Ok(content) = fs::read_to_string(journal_path) else {
        return out;
    };
    let window = hold_hours * 3600.0;
    for line in content.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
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
            encoding: "identity".into(),
            member: None,
            pack_offset: None,
            pack_length: None,
            pack_codec: None,
            offloaded_at: Some(now_iso()),
            bucket: Some("test".into()),
            dataset_id: None,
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
}
