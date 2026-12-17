use crate::config::{SwapConfig, Preset};
use crate::engine::{run_pull, run_push};
use crate::hash::{blake3_file_rayon, sha256_path};
use crate::remote::RemoteClient;
use crate::scan::scan_drive;
use crate::size::ByteSize;
use crate::stub::{append_journal, now_iso, reconcile_journal};
use anyhow::Result;
use serde::Serialize;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum BenchSuite {
    All,
    Scan,
    Hash,
    LocalIo,
    Remote,
}

impl BenchSuite {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Scan => "scan",
            Self::Hash => "hash",
            Self::LocalIo => "local-io",
            Self::Remote => "remote",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanBenchResult {
    pub rust_elapsed_ms: f64,
    pub files: u64,
    pub files_per_sec: f64,
    pub private_bytes: u64,
    pub physical_bytes: u64,
    pub logical_bytes: u64,
    pub stubs: u64,
    pub mount_boundaries_pruned: u64,
    pub threads: usize,
    pub python_elapsed_ms: Option<f64>,
    pub python_files: Option<u64>,
    pub python_private_bytes: Option<u64>,
    pub speedup_vs_python: Option<f64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct HashBenchResult {
    pub size_bytes: u64,
    pub sha256_ms: f64,
    pub sha256_mib_per_sec: f64,
    pub blake3_rayon_ms: f64,
    pub blake3_rayon_mib_per_sec: f64,
    pub blake3_speedup: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LocalIoBenchResult {
    pub files: usize,
    pub total_bytes: u64,
    pub push_evict_ms: f64,
    pub push_evict_mib_per_sec: f64,
    pub pull_verify_ms: f64,
    pub pull_verify_mib_per_sec: f64,
    pub stubs_created: usize,
    pub files_restored: usize,
    pub wal_rollback_ok: bool,
    pub wal_commit_ok: bool,
    pub apfs_clone_zero_private_ok: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RemoteBenchResult {
    pub prefix: String,
    pub list_ms: f64,
    pub objects: usize,
    pub total_bytes: u64,
    pub sample_key: Option<String>,
    pub head_ms: Option<f64>,
    pub range_64k_ms: Option<f64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct BenchReport {
    pub drive: String,
    pub suite: String,
    pub passive_read_only: bool,
    pub scan: Option<ScanBenchResult>,
    pub hash: Option<HashBenchResult>,
    pub local_io: Option<LocalIoBenchResult>,
    pub remote: Option<RemoteBenchResult>,
}

pub async fn run_bench(
    root: Option<&Path>,
    cfg: Option<&SwapConfig>,
    suite: BenchSuite,
    size_bytes: u64,
    num_files: usize,
    compare_python: bool,
) -> Result<BenchReport> {
    let drive_name = cfg
        .map(|c| c.drive.name.clone())
        .unwrap_or_else(|| "standalone".to_string());

    let scan = if matches!(suite, BenchSuite::All | BenchSuite::Scan) {
        if let (Some(r), Some(c)) = (root, cfg) {
            Some(bench_scan(r, c, compare_python)?)
        } else {
            None
        }
    } else {
        None
    };

    let hash = if matches!(suite, BenchSuite::All | BenchSuite::Hash) {
        Some(bench_hash(size_bytes.max(1 << 20))?)
    } else {
        None
    };

    let local_io = if matches!(suite, BenchSuite::All | BenchSuite::LocalIo) {
        Some(bench_local_io(size_bytes.max(1 << 20), num_files.max(1)).await?)
    } else {
        None
    };

    let remote = if matches!(suite, BenchSuite::Remote) {
        if let (Some(r), Some(c)) = (root, cfg) {
            Some(bench_remote_ro(r, c).await?)
        } else {
            anyhow::bail!("--suite remote requires a drive config");
        }
    } else {
        None
    };

    Ok(BenchReport {
        drive: drive_name,
        suite: suite.as_str().to_string(),
        passive_read_only: true,
        scan,
        hash,
        local_io,
        remote,
    })
}

fn bench_scan(root: &Path, cfg: &SwapConfig, compare_python: bool) -> Result<ScanBenchResult> {
    let rep = scan_drive(root, cfg, false, true, 0)?;
    let fps = if rep.elapsed_ms > 0.0 {
        rep.total_files as f64 / (rep.elapsed_ms / 1000.0)
    } else {
        0.0
    };

    let (py_ms, py_files, py_priv, speedup) = if compare_python {
        match run_python_apfs_walk(root, &cfg.scan_root_path(root), cfg) {
            Some((ms, f, pb)) => (
                Some(round2(ms)),
                Some(f),
                Some(pb),
                Some(round2(ms / rep.elapsed_ms.max(0.01))),
            ),
            None => (None, None, None, None),
        }
    } else {
        (None, None, None, None)
    };

    Ok(ScanBenchResult {
        rust_elapsed_ms: round2(rep.elapsed_ms),
        files: rep.total_files,
        files_per_sec: round2(fps),
        private_bytes: rep.total_private_bytes,
        physical_bytes: rep.total_physical_bytes,
        logical_bytes: rep.total_logical_bytes,
        stubs: rep.stub_count,
        mount_boundaries_pruned: rep.excluded.mount_boundary,
        threads: cfg.effective_walk_threads(),
        python_elapsed_ms: py_ms,
        python_files: py_files,
        python_private_bytes: py_priv,
        speedup_vs_python: speedup,
    })
}

fn run_python_apfs_walk(root: &Path, scan_root: &Path, cfg: &SwapConfig) -> Option<(f64, u64, u64)> {
    let dirs_json = serde_json::to_string(&cfg.scan.exclude_dir_names).ok()?;
    let mut abs_excl: Vec<String> = cfg
        .hardcoded_exclude_abs(root)
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    for rp in &cfg.scan.exclude_paths {
        let trimmed = rp.trim_start_matches("./").trim_end_matches('/');
        if !trimmed.is_empty() {
            abs_excl.push(root.join(trimmed).to_string_lossy().into_owned());
        }
    }
    let paths_json = serde_json::to_string(&abs_excl).ok()?;
    let script = r#"
import ctypes, ctypes.util, json, os, stat, struct, sys, time
base = sys.argv[1]
skip_dirs = set(json.loads(sys.argv[2]))
stub_suffix = sys.argv[3]
skip_paths = tuple(p.rstrip("/") for p in json.loads(sys.argv[4]))
def excluded(p):
    return any(p == s or p.startswith(s + "/") for s in skip_paths)
libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
class AttrList(ctypes.Structure):
    _fields_ = [("bitmapcount", ctypes.c_ushort), ("reserved", ctypes.c_ushort),
                ("commonattr", ctypes.c_uint), ("volattr", ctypes.c_uint),
                ("dirattr", ctypes.c_uint), ("fileattr", ctypes.c_uint), ("forkattr", ctypes.c_uint)]
want = AttrList(5, 0, 0x80000000, 0, 0, 0, 0x8)
got = ctypes.create_string_buffer(32)
def priv(p, st):
    if libc.getattrlist(os.fsencode(p), ctypes.byref(want), got, 32, 0x21) == 0:
        *_, fork, sz = struct.unpack("<6Iq", got.raw)
        if fork & 0x8:
            if sz == 0 and st.st_blocks == 0 and 0 < st.st_size <= 65536:
                return st.st_size
            return sz
    return min(st.st_size, st.st_blocks * 512)
t0 = time.perf_counter()
root_dev = os.lstat(base).st_dev
files = total = 0
for dp, dns, fns in os.walk(base, followlinks=False):
    keep = []
    for d in dns:
        if d in skip_dirs:
            continue
        sub = os.path.join(dp, d)
        if excluded(sub):
            continue
        try:
            st = os.lstat(sub)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or st.st_dev != root_dev or os.path.ismount(sub):
            continue
        keep.append(d)
    dns[:] = keep
    for n in fns:
        if n.endswith(stub_suffix):
            continue
        p = os.path.join(dp, n)
        if excluded(p):
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            total += priv(p, st)
            files += 1
ms = (time.perf_counter() - t0) * 1000.0
print(json.dumps({"ms": ms, "files": files, "priv": total}))
"#;
    let out = Command::new("python3")
        .args([
            "-I",
            "-c",
            script,
            &scan_root.to_string_lossy(),
            &dirs_json,
            &cfg.drive.stub_suffix,
            &paths_json,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    Some((
        v.get("ms")?.as_f64()?,
        v.get("files")?.as_u64()?,
        v.get("priv")?.as_u64()?,
    ))
}

fn bench_hash(size_bytes: u64) -> Result<HashBenchResult> {
    let dir = std::env::temp_dir().join(format!("swapdrive-bench-hash-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&dir)?;
    let fp = dir.join("payload.bin");
    let block: Vec<u8> = (0..(1 << 20)).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
    {
        let mut f = File::create(&fp)?;
        let mut rem = size_bytes;
        while rem > 0 {
            let w = (rem as usize).min(block.len());
            f.write_all(&block[..w])?;
            rem -= w as u64;
        }
        f.flush()?;
    }

    let t_sha = Instant::now();
    let _ = sha256_path(&fp, 4 << 20)?;
    let sha_ms = t_sha.elapsed().as_secs_f64() * 1000.0;

    let t_b3 = Instant::now();
    let _ = blake3_file_rayon(&fp)?;
    let b3_ms = t_b3.elapsed().as_secs_f64() * 1000.0;

    let _ = fs::remove_dir_all(&dir);
    let mib = size_bytes as f64 / (1024.0 * 1024.0);
    Ok(HashBenchResult {
        size_bytes,
        sha256_ms: round2(sha_ms),
        sha256_mib_per_sec: round2(mib / (sha_ms / 1000.0).max(1e-6)),
        blake3_rayon_ms: round2(b3_ms),
        blake3_rayon_mib_per_sec: round2(mib / (b3_ms / 1000.0).max(1e-6)),
        blake3_speedup: round2(sha_ms / b3_ms.max(1e-6)),
    })
}

async fn bench_local_io(total_bytes: u64, files: usize) -> Result<LocalIoBenchResult> {
    let base = std::env::temp_dir().join(format!("swapdrive-bench-io-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(base.join("media"))?;
    let root = base.canonicalize().unwrap_or(base.clone());

    let mut cfg = SwapConfig::from_preset(Preset::Local, "bench", "bench");
    cfg.budget.check_open_files = false;
    cfg.budget.min_host_free_bytes = ByteSize::mib(128);
    cfg.transfer.multipart_threshold_bytes = ByteSize::mib(8);
    cfg.transfer.multipart_chunk_bytes = ByteSize::mib(2);
    cfg.transfer.range_download_threshold_bytes = ByteSize::mib(8);
    cfg.transfer.range_download_chunk_bytes = ByteSize::mib(2);

    let per_file = (total_bytes / files as u64).max(4096);
    let mut actual_total = 0u64;
    let seed_chunk: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 73 + 11) & 0xff) as u8).collect();
    for i in 0..files {
        let p = root.join(format!("media/clip-{i:04}.bin"));
        let mut f = File::create(&p)?;
        let mut rem = per_file;
        while rem > 0 {
            let take = (rem as usize).min(seed_chunk.len());
            f.write_all(&seed_chunk[..take])?;
            rem -= take as u64;
        }
        f.write_all(&i.to_le_bytes())?;
        actual_total += per_file + 8;
    }

    let t_push = Instant::now();
    let push = run_push(&root, &cfg, &["media".to_string()], true, true, false, false, false, false).await?;
    let push_ms = t_push.elapsed().as_secs_f64() * 1000.0;

    let t_pull = Instant::now();
    let pull = run_pull(&root, &cfg, &["media".to_string()], None).await?;
    let pull_ms = t_pull.elapsed().as_secs_f64() * 1000.0;

    // Synthetic crash-recovery WAL check (rollback + commit).
    let j = root.join(".swapdrive/wal-test.jsonl");
    let stg_rb = root.join(".rb.bin.evicting.1");
    fs::write(&stg_rb, b"safe-payload")?;
    append_journal(
        &j,
        &serde_json::json!({"at": now_iso(), "op": "offload-prepare", "tx_id": "rb1", "members": [{"path": "rb.bin", "staged": ".rb.bin.evicting.1", "tmp_stub": null}]}),
    )?;
    let rb_act = reconcile_journal(&root, &j, ".offloaded", false)?;
    let wal_rollback_ok = rb_act.len() == 1
        && rb_act[0].action == "rolled_back"
        && fs::read(root.join("rb.bin")).ok().as_deref() == Some(b"safe-payload");

    let stg_cm = root.join(".cm.bin.evicting.1");
    fs::write(&stg_cm, b"done")?;
    fs::write(
        root.join("cm.bin.offloaded"),
        r#"{"path":"cm.bin","bytes":4,"sha256":"0000000000000000000000000000000000000000000000000000000000000000","key":"cm.bin","encoding":"identity"}"#,
    )?;
    append_journal(
        &j,
        &serde_json::json!({"at": now_iso(), "op": "offload-prepare", "tx_id": "cm1", "members": [{"path": "cm.bin", "staged": ".cm.bin.evicting.1", "tmp_stub": null}]}),
    )?;
    let cm_act = reconcile_journal(&root, &j, ".offloaded", false)?;
    let wal_commit_ok =
        cm_act.len() == 1 && cm_act[0].action == "committed" && !stg_cm.exists();

    // APFS CoW clone check on macOS.
    let clone_ok = if cfg!(target_os = "macos") {
        let a = root.join("orig_clone_test.bin");
        let b = root.join("copy_clone_test.bin");
        fs::write(&a, vec![0x5Au8; 256 * 1024])?;
        let ok_cp = Command::new("/bin/cp")
            .args(["-c", &a.to_string_lossy(), &b.to_string_lossy()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok_cp {
            let md = fs::symlink_metadata(&b)?;
            Some(crate::apfs::private_bytes(&b, &md, 65536) == 0)
        } else {
            None
        }
    } else {
        None
    };

    let _ = fs::remove_dir_all(&root);
    let mib = actual_total as f64 / (1024.0 * 1024.0);
    Ok(LocalIoBenchResult {
        files,
        total_bytes: actual_total,
        push_evict_ms: round2(push_ms),
        push_evict_mib_per_sec: round2(mib / (push_ms / 1000.0).max(1e-6)),
        pull_verify_ms: round2(pull_ms),
        pull_verify_mib_per_sec: round2(mib / (pull_ms / 1000.0).max(1e-6)),
        stubs_created: push.evict_offloaded.len(),
        files_restored: pull.ok,
        wal_rollback_ok,
        wal_commit_ok,
        apfs_clone_zero_private_ok: clone_ok,
    })
}

async fn bench_remote_ro(root: &Path, cfg: &SwapConfig) -> Result<RemoteBenchResult> {
    let client = RemoteClient::connect_ro(root, cfg)?;
    let pfx = cfg.normalized_prefix();
    let t0 = Instant::now();
    let objs = client.list_prefix(&pfx).await?;
    let list_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let total_bytes: u64 = objs.iter().map(|o| o.size).sum();

    let sample = objs.iter().find(|o| o.size > 0);
    let (sample_key, head_ms, range_ms) = if let Some(s) = sample {
        let th = Instant::now();
        let _ = client.head(&s.key).await?;
        let hm = th.elapsed().as_secs_f64() * 1000.0;

        let end = s.size.min(65536);
        let tr = Instant::now();
        let range_res = client.get_range_bytes(&s.key, 0, end).await;
        let rm = range_res.ok().map(|_| round2(tr.elapsed().as_secs_f64() * 1000.0));
        (Some(s.key.clone()), Some(round2(hm)), rm)
    } else {
        (None, None, None)
    };

    Ok(RemoteBenchResult {
        prefix: pfx,
        list_ms: round2(list_ms),
        objects: objs.len(),
        total_bytes,
        sample_key,
        head_ms,
        range_64k_ms: range_ms,
    })
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}
