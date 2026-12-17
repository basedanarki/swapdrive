use crate::apfs::{private_bytes, reflink_or_copy};
use crate::hash::sha256_path;
use crate::s3mock::{S3MockServer, WireSnapshot};
use crate::size::ByteSize;
use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;

static ACTIVE_BENCH_CHILD_PID: AtomicU32 = AtomicU32::new(0);
static BENCH_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static BENCH_BUILD_ACTIVE: AtomicBool = AtomicBool::new(false);

struct BuildActiveGuard;
impl BuildActiveGuard {
    fn enter() -> Self {
        BENCH_BUILD_ACTIVE.store(true, Ordering::SeqCst);
        Self
    }
}
impl Drop for BuildActiveGuard {
    fn drop(&mut self) {
        BENCH_BUILD_ACTIVE.store(false, Ordering::SeqCst);
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct TempBenchDir(PathBuf);

impl TempBenchDir {
    fn new() -> Result<Self> {
        let p = std::env::temp_dir().join(format!("swapdrive-cmp-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&p)?;
        Ok(Self(p))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempBenchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const BUCKET: &str = "bench";
const ACCESS_KEY: &str = "benchkey";
const SECRET_KEY: &str = "benchsecretkey123456";

#[derive(Clone, Debug)]
pub struct CompareOptions {
    pub rounds: usize,
    pub small_count: usize,
    pub small_kib: usize,
    pub big_mib: usize,
    pub tools: Vec<String>,
    pub bins_dir: Option<PathBuf>,
    pub html_out: Option<PathBuf>,
    pub force: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct MetricStats {
    pub n: usize,
    pub median: f64,
    pub min: f64,
    pub max: f64,
    pub samples: Vec<f64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ToolCompareSummary {
    pub version: String,
    pub errors: usize,
    pub error_msgs: Vec<String>,
    pub stats: BTreeMap<String, MetricStats>,
    pub wire: BTreeMap<String, WireSnapshot>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CompareReport {
    pub host_os: String,
    pub host_arch: String,
    pub cpus: usize,
    pub s3_server: String,
    pub rounds: usize,
    pub small_count: usize,
    pub small_kib: usize,
    pub big_mib: usize,
    pub apfs_or_reflink_cloned: bool,
    pub skipped_missing_tools: Vec<String>,
    pub tools: BTreeMap<String, ToolCompareSummary>,
    pub html_written: Option<String>,
}

fn fill_prng(buf: &mut [u8], mut seed: u64) {
    let mut i = 0;
    while i + 8 <= buf.len() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        buf[i..i + 8].copy_from_slice(&seed.to_le_bytes());
        i += 8;
    }
    if i < buf.len() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let tail = seed.to_le_bytes();
        let rem = buf.len() - i;
        buf[i..].copy_from_slice(&tail[..rem]);
    }
}

fn find_bin(name: &str, bins_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(d) = bins_dir {
        let cand = d.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn tool_version(bin: &Path, tool_id: &str) -> String {
    let arg = match tool_id {
        "s5cmd" | "restic" | "rclone" => "version",
        _ => "--version",
    };
    Command::new(bin)
        .arg(arg)
        .output()
        .ok()
        .and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout);
            s.lines()
                .next()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
        })
        .unwrap_or_else(|| "unknown".into())
}

fn copy_tree_reflink(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for ent in fs::read_dir(src)? {
        let ent = ent?;
        let sp = ent.path();
        let dp = dst.join(ent.file_name());
        let md = fs::symlink_metadata(&sp)?;
        if md.is_dir() {
            copy_tree_reflink(&sp, &dp)?;
        } else if md.is_file() {
            reflink_or_copy(&sp, &dp)?;
        }
    }
    Ok(())
}

fn dir_counts(dir: &Path, skip_suffix: Option<&str>) -> (usize, u64) {
    let mut cnt = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.is_dir() {
                stack.push(p);
            } else if md.is_file() {
                if let Some(sfx) = skip_suffix {
                    if p.file_name()
                        .and_then(|s| s.to_str())
                        .map(|n| n.ends_with(sfx))
                        .unwrap_or(false)
                    {
                        continue;
                    }
                }
                cnt += 1;
                bytes = bytes.saturating_add(md.len());
            }
        }
    }
    (cnt, bytes)
}

fn restored_ssd_usage(dir: &Path, skip_suffix: Option<&str>) -> (usize, u64) {
    let mut cnt = 0usize;
    let mut priv_total = 0u64;
    let mut shared_by_sha: HashMap<String, u64> = HashMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.is_dir() {
                stack.push(p);
            } else if md.is_file() {
                if let Some(sfx) = skip_suffix {
                    if p.file_name()
                        .and_then(|s| s.to_str())
                        .map(|n| n.ends_with(sfx))
                        .unwrap_or(false)
                    {
                        continue;
                    }
                }
                cnt += 1;
                let sz = md.len();
                let pb = private_bytes(&p, &md, 65_536);
                if pb == 0 && sz > 0 {
                    if let Ok(sha) = sha256_path(&p, 256 << 10) {
                        shared_by_sha.entry(sha).or_insert(sz);
                    } else {
                        priv_total = priv_total.saturating_add(sz);
                    }
                } else {
                    priv_total = priv_total.saturating_add(pb);
                }
            }
        }
    }
    let shared_unique: u64 = shared_by_sha.values().sum();
    (cnt, priv_total.saturating_add(shared_unique))
}

fn run_timed(bin: &Path, args: &[String], envs: &[(&str, String)]) -> (f64, bool, String) {
    if BENCH_SHUTTING_DOWN.load(Ordering::SeqCst) {
        return (0.0, false, String::new());
    }
    let t0 = Instant::now();
    let mut cmd = Command::new(bin);
    cmd.args(args).stdout(Stdio::null()).stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    match cmd.spawn() {
        Ok(child) => {
            ACTIVE_BENCH_CHILD_PID.store(child.id(), Ordering::SeqCst);
            let res = child.wait_with_output();
            ACTIVE_BENCH_CHILD_PID.store(0, Ordering::SeqCst);
            match res {
                Ok(out) => {
                    let ms = t0.elapsed().as_secs_f64() * 1000.0;
                    if out.status.success() {
                        (ms, true, String::new())
                    } else {
                        let err = String::from_utf8_lossy(&out.stderr);
                        let tail: String = err
                            .chars()
                            .rev()
                            .take(320)
                            .collect::<String>()
                            .chars()
                            .rev()
                            .collect();
                        (ms, false, tail)
                    }
                }
                Err(e) => (t0.elapsed().as_secs_f64() * 1000.0, false, e.to_string()),
            }
        }
        Err(e) => (t0.elapsed().as_secs_f64() * 1000.0, false, e.to_string()),
    }
}

fn write_swapdrive_cfg(work: &Path, endpoint: &str, prefix: &str, pack: bool) -> Result<PathBuf> {
    let env_file = work.join("s3.env");
    fs::write(
        &env_file,
        format!(
            "R2_ACCESS_KEY_ID={ACCESS_KEY}\nR2_SECRET_ACCESS_KEY={SECRET_KEY}\nR2_ENDPOINT={endpoint}\n"
        ),
    )?;
    fs::set_permissions(&env_file, fs::Permissions::from_mode(0o600))?;
    let cfg_path = work.join("swapdrive.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"version = 1

[drive]
name = "bench"
root = "."

[backend]
kind = "s3"
bucket = "{BUCKET}"
prefix = "{prefix}"
region = "us-east-1"
endpoint = "{endpoint}"

[auth.ro]
source = "env_file"
env_file = "{}"

[auth.rw]
source = "env_file"
env_file = "{}"

[layout]
mode = "hybrid"
pack_enabled = {pack}
pack_min_files = 2
standalone_min_bytes = "256KiB"
pack_max_bytes = "64MiB"
pack_compression = "none"

[transfer]
engine = "native"
upload_concurrency = 16
download_concurrency = 16
multipart_threshold_bytes = "32MiB"
multipart_chunk_bytes = "16MiB"
multipart_part_concurrency = 8
range_download_threshold_bytes = "24MiB"
range_download_chunk_bytes = "16MiB"
range_download_concurrency = 8
verify_after_put = "head_size"

[budget]
enabled = false
check_open_files = false
settle_seconds = 0
min_host_free_bytes = "1GiB"
keep_local = []
"#,
            env_file.display(),
            env_file.display()
        ),
    )?;
    Ok(cfg_path)
}

fn write_rclone_conf(path: &Path, endpoint: &str) -> Result<()> {
    fs::write(
        path,
        format!(
            "[bench]\ntype = s3\nprovider = Other\naccess_key_id = {ACCESS_KEY}\nsecret_access_key = {SECRET_KEY}\nendpoint = {endpoint}\nregion = us-east-1\nforce_path_style = true\n"
        ),
    )?;
    Ok(())
}

struct Datasets {
    su_dir: PathBuf,
    su_count: usize,
    su_bytes: u64,
    su_pick_rel: String,
    su_pick_sha: String,
    sc_dir: PathBuf,
    sc_count: usize,
    sc_pick_rel: String,
    sc_pick_sha: String,
    sc_reflink: bool,
    big_dir: PathBuf,
    big_rel: String,
    big_sha: String,
}

fn build_datasets(root: &Path, small_count: usize, small_kib: usize, big_mib: usize) -> Result<Datasets> {
    let _guard = BuildActiveGuard::enter();
    let check_abort = || -> Result<()> {
        if BENCH_SHUTTING_DOWN.load(Ordering::SeqCst) {
            anyhow::bail!("benchmark interrupted by signal");
        }
        Ok(())
    };
    check_abort()?;
    let small_sz = small_kib * 1024;
    let su_dir = root.join("small_unique");
    for s in 0..10 {
        check_abort()?;
        fs::create_dir_all(su_dir.join(format!("d{s:02}")))?;
    }
    let mut buf = vec![0u8; small_sz];
    for i in 0..small_count {
        check_abort()?;
        fill_prng(&mut buf, (i as u64).wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let p = su_dir.join(format!("d{:02}/f{:04}.bin", i % 10, i));
        fs::write(&p, &buf)?;
    }
    let pick_idx = small_count / 2;
    let su_pick_rel = format!("d{:02}/f{:04}.bin", pick_idx % 10, pick_idx);
    let su_pick_sha = sha256_path(&su_dir.join(&su_pick_rel), 256 << 10)?;

    let sc_dir = root.join("small_cloned");
    let uniq_n = (small_count / 4).max(1);
    for c in 0..4 {
        for s in 0..10 {
            check_abort()?;
            fs::create_dir_all(sc_dir.join(format!("copy{c}/d{s:02}")))?;
        }
    }
    for i in 0..uniq_n {
        check_abort()?;
        fill_prng(&mut buf, (i as u64).wrapping_add(99_991).wrapping_mul(0xBF58_476D_1CE4_E5B9));
        let base_p = sc_dir.join(format!("copy0/d{:02}/c{:04}.bin", i % 10, i));
        fs::write(&base_p, &buf)?;
        for c in 1..4 {
            check_abort()?;
            let dst = sc_dir.join(format!("copy{c}/d{:02}/c{:04}.bin", i % 10, i));
            reflink_or_copy(&base_p, &dst)?;
        }
    }
    let sc_count = uniq_n * 4;
    let sc_pick_rel = format!("copy2/d{:02}/c{:04}.bin", (uniq_n / 2) % 10, uniq_n / 2);
    let sc_pick_sha = sha256_path(&sc_dir.join(&sc_pick_rel), 256 << 10)?;
    let sample_md = fs::symlink_metadata(sc_dir.join("copy0/d00/c0000.bin"))?;
    let sc_reflink = private_bytes(&sc_dir.join("copy0/d00/c0000.bin"), &sample_md, 65_536) == 0;

    check_abort()?;
    let big_dir = root.join("big");
    fs::create_dir_all(&big_dir)?;
    let big_rel = "render.mp4".to_string();
    let big_path = big_dir.join(&big_rel);
    {
        let mut f = File::create(&big_path)?;
        let mut chunk = vec![0u8; 4 << 20];
        let mut rem = big_mib * (1 << 20);
        let mut idx = 1u64;
        while rem > 0 {
            check_abort()?;
            let n = rem.min(chunk.len());
            fill_prng(&mut chunk[..n], idx.wrapping_mul(0x94D0_49BB_1331_11EB));
            f.write_all(&chunk[..n])?;
            rem -= n;
            idx += 1;
        }
        f.flush()?;
    }
    let big_sha = sha256_path(&big_path, 4 << 20)?;

    Ok(Datasets {
        su_dir,
        su_count: small_count,
        su_bytes: (small_count * small_sz) as u64,
        su_pick_rel,
        su_pick_sha,
        sc_dir,
        sc_count,
        sc_pick_rel,
        sc_pick_sha,
        sc_reflink,
        big_dir,
        big_rel,
        big_sha,
    })
}

fn stats_from(vals: &[f64]) -> MetricStats {
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let n = s.len();
    let med = if n == 0 {
        0.0
    } else if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    };
    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    MetricStats {
        n,
        median: round2(med),
        min: round2(*s.first().unwrap_or(&0.0)),
        max: round2(*s.last().unwrap_or(&0.0)),
        samples: vals.iter().map(|&v| round2(v)).collect(),
    }
}

pub async fn run_compare(opts: CompareOptions) -> Result<CompareReport> {
    if let Some(ref html_path) = opts.html_out {
        if crate::ops::is_unconditionally_protected_output_path(html_path, None) {
            return Err(crate::error::SwapError::refused(format!(
                "refusing compare --html on protected control/metadata, stub, or symlink path: {}",
                html_path.display()
            )));
        }
        crate::ops::check_output_file_writable(html_path, opts.force, "compare --html", None)?;
    }
    if opts.rounds == 0 {
        return Err(crate::error::SwapError::invalid_arg(
            "--rounds must be >= 1",
        ));
    }
    if opts.small_count == 0 {
        return Err(crate::error::SwapError::invalid_arg(
            "--small-count must be >= 1",
        ));
    }
    if opts.small_kib == 0 {
        return Err(crate::error::SwapError::invalid_arg(
            "--small-kib must be >= 1",
        ));
    }
    if opts.big_mib == 0 {
        return Err(crate::error::SwapError::invalid_arg(
            "--big-mib must be >= 1",
        ));
    }
    const SUPPORTED_TOOLS: &[&str] = &[
        "swapdrive",
        "swapdrive-mirror",
        "rclone",
        "s5cmd",
        "restic",
        "rustic",
    ];
    let self_bin = std::env::current_exe().context("resolve current swapdrive binary")?;
    let wanted: Vec<String> = if opts.tools.is_empty() || opts.tools.iter().any(|t| t == "auto") {
        SUPPORTED_TOOLS.iter().map(|s| (*s).to_string()).collect()
    } else {
        for t in &opts.tools {
            if !SUPPORTED_TOOLS.contains(&t.as_str()) {
                return Err(crate::error::SwapError::invalid_arg(format!(
                    "unsupported comparison tool {t:?}; supported tools: {}",
                    SUPPORTED_TOOLS.join(", ")
                )));
            }
        }
        opts.tools.clone()
    };

    let mut selected: Vec<(String, PathBuf)> = Vec::new();
    let mut skipped_missing: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for t in wanted {
        if !seen.insert(t.clone()) {
            continue;
        }
        match t.as_str() {
            "swapdrive" | "swapdrive-mirror" => selected.push((t, self_bin.clone())),
            other => {
                if let Some(p) = find_bin(other, opts.bins_dir.as_deref()) {
                    selected.push((t, p));
                } else {
                    skipped_missing.push(t);
                }
            }
        }
    }

    if selected.is_empty() {
        return Err(crate::error::SwapError::invalid_arg(format!(
            "no runnable comparison tools found (skipped/unavailable: {}); supported tools: swapdrive, swapdrive-mirror, rclone, s5cmd, restic, rustic",
            skipped_missing.join(", ")
        )));
    }

    BENCH_SHUTTING_DOWN.store(false, Ordering::SeqCst);
    // Register OS signal handlers synchronously BEFORE creating the temp directory so no
    // SIGTERM / SIGINT / SIGHUP arriving immediately after TempBenchDir::new() can be lost.
    let mut sig_term =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut sig_int =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
    let mut sig_hup =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

    let tmp = TempBenchDir::new().context("create benchmark temp dir")?;
    let cleanup_dir = Arc::new(tmp.path().to_path_buf());
    let _sig_guard = AbortOnDrop(tokio::spawn(async move {
        let exit_code = tokio::select! {
            _ = async {
                if let Some(ref mut s) = sig_term {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => 143,
            _ = async {
                if let Some(ref mut s) = sig_int {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => 130,
            _ = async {
                if let Some(ref mut s) = sig_hup {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => 129,
        };
        BENCH_SHUTTING_DOWN.store(true, Ordering::SeqCst);
        let pid = ACTIVE_BENCH_CHILD_PID.swap(0, Ordering::SeqCst);
        if pid != 0 {
            unsafe {
                let _ = libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
        // Wait for any active blocking `build_datasets` thread to notice `BENCH_SHUTTING_DOWN`
        // and exit before deleting `cleanup_dir`, so it can never call `create_dir_all` afterward.
        for _ in 0..60 {
            if !BENCH_BUILD_ACTIVE.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        for _ in 0..4 {
            if !cleanup_dir.exists() || fs::remove_dir_all(cleanup_dir.as_path()).is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
        std::process::exit(exit_code);
    }));
    let base = tmp.path();
    let res: Result<CompareReport> = async {
        let store_dir = base.join("s3_store");
        let scratch = base.join("work");
        fs::create_dir_all(&scratch)?;

        let ds_dir = base.join("ds");
        let sc = opts.small_count.max(1);
        let sk = opts.small_kib.max(1);
        let bm = opts.big_mib.max(1);
        let ds = tokio::task::spawn_blocking(move || build_datasets(&ds_dir, sc, sk, bm)).await??;

        let srv = S3MockServer::start(store_dir.clone()).await?;
        let endpoint = srv.endpoint();

        let mut samples: HashMap<String, HashMap<String, Vec<f64>>> = HashMap::new();
        let mut wires: HashMap<String, BTreeMap<String, WireSnapshot>> = HashMap::new();
        let mut errors: HashMap<String, (usize, Vec<String>)> = HashMap::new();
        for (tid, _) in &selected {
            samples.insert(tid.clone(), HashMap::new());
            wires.insert(tid.clone(), BTreeMap::new());
            errors.insert(tid.clone(), (0, Vec::new()));
        }

        let rounds = opts.rounds.max(1);
        for r in 0..rounds {
            if BENCH_SHUTTING_DOWN.load(Ordering::SeqCst) {
                break;
            }
            let mut order = selected.clone();
            let shift = r % order.len();
            order.rotate_left(shift);
            for (tid, bin) in order {
                if BENCH_SHUTTING_DOWN.load(Ordering::SeqCst) {
                    break;
                }
                let rec_wire = r == 0;
                let res = run_one_tool_round(
                    &tid,
                    &bin,
                    &ds,
                    &endpoint,
                    &store_dir,
                    &scratch,
                    r,
                    &srv,
                    rec_wire,
                );
                let smap = samples.get_mut(&tid).unwrap();
                for (k, v) in res.metrics {
                    smap.entry(k).or_default().push(v);
                }
                if rec_wire {
                    wires.insert(tid.clone(), res.wire);
                }
                let e = errors.get_mut(&tid).unwrap();
                e.0 += res.errors;
                for msg in res.error_msgs {
                    if e.1.len() < 5 {
                        e.1.push(msg);
                    }
                }
            }
        }

        srv.stop();

        if BENCH_SHUTTING_DOWN.load(Ordering::SeqCst) {
            return Err(crate::error::SwapError::refused(
                "benchmark interrupted by signal",
            ));
        }

        let mut tools_out: BTreeMap<String, ToolCompareSummary> = BTreeMap::new();
        for (tid, bin) in &selected {
            let mut st_map: BTreeMap<String, MetricStats> = BTreeMap::new();
            if let Some(m) = samples.get(tid) {
                for (k, vals) in m {
                    if !vals.is_empty() {
                        st_map.insert(k.clone(), stats_from(vals));
                    }
                }
            }
            let (ecnt, emsgs) = errors.remove(tid).unwrap_or((0, Vec::new()));
            tools_out.insert(
                tid.clone(),
                ToolCompareSummary {
                    version: tool_version(bin, tid),
                    errors: ecnt,
                    error_msgs: emsgs,
                    stats: st_map,
                    wire: wires.remove(tid).unwrap_or_default(),
                },
            );
        }

        let mut report = CompareReport {
            host_os: std::env::consts::OS.to_string(),
            host_arch: std::env::consts::ARCH.to_string(),
            cpus: num_cpus::get(),
            s3_server: "built-in Rust S3MockServer (HTTP/1.1 + 206 Range + multipart)".into(),
            rounds,
            small_count: sc,
            small_kib: sk,
            big_mib: bm,
            apfs_or_reflink_cloned: ds.sc_reflink,
            skipped_missing_tools: skipped_missing,
            tools: tools_out,
            html_written: None,
        };

        if let Some(ref html_path) = opts.html_out {
            if BENCH_SHUTTING_DOWN.load(Ordering::SeqCst) {
                return Err(crate::error::SwapError::refused(
                    "benchmark interrupted by signal",
                ));
            }
            if crate::ops::is_unconditionally_protected_output_path(html_path, None) {
                return Err(crate::error::SwapError::refused(format!(
                    "refusing compare --html on protected control/metadata, stub, or symlink path: {}",
                    html_path.display()
                )));
            }
            crate::ops::check_output_file_writable(html_path, opts.force, "compare --html", None)?;
            crate::apfs::write_file_atomic_nofollow(html_path, render_compare_html(&report).as_bytes())?;
            report.html_written = Some(html_path.display().to_string());
        }

        Ok(report)
    }
    .await;

    if BENCH_SHUTTING_DOWN.load(Ordering::SeqCst) {
        // Signal watcher is actively tearing down child/temp dir and will exit with 129/130/143.
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        std::process::exit(143);
    }
    res
}

struct RoundResult {
    metrics: Vec<(String, f64)>,
    wire: BTreeMap<String, WireSnapshot>,
    errors: usize,
    error_msgs: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn run_one_tool_round(
    tid: &str,
    bin: &Path,
    ds: &Datasets,
    endpoint: &str,
    store_dir: &Path,
    scratch: &Path,
    round_idx: usize,
    srv: &S3MockServer,
    record_wire: bool,
) -> RoundResult {
    let mut out = RoundResult {
        metrics: Vec::new(),
        wire: BTreeMap::new(),
        errors: 0,
        error_msgs: Vec::new(),
    };
    let rdir = scratch.join(format!("r{round_idx}_{tid}"));
    let _ = fs::remove_dir_all(&rdir);
    if fs::create_dir_all(&rdir).is_err() {
        out.errors += 1;
        out.error_msgs.push("failed creating round scratch dir".into());
        return out;
    }
    let pfx = format!("r{round_idx}_{tid}");
    let rec_err = |out: &mut RoundResult, op: &str, msg: String| {
        out.errors += 1;
        out.error_msgs.push(format!("{op}: {msg}"));
    };
    let snap = |out: &mut RoundResult, op: &str| {
        if record_wire {
            out.wire.insert(op.to_string(), srv.counters.snapshot());
        }
    };

    let s = |v: &str| v.to_string();

    match tid {
        "swapdrive" | "swapdrive-mirror" => {
            let mirror = tid == "swapdrive-mirror";
            // Small unique
            let w = rdir.join("su");
            let _ = fs::create_dir_all(&w);
            if copy_tree_reflink(&ds.su_dir, &w.join("data")).is_ok() {
                if let Ok(cfg) = write_swapdrive_cfg(&w, endpoint, &format!("{pfx}_su"), true) {
                    let cfg_s = cfg.to_string_lossy().into_owned();
                    srv.counters.reset();
                    let push_args = if mirror {
                        vec![s("--config"), cfg_s.clone(), s("sync"), s("data"), s("--execute")]
                    } else {
                        vec![s("--config"), cfg_s.clone(), s("push"), s("data"), s("--execute"), s("--evict")]
                    };
                    let (ms, ok, err) = run_timed(bin, &push_args, &[]);
                    snap(&mut out, "small_unique_push");
                    if !ok {
                        rec_err(&mut out, "small_unique_push", err);
                    } else {
                        out.metrics.push(("small_unique_push_ms".into(), ms));
                        let (rc, rb) = dir_counts(&store_dir.join(BUCKET).join(format!("{pfx}_su")), None);
                        out.metrics.push(("small_unique_remote_objs".into(), rc as f64));
                        out.metrics.push(("small_unique_remote_bytes".into(), rb as f64));

                        let pick = format!("data/{}", ds.su_pick_rel);
                        if mirror {
                            srv.counters.reset();
                            let (nms, nok, nerr) = run_timed(
                                bin,
                                &[s("--config"), cfg_s.clone(), s("sync"), s("data"), s("--execute")],
                                &[],
                            );
                            snap(&mut out, "small_unique_noop");
                            if nok {
                                out.metrics.push(("small_unique_noop_ms".into(), nms));
                            } else {
                                rec_err(&mut out, "small_unique_noop", nerr);
                            }

                            let _ = fs::remove_file(w.join(&pick));
                            srv.counters.reset();
                            let (pms, pok, perr) = run_timed(
                                bin,
                                &[s("--config"), cfg_s.clone(), s("sync"), pick.clone(), s("--restore-missing"), s("--execute")],
                                &[],
                            );
                            snap(&mut out, "small_1file_pull");
                            let sha_ok = sha256_path(&w.join(&pick), 256 << 10)
                                .map(|h| h == ds.su_pick_sha)
                                .unwrap_or(false);
                            if pok && sha_ok {
                                out.metrics.push(("small_1file_pull_ms".into(), pms));
                            } else {
                                rec_err(&mut out, "small_1file_pull", if perr.is_empty() { "sha mismatch".into() } else { perr });
                            }

                            let _ = fs::remove_dir_all(w.join("data"));
                            let _ = fs::create_dir_all(w.join("data"));
                            srv.counters.reset();
                            let (fms, fok, ferr) = run_timed(
                                bin,
                                &[s("--config"), cfg_s.clone(), s("sync"), s("data"), s("--restore-missing"), s("--execute"), s("-j"), s("16")],
                                &[],
                            );
                            snap(&mut out, "small_unique_pull");
                            let (cnt, lb) = dir_counts(&w.join("data"), None);
                            if fok && cnt == ds.su_count && lb == ds.su_bytes {
                                out.metrics.push(("small_unique_pull_ms".into(), fms));
                            } else {
                                rec_err(&mut out, "small_unique_pull", if ferr.is_empty() { format!("got {cnt} files") } else { ferr });
                            }
                        } else {
                            srv.counters.reset();
                            let (pms, pok, perr) = run_timed(
                                bin,
                                &[s("--config"), cfg_s.clone(), s("pull"), pick.clone()],
                                &[],
                            );
                            snap(&mut out, "small_1file_pull");
                            let sha_ok = sha256_path(&w.join(&pick), 256 << 10)
                                .map(|h| h == ds.su_pick_sha)
                                .unwrap_or(false);
                            if pok && sha_ok {
                                out.metrics.push(("small_1file_pull_ms".into(), pms));
                            } else {
                                rec_err(&mut out, "small_1file_pull", if perr.is_empty() { "sha mismatch".into() } else { perr });
                            }

                            let _ = run_timed(
                                bin,
                                &[s("--config"), cfg_s.clone(), s("push"), pick, s("--execute"), s("--evict")],
                                &[],
                            );
                            srv.counters.reset();
                            let (fms, fok, ferr) = run_timed(
                                bin,
                                &[s("--config"), cfg_s.clone(), s("pull"), s("data"), s("-j"), s("16")],
                                &[],
                            );
                            snap(&mut out, "small_unique_pull");
                            let (cnt, lb) = dir_counts(&w.join("data"), Some(".offloaded"));
                            if fok && cnt == ds.su_count && lb == ds.su_bytes {
                                out.metrics.push(("small_unique_pull_ms".into(), fms));
                            } else {
                                rec_err(&mut out, "small_unique_pull", if ferr.is_empty() { format!("got {cnt} files") } else { ferr });
                            }

                            srv.counters.reset();
                            let (nms, nok, nerr) = run_timed(
                                bin,
                                &[s("--config"), cfg_s.clone(), s("push"), s("data"), s("--execute")],
                                &[],
                            );
                            snap(&mut out, "small_unique_noop");
                            if nok {
                                out.metrics.push(("small_unique_noop_ms".into(), nms));
                            } else {
                                rec_err(&mut out, "small_unique_noop", nerr);
                            }
                        }
                    }
                }
            }

            // Small cloned (4x reflinks)
            let w = rdir.join("sc");
            let _ = fs::create_dir_all(&w);
            if copy_tree_reflink(&ds.sc_dir, &w.join("data")).is_ok() {
                if let Ok(cfg) = write_swapdrive_cfg(&w, endpoint, &format!("{pfx}_sc"), true) {
                    let cfg_s = cfg.to_string_lossy().into_owned();
                    srv.counters.reset();
                    let push_args = if mirror {
                        vec![s("--config"), cfg_s.clone(), s("sync"), s("data"), s("--execute")]
                    } else {
                        vec![s("--config"), cfg_s.clone(), s("push"), s("data"), s("--execute"), s("--evict")]
                    };
                    let (ms, ok, err) = run_timed(bin, &push_args, &[]);
                    snap(&mut out, "small_cloned_push");
                    if !ok {
                        rec_err(&mut out, "small_cloned_push", err);
                    } else {
                        out.metrics.push(("small_cloned_push_ms".into(), ms));
                        let (_, rb) = dir_counts(&store_dir.join(BUCKET).join(format!("{pfx}_sc")), None);
                        out.metrics.push(("small_cloned_remote_bytes".into(), rb as f64));

                        if mirror {
                            let _ = fs::remove_dir_all(w.join("data"));
                            let _ = fs::create_dir_all(w.join("data"));
                        }
                        srv.counters.reset();
                        let pull_args = if mirror {
                            vec![s("--config"), cfg_s.clone(), s("sync"), s("data"), s("--restore-missing"), s("--execute"), s("-j"), s("16")]
                        } else {
                            vec![s("--config"), cfg_s.clone(), s("pull"), s("data"), s("-j"), s("16")]
                        };
                        let (pms, pok, perr) = run_timed(bin, &pull_args, &[]);
                        snap(&mut out, "small_cloned_pull");
                        let (cnt, ssd_b) = restored_ssd_usage(&w.join("data"), Some(".offloaded"));
                        let sha_ok = sha256_path(&w.join("data").join(&ds.sc_pick_rel), 256 << 10)
                            .map(|h| h == ds.sc_pick_sha)
                            .unwrap_or(false);
                        if pok && cnt == ds.sc_count && sha_ok {
                            out.metrics.push(("small_cloned_pull_ms".into(), pms));
                            out.metrics.push(("small_cloned_restored_ssd_bytes".into(), ssd_b as f64));
                        } else {
                            rec_err(&mut out, "small_cloned_pull", if perr.is_empty() { format!("got {cnt} files") } else { perr });
                        }
                    }
                }
            }

            // Big file
            let w = rdir.join("big");
            let _ = fs::create_dir_all(&w);
            if copy_tree_reflink(&ds.big_dir, &w.join("data")).is_ok() {
                if let Ok(cfg) = write_swapdrive_cfg(&w, endpoint, &format!("{pfx}_big"), false) {
                    let cfg_s = cfg.to_string_lossy().into_owned();
                    srv.counters.reset();
                    let push_args = if mirror {
                        vec![s("--config"), cfg_s.clone(), s("sync"), s("data"), s("--execute")]
                    } else {
                        vec![s("--config"), cfg_s.clone(), s("push"), s("data"), s("--execute"), s("--evict")]
                    };
                    let (ms, ok, err) = run_timed(bin, &push_args, &[]);
                    snap(&mut out, "big_push");
                    if !ok {
                        rec_err(&mut out, "big_push", err);
                    } else {
                        out.metrics.push(("big_push_ms".into(), ms));
                        if mirror {
                            let _ = fs::remove_file(w.join("data").join(&ds.big_rel));
                        }
                        srv.counters.reset();
                        let pull_args = if mirror {
                            vec![s("--config"), cfg_s.clone(), s("sync"), format!("data/{}", ds.big_rel), s("--restore-missing"), s("--execute")]
                        } else {
                            vec![s("--config"), cfg_s.clone(), s("pull"), format!("data/{}", ds.big_rel)]
                        };
                        let (pms, pok, perr) = run_timed(bin, &pull_args, &[]);
                        snap(&mut out, "big_pull");
                        let sha_ok = sha256_path(&w.join("data").join(&ds.big_rel), 4 << 20)
                            .map(|h| h == ds.big_sha)
                            .unwrap_or(false);
                        if pok && sha_ok {
                            out.metrics.push(("big_pull_ms".into(), pms));
                        } else {
                            rec_err(&mut out, "big_pull", if perr.is_empty() { "sha mismatch".into() } else { perr });
                        }
                    }
                }
            }
        }
        "rclone" => {
            let rc_conf = rdir.join("rclone.conf");
            if write_rclone_conf(&rc_conf, endpoint).is_err() {
                rec_err(&mut out, "init", "failed writing rclone.conf".into());
                return out;
            }
            let base_args = || -> Vec<String> {
                vec![
                    s("--config"), rc_conf.to_string_lossy().into_owned(),
                    s("--transfers"), s("16"), s("--checkers"), s("32"),
                    s("--fast-list"), s("--s3-chunk-size"), s("16M"),
                    s("--s3-upload-concurrency"), s("8"), s("--s3-upload-cutoff"), s("32M"),
                    s("--multi-thread-streams"), s("8"), s("--multi-thread-cutoff"), s("24M"),
                ]
            };
            let rem_su = format!("bench:{BUCKET}/{pfx}_su");
            let mut args = base_args();
            args.extend([s("copy"), ds.su_dir.to_string_lossy().into_owned(), rem_su.clone(), s("--no-traverse")]);
            srv.counters.reset();
            let (ms, ok, err) = run_timed(bin, &args, &[]);
            snap(&mut out, "small_unique_push");
            if !ok {
                rec_err(&mut out, "small_unique_push", err);
            } else {
                out.metrics.push(("small_unique_push_ms".into(), ms));
                let (rc, rb) = dir_counts(&store_dir.join(BUCKET).join(format!("{pfx}_su")), None);
                out.metrics.push(("small_unique_remote_objs".into(), rc as f64));
                out.metrics.push(("small_unique_remote_bytes".into(), rb as f64));

                let mut nargs = base_args();
                nargs.extend([s("copy"), ds.su_dir.to_string_lossy().into_owned(), rem_su.clone(), s("--size-only")]);
                srv.counters.reset();
                let (nms, nok, nerr) = run_timed(bin, &nargs, &[]);
                snap(&mut out, "small_unique_noop");
                if nok { out.metrics.push(("small_unique_noop_ms".into(), nms)); } else { rec_err(&mut out, "small_unique_noop", nerr); }

                let one_dst = rdir.join("one.bin");
                let mut oargs = base_args();
                oargs.extend([s("copyto"), format!("{rem_su}/{}", ds.su_pick_rel), one_dst.to_string_lossy().into_owned()]);
                srv.counters.reset();
                let (oms, ook, oerr) = run_timed(bin, &oargs, &[]);
                snap(&mut out, "small_1file_pull");
                let sha_ok = sha256_path(&one_dst, 256 << 10).map(|h| h == ds.su_pick_sha).unwrap_or(false);
                if ook && sha_ok { out.metrics.push(("small_1file_pull_ms".into(), oms)); } else { rec_err(&mut out, "small_1file_pull", oerr); }

                let full_dst = rdir.join("su_out");
                let mut fargs = base_args();
                fargs.extend([s("copy"), rem_su, full_dst.to_string_lossy().into_owned()]);
                srv.counters.reset();
                let (fms, fok, ferr) = run_timed(bin, &fargs, &[]);
                snap(&mut out, "small_unique_pull");
                let (cnt, _) = dir_counts(&full_dst, None);
                if fok && cnt == ds.su_count { out.metrics.push(("small_unique_pull_ms".into(), fms)); } else { rec_err(&mut out, "small_unique_pull", ferr); }
            }

            let rem_sc = format!("bench:{BUCKET}/{pfx}_sc");
            let mut sc_args = base_args();
            sc_args.extend([s("copy"), ds.sc_dir.to_string_lossy().into_owned(), rem_sc.clone(), s("--no-traverse")]);
            srv.counters.reset();
            let (ms, ok, err) = run_timed(bin, &sc_args, &[]);
            snap(&mut out, "small_cloned_push");
            if ok {
                out.metrics.push(("small_cloned_push_ms".into(), ms));
                let (_, rb) = dir_counts(&store_dir.join(BUCKET).join(format!("{pfx}_sc")), None);
                out.metrics.push(("small_cloned_remote_bytes".into(), rb as f64));
                let sc_dst = rdir.join("sc_out");
                let mut fp = base_args();
                fp.extend([s("copy"), rem_sc, sc_dst.to_string_lossy().into_owned()]);
                srv.counters.reset();
                let (pms, pok, perr) = run_timed(bin, &fp, &[]);
                snap(&mut out, "small_cloned_pull");
                let (cnt, ssd_b) = restored_ssd_usage(&sc_dst, None);
                if pok && cnt == ds.sc_count {
                    out.metrics.push(("small_cloned_pull_ms".into(), pms));
                    out.metrics.push(("small_cloned_restored_ssd_bytes".into(), ssd_b as f64));
                } else {
                    rec_err(&mut out, "small_cloned_pull", perr);
                }
            } else {
                rec_err(&mut out, "small_cloned_push", err);
            }

            let rem_big = format!("bench:{BUCKET}/{pfx}_big");
            let mut bargs = base_args();
            bargs.extend([s("copy"), ds.big_dir.to_string_lossy().into_owned(), rem_big.clone(), s("--no-traverse")]);
            srv.counters.reset();
            let (ms, ok, err) = run_timed(bin, &bargs, &[]);
            snap(&mut out, "big_push");
            if ok {
                out.metrics.push(("big_push_ms".into(), ms));
                let big_dst = rdir.join("big_out");
                let mut bp = base_args();
                bp.extend([s("copy"), rem_big, big_dst.to_string_lossy().into_owned()]);
                srv.counters.reset();
                let (pms, pok, perr) = run_timed(bin, &bp, &[]);
                snap(&mut out, "big_pull");
                let sha_ok = sha256_path(&big_dst.join(&ds.big_rel), 4 << 20).map(|h| h == ds.big_sha).unwrap_or(false);
                if pok && sha_ok { out.metrics.push(("big_pull_ms".into(), pms)); } else { rec_err(&mut out, "big_pull", perr); }
            } else {
                rec_err(&mut out, "big_push", err);
            }
        }
        "s5cmd" => {
            let envs = vec![
                ("AWS_ACCESS_KEY_ID", ACCESS_KEY.to_string()),
                ("AWS_SECRET_ACCESS_KEY", SECRET_KEY.to_string()),
                ("AWS_REGION", "us-east-1".to_string()),
                ("S3_ENDPOINT_URL", endpoint.to_string()),
            ];
            let base = || vec![s("--endpoint-url"), endpoint.to_string(), s("--numworkers"), s("32")];

            let mut args = base();
            args.extend([s("cp"), format!("{}/", ds.su_dir.display()), format!("s3://{BUCKET}/{pfx}_su/")]);
            srv.counters.reset();
            let (ms, ok, err) = run_timed(bin, &args, &envs);
            snap(&mut out, "small_unique_push");
            if ok {
                out.metrics.push(("small_unique_push_ms".into(), ms));
                let (rc, rb) = dir_counts(&store_dir.join(BUCKET).join(format!("{pfx}_su")), None);
                out.metrics.push(("small_unique_remote_objs".into(), rc as f64));
                out.metrics.push(("small_unique_remote_bytes".into(), rb as f64));

                let mut na = base();
                na.extend([s("sync"), s("--size-only"), format!("{}/", ds.su_dir.display()), format!("s3://{BUCKET}/{pfx}_su/")]);
                srv.counters.reset();
                let (nms, nok, nerr) = run_timed(bin, &na, &envs);
                snap(&mut out, "small_unique_noop");
                if nok { out.metrics.push(("small_unique_noop_ms".into(), nms)); } else { rec_err(&mut out, "small_unique_noop", nerr); }

                let one = rdir.join("one.bin");
                let mut oa = base();
                oa.extend([s("cp"), format!("s3://{BUCKET}/{pfx}_su/{}", ds.su_pick_rel), one.to_string_lossy().into_owned()]);
                srv.counters.reset();
                let (oms, ook, oerr) = run_timed(bin, &oa, &envs);
                snap(&mut out, "small_1file_pull");
                let sha_ok = sha256_path(&one, 256 << 10).map(|h| h == ds.su_pick_sha).unwrap_or(false);
                if ook && sha_ok { out.metrics.push(("small_1file_pull_ms".into(), oms)); } else { rec_err(&mut out, "small_1file_pull", oerr); }

                let full = rdir.join("su_out");
                let _ = fs::create_dir_all(&full);
                let mut fa = base();
                fa.extend([s("cp"), format!("s3://{BUCKET}/{pfx}_su/*"), format!("{}/", full.display())]);
                srv.counters.reset();
                let (fms, fok, ferr) = run_timed(bin, &fa, &envs);
                snap(&mut out, "small_unique_pull");
                let (cnt, _) = dir_counts(&full, None);
                if fok && cnt == ds.su_count { out.metrics.push(("small_unique_pull_ms".into(), fms)); } else { rec_err(&mut out, "small_unique_pull", ferr); }
            } else {
                rec_err(&mut out, "small_unique_push", err);
            }

            let mut sa = base();
            sa.extend([s("cp"), format!("{}/", ds.sc_dir.display()), format!("s3://{BUCKET}/{pfx}_sc/")]);
            srv.counters.reset();
            let (ms, ok, err) = run_timed(bin, &sa, &envs);
            snap(&mut out, "small_cloned_push");
            if ok {
                out.metrics.push(("small_cloned_push_ms".into(), ms));
                let (_, rb) = dir_counts(&store_dir.join(BUCKET).join(format!("{pfx}_sc")), None);
                out.metrics.push(("small_cloned_remote_bytes".into(), rb as f64));
                let dst = rdir.join("sc_out");
                let _ = fs::create_dir_all(&dst);
                let mut pa = base();
                pa.extend([s("cp"), format!("s3://{BUCKET}/{pfx}_sc/*"), format!("{}/", dst.display())]);
                srv.counters.reset();
                let (pms, pok, perr) = run_timed(bin, &pa, &envs);
                snap(&mut out, "small_cloned_pull");
                let (cnt, ssd_b) = restored_ssd_usage(&dst, None);
                if pok && cnt == ds.sc_count {
                    out.metrics.push(("small_cloned_pull_ms".into(), pms));
                    out.metrics.push(("small_cloned_restored_ssd_bytes".into(), ssd_b as f64));
                } else {
                    rec_err(&mut out, "small_cloned_pull", perr);
                }
            } else {
                rec_err(&mut out, "small_cloned_push", err);
            }

            let mut ba = base();
            ba.extend([s("cp"), s("-c"), s("8"), s("-p"), s("16"), ds.big_dir.join(&ds.big_rel).to_string_lossy().into_owned(), format!("s3://{BUCKET}/{pfx}_big/{}", ds.big_rel)]);
            srv.counters.reset();
            let (ms, ok, err) = run_timed(bin, &ba, &envs);
            snap(&mut out, "big_push");
            if ok {
                out.metrics.push(("big_push_ms".into(), ms));
                let bdst = rdir.join(&ds.big_rel);
                let mut bp = base();
                bp.extend([s("cp"), s("-c"), s("8"), s("-p"), s("16"), format!("s3://{BUCKET}/{pfx}_big/{}", ds.big_rel), bdst.to_string_lossy().into_owned()]);
                srv.counters.reset();
                let (pms, pok, perr) = run_timed(bin, &bp, &envs);
                snap(&mut out, "big_pull");
                let sha_ok = sha256_path(&bdst, 4 << 20).map(|h| h == ds.big_sha).unwrap_or(false);
                if pok && sha_ok { out.metrics.push(("big_pull_ms".into(), pms)); } else { rec_err(&mut out, "big_pull", perr); }
            } else {
                rec_err(&mut out, "big_push", err);
            }
        }
        "restic" => {
            let cache_dir = rdir.join("restic_cache");
            let envs_for = |repo: String| {
                vec![
                    ("AWS_ACCESS_KEY_ID", ACCESS_KEY.to_string()),
                    ("AWS_SECRET_ACCESS_KEY", SECRET_KEY.to_string()),
                    ("AWS_DEFAULT_REGION", "us-east-1".to_string()),
                    ("RESTIC_PASSWORD", "benchpass".to_string()),
                    ("RESTIC_REPOSITORY", repo),
                    ("RESTIC_CACHE_DIR", cache_dir.to_string_lossy().into_owned()),
                ]
            };
            let ep = endpoint.trim_start_matches("http://");
            let su_envs = envs_for(format!("s3:http://{ep}/{BUCKET}/{pfx}_su"));
            let _ = run_timed(bin, &[s("init")], &su_envs);
            srv.counters.reset();
            let (ms, ok, err) = run_timed(bin, &[s("backup"), s("--compression"), s("off"), s("--pack-size"), s("64"), ds.su_dir.to_string_lossy().into_owned()], &su_envs);
            snap(&mut out, "small_unique_push");
            if ok {
                out.metrics.push(("small_unique_push_ms".into(), ms));
                let (rc, rb) = dir_counts(&store_dir.join(BUCKET).join(format!("{pfx}_su/data")), None);
                out.metrics.push(("small_unique_remote_objs".into(), rc as f64));
                out.metrics.push(("small_unique_remote_bytes".into(), rb as f64));

                srv.counters.reset();
                let (nms, nok, nerr) = run_timed(bin, &[s("backup"), s("--compression"), s("off"), s("--pack-size"), s("64"), ds.su_dir.to_string_lossy().into_owned()], &su_envs);
                snap(&mut out, "small_unique_noop");
                if nok { out.metrics.push(("small_unique_noop_ms".into(), nms)); } else { rec_err(&mut out, "small_unique_noop", nerr); }

                let one_dir = rdir.join("one_restic");
                srv.counters.reset();
                let (oms, ook, oerr) = run_timed(bin, &[s("restore"), s("latest"), s("--target"), one_dir.to_string_lossy().into_owned(), s("--include"), format!("*{}", ds.su_pick_rel)], &su_envs);
                snap(&mut out, "small_1file_pull");
                if ook { out.metrics.push(("small_1file_pull_ms".into(), oms)); } else { rec_err(&mut out, "small_1file_pull", oerr); }

                let full_dir = rdir.join("su_restic");
                srv.counters.reset();
                let (fms, fok, ferr) = run_timed(bin, &[s("restore"), s("latest"), s("--target"), full_dir.to_string_lossy().into_owned()], &su_envs);
                snap(&mut out, "small_unique_pull");
                let (cnt, _) = dir_counts(&full_dir, None);
                if fok && cnt == ds.su_count { out.metrics.push(("small_unique_pull_ms".into(), fms)); } else { rec_err(&mut out, "small_unique_pull", ferr); }
            } else {
                rec_err(&mut out, "small_unique_push", err);
            }

            let sc_envs = envs_for(format!("s3:http://{ep}/{BUCKET}/{pfx}_sc"));
            let _ = run_timed(bin, &[s("init")], &sc_envs);
            srv.counters.reset();
            let (ms, ok, err) = run_timed(bin, &[s("backup"), s("--compression"), s("off"), s("--pack-size"), s("64"), ds.sc_dir.to_string_lossy().into_owned()], &sc_envs);
            snap(&mut out, "small_cloned_push");
            if ok {
                out.metrics.push(("small_cloned_push_ms".into(), ms));
                let (_, rb) = dir_counts(&store_dir.join(BUCKET).join(format!("{pfx}_sc/data")), None);
                out.metrics.push(("small_cloned_remote_bytes".into(), rb as f64));
                let sc_dst = rdir.join("sc_restic");
                srv.counters.reset();
                let (pms, pok, perr) = run_timed(bin, &[s("restore"), s("latest"), s("--target"), sc_dst.to_string_lossy().into_owned()], &sc_envs);
                snap(&mut out, "small_cloned_pull");
                let (cnt, ssd_b) = restored_ssd_usage(&sc_dst, None);
                if pok && cnt == ds.sc_count {
                    out.metrics.push(("small_cloned_pull_ms".into(), pms));
                    out.metrics.push(("small_cloned_restored_ssd_bytes".into(), ssd_b as f64));
                } else {
                    rec_err(&mut out, "small_cloned_pull", perr);
                }
            } else {
                rec_err(&mut out, "small_cloned_push", err);
            }

            let big_envs = envs_for(format!("s3:http://{ep}/{BUCKET}/{pfx}_big"));
            let _ = run_timed(bin, &[s("init")], &big_envs);
            srv.counters.reset();
            let (ms, ok, err) = run_timed(bin, &[s("backup"), s("--compression"), s("off"), s("--pack-size"), s("64"), ds.big_dir.to_string_lossy().into_owned()], &big_envs);
            snap(&mut out, "big_push");
            if ok {
                out.metrics.push(("big_push_ms".into(), ms));
                let bdst = rdir.join("big_restic");
                srv.counters.reset();
                let (pms, pok, perr) = run_timed(bin, &[s("restore"), s("latest"), s("--target"), bdst.to_string_lossy().into_owned()], &big_envs);
                snap(&mut out, "big_pull");
                if pok { out.metrics.push(("big_pull_ms".into(), pms)); } else { rec_err(&mut out, "big_pull", perr); }
            } else {
                rec_err(&mut out, "big_push", err);
            }
        }
        "rustic" => {
            let write_prof = |name: &str, sub: &str| -> PathBuf {
                let p = rdir.join(format!("{name}.toml"));
                let cdir = rdir.join(format!("rustic_cache_{name}"));
                let _ = fs::write(
                    &p,
                    format!(
                        "[repository]\nrepository = \"opendal:s3\"\npassword = \"benchpass\"\ncache-dir = \"{}\"\n\n[repository.options]\nbucket = \"{BUCKET}\"\nroot = \"/{sub}\"\nendpoint = \"{endpoint}\"\nregion = \"us-east-1\"\naccess_key_id = \"{ACCESS_KEY}\"\nsecret_access_key = \"{SECRET_KEY}\"\nenable_virtual_host_style = \"false\"\n",
                        cdir.display()
                    ),
                );
                p
            };
            let run_r = |prof: &Path, extra: &[String]| {
                let mut a = vec![s("--no-progress"), s("-P"), prof.to_string_lossy().into_owned()];
                a.extend(extra.iter().cloned());
                run_timed(bin, &a, &[])
            };

            let su_p = write_prof("su", &format!("{pfx}_su"));
            let (_, iok, ierr) = run_r(&su_p, &[s("init"), s("--set-compression"), s("0"), s("--set-datapack-size"), s("64MiB")]);
            if !iok {
                rec_err(&mut out, "rustic_init_su", ierr);
                return out;
            }
            srv.counters.reset();
            let (ms, ok, err) = run_r(&su_p, &[s("backup"), ds.su_dir.to_string_lossy().into_owned()]);
            snap(&mut out, "small_unique_push");
            if ok {
                out.metrics.push(("small_unique_push_ms".into(), ms));
                let (rc, rb) = dir_counts(&store_dir.join(BUCKET).join(format!("{pfx}_su/data")), None);
                out.metrics.push(("small_unique_remote_objs".into(), rc as f64));
                out.metrics.push(("small_unique_remote_bytes".into(), rb as f64));

                srv.counters.reset();
                let (nms, nok, nerr) = run_r(&su_p, &[s("backup"), ds.su_dir.to_string_lossy().into_owned()]);
                snap(&mut out, "small_unique_noop");
                if nok { out.metrics.push(("small_unique_noop_ms".into(), nms)); } else { rec_err(&mut out, "small_unique_noop", nerr); }

                let one_d = rdir.join("one_rustic");
                srv.counters.reset();
                let (oms, ook, oerr) = run_r(&su_p, &[s("restore"), s("latest"), one_d.to_string_lossy().into_owned(), s("--glob"), format!("*{}", ds.su_pick_rel)]);
                snap(&mut out, "small_1file_pull");
                if ook { out.metrics.push(("small_1file_pull_ms".into(), oms)); } else { rec_err(&mut out, "small_1file_pull", oerr); }

                let full_d = rdir.join("su_rustic");
                srv.counters.reset();
                let (fms, fok, ferr) = run_r(&su_p, &[s("restore"), s("latest"), full_d.to_string_lossy().into_owned()]);
                snap(&mut out, "small_unique_pull");
                let (cnt, _) = dir_counts(&full_d, None);
                if fok && cnt == ds.su_count { out.metrics.push(("small_unique_pull_ms".into(), fms)); } else { rec_err(&mut out, "small_unique_pull", ferr); }
            } else {
                rec_err(&mut out, "small_unique_push", err);
            }

            let sc_p = write_prof("sc", &format!("{pfx}_sc"));
            let _ = run_r(&sc_p, &[s("init"), s("--set-compression"), s("0"), s("--set-datapack-size"), s("64MiB")]);
            srv.counters.reset();
            let (ms, ok, err) = run_r(&sc_p, &[s("backup"), ds.sc_dir.to_string_lossy().into_owned()]);
            snap(&mut out, "small_cloned_push");
            if ok {
                out.metrics.push(("small_cloned_push_ms".into(), ms));
                let (_, rb) = dir_counts(&store_dir.join(BUCKET).join(format!("{pfx}_sc/data")), None);
                out.metrics.push(("small_cloned_remote_bytes".into(), rb as f64));
                let sc_d = rdir.join("sc_rustic");
                srv.counters.reset();
                let (pms, pok, perr) = run_r(&sc_p, &[s("restore"), s("latest"), sc_d.to_string_lossy().into_owned()]);
                snap(&mut out, "small_cloned_pull");
                let (cnt, ssd_b) = restored_ssd_usage(&sc_d, None);
                if pok && cnt == ds.sc_count {
                    out.metrics.push(("small_cloned_pull_ms".into(), pms));
                    out.metrics.push(("small_cloned_restored_ssd_bytes".into(), ssd_b as f64));
                } else {
                    rec_err(&mut out, "small_cloned_pull", perr);
                }
            } else {
                rec_err(&mut out, "small_cloned_push", err);
            }

            let big_p = write_prof("big", &format!("{pfx}_big"));
            let _ = run_r(&big_p, &[s("init"), s("--set-compression"), s("0"), s("--set-datapack-size"), s("64MiB")]);
            srv.counters.reset();
            let (ms, ok, err) = run_r(&big_p, &[s("backup"), ds.big_dir.to_string_lossy().into_owned()]);
            snap(&mut out, "big_push");
            if ok {
                out.metrics.push(("big_push_ms".into(), ms));
                let b_d = rdir.join("big_rustic");
                srv.counters.reset();
                let (pms, pok, perr) = run_r(&big_p, &[s("restore"), s("latest"), b_d.to_string_lossy().into_owned()]);
                snap(&mut out, "big_pull");
                if pok { out.metrics.push(("big_pull_ms".into(), pms)); } else { rec_err(&mut out, "big_pull", perr); }
            } else {
                rec_err(&mut out, "big_push", err);
            }
        }
        other => {
            rec_err(&mut out, "dispatch", format!("unsupported tool {other:?}"));
        }
    }
    let _ = fs::remove_dir_all(&rdir);
    out
}

pub fn print_compare_table(rep: &CompareReport) {
    println!(
        "\n=== swapdrive bench compare ({} {} {} CPUs | rounds={} | {}x{}KiB uniq + 4x clone + 1x{}MiB) ===",
        rep.host_os, rep.host_arch, rep.cpus, rep.rounds, rep.small_count, rep.small_kib, rep.big_mib
    );
    println!("S3 backend: {} | reflink_clones={}", rep.s3_server, rep.apfs_or_reflink_cloned);
    if !rep.skipped_missing_tools.is_empty() {
        println!(
            "Not on PATH (skipped): {} (install to include in head-to-head)",
            rep.skipped_missing_tools.join(", ")
        );
    }
    let tids: Vec<&String> = rep.tools.keys().collect();
    let metrics = [
        ("small_unique_push_ms", "Small uniq push (ms)"),
        ("small_unique_noop_ms", "Warm no-op sync (ms)"),
        ("small_1file_pull_ms", "Surgical 1-file pull (ms)"),
        ("small_unique_pull_ms", "Small uniq pull (ms)"),
        ("small_cloned_push_ms", "4x-clone push (ms)"),
        ("small_cloned_pull_ms", "4x-clone pull (ms)"),
        ("big_push_ms", "Big file push (ms)"),
        ("big_pull_ms", "Big file pull (ms)"),
        ("small_unique_remote_objs", "Remote objs (uniq)"),
        ("small_cloned_remote_bytes", "Remote bytes (4x clone)"),
        ("small_cloned_restored_ssd_bytes", "Restored SSD (4x clone)"),
    ];
    print!("\n{:<27}", "Metric");
    for t in &tids {
        print!(" {:>18}", t);
    }
    println!();
    println!("{}", "-".repeat(27 + tids.len() * 19));
    for (k, label) in metrics {
        print!("{:<27}", label);
        for t in &tids {
            let cell = match rep.tools[*t].stats.get(k) {
                None => "n/a".to_string(),
                Some(st) if k.ends_with("_bytes") => ByteSize::format_binary(st.median as u64),
                Some(st) if k.ends_with("_objs") => format!("{}", st.median as u64),
                Some(st) => format!("{:.0} [{:.0}-{:.0}]", st.median, st.min, st.max),
            };
            print!(" {:>18}", cell);
        }
        println!();
    }
    println!("\nWire requests / bytes (round 1, zero-overhead in-process S3 counters):");
    for op in ["small_unique_push", "small_unique_noop", "small_1file_pull", "small_cloned_push"] {
        let mut parts = Vec::new();
        for t in &tids {
            if let Some(w) = rep.tools[*t].wire.get(op) {
                parts.push(format!(
                    "{t}={}req tx={} rx={}",
                    w.requests,
                    ByteSize::format_binary(w.tx_bytes),
                    ByteSize::format_binary(w.rx_bytes)
                ));
            }
        }
        if !parts.is_empty() {
            println!("  {:<20} {}", op, parts.join(" | "));
        }
    }
    let errs: Vec<String> = tids
        .iter()
        .map(|t| format!("{}={}", t, rep.tools[*t].errors))
        .collect();
    println!("\nErrors: {}", errs.join(", "));
    if let Some(ref h) = rep.html_written {
        println!("HTML report written to: {h}");
    }
}

fn render_compare_html(rep: &CompareReport) -> String {
    let payload = serde_json::to_string(rep).unwrap_or_else(|_| "{}".into());
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>swapdrive local benchmark</title>
<style>
  :root {{ --bg:#0b0e14; --panel:#121722; --border:#232c3d; --text:#e6edf7; --muted:#8b98ad; --teal:#2dd4bf; --blue:#60a5fa; --amber:#f59e0b; --purple:#a78bfa; --slate:#64748b; --rose:#fb7185; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:20px; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,Inter,system-ui,sans-serif; font-size:13px; }}
  .wrap {{ max-width:1080px; margin:0 auto; }}
  h1 {{ margin:0 0 4px; font-size:20px; }}
  .sub {{ color:var(--muted); font-size:12px; margin-bottom:16px; }}
  .grid {{ display:grid; grid-template-columns:repeat(2,1fr); gap:12px; margin-bottom:16px; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:12px; }}
  .ct {{ font-weight:650; margin-bottom:8px; font-size:12.5px; }}
  .row {{ display:grid; grid-template-columns:116px 1fr 118px; gap:8px; align-items:center; margin:4px 0; }}
  .lbl {{ font-family:ui-monospace,Menlo,monospace; font-size:11px; color:#cbd5e1; }}
  .track {{ height:14px; background:#0d121c; border-radius:3px; overflow:hidden; }}
  .bar {{ height:100%; border-radius:3px; }}
  .val {{ text-align:right; font-family:ui-monospace,Menlo,monospace; font-size:10.5px; }}
  .rng {{ color:var(--muted); font-size:9.5px; }}
  table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:8px; overflow:hidden; font-size:11.5px; }}
  th, td {{ padding:7px 9px; border-bottom:1px solid var(--border); text-align:left; }}
  th {{ color:var(--muted); font-size:10.5px; text-transform:uppercase; }}
  td.num, th.num {{ text-align:right; font-family:ui-monospace,Menlo,monospace; }}
  @media (max-width:800px) {{ .grid {{ grid-template-columns:1fr; }} }}
</style>
</head>
<body>
<div class="wrap">
  <h1>swapdrive bench compare</h1>
  <div class="sub" id="meta"></div>
  <div class="grid" id="charts"></div>
  <table>
    <thead><tr><th>Tool</th><th class="num">1k Push Req</th><th class="num">No-op Req</th><th class="num">1-File Pull</th><th class="num">Remote Objs</th><th class="num">4x SSD</th><th class="num">Errors</th></tr></thead>
    <tbody id="wire"></tbody>
  </table>
</div>
<script>
const DATA = {payload};
const COLORS = {{"swapdrive-mirror":"var(--teal)","swapdrive":"var(--blue)","s5cmd":"var(--amber)","rustic":"var(--purple)","rclone":"var(--slate)","restic":"var(--rose)"}};
const fmtB = b => b >= 1048576 ? (b/1048576).toFixed(2)+" MiB" : b >= 1024 ? (b/1024).toFixed(1)+" KiB" : b+" B";
document.getElementById("meta").textContent = `${{DATA.host_os}}/${{DATA.host_arch}} (${{DATA.cpus}} CPUs) · ${{DATA.rounds}} rotated rounds · ${{DATA.small_count}}x${{DATA.small_kib}} KiB unique + 4x clone + 1x${{DATA.big_mib}} MiB · ${{DATA.s3_server}}`;
const charts = [
  ["small_unique_push_ms", "Small Unique Push (ms)"],
  ["small_unique_pull_ms", "Small Unique Pull (ms)"],
  ["small_cloned_push_ms", "4x-Clone Push (ms)"],
  ["small_cloned_pull_ms", "4x-Clone Pull (ms)"],
  ["small_unique_noop_ms", "Warm No-op Sync (ms)"],
  ["small_1file_pull_ms", "Surgical 1-File Pull (ms)"],
  ["big_push_ms", "Big File Push (ms)"],
  ["big_pull_ms", "Big File Pull (ms)"],
];
const root = document.getElementById("charts");
const tids = Object.keys(DATA.tools);
for (const [k, title] of charts) {{
  const rows = tids.map(t => [t, DATA.tools[t].stats[k]]).filter(([,s]) => s).sort((a,b) => a[1].median - b[1].median);
  if (!rows.length) continue;
  const maxV = Math.max(...rows.map(([,s]) => s.median), 1);
  const card = document.createElement("div");
  card.className = "card";
  let h = `<div class="ct">${{title}}</div>`;
  for (const [t, s] of rows) {{
    const pct = Math.max(2.5, (s.median / maxV) * 100);
    h += `<div class="row"><div class="lbl">${{t}}</div><div class="track"><div class="bar" style="width:${{pct.toFixed(1)}}%;background:${{COLORS[t]||"var(--slate)"}}"></div></div><div class="val"><strong>${{Math.round(s.median)}}</strong> <span class="rng">[${{Math.round(s.min)}}-${{Math.round(s.max)}}]</span></div></div>`;
  }}
  card.innerHTML = h;
  root.appendChild(card);
}}
const tb = document.getElementById("wire");
for (const t of tids) {{
  const d = DATA.tools[t];
  const wp = d.wire.small_unique_push || {{requests:0}};
  const wn = d.wire.small_unique_noop || {{requests:0}};
  const w1 = d.wire.small_1file_pull || {{requests:0,rx_bytes:0}};
  const objs = d.stats.small_unique_remote_objs ? Math.round(d.stats.small_unique_remote_objs.median) : "-";
  const ssd = d.stats.small_cloned_restored_ssd_bytes ? fmtB(d.stats.small_cloned_restored_ssd_bytes.median) : "-";
  const tr = document.createElement("tr");
  tr.innerHTML = `<td><strong>${{t}}</strong></td><td class="num">${{wp.requests}}</td><td class="num">${{wn.requests}}</td><td class="num">${{w1.requests}} req / ${{fmtB(w1.rx_bytes)}}</td><td class="num">${{objs}}</td><td class="num">${{ssd}}</td><td class="num">${{d.errors}}</td>`;
  tb.appendChild(tr);
}}
</script>
</body>
</html>
"#
    )
}
