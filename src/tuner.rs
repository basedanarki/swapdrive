use crate::auth::expand_tilde;
use crate::config::{BackendKind, SwapConfig};
use crate::error::SwapError;
use crate::remote::RemoteClient;
use crate::size::ByteSize;
use anyhow::{Context, Result};
use futures::stream::FuturesUnordered;
use futures::TryStreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

// ---------- Local-only network fingerprint (never sent in telemetry) ----------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkFingerprint {
    pub id: String,
    pub net_class: String,
    pub interface: String,
}

fn classify_interface(iface: &str) -> &'static str {
    let low = iface.trim().to_ascii_lowercase();
    if low.starts_with("utun")
        || low.starts_with("tun")
        || low.starts_with("wg")
        || low.starts_with("tailscale")
        || low.starts_with("ppp")
        || low.starts_with("ipsec")
        || low.starts_with("nordlynx")
    {
        "vpn"
    } else if low.starts_with("en")
        || low.starts_with("eth")
        || low.starts_with("wl")
        || low.starts_with("wlan")
        || low.starts_with("bridge")
    {
        "lan"
    } else {
        "other"
    }
}

fn fingerprint_from_route(iface: &str, gateway: &str) -> NetworkFingerprint {
    let iface_clean = iface.trim();
    let gw_clean = gateway.trim();
    let net_class = classify_interface(iface_clean).to_string();
    let mut h = Sha256::new();
    h.update(net_class.as_bytes());
    h.update(b"|");
    h.update(iface_clean.as_bytes());
    h.update(b"|");
    h.update(gw_clean.as_bytes());
    let digest = hex::encode(h.finalize());
    NetworkFingerprint {
        id: format!("{net_class}-{}", &digest[..10]),
        net_class,
        interface: if iface_clean.is_empty() {
            "unknown".to_string()
        } else {
            iface_clean.to_string()
        },
    }
}

/// Detect the current default route interface/gateway locally to key `~/.config/swapdrive/net-tune.json`.
/// Never leaves the machine or appears in telemetry.
pub fn detect_local_network_fingerprint() -> NetworkFingerprint {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
        {
            if out.status.success() {
                let txt = String::from_utf8_lossy(&out.stdout);
                let mut iface = String::new();
                let mut gw = String::new();
                for line in txt.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("interface:") {
                        iface = rest.trim().to_string();
                    } else if let Some(rest) = t.strip_prefix("gateway:") {
                        gw = rest.trim().to_string();
                    }
                }
                if !iface.is_empty() || !gw.is_empty() {
                    return fingerprint_from_route(&iface, &gw);
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(txt) = fs::read_to_string("/proc/net/route") {
            for line in txt.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 3 && cols[1] == "00000000" {
                    return fingerprint_from_route(cols[0], cols[2]);
                }
            }
        }
    }
    NetworkFingerprint {
        id: "default".to_string(),
        net_class: "other".to_string(),
        interface: "unknown".to_string(),
    }
}

// ---------- Local measured tuning cache (~/.config/swapdrive/net-tune.json) ----------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MeasuredNetProfile {
    pub provider: String,
    pub network_id: String,
    pub net_class: String,
    pub measured_at_epoch: u64,
    pub base_rtt_ms: f64,
    pub http1_only: bool,
    pub http2_only: bool,
    pub upload_concurrency: usize,
    pub download_concurrency: usize,
    pub multipart_threshold_bytes: u64,
    pub multipart_chunk_bytes: u64,
    pub multipart_part_concurrency: usize,
    pub range_download_threshold_bytes: u64,
    pub range_download_chunk_bytes: u64,
    pub range_download_concurrency: usize,
    pub best_upload_mib_s: f64,
    pub best_download_mib_s: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NetTuneStore {
    #[serde(default = "default_net_tune_version")]
    pub version: u32,
    #[serde(default)]
    pub profiles: BTreeMap<String, MeasuredNetProfile>,
}

fn default_net_tune_version() -> u32 {
    1
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl NetTuneStore {
    pub fn path() -> PathBuf {
        expand_tilde("~/.config/swapdrive/net-tune.json")
    }

    pub fn load() -> Self {
        if std::env::var("SWAPDRIVE_DISABLE_NET_TUNE")
            .ok()
            .as_deref()
            == Some("1")
        {
            return Self::default();
        }
        let p = Self::path();
        fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str::<Self>(&s).ok())
            .unwrap_or_else(|| Self {
                version: 1,
                profiles: BTreeMap::new(),
            })
    }

    pub fn lookup_current(provider: &str) -> Option<MeasuredNetProfile> {
        if provider == "local" {
            return None;
        }
        let store = Self::load();
        if store.profiles.is_empty() {
            return None;
        }
        let fp = detect_local_network_fingerprint();
        let exact_key = format!("{provider}:{}", fp.id);
        if let Some(hit) = store.profiles.get(&exact_key) {
            return Some(hit.clone());
        }
        let fallback_key = format!("{provider}:default");
        store.profiles.get(&fallback_key).cloned()
    }

    pub fn upsert_and_save(&mut self, prof: MeasuredNetProfile) -> Result<PathBuf> {
        self.version = 1;
        let exact_key = format!("{}:{}", prof.provider, prof.network_id);
        let fallback_key = format!("{}:default", prof.provider);
        self.profiles.insert(exact_key, prof.clone());
        self.profiles.insert(fallback_key, prof);
        self.save()
    }

    pub fn save(&self) -> Result<PathBuf> {
        let p = Self::path();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let tmp = p.with_extension(format!(
            "json.{}.{}.tmp",
            std::process::id(),
            &Uuid::new_v4().simple().to_string()[..8]
        ));
        let body = serde_json::to_vec_pretty(self)?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("failed creating temp net-tune file {}", tmp.display()))?;
        f.write_all(&body)?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &p)?;
        Ok(p)
    }
}

// ---------- Piece A: Passive Online AIMD Concurrency Controller ----------

/// Zero-overhead passive AIMD concurrency controller driven strictly by real transfer completions.
/// Active only when configured concurrency is `0` (auto). Never issues synthetic traffic.
#[derive(Clone, Debug)]
pub struct AdaptiveConcurrency {
    enabled: bool,
    current: usize,
    min_conc: usize,
    max_conc: usize,
    best_conc: usize,
    best_mib_s: f64,
    last_window_mib_s: f64,
    window_bytes: u64,
    window_ops: usize,
    window_started: Instant,
    cooldown_until: Option<Instant>,
}

impl AdaptiveConcurrency {
    pub fn new(enabled: bool, initial: usize, min_conc: usize, max_conc: usize) -> Self {
        let lo = min_conc.max(1);
        let hi = max_conc.max(lo);
        let cur = initial.clamp(lo, hi);
        Self {
            enabled,
            current: cur,
            min_conc: lo,
            max_conc: hi,
            best_conc: cur,
            best_mib_s: 0.0,
            last_window_mib_s: 0.0,
            window_bytes: 0,
            window_ops: 0,
            window_started: Instant::now(),
            cooldown_until: None,
        }
    }

    pub fn current(&self) -> usize {
        self.current
    }

    pub fn record_success(&mut self, bytes: u64) -> Option<usize> {
        self.record_success_at(bytes, Instant::now())
    }

    pub fn record_error(&mut self, is_throttle_or_timeout: bool) -> Option<usize> {
        self.record_error_at(is_throttle_or_timeout, Instant::now())
    }

    pub fn record_success_at(&mut self, bytes: u64, now: Instant) -> Option<usize> {
        if !self.enabled {
            return None;
        }
        self.window_bytes = self.window_bytes.saturating_add(bytes);
        self.window_ops = self.window_ops.saturating_add(1);

        let elapsed = now.saturating_duration_since(self.window_started).as_secs_f64();
        let ready = self.window_ops >= 2
            && (self.window_bytes >= (16 << 20) || elapsed >= 2.0 || self.window_ops >= 8);
        if !ready {
            return None;
        }

        let mib_s = (self.window_bytes as f64 / (1u64 << 20) as f64) / elapsed.max(0.05);
        let prev = self.current;
        let cooled_down = self
            .cooldown_until
            .map(|until| now >= until)
            .unwrap_or(true);

        if mib_s > self.best_mib_s {
            self.best_mib_s = mib_s;
            self.best_conc = self.current;
        }

        if self.last_window_mib_s <= 0.0 || mib_s >= self.last_window_mib_s * 1.05 {
            self.last_window_mib_s = mib_s;
            if cooled_down && self.current < self.max_conc {
                self.current += 1;
            }
        } else if mib_s < self.last_window_mib_s * 0.90 {
            // Bufferbloat knee or contention drop: step back toward best_conc and cool down.
            let target = if self.best_conc < self.current {
                self.best_conc
            } else {
                self.current.saturating_sub(1)
            };
            self.current = target.clamp(self.min_conc, self.max_conc);
            self.last_window_mib_s = mib_s;
            self.cooldown_until = Some(now + Duration::from_secs(10));
        } else {
            self.last_window_mib_s = mib_s;
        }

        self.window_bytes = 0;
        self.window_ops = 0;
        self.window_started = now;

        if self.current != prev {
            Some(self.current)
        } else {
            None
        }
    }

    pub fn record_error_at(&mut self, is_throttle_or_timeout: bool, now: Instant) -> Option<usize> {
        if !self.enabled || !is_throttle_or_timeout {
            return None;
        }
        let prev = self.current;
        let reduced = if self.current <= 3 {
            self.current.saturating_sub(1)
        } else {
            (self.current * 7) / 10
        };
        self.current = reduced.clamp(self.min_conc, self.max_conc);
        self.cooldown_until = Some(now + Duration::from_secs(15));
        self.window_bytes = 0;
        self.window_ops = 0;
        self.window_started = now;
        if self.current != prev {
            Some(self.current)
        } else {
            None
        }
    }
}

// ---------- Piece B: On-Demand `swapdrive bench tune` ----------

#[derive(Clone, Debug, Serialize)]
pub struct TuneProbeResult {
    pub label: String,
    pub direction: String,
    pub transport: String,
    pub bytes: u64,
    pub concurrency: usize,
    pub chunk_bytes: u64,
    pub part_concurrency: usize,
    pub elapsed_ms: f64,
    pub mib_per_sec: f64,
    pub verified: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct TuneReport {
    pub drive: String,
    pub provider: String,
    pub bucket: String,
    pub network: NetworkFingerprint,
    pub probe_size_bytes: u64,
    pub base_rtt_ms: f64,
    pub upload_probes: Vec<TuneProbeResult>,
    pub upload_conc_probes: Vec<TuneProbeResult>,
    pub download_probes: Vec<TuneProbeResult>,
    pub recommended: MeasuredNetProfile,
    pub probes_cleaned: usize,
    pub probes_remaining: usize,
    pub applied_net_tune_path: Option<String>,
    pub wrote_config_path: Option<String>,
    pub static_config_warning: Option<String>,
    pub elapsed_ms: f64,
}

fn fill_incompressible_file(path: &Path, size_bytes: u64, seed: u64) -> Result<String> {
    let mut f = fs::File::create(path)?;
    let mut hasher = Sha256::new();
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut buf = vec![0u8; 256 << 10];
    let mut rem = size_bytes;
    while rem > 0 {
        let take = rem.min(buf.len() as u64) as usize;
        let mut i = 0;
        while i + 8 <= take {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            buf[i..i + 8].copy_from_slice(&state.to_le_bytes());
            i += 8;
        }
        while i < take {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            buf[i] = (state & 0xFF) as u8;
            i += 1;
        }
        f.write_all(&buf[..take])?;
        hasher.update(&buf[..take]);
        rem -= take as u64;
    }
    f.flush()?;
    Ok(hex::encode(hasher.finalize()))
}

fn median_f64(vals: &mut [f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = vals.len() / 2;
    if vals.len().is_multiple_of(2) {
        (vals[mid - 1] + vals[mid]) / 2.0
    } else {
        vals[mid]
    }
}

fn transport_label(http1_only: bool, http2_only: bool) -> &'static str {
    if http2_only {
        "http2"
    } else if http1_only {
        "http1_multi_tcp"
    } else {
        "auto_alpn"
    }
}

/// Measure real upload/download transport, chunk size, and concurrency directly against the
/// configured remote bucket using strictly-scoped `_swapdrive_bench_tune_*` temporary objects,
/// clean up all probes afterward, and optionally persist the winner into `~/.config/swapdrive/net-tune.json`.
pub async fn run_bench_tune(
    root: &Path,
    cfg: &SwapConfig,
    cfg_path: &Path,
    raw_size_bytes: u64,
    apply: bool,
    write_config: bool,
) -> Result<TuneReport> {
    let t_all = Instant::now();
    if cfg.is_stop_present(root) {
        return Err(SwapError::stopped(format!(
            "STOP file is present at {}; bench tune refused",
            cfg.stop_file_display()
        )));
    }
    let probe_size = raw_size_bytes.clamp(1 << 20, 128 << 20);
    let provider = cfg.telemetry_provider_name().to_string();
    let network = detect_local_network_fingerprint();
    let run_id = Uuid::new_v4().simple().to_string()[..10].to_string();
    let pfx = cfg.normalized_prefix();

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let tmp_path = std::env::temp_dir().join(format!(
        "swapdrive-tune-{}-{run_id}",
        std::process::id()
    ));
    fs::create_dir_all(&tmp_path).context("failed creating temp dir for bench tune")?;
    let tmp_dir = TempDirGuard(tmp_path);
    let big_file = tmp_dir.0.join("probe-big.bin");
    let big_sha = fill_incompressible_file(&big_file, probe_size, 0x5A17_CAFE_1234_5678)?;

    let small_size = (probe_size / 4).clamp(512 << 10, 8 << 20);
    let mut small_files: Vec<(PathBuf, String)> = Vec::with_capacity(4);
    for idx in 0..4u64 {
        let p = tmp_dir.0.join(format!("probe-sm-{idx}.bin"));
        let sha = fill_incompressible_file(&p, small_size, 0xBEEF_0001 + idx * 997)?;
        small_files.push((p, sha));
    }

    let base_tuning = cfg.effective_transfer_tuning();
    let mut created_keys: Vec<(String, Option<String>)> = Vec::new();
    let mut cleaned_early = 0usize;
    let cleanup_client = RemoteClient::connect_rw(root, cfg)?;

    struct ProbeSweepOutput {
        base_rtt_ms: f64,
        upload_probes: Vec<TuneProbeResult>,
        upload_conc_probes: Vec<TuneProbeResult>,
        download_probes: Vec<TuneProbeResult>,
        recommended: MeasuredNetProfile,
    }

    let probe_result: Result<ProbeSweepOutput> = async {
        // 1. Base API RTT (3 lightweight HEAD misses on a unique probe key).
        let rtt_key = format!("{pfx}_swapdrive_bench_tune_{run_id}_rtt_miss.bin");
        let mut rtts = Vec::with_capacity(3);
        for _ in 0..3 {
            let t0 = Instant::now();
            let _ = cleanup_client.head(&rtt_key).await?;
            rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let base_rtt_ms = median_f64(&mut rtts);

        // 2. Single-object upload transport + chunk sweep.
        struct UpCand {
            label: &'static str,
            http1_only: bool,
            http2_only: bool,
            mp_thresh: u64,
            chunk_bytes: u64,
            part_conc: usize,
        }
        let up_cands: Vec<UpCand> = match cfg.backend.kind {
            BackendKind::Gdrive => vec![
                UpCand {
                    label: "h1_chunk64",
                    http1_only: true,
                    http2_only: false,
                    mp_thresh: 8 << 20,
                    chunk_bytes: 64 << 20,
                    part_conc: 1,
                },
                UpCand {
                    label: "h1_chunk32",
                    http1_only: true,
                    http2_only: false,
                    mp_thresh: 8 << 20,
                    chunk_bytes: 32 << 20,
                    part_conc: 1,
                },
                UpCand {
                    label: "h2_chunk32",
                    http1_only: false,
                    http2_only: true,
                    mp_thresh: 8 << 20,
                    chunk_bytes: 32 << 20,
                    part_conc: 1,
                },
            ],
            BackendKind::R2 | BackendKind::S3 => {
                if probe_size >= (16 << 20) {
                    vec![
                        UpCand {
                            label: "h1_chunk8_p4",
                            http1_only: true,
                            http2_only: false,
                            mp_thresh: 8 << 20,
                            chunk_bytes: 8 << 20,
                            part_conc: 4,
                        },
                        UpCand {
                            label: "h1_chunk8_p8",
                            http1_only: true,
                            http2_only: false,
                            mp_thresh: 8 << 20,
                            chunk_bytes: 8 << 20,
                            part_conc: 8,
                        },
                        UpCand {
                            label: "h1_chunk16_p4",
                            http1_only: true,
                            http2_only: false,
                            mp_thresh: 8 << 20,
                            chunk_bytes: 16 << 20,
                            part_conc: 4,
                        },
                        UpCand {
                            label: "h2_chunk16_p4",
                            http1_only: false,
                            http2_only: true,
                            mp_thresh: 8 << 20,
                            chunk_bytes: 16 << 20,
                            part_conc: 4,
                        },
                        UpCand {
                            label: "h1_single",
                            http1_only: true,
                            http2_only: false,
                            mp_thresh: probe_size.saturating_add(1),
                            chunk_bytes: 32 << 20,
                            part_conc: 1,
                        },
                    ]
                } else {
                    vec![
                        UpCand {
                            label: "h1_single",
                            http1_only: true,
                            http2_only: false,
                            mp_thresh: probe_size.saturating_add(1),
                            chunk_bytes: 16 << 20,
                            part_conc: 4,
                        },
                        UpCand {
                            label: "h2_single",
                            http1_only: false,
                            http2_only: true,
                            mp_thresh: probe_size.saturating_add(1),
                            chunk_bytes: 16 << 20,
                            part_conc: 4,
                        },
                    ]
                }
            }
            BackendKind::Local => vec![UpCand {
                label: "local_chunk32_p4",
                http1_only: false,
                http2_only: false,
                mp_thresh: 8 << 20,
                chunk_bytes: 32 << 20,
                part_conc: 4,
            }],
        };

        let mut upload_probes = Vec::with_capacity(up_cands.len());
        let mut upload_winners_cand: Vec<&UpCand> = Vec::with_capacity(up_cands.len());
        let mut dl_probe_key: Option<(String, Option<String>)> = None;

        for cand in &up_cands {
            let mut trial_cfg = cfg.clone();
            trial_cfg.transfer.multipart_threshold_bytes = ByteSize(cand.mp_thresh);
            let mut trial_tuning = base_tuning.clone();
            trial_tuning.http1_only = cand.http1_only;
            trial_tuning.http2_only = cand.http2_only;
            trial_tuning.multipart_chunk_bytes = cand.chunk_bytes;
            trial_tuning.multipart_part_concurrency = cand.part_conc;
            let cli = RemoteClient::connect_with_tuning(root, &trial_cfg, true, trial_tuning)?;

            let key = format!("{pfx}_swapdrive_bench_tune_{run_id}_up_{}.bin", cand.label);
            let t0 = Instant::now();
            let receipt = match cli
                .put_file_with_spec(
                    &big_file,
                    &key,
                    &big_sha,
                    probe_size,
                    "application/octet-stream",
                    crate::remote::UploadSpec::default(),
                )
                .await
            {
                Ok(r) => r,
                Err(_) if !upload_probes.is_empty() => continue,
                Err(e) => return Err(e),
            };
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            let mib_s = (probe_size as f64 / (1u64 << 20) as f64) / (ms / 1000.0).max(0.001);
            created_keys.push((key.clone(), receipt.gdrive_profile.clone()));
            upload_probes.push(TuneProbeResult {
                label: cand.label.to_string(),
                direction: "upload".into(),
                transport: transport_label(cand.http1_only, cand.http2_only).into(),
                bytes: probe_size,
                concurrency: 1,
                chunk_bytes: cand.chunk_bytes,
                part_concurrency: cand.part_conc,
                elapsed_ms: ms,
                mib_per_sec: mib_s,
                verified: receipt.bytes == probe_size,
            });
            upload_winners_cand.push(cand);

            // Keep the first uploaded probe alive for Step 4 download sweep; delete later probes immediately.
            if dl_probe_key.is_none() {
                dl_probe_key = Some((key, receipt.gdrive_profile));
            } else if cli
                .delete_probe_object(&key, receipt.gdrive_profile.as_deref())
                .await
                .is_ok()
            {
                created_keys.retain(|(k, _)| k != &key);
                cleaned_early += 1;
            }
        }

        let best_up_idx = upload_probes
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| {
                a.mib_per_sec
                    .partial_cmp(&b.mib_per_sec)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|(i, _)| i)
            .unwrap_or(0);
        let best_up = &upload_probes[best_up_idx];
        let best_up_cand = upload_winners_cand[best_up_idx];

        // 3. Multi-file upload concurrency sweep (detects uplink bufferbloat knee; expands to c8 on low-RTT fiber).
        let mut conc_levels: Vec<usize> = match cfg.backend.kind {
            BackendKind::Gdrive => vec![2, 4],
            BackendKind::R2 | BackendKind::S3 => vec![2, 4],
            BackendKind::Local => vec![4],
        };
        let mut upload_conc_probes: Vec<TuneProbeResult> = Vec::with_capacity(3);
        let mut conc_idx = 0usize;
        while conc_idx < conc_levels.len() {
            let conc = conc_levels[conc_idx];
            conc_idx += 1;
            let mut trial_cfg = cfg.clone();
            trial_cfg.transfer.multipart_threshold_bytes = ByteSize(best_up_cand.mp_thresh);
            let mut trial_tuning = base_tuning.clone();
            trial_tuning.http1_only = best_up_cand.http1_only;
            trial_tuning.http2_only = best_up_cand.http2_only;
            trial_tuning.multipart_chunk_bytes = best_up_cand.chunk_bytes;
            trial_tuning.multipart_part_concurrency = best_up_cand.part_conc;
            let cli = RemoteClient::connect_with_tuning(root, &trial_cfg, true, trial_tuning)?;

            // On conc=8 fiber probes, run 8 files (reusing small_files cyclically) so all 8 slots saturate.
            let file_count = small_files.len().max(conc);
            let t0 = Instant::now();
            let mut tasks = FuturesUnordered::new();
            let mut idx_iter = (0..file_count).peekable();
            let mut round_keys = Vec::with_capacity(file_count);
            while idx_iter.peek().is_some() || !tasks.is_empty() {
                while tasks.len() < conc {
                    let Some(i) = idx_iter.next() else { break };
                    let (p, sha) = small_files[i % small_files.len()].clone();
                    let k = format!("{pfx}_swapdrive_bench_tune_{run_id}_up_c{conc}_{i}.bin");
                    let c = cli.clone();
                    tasks.push(tokio::spawn(async move {
                        let rec = c
                            .put_file_with_spec(
                                &p,
                                &k,
                                &sha,
                                small_size,
                                "application/octet-stream",
                                crate::remote::UploadSpec::default(),
                            )
                            .await?;
                        Ok::<(String, Option<String>), anyhow::Error>((k, rec.gdrive_profile))
                    }));
                }
                if let Some(res) = tasks.try_next().await? {
                    let (k, prof) = res?;
                    created_keys.push((k.clone(), prof.clone()));
                    round_keys.push((k, prof));
                }
            }
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            let total_b = small_size * (file_count as u64);
            let mib_s = (total_b as f64 / (1u64 << 20) as f64) / (ms / 1000.0).max(0.001);
            upload_conc_probes.push(TuneProbeResult {
                label: format!("parallel_c{conc}"),
                direction: "upload_parallel".into(),
                transport: transport_label(best_up_cand.http1_only, best_up_cand.http2_only).into(),
                bytes: total_b,
                concurrency: conc,
                chunk_bytes: best_up_cand.chunk_bytes,
                part_concurrency: best_up_cand.part_conc,
                elapsed_ms: ms,
                mib_per_sec: mib_s,
                verified: true,
            });
            for (k, prof) in round_keys {
                if cli.delete_probe_object(&k, prof.as_deref()).await.is_ok() {
                    created_keys.retain(|(ck, _)| ck != &k);
                    cleaned_early += 1;
                }
            }
            // Adaptive high-concurrency probe: whenever c4 beats c2 cleanly (>=10%), probe c8
            // across both low-RTT fiber and high-RTT VPN links (where per-flow BDP benefits from 8 streams).
            if conc == 4
                && matches!(
                    cfg.backend.kind,
                    BackendKind::R2 | BackendKind::S3 | BackendKind::Gdrive
                )
                && upload_conc_probes.len() >= 2
                && upload_conc_probes[1].mib_per_sec > upload_conc_probes[0].mib_per_sec * 1.10
            {
                conc_levels.push(8);
            }
        }

        // 4. Download Range transport & concurrency sweep against the already-uploaded `dl_probe_key`.
        struct DnCand {
            label: &'static str,
            http1_only: bool,
            http2_only: bool,
            range_conc: usize,
            range_chunk: u64,
        }
        let mut dn_cands: Vec<DnCand> = match cfg.backend.kind {
            BackendKind::Local => vec![DnCand {
                label: "local_range4",
                http1_only: false,
                http2_only: false,
                range_conc: 4,
                range_chunk: 8 << 20,
            }],
            BackendKind::Gdrive | BackendKind::R2 | BackendKind::S3 => vec![
                DnCand {
                    label: "h1_range4",
                    http1_only: true,
                    http2_only: false,
                    range_conc: 4,
                    range_chunk: 8 << 20,
                },
                DnCand {
                    label: "h1_range8",
                    http1_only: true,
                    http2_only: false,
                    range_conc: 8,
                    range_chunk: 8 << 20,
                },
                DnCand {
                    label: "h1_range12",
                    http1_only: true,
                    http2_only: false,
                    range_conc: 12,
                    range_chunk: 8 << 20,
                },
                DnCand {
                    label: "h2_range8",
                    http1_only: false,
                    http2_only: true,
                    range_conc: 8,
                    range_chunk: 8 << 20,
                },
            ],
        };

        let mut download_probes = Vec::with_capacity(dn_cands.len() + 1);
        if let Some((ref dkey, ref dprof)) = dl_probe_key {
            let dst_part = tmp_dir.0.join("probe-dl.part");
            let mut dn_idx = 0usize;
            while dn_idx < dn_cands.len() {
                let cand = &dn_cands[dn_idx];
                let mut trial_tuning = base_tuning.clone();
                trial_tuning.http1_only = cand.http1_only;
                trial_tuning.http2_only = cand.http2_only;
                trial_tuning.range_download_threshold_bytes = 4 << 20;
                trial_tuning.range_download_chunk_bytes = cand.range_chunk;
                trial_tuning.range_download_concurrency = cand.range_conc;
                let cli = RemoteClient::connect_with_tuning(root, cfg, false, trial_tuning)?;

                let t0 = Instant::now();
                let (got_sha, got_bytes) = match cli
                    .get_to_part_on_profile(dkey, &dst_part, Some(probe_size), dprof.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err(_) if !download_probes.is_empty() => {
                        dn_idx += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                let _ = fs::remove_file(&dst_part);
                let ok = got_bytes == probe_size && got_sha == big_sha;
                if !ok {
                    return Err(SwapError::remote(format!(
                        "bench tune download verification failed for {} (sha/len mismatch)",
                        cand.label
                    )));
                }
                let mib_s = (probe_size as f64 / (1u64 << 20) as f64) / (ms / 1000.0).max(0.001);
                let finished_label = cand.label;
                download_probes.push(TuneProbeResult {
                    label: finished_label.to_string(),
                    direction: "download".into(),
                    transport: transport_label(cand.http1_only, cand.http2_only).into(),
                    bytes: probe_size,
                    concurrency: cand.range_conc,
                    chunk_bytes: cand.range_chunk,
                    part_concurrency: 1,
                    elapsed_ms: ms,
                    mib_per_sec: mib_s,
                    verified: ok,
                });
                // Adaptive high-stream download probe: whenever 12 Range streams beat 8 by >=8%,
                // also probe 16 streams across both fiber and high-RTT VPN links.
                if finished_label == "h1_range12"
                    && matches!(cfg.backend.kind, BackendKind::R2 | BackendKind::S3)
                {
                    let r8 = download_probes
                        .iter()
                        .find(|p| p.label == "h1_range8")
                        .map(|p| p.mib_per_sec)
                        .unwrap_or(0.0);
                    if r8 > 0.0 && mib_s > r8 * 1.08 {
                        dn_cands.push(DnCand {
                            label: "h1_range16",
                            http1_only: true,
                            http2_only: false,
                            range_conc: 16,
                            range_chunk: 8 << 20,
                        });
                    }
                }
                dn_idx += 1;
            }
        }

        // 5. Pick winning transport & parameters.
        let best_dn = download_probes
            .iter()
            .max_by(|a, b| {
                a.mib_per_sec
                    .partial_cmp(&b.mib_per_sec)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .cloned();
        let best_up_conc_probe = upload_conc_probes
            .iter()
            .max_by(|a, b| {
                a.mib_per_sec
                    .partial_cmp(&b.mib_per_sec)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .cloned();

        // Compare best H1.1 vs best H2 geometric mean across upload & download so transport choice
        // maximizes balanced real-world transfer speed.
        let best_h1_up = upload_probes
            .iter()
            .filter(|p| p.transport == "http1_multi_tcp")
            .map(|p| p.mib_per_sec)
            .fold(0.0f64, f64::max);
        let best_h2_up = upload_probes
            .iter()
            .filter(|p| p.transport == "http2")
            .map(|p| p.mib_per_sec)
            .fold(0.0f64, f64::max);
        let best_h1_dn = download_probes
            .iter()
            .filter(|p| p.transport == "http1_multi_tcp")
            .map(|p| p.mib_per_sec)
            .fold(0.0f64, f64::max);
        let best_h2_dn = download_probes
            .iter()
            .filter(|p| p.transport == "http2")
            .map(|p| p.mib_per_sec)
            .fold(0.0f64, f64::max);

        let (win_h1, win_h2) = if cfg.backend.kind == BackendKind::Local {
            (false, false)
        } else {
            let h1_score = (best_h1_up.max(0.1) * best_h1_dn.max(0.1)).sqrt();
            let h2_score = (best_h2_up.max(0.1) * best_h2_dn.max(0.1)).sqrt();
            if h2_score > h1_score * 1.05 {
                (false, true)
            } else {
                (true, false)
            }
        };

        // Pick best upload concurrency: if parallel `c2` beat `c4` or single upload beat parallel, stay lean!
        let rec_up_conc = match best_up_conc_probe {
            Some(ref bp) => {
                if cfg.backend.kind == BackendKind::Gdrive {
                    // If single stream beat parallel significantly, bias conservative (2) and let AIMD probe up.
                    if best_up.mib_per_sec > bp.mib_per_sec * 1.10 {
                        2
                    } else {
                        bp.concurrency.clamp(2, 6)
                    }
                } else if base_rtt_ms > 80.0 {
                    // On high-RTT / VPN links, stay near the measured winner and let AIMD probe higher.
                    bp.concurrency.clamp(2, 6)
                } else if bp.concurrency >= 4 && bp.mib_per_sec > best_up.mib_per_sec * 1.08 {
                    8
                } else {
                    bp.concurrency.clamp(2, 12)
                }
            }
            None => base_tuning.upload_concurrency,
        };

        let rec_range_conc = best_dn
            .as_ref()
            .map(|d| d.concurrency.clamp(2, 16))
            .unwrap_or(base_tuning.range_download_concurrency);
        let rec_dn_conc = match cfg.backend.kind {
            BackendKind::Gdrive => rec_range_conc.clamp(4, 8),
            BackendKind::R2 | BackendKind::S3 => rec_range_conc.clamp(6, 16),
            BackendKind::Local => base_tuning.download_concurrency,
        };
        let best_mp_probe = upload_probes
            .iter()
            .filter(|p| p.part_concurrency > 1)
            .max_by(|a, b| {
                a.mib_per_sec
                    .partial_cmp(&b.mib_per_sec)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
        let single_won_s3 = matches!(cfg.backend.kind, BackendKind::R2 | BackendKind::S3)
            && (best_up_cand.label == "h1_single" || best_up_cand.label == "h2_single");
        let rec_mp_thresh = if single_won_s3 {
            // Single-shot PutObject (with server x-amz-checksum-sha256) beat multipart at probe_size;
            // keep threshold above probe_size while preserving parallel multipart for larger objects.
            probe_size.saturating_mul(2).clamp(32 << 20, 64 << 20)
        } else {
            best_up_cand.mp_thresh.clamp(8 << 20, 64 << 20)
        };
        let (rec_mp_chunk, rec_part_conc) = match cfg.backend.kind {
            BackendKind::R2 | BackendKind::S3 => {
                if let Some(mp) = best_mp_probe {
                    (mp.chunk_bytes.clamp(8 << 20, 64 << 20), mp.part_concurrency.clamp(2, 16))
                } else {
                    (16 << 20, 4)
                }
            }
            BackendKind::Gdrive => (best_up_cand.chunk_bytes.clamp(16 << 20, 64 << 20), 1),
            BackendKind::Local => (best_up_cand.chunk_bytes.clamp(8 << 20, 64 << 20), 4),
        };

        let recommended = MeasuredNetProfile {
            provider: provider.clone(),
            network_id: network.id.clone(),
            net_class: network.net_class.clone(),
            measured_at_epoch: now_epoch_secs(),
            base_rtt_ms: (base_rtt_ms * 10.0).round() / 10.0,
            http1_only: win_h1,
            http2_only: win_h2,
            upload_concurrency: rec_up_conc,
            download_concurrency: rec_dn_conc,
            multipart_threshold_bytes: rec_mp_thresh,
            multipart_chunk_bytes: rec_mp_chunk,
            multipart_part_concurrency: rec_part_conc,
            range_download_threshold_bytes: 8 << 20,
            range_download_chunk_bytes: 8 << 20,
            range_download_concurrency: rec_range_conc,
            best_upload_mib_s: (best_up
                .mib_per_sec
                .max(best_up_conc_probe.as_ref().map(|p| p.mib_per_sec).unwrap_or(0.0))
                * 100.0)
                .round()
                / 100.0,
            best_download_mib_s: (best_dn.as_ref().map(|d| d.mib_per_sec).unwrap_or(0.0) * 100.0)
                .round()
                / 100.0,
        };

        Ok(ProbeSweepOutput {
            base_rtt_ms,
            upload_probes,
            upload_conc_probes,
            download_probes,
            recommended,
        })
    }
    .await;

    // Guaranteed cleanup of every remaining probe key even if a trial failed midway!
    let mut cleaned = cleaned_early;
    let mut remaining = 0usize;
    for (k, prof) in created_keys {
        match cleanup_client
            .delete_probe_object(&k, prof.as_deref())
            .await
        {
            Ok(()) => cleaned += 1,
            Err(_) => remaining += 1,
        }
    }

    let ProbeSweepOutput {
        base_rtt_ms,
        upload_probes,
        upload_conc_probes,
        download_probes,
        recommended,
    } = probe_result?;

    let mut applied_net_tune_path = None;
    if apply {
        let mut store = NetTuneStore::load();
        let saved = store.upsert_and_save(recommended.clone())?;
        applied_net_tune_path = Some(saved.display().to_string());
    }

    let mut wrote_config_path = None;
    if write_config {
        let raw_toml = fs::read_to_string(cfg_path)
            .with_context(|| format!("failed reading {}", cfg_path.display()))?;
        let mut doc: toml::Value = toml::from_str(&raw_toml)
            .with_context(|| format!("failed parsing {}", cfg_path.display()))?;
        let root_tbl = doc
            .as_table_mut()
            .ok_or_else(|| anyhow::anyhow!("config root is not a TOML table"))?;
        let transfer = root_tbl
            .entry("transfer".to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
            .as_table_mut()
            .ok_or_else(|| anyhow::anyhow!("[transfer] is not a TOML table"))?;
        transfer.insert(
            "http1_only".into(),
            toml::Value::Boolean(recommended.http1_only),
        );
        transfer.insert(
            "http2_only".into(),
            toml::Value::Boolean(recommended.http2_only),
        );
        transfer.insert(
            "upload_concurrency".into(),
            toml::Value::Integer(recommended.upload_concurrency as i64),
        );
        transfer.insert(
            "download_concurrency".into(),
            toml::Value::Integer(recommended.download_concurrency as i64),
        );
        transfer.insert(
            "multipart_threshold_bytes".into(),
            toml::Value::String(ByteSize(recommended.multipart_threshold_bytes).to_compact_toml()),
        );
        transfer.insert(
            "multipart_chunk_bytes".into(),
            toml::Value::String(ByteSize(recommended.multipart_chunk_bytes).to_compact_toml()),
        );
        transfer.insert(
            "multipart_part_concurrency".into(),
            toml::Value::Integer(recommended.multipart_part_concurrency as i64),
        );
        transfer.insert(
            "range_download_threshold_bytes".into(),
            toml::Value::String(
                ByteSize(recommended.range_download_threshold_bytes).to_compact_toml(),
            ),
        );
        transfer.insert(
            "range_download_chunk_bytes".into(),
            toml::Value::String(
                ByteSize(recommended.range_download_chunk_bytes).to_compact_toml(),
            ),
        );
        transfer.insert(
            "range_download_concurrency".into(),
            toml::Value::Integer(recommended.range_download_concurrency as i64),
        );

        let updated_cfg: SwapConfig = doc
            .clone()
            .try_into()
            .context("tuned [transfer] failed schema validation")?;
        updated_cfg.validate()?;
        let rendered = toml::to_string_pretty(&doc)?;
        crate::apfs::write_file_atomic_nofollow(cfg_path, rendered.as_bytes())?;
        wrote_config_path = Some(cfg_path.display().to_string());
    }

    let has_static_shadow = !write_config
        && (cfg.transfer.upload_concurrency > 0
            || cfg.transfer.download_concurrency > 0
            || cfg.transfer.multipart_chunk_bytes.0 > 0
            || cfg.transfer.range_download_concurrency > 0);
    let static_config_warning = if apply && has_static_shadow {
        Some("swapdrive.toml has explicit non-zero [transfer] settings that override net-tune.json; set those fields to 0 (auto) or re-run with --write-config".into())
    } else {
        None
    };

    Ok(TuneReport {
        drive: cfg.drive.name.clone(),
        provider,
        bucket: cfg.backend.bucket.clone(),
        network,
        probe_size_bytes: probe_size,
        base_rtt_ms: (base_rtt_ms * 10.0).round() / 10.0,
        upload_probes,
        upload_conc_probes,
        download_probes,
        recommended,
        probes_cleaned: cleaned,
        probes_remaining: remaining,
        applied_net_tune_path,
        wrote_config_path,
        static_config_warning,
        elapsed_ms: t_all.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aimd_ramps_on_clean_link_backs_off_on_bloat_and_throttle() {
        let t0 = Instant::now();
        let mut aimd = AdaptiveConcurrency::new(true, 3, 1, 8);
        assert_eq!(aimd.current(), 3);

        // First window (2 ops, 20 MiB in 2s = 10 MiB/s) -> baseline set, probes +1 to 4.
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(aimd.record_success_at(10 << 20, t0 + Duration::from_secs(1)), None);
        assert_eq!(aimd.record_success_at(10 << 20, t1), Some(4));
        assert_eq!(aimd.current(), 4);

        // Second window improves >5% (26 MiB in 2s = 13 MiB/s) -> probes +1 to 5.
        let t2 = t1 + Duration::from_secs(2);
        assert_eq!(aimd.record_success_at(13 << 20, t1 + Duration::from_secs(1)), None);
        assert_eq!(aimd.record_success_at(13 << 20, t2), Some(5));
        assert_eq!(aimd.current(), 5);

        // Third window hits bufferbloat knee (16 MiB in 2s = 8 MiB/s < 0.90 * 13) -> backs off to best_conc (4).
        let t3 = t2 + Duration::from_secs(2);
        assert_eq!(aimd.record_success_at(8 << 20, t2 + Duration::from_secs(1)), None);
        assert_eq!(aimd.record_success_at(8 << 20, t3), Some(4));
        assert_eq!(aimd.current(), 4);

        // 429 throttle cuts multiplicatively (`4 * 7 / 10 = 2`).
        let t4 = t3 + Duration::from_secs(1);
        assert_eq!(aimd.record_error_at(true, t4), Some(2));
        assert_eq!(aimd.current(), 2);

        // Non-auto controller stays strictly fixed.
        let mut fixed = AdaptiveConcurrency::new(false, 6, 1, 16);
        assert_eq!(fixed.record_success_at(32 << 20, t1), None);
        assert_eq!(fixed.record_error_at(true, t2), None);
        assert_eq!(fixed.current(), 6);
    }

    #[test]
    fn network_fingerprint_classifies_vpn_and_lan_deterministically() {
        let vpn = fingerprint_from_route("utun11", "link#21");
        assert_eq!(vpn.net_class, "vpn");
        assert!(vpn.id.starts_with("vpn-"));
        assert_eq!(vpn.id.len(), 14);

        let lan = fingerprint_from_route("en0", "192.168.1.1");
        assert_eq!(lan.net_class, "lan");
        assert!(lan.id.starts_with("lan-"));
        assert_ne!(vpn.id, lan.id);
    }
}
