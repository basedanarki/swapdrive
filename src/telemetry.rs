use crate::apfs::{host_disk_bytes, FileLock};
use crate::auth::{expand_tilde, validate_https_endpoint};
use crate::config::{DriveRegistry, LayoutMode, SwapConfig};
use crate::db::TransferSummary;
use crate::insights::{quick_stats_from_db, AgeBucket, FileCategory, SizeBucket};
use crate::tuner::NetTuneStore;
use anyhow::{Context, Result};
use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const DEFAULT_TELEMETRY_ENDPOINT: &str = "https://t.swapdrive.dev/v1/ping";
pub const DEFAULT_FEEDBACK_ENDPOINT: &str = "https://t.swapdrive.dev/v1/feedback";
pub const PING_INTERVAL_SECS: u64 = 86_400; // once per 24h
pub const HARD_TIMEOUT_MS: u64 = 2_000;
pub const MAX_DRIVES_PER_PING: usize = 64;
pub const NOTICE_LINE: &str = "swapdrive: anonymous daily stats are on to focus filetype, OS, and provider speed optimizations (<1 KB/day, ~300 KB/yr even swapping 10+ TB; random local ID, zero paths or secrets, nothing sent on first run). Run `swapdrive insights` for your own local report, `swapdrive telemetry preview`, or `swapdrive telemetry disable`.";

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum TelemetryConfigField {
    Bool(bool),
    Table {
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoint: Option<String>,
    },
}

impl Default for TelemetryConfigField {
    fn default() -> Self {
        Self::Bool(true)
    }
}

/// Global user configuration persisted in `~/.config/swapdrive/config.toml`.
/// Supports clean 1-line `telemetry = false` as well as `[telemetry] enabled = false`.
#[derive(Clone, Debug)]
pub struct GlobalConfig {
    pub telemetry: bool,
    pub notice_shown: bool,
    pub telemetry_endpoint: Option<String>,
    pub parse_error: bool,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            telemetry: true,
            notice_shown: false,
            telemetry_endpoint: None,
            parse_error: false,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct RawGlobalConfig {
    telemetry: TelemetryConfigField,
    notice_shown: bool,
    telemetry_endpoint: Option<String>,
}

impl GlobalConfig {
    pub fn dir() -> PathBuf {
        expand_tilde("~/.config/swapdrive")
    }

    pub fn path() -> PathBuf {
        Self::dir().join("config.toml")
    }

    pub fn state_path() -> PathBuf {
        Self::dir().join("telemetry-state.json")
    }

    pub fn lock_path() -> PathBuf {
        Self::dir().join("telemetry.lock")
    }

    /// Load `~/.config/swapdrive/config.toml`.
    /// Fails CLOSED (`telemetry = false, parse_error = true`) whenever the file exists
    /// but cannot be read or parsed (e.g., `telemetry = "false"` or `telemetry = 0`),
    /// and never automatically overwrites a malformed user config file.
    pub fn load() -> Self {
        let p = Self::path();
        let txt = match fs::read_to_string(&p) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Self::default(),
            Err(_) => {
                return Self {
                    telemetry: false,
                    notice_shown: false,
                    telemetry_endpoint: None,
                    parse_error: true,
                };
            }
        };
        let Ok(raw) = toml::from_str::<RawGlobalConfig>(&txt) else {
            return Self {
                telemetry: false,
                notice_shown: false,
                telemetry_endpoint: None,
                parse_error: true,
            };
        };
        let (telemetry, table_ep) = match raw.telemetry {
            TelemetryConfigField::Bool(b) => (b, None),
            TelemetryConfigField::Table { enabled, endpoint } => (enabled, endpoint),
        };
        Self {
            telemetry,
            notice_shown: raw.notice_shown,
            telemetry_endpoint: raw.telemetry_endpoint.or(table_ep),
            parse_error: false,
        }
    }

    pub fn save(&self) -> Result<()> {
        let p = Self::path();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed creating {}", parent.display()))?;
        }
        let mut lines = vec![
            format!("telemetry = {}", self.telemetry),
            format!("notice_shown = {}", self.notice_shown),
        ];
        if let Some(ref ep) = self.telemetry_endpoint {
            if !ep.trim().is_empty() && ep.trim() != DEFAULT_TELEMETRY_ENDPOINT {
                lines.push(format!("telemetry_endpoint = {:?}", ep.trim()));
            }
        }
        let body = format!("{}\n", lines.join("\n"));
        let tmp = p.with_extension(format!("toml.{}.tmp", std::process::id()));
        fs::write(&tmp, body)?;
        fs::rename(&tmp, &p)?;
        Ok(())
    }

    pub fn effective_endpoint(&self) -> String {
        if let Ok(env_ep) = std::env::var("SWAPDRIVE_TELEMETRY_ENDPOINT") {
            let trimmed = env_ep.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        self.telemetry_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_TELEMETRY_ENDPOINT)
            .to_string()
    }
}

/// Strictly local telemetry state persisted under exclusive `telemetry.lock`.
/// `install_id` is a random local UUIDv4 (never derived from hardware, MAC, hostname, username, or auth tokens)
/// that can be rotated anytime with `swapdrive telemetry reset-id`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct TelemetryState {
    #[serde(default)]
    install_id: String,
    #[serde(default)]
    last_ping_epoch: u64,
    #[serde(default)]
    install_ym: String,
    #[serde(default)]
    first_ever_sent: bool,
    #[serde(default)]
    last_week_sent: String,
    #[serde(default)]
    last_month_sent: String,
    #[serde(default)]
    active_days_28: Vec<String>,
    #[serde(default)]
    runs_by_invoker_24h: BTreeMap<String, u64>,
    #[serde(default)]
    errors_by_kind_24h: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_sent_payload: Option<serde_json::Value>,
}

impl TelemetryState {
    fn load() -> Self {
        let Ok(txt) = fs::read_to_string(GlobalConfig::state_path()) else {
            return Self::default();
        };
        serde_json::from_str(&txt).unwrap_or_default()
    }

    fn ensure_install_id(&mut self) -> String {
        if self.install_id.is_empty() {
            self.install_id = Uuid::new_v4().to_string();
        }
        self.install_id.clone()
    }

    fn save(&self) -> Result<()> {
        let p = GlobalConfig::state_path();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = p.with_extension(format!("json.{}.tmp", std::process::id()));
        fs::write(&tmp, serde_json::to_string(self)?)?;
        fs::rename(&tmp, &p)?;
        Ok(())
    }

    fn record_day(&mut self, today: &str) {
        if self.install_ym.is_empty() {
            self.install_ym = today.get(..7).unwrap_or("2026-01").to_string();
        }
        if !self.active_days_28.iter().any(|d| d == today) {
            self.active_days_28.push(today.to_string());
            self.active_days_28.sort();
            if self.active_days_28.len() > 28 {
                let drop_n = self.active_days_28.len() - 28;
                self.active_days_28.drain(0..drop_n);
            }
        }
    }
}

fn env_is_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| {
            let low = v.trim().to_ascii_lowercase();
            matches!(low.as_str(), "1" | "true" | "yes" | "on")
        })
        .unwrap_or(false)
}

fn env_is_falsy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| {
            let low = v.trim().to_ascii_lowercase();
            matches!(low.as_str(), "0" | "false" | "no" | "off")
        })
        .unwrap_or(false)
}

fn env_is_set_and_not_falsy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| {
            let low = v.trim().to_ascii_lowercase();
            !low.is_empty() && !matches!(low.as_str(), "0" | "false" | "no" | "off")
        })
        .unwrap_or(false)
}

/// Return the environment variable disabling telemetry, if any.
pub fn disabled_by_env_reason() -> Option<String> {
    if env_is_set_and_not_falsy("DO_NOT_TRACK") {
        return Some("DO_NOT_TRACK=1".into());
    }
    if env_is_set_and_not_falsy("SWAPDRIVE_NO_TELEMETRY") {
        return Some("SWAPDRIVE_NO_TELEMETRY=1".into());
    }
    if env_is_falsy("SWAPDRIVE_TELEMETRY") {
        return Some("SWAPDRIVE_TELEMETRY=0".into());
    }
    if env_is_truthy("CI") {
        return Some("CI=true".into());
    }
    None
}

#[derive(Clone, Debug, Serialize)]
pub struct TelemetryStatusReport {
    pub enabled: bool,
    pub config_enabled: bool,
    pub notice_shown: bool,
    pub disabled_by_env: Option<String>,
    pub install_id: Option<String>,
    pub endpoint: String,
    pub config_path: String,
    pub ping_interval_hours: u64,
    pub timeout_ms: u64,
    pub last_ping_at: Option<String>,
    pub next_eligible_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sent_payload: Option<serde_json::Value>,
}

fn epoch_to_iso(secs: u64) -> Option<String> {
    if secs == 0 {
        return None;
    }
    DateTime::<Utc>::from_timestamp(secs as i64, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

pub fn telemetry_status() -> TelemetryStatusReport {
    let cfg = GlobalConfig::load();
    let env_reason = disabled_by_env_reason();
    let enabled = cfg.telemetry && env_reason.is_none();
    let st = TelemetryState::load();
    let last_ping_at = epoch_to_iso(st.last_ping_epoch);
    let next_eligible_at = if st.last_ping_epoch > 0 {
        epoch_to_iso(st.last_ping_epoch.saturating_add(PING_INTERVAL_SECS))
    } else {
        None
    };
    TelemetryStatusReport {
        enabled,
        config_enabled: cfg.telemetry,
        notice_shown: cfg.notice_shown,
        disabled_by_env: env_reason,
        install_id: if st.install_id.is_empty() {
            None
        } else {
            Some(st.install_id)
        },
        endpoint: cfg.effective_endpoint(),
        config_path: GlobalConfig::path().display().to_string(),
        ping_interval_hours: PING_INTERVAL_SECS / 3600,
        timeout_ms: HARD_TIMEOUT_MS,
        last_ping_at,
        next_eligible_at,
        last_sent_payload: st.last_sent_payload,
    }
}

/// Acquire exclusive `telemetry.lock` with a brief bounded retry (max ~100 ms)
/// for explicit user commands (`reset-id`) and the detached background `_emit` worker.
fn acquire_telemetry_lock_brief() -> Option<FileLock> {
    let _ = fs::create_dir_all(GlobalConfig::dir());
    let lp = GlobalConfig::lock_path();
    for _ in 0..20 {
        if let Ok(Some(lock)) = FileLock::try_exclusive(&lp) {
            return Some(lock);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    None
}

/// Rotate the local random anonymous `install_id` to a brand-new UUIDv4 and clear local cohort history
/// (keeping `last_ping_epoch` so rotating ID cannot bypass the 24h rate limit).
pub fn reset_install_id() -> Result<TelemetryStatusReport> {
    let _lock = acquire_telemetry_lock_brief()
        .ok_or_else(|| anyhow::anyhow!("telemetry.lock is busy; retry `swapdrive telemetry reset-id`"))?;
    let mut st = TelemetryState::load();
    st.install_id = Uuid::new_v4().to_string();
    st.install_ym.clear();
    st.first_ever_sent = false;
    st.last_week_sent.clear();
    st.last_month_sent.clear();
    st.active_days_28.clear();
    st.last_sent_payload = None;
    st.save()?;
    Ok(telemetry_status())
}

pub fn set_telemetry_enabled(enabled: bool) -> Result<TelemetryStatusReport> {
    let _lock = acquire_telemetry_lock_brief()
        .ok_or_else(|| anyhow::anyhow!("telemetry.lock is busy; retry telemetry toggle"))?;
    let mut cfg = GlobalConfig::load();
    cfg.telemetry = enabled;
    cfg.notice_shown = true;
    cfg.parse_error = false;
    cfg.save()?;
    Ok(telemetry_status())
}

/// Record that telemetry disclosure was delivered during `onboard`.
/// Matches `TelemetryConsent.tla`: never writes when disabled/opted-out, on parse error, or on ephemeral cold boot.
/// Returns `true` if `notice_shown` transitioned from `false` -> `true` in this call.
pub fn mark_notice_disclosed() -> bool {
    if disabled_by_env_reason().is_some() {
        return false;
    }
    let pre = GlobalConfig::load();
    if !pre.telemetry || pre.notice_shown || pre.parse_error {
        return false;
    }
    let (_, ephemeral) = detect_host_class_and_ephemeral(&GlobalConfig::dir());
    if ephemeral && TelemetryState::load().last_ping_epoch == 0 {
        return false;
    }
    let Some(_lock) = acquire_telemetry_lock_brief() else {
        return false;
    };
    let mut cfg = GlobalConfig::load();
    if !cfg.telemetry || cfg.notice_shown || cfg.parse_error {
        return false;
    }
    cfg.notice_shown = true;
    cfg.save().is_ok()
}

/// Show a one-time single-line notice on `stderr` ONLY for interactive human TTYs
/// (never on `--json`, never on pipes/CI/cron, never when telemetry is disabled or config failed to parse).
/// Returns `true` if the notice was shown in this invocation (caller must NOT ping in the same run).
pub fn maybe_show_one_time_notice(want_json: bool, is_telemetry_cmd: bool) -> bool {
    if want_json || is_telemetry_cmd {
        return false;
    }
    if !io::stderr().is_terminal() || !io::stdout().is_terminal() {
        return false;
    }
    if disabled_by_env_reason().is_some() {
        return false;
    }
    let pre = GlobalConfig::load();
    if !pre.telemetry || pre.notice_shown || pre.parse_error {
        return false;
    }
    let (_, ephemeral) = detect_host_class_and_ephemeral(&GlobalConfig::dir());
    if ephemeral && TelemetryState::load().last_ping_epoch == 0 {
        return false;
    }
    let Some(_lock) = acquire_telemetry_lock_brief() else {
        return false;
    };
    let mut cfg = GlobalConfig::load();
    if !cfg.telemetry || cfg.notice_shown || cfg.parse_error {
        return false;
    }
    eprintln!("{NOTICE_LINE}");
    cfg.notice_shown = true;
    let _ = cfg.save();
    true
}

// ---------- Strict Zero-PII Coarse Schema v2 & Bucketers ----------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CohortFlags {
    pub cohort_month: String,
    pub first_ever: bool,
    pub first_in_week: bool,
    pub first_in_month: bool,
    pub active_days_28_bucket: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostProfile {
    pub os_arch_fs: String,
    pub ram_bucket: String,
    pub cpu_bucket: String,
    pub disk_bucket: String,
    pub free_disk_pct_bucket: String,
    pub rtt_ms_bucket: String,
    pub host_class: String,
    pub ephemeral: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferBucketSummary {
    pub provider: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub put_mibs_p50_bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub get_mibs_p50_bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range_ttfb_ms_p50_bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range_ttfb_ms_p95_bucket: Option<String>,
    pub http_429_seen: bool,
    pub http_5xx_seen: bool,
}

/// Anonymous per-drive shape (tracks all registered drives up to `MAX_DRIVES_PER_PING`;
/// ZERO drive names, paths, or buckets).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DriveShapeTelemetry {
    pub provider: String,
    pub layout_mode: String,
    pub auto_push_cold: bool,
    pub git_present: bool,
    pub max_depth_bucket: String,
    pub tracked_files_bucket: String,
    pub local_bytes_bucket: String,
    pub offloaded_bytes_bucket: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_reduction_bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub growth_30d_bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_switched_from: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub category_byte_share_pct_5: BTreeMap<FileCategory, u8>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub top_ext_byte_share_pct_5: BTreeMap<String, u8>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub age_byte_share_pct_5: BTreeMap<AgeBucket, u8>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub size_byte_share_pct_5: BTreeMap<SizeBucket, u8>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub size_file_share_pct_5: BTreeMap<SizeBucket, u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transfers_24h: Option<TransferBucketSummary>,
}

/// Strictly zero-PII coarse telemetry payload (Schema v2).
/// Contains NO paths, NO filenames, NO raw custom extensions, NO hashes, NO bucket names,
/// NO endpoints, NO drive names, NO usernames, and NO hardware fingerprints.
/// Uses a clean random local UUIDv4 (`install_id`) rotatable via `swapdrive telemetry reset-id`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelemetryPayload {
    pub schema: u32,
    pub version: String,
    pub install_id: String,
    pub period_day: String,
    pub cohort: CohortFlags,
    pub host: HostProfile,
    pub command: String,
    pub invoker: String,
    pub error_kind: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub runs_24h_bucket_by_invoker: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub errors_24h_bucket_by_kind: BTreeMap<String, String>,
    pub drive_count_bucket: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drives: Vec<DriveShapeTelemetry>,
}

pub fn bucket_file_count(n: u64) -> &'static str {
    match n {
        0 => "0",
        1..=100 => "1-100",
        101..=1_000 => "100-1k",
        1_001..=10_000 => "1k-10k",
        10_001..=100_000 => "10k-100k",
        100_001..=1_000_000 => "100k-1m",
        _ => "1m+",
    }
}

pub fn bucket_bytes(b: u64) -> &'static str {
    const MIB_100: u64 = 100 << 20;
    const GIB_1: u64 = 1 << 30;
    const GIB_10: u64 = 10 << 30;
    const GIB_100: u64 = 100 << 30;
    const TIB_1: u64 = 1 << 40;
    const TIB_10: u64 = 10 << 40;
    match b {
        0 => "0",
        1..MIB_100 => "<100MiB",
        MIB_100..GIB_1 => "100MiB-1GiB",
        GIB_1..GIB_10 => "1GiB-10GiB",
        GIB_10..GIB_100 => "10GiB-100GiB",
        GIB_100..TIB_1 => "100GiB-1TiB",
        TIB_1..TIB_10 => "1TiB-10TiB",
        _ => "10TiB+",
    }
}

pub fn bucket_pack_reduction(r: f64) -> &'static str {
    if !r.is_finite() || r < 2.0 {
        "1x"
    } else if r < 10.0 {
        "2x-10x"
    } else if r < 50.0 {
        "10x-50x"
    } else if r < 200.0 {
        "50x-200x"
    } else {
        "200x+"
    }
}

pub fn bucket_growth_ratio(r: f64) -> &'static str {
    if !r.is_finite() || r < 0.85 {
        "shrunk"
    } else if r < 1.15 {
        "flat"
    } else if r < 1.5 {
        "1.15x-1.5x"
    } else if r < 2.5 {
        "1.5x-2.5x"
    } else if r < 5.0 {
        "2.5x-5x"
    } else {
        "5x+"
    }
}

pub fn bucket_mibs(v: f64) -> &'static str {
    if !v.is_finite() || v < 5.0 {
        "<5"
    } else if v < 25.0 {
        "5-25"
    } else if v < 100.0 {
        "25-100"
    } else if v < 250.0 {
        "100-250"
    } else if v < 500.0 {
        "250-500"
    } else {
        "500+"
    }
}

pub fn bucket_latency_ms(ms: f64) -> &'static str {
    if !ms.is_finite() || ms < 25.0 {
        "<25ms"
    } else if ms < 75.0 {
        "25-75ms"
    } else if ms < 200.0 {
        "75-200ms"
    } else if ms < 500.0 {
        "200-500ms"
    } else {
        "500ms+"
    }
}

pub fn bucket_count_small(n: u64) -> &'static str {
    match n {
        0 => "0",
        1 => "1",
        2..=5 => "2-5",
        6..=20 => "6-20",
        21..=100 => "21-100",
        _ => "100+",
    }
}

fn bucket_active_days_28(n: usize) -> &'static str {
    match n {
        0..=1 => "1",
        2..=3 => "2-3",
        4..=7 => "4-7",
        8..=14 => "8-14",
        _ => "15-28",
    }
}

fn bucket_ram_bytes(bytes: u64) -> &'static str {
    let gib = bytes / (1 << 30);
    if gib <= 2 {
        "<=2G"
    } else if gib <= 4 {
        "2-4G"
    } else if gib <= 8 {
        "4-8G"
    } else if gib <= 16 {
        "8-16G"
    } else if gib <= 32 {
        "16-32G"
    } else if gib <= 64 {
        "32-64G"
    } else if gib <= 128 {
        "64-128G"
    } else {
        "128G+"
    }
}

fn bucket_cpu_cores(cores: usize) -> &'static str {
    match cores {
        0..=2 => "1-2",
        3..=4 => "4",
        5..=8 => "8",
        9..=16 => "12-16",
        17..=32 => "24-32",
        _ => "64+",
    }
}

fn bucket_disk_bytes(bytes: u64) -> &'static str {
    let gib = bytes / (1 << 30);
    if gib == 0 {
        "unknown"
    } else if gib < 50 {
        "<50G"
    } else if gib < 250 {
        "50-250G"
    } else if gib < 1024 {
        "250G-1T"
    } else if gib < 4096 {
        "1-4T"
    } else {
        "4T+"
    }
}

pub fn bucket_free_disk_pct(total: u64, avail: u64) -> &'static str {
    if total == 0 {
        return "unknown";
    }
    let pct = (avail as f64 / total as f64) * 100.0;
    if pct < 10.0 {
        "<10%"
    } else if pct < 25.0 {
        "10-25%"
    } else if pct < 50.0 {
        "25-50%"
    } else {
        "50%+"
    }
}

pub fn bucket_rtt_ms(rtt_ms: Option<f64>) -> &'static str {
    match rtt_ms {
        None => "unknown",
        Some(ms) if ms <= 0.0 || !ms.is_finite() => "unknown",
        Some(ms) if ms < 20.0 => "<20ms",
        Some(ms) if ms < 60.0 => "20-60ms",
        Some(ms) if ms < 150.0 => "60-150ms",
        Some(_) => "150ms+",
    }
}

pub(crate) fn detect_effective_ram_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        // Respect cgroup v2 or v1 memory limits in 2 GiB / 4 GiB cloud containers.
        let cgroup_limit = fs::read_to_string("/sys/fs/cgroup/memory.max")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .or_else(|| {
                fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes")
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
            })
            .filter(|&v| v > 0 && v < (1u64 << 50));
        let host_mem = unsafe {
            let pages = libc::sysconf(libc::_SC_PHYS_PAGES);
            let page_sz = libc::sysconf(libc::_SC_PAGESIZE);
            if pages > 0 && page_sz > 0 {
                (pages as u64).saturating_mul(page_sz as u64)
            } else {
                0
            }
        };
        return match (cgroup_limit, host_mem) {
            (Some(c), h) if h > 0 => c.min(h),
            (Some(c), _) => c,
            (None, h) => h,
        };
    }
    #[cfg(target_os = "macos")]
    {
        let mut mem: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        let name = b"hw.memsize\0";
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr() as *const libc::c_char,
                &mut mem as *mut u64 as *mut libc::c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            mem
        } else {
            0
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

fn nearest_existing_path(probe: &Path) -> &Path {
    let mut cur = probe;
    while !cur.exists() {
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    cur
}

fn detect_fs_family(probe: &Path) -> &'static str {
    let target = nearest_existing_path(probe);
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(target.as_os_str().as_bytes()) else {
            return "other";
        };
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c_path.as_ptr(), &mut sfs) } != 0 {
            return "other";
        }
        let raw = unsafe { std::ffi::CStr::from_ptr(sfs.f_fstypename.as_ptr()) }
            .to_string_lossy()
            .to_ascii_lowercase();
        match raw.as_str() {
            "apfs" => "apfs",
            "hfs" => "hfs",
            "exfat" => "exfat",
            "nfs" => "nfs",
            "tmpfs" => "tmpfs",
            _ => "other",
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(target.as_os_str().as_bytes()) else {
            return "other";
        };
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c_path.as_ptr(), &mut sfs) } != 0 {
            return "other";
        }
        match sfs.f_type as u64 {
            0xEF53 => "ext4",
            0x9123_683E => "btrfs",
            0x5846_5342 => "xfs",
            0x2FC1_2FC1 => "zfs",
            0x0102_1994 => "tmpfs",
            0x794C_7630 => "overlayfs",
            0x6969 => "nfs",
            _ => "other",
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = target;
        "other"
    }
}

fn detect_host_class_and_ephemeral(probe: &Path) -> (&'static str, bool) {
    let home_fs = detect_fs_family(&GlobalConfig::dir());
    let in_container = cfg!(target_os = "linux")
        && (Path::new("/.dockerenv").exists()
            || Path::new("/run/.containerenv").exists()
            || std::env::var_os("KUBERNETES_SERVICE_HOST").is_some());
    let ephemeral = home_fs == "overlayfs"
        || (in_container && home_fs == "tmpfs")
        || env_is_truthy("SWAPDRIVE_EPHEMERAL");

    let _ = probe;
    #[cfg(target_os = "linux")]
    {
        if in_container {
            return ("container", ephemeral);
        }
        if let Ok(vendor) = fs::read_to_string("/sys/class/dmi/id/sys_vendor") {
            let low = vendor.to_ascii_lowercase();
            if low.contains("amazon")
                || low.contains("google")
                || low.contains("microsoft")
                || low.contains("hetzner")
                || low.contains("digitalocean")
                || low.contains("qemu")
                || low.contains("vmware")
                || low.contains("xen")
            {
                return ("vm", ephemeral);
            }
        }
    }
    ("desktop_or_laptop", ephemeral)
}

pub fn detect_host_profile(probe: Option<&Path>) -> HostProfile {
    let fallback = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let target = probe.unwrap_or(&fallback);
    let os = match std::env::consts::OS {
        "macos" => "macos",
        "linux" => "linux",
        "windows" => "windows",
        _ => "other",
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        _ => "other",
    };
    let fs_fam = detect_fs_family(target);
    let ram_bucket = bucket_ram_bytes(detect_effective_ram_bytes()).to_string();
    let cpu_bucket = bucket_cpu_cores(num_cpus::get()).to_string();
    let (disk_total, disk_avail) = host_disk_bytes(target).unwrap_or((0, 0));
    let disk_bucket = bucket_disk_bytes(disk_total).to_string();
    let free_disk_pct_bucket = bucket_free_disk_pct(disk_total, disk_avail).to_string();
    let cached_rtt = NetTuneStore::load()
        .profiles
        .values()
        .filter(|p| p.base_rtt_ms > 0.0)
        .max_by_key(|p| p.measured_at_epoch)
        .map(|p| p.base_rtt_ms);
    let rtt_ms_bucket = bucket_rtt_ms(cached_rtt).to_string();
    let (host_class, ephemeral) = detect_host_class_and_ephemeral(target);
    HostProfile {
        os_arch_fs: format!("{os}-{arch}-{fs_fam}"),
        ram_bucket,
        cpu_bucket,
        disk_bucket,
        free_disk_pct_bucket,
        rtt_ms_bucket,
        host_class: host_class.to_string(),
        ephemeral,
    }
}

/// Detect coarse invoker class across T3 Code, Claude Code, Codex, Antigravity, Cursor, cron, and human TTYs.
pub fn detect_invoker(want_json: bool, command: &str) -> &'static str {
    let has_agent_env = std::env::var_os("AI_AGENT").is_some()
        || std::env::var_os("ANTIGRAVITY_AGENT").is_some()
        || std::env::var_os("CLAUDE_AGENT_SDK_VERSION").is_some()
        || std::env::var_os("CLAUDE_CODE_ENTRYPOINT").is_some()
        || std::env::var_os("T3_ACP_MCP_NODE").is_some()
        || std::env::var_os("CODEX_CI").is_some()
        || std::env::var_os("CURSOR_AGENT").is_some();

    if has_agent_env {
        let unattended = std::env::var("CLAUDE_CODE_SESSION_ATTENDED")
            .ok()
            .map(|v| v.trim() == "0" || v.trim().eq_ignore_ascii_case("false"))
            .unwrap_or(false)
            || (!io::stdin().is_terminal() && want_json);
        return if unattended {
            "agent_unattended"
        } else {
            "agent_attended"
        };
    }
    if want_json {
        return "agent_json";
    }
    if std::env::var_os("INVOCATION_ID").is_some()
        || std::env::var_os("XPC_SERVICE_NAME")
            .and_then(|v| v.into_string().ok())
            .map(|s| s.contains("com.swapdrive."))
            .unwrap_or(false)
        || (command == "auto" && !io::stdout().is_terminal())
    {
        return "scheduler";
    }
    if io::stdout().is_terminal() && io::stderr().is_terminal() {
        "human_tty"
    } else {
        "non_tty"
    }
}

fn layout_mode_str(cfg: &SwapConfig) -> &'static str {
    match cfg.layout.mode {
        LayoutMode::Readable => "readable",
        LayoutMode::Hybrid => "hybrid",
        LayoutMode::Cas => "cas",
        LayoutMode::CasNamed => "cas_named",
    }
}

fn summarize_transfer_buckets(ts: &TransferSummary) -> TransferBucketSummary {
    TransferBucketSummary {
        provider: ts.provider.clone(),
        put_mibs_p50_bucket: ts.put_mibs_p50.map(|v| bucket_mibs(v).to_string()),
        get_mibs_p50_bucket: ts.get_mibs_p50.map(|v| bucket_mibs(v).to_string()),
        range_ttfb_ms_p50_bucket: ts
            .range_ttfb_ms_p50
            .map(|v| bucket_latency_ms(v).to_string()),
        range_ttfb_ms_p95_bucket: ts
            .range_ttfb_ms_p95
            .map(|v| bucket_latency_ms(v).to_string()),
        http_429_seen: ts.http_429_seen,
        http_5xx_seen: ts.http_5xx_seen,
    }
}

fn build_drive_shape(root: &Path, cfg: &SwapConfig, rng_seed: u64) -> DriveShapeTelemetry {
    let prov = cfg.telemetry_provider_name().to_string();
    let q = quick_stats_from_db(root, cfg, rng_seed);
    match q {
        Some(q) => DriveShapeTelemetry {
            provider: prov,
            layout_mode: layout_mode_str(cfg).to_string(),
            auto_push_cold: cfg.budget.auto_push_cold,
            git_present: q.git_present,
            max_depth_bucket: q.max_depth_bucket.to_string(),
            tracked_files_bucket: bucket_file_count(q.tracked_files).to_string(),
            local_bytes_bucket: bucket_bytes(q.local_bytes).to_string(),
            offloaded_bytes_bucket: bucket_bytes(q.remote_bytes).to_string(),
            pack_reduction_bucket: q
                .pack_reduction
                .map(|r| bucket_pack_reduction(r).to_string()),
            growth_30d_bucket: q
                .growth_30d_ratio
                .map(|r| bucket_growth_ratio(r).to_string()),
            provider_switched_from: q.provider_switched_from,
            category_byte_share_pct_5: q.category_shares_pct_5,
            top_ext_byte_share_pct_5: q.top_ext_shares_pct_5,
            age_byte_share_pct_5: q.age_shares_pct_5,
            size_byte_share_pct_5: q.size_shares_pct_5,
            size_file_share_pct_5: q.size_file_shares_pct_5,
            transfers_24h: q.transfers_24h.as_ref().map(summarize_transfer_buckets),
        },
        None => DriveShapeTelemetry {
            provider: prov,
            layout_mode: layout_mode_str(cfg).to_string(),
            auto_push_cold: cfg.budget.auto_push_cold,
            git_present: root.join(".git").exists(),
            max_depth_bucket: "1-2".to_string(),
            tracked_files_bucket: "0".to_string(),
            local_bytes_bucket: "0".to_string(),
            offloaded_bytes_bucket: "0".to_string(),
            pack_reduction_bucket: None,
            growth_30d_bucket: None,
            provider_switched_from: None,
            category_byte_share_pct_5: BTreeMap::new(),
            top_ext_byte_share_pct_5: BTreeMap::new(),
            age_byte_share_pct_5: BTreeMap::new(),
            size_byte_share_pct_5: BTreeMap::new(),
            size_file_share_pct_5: BTreeMap::new(),
            transfers_24h: None,
        },
    }
}

pub struct PingContext<'a> {
    pub command: &'static str,
    pub want_json: bool,
    pub error_kind: &'static str,
    pub root: Option<&'a Path>,
    pub cfg_path: Option<&'a Path>,
    pub cfg: Option<&'a SwapConfig>,
}

/// Shared payload builder used identically by BOTH `swapdrive telemetry preview`
/// and the detached background sender (`swapdrive telemetry _emit`).
#[allow(clippy::too_many_arguments)]
pub fn build_wire_payload(
    install_id: String,
    command: &str,
    invoker: &str,
    error_kind: &str,
    root: Option<&Path>,
    cfg: Option<&SwapConfig>,
    runs_24h: &BTreeMap<String, u64>,
    errors_24h: &BTreeMap<String, u64>,
    cohort: CohortFlags,
    rng_seed: u64,
) -> TelemetryPayload {
    let day = Utc::now().format("%Y-%m-%d").to_string();
    let host = detect_host_profile(root);

    let mut seen_roots: HashSet<PathBuf> = HashSet::new();
    let mut drive_shapes: Vec<DriveShapeTelemetry> = Vec::new();
    let mut total_drives = 0u64;

    if let (Some(r), Some(c)) = (root, cfg) {
        let can = r.canonicalize().unwrap_or_else(|_| r.to_path_buf());
        seen_roots.insert(can);
        total_drives += 1;
        drive_shapes.push(build_drive_shape(r, c, rng_seed));
    }

    // Track ALL registered drives on this machine (up to MAX_DRIVES_PER_PING; zero drive names or paths).
    if let Ok(reg) = DriveRegistry::load() {
        for cfg_path_str in reg.drives.values() {
            let p = PathBuf::from(cfg_path_str);
            if let Ok((dc, can_cfg)) = SwapConfig::load_with_overrides(&p, &[]) {
                let droot = dc.resolve_root(&can_cfg);
                let can_root = droot.canonicalize().unwrap_or_else(|_| droot.clone());
                if seen_roots.insert(can_root) {
                    total_drives += 1;
                    if drive_shapes.len() < MAX_DRIVES_PER_PING {
                        drive_shapes.push(build_drive_shape(
                            &droot,
                            &dc,
                            rng_seed.wrapping_add(total_drives * 131),
                        ));
                    }
                }
            }
        }
    }

    let primary_provider = cfg
        .map(|c| c.telemetry_provider_name())
        .or_else(|| drive_shapes.first().map(|d| d.provider.as_str()))
        .unwrap_or("none")
        .to_string();

    let runs_24h_bucket_by_invoker: BTreeMap<String, String> = runs_24h
        .iter()
        .filter(|(_, &v)| v > 0)
        .map(|(k, &v)| (k.clone(), bucket_count_small(v).to_string()))
        .collect();
    let errors_24h_bucket_by_kind: BTreeMap<String, String> = errors_24h
        .iter()
        .filter(|(_, &v)| v > 0)
        .map(|(k, &v)| (k.clone(), bucket_count_small(v).to_string()))
        .collect();

    TelemetryPayload {
        schema: 2,
        version: env!("CARGO_PKG_VERSION").to_string(),
        install_id,
        period_day: day,
        cohort,
        host,
        command: command.to_string(),
        invoker: invoker.to_string(),
        error_kind: error_kind.to_string(),
        provider: primary_provider,
        runs_24h_bucket_by_invoker,
        errors_24h_bucket_by_kind,
        drive_count_bucket: bucket_count_small(total_drives).to_string(),
        drives: drive_shapes,
    }
}

fn cohort_flags_from_state(st: &TelemetryState) -> CohortFlags {
    let now = Utc::now();
    let today = now.format("%Y-%m-%d").to_string();
    let ym = today.get(..7).unwrap_or("2026-01").to_string();
    let iso_w = now.iso_week();
    let week_key = format!("{:04}-W{:02}", iso_w.year(), iso_w.week());
    let cohort_month = if st.install_ym.is_empty() {
        ym.clone()
    } else {
        st.install_ym.clone()
    };
    CohortFlags {
        cohort_month,
        first_ever: !st.first_ever_sent,
        first_in_week: st.last_week_sent != week_key,
        first_in_month: st.last_month_sent != ym,
        active_days_28_bucket: bucket_active_days_28(st.active_days_28.len().max(1)).to_string(),
    }
}

fn daily_deterministic_seed(day: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in day.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Preview the exact Schema v2 wire payload that the detached sender builds.
pub fn build_preview_payload(ctx: &PingContext<'_>) -> TelemetryPayload {
    let st = TelemetryState::load();
    let install_id = if st.install_id.is_empty() {
        "<generated-on-first-ping-uuidv4>".to_string()
    } else {
        st.install_id.clone()
    };
    let invoker = detect_invoker(ctx.want_json, ctx.command);
    let cohort = cohort_flags_from_state(&st);
    let today = Utc::now().format("%Y-%m-%d").to_string();
    let seed = daily_deterministic_seed(&today);
    build_wire_payload(
        install_id,
        ctx.command,
        invoker,
        ctx.error_kind,
        ctx.root,
        ctx.cfg,
        &st.runs_by_invoker_24h,
        &st.errors_by_kind_24h,
        cohort,
        seed,
    )
}

#[derive(Serialize, Deserialize)]
struct EmitJob {
    endpoint: String,
    install_id: String,
    command: String,
    invoker: String,
    error_kind: String,
    root: Option<String>,
    cfg_path: Option<String>,
    runs_24h: BTreeMap<String, u64>,
    errors_24h: BTreeMap<String, u64>,
    cohort: CohortFlags,
    rng_seed: u64,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Non-blocking, fire-and-forget telemetry handoff strictly enforcing `TelemetryConsent.tla`:
/// 1. Never sends when disabled in config or env (`DO_NOT_TRACK=1`, `SWAPDRIVE_NO_TELEMETRY=1`, `CI=true`).
/// 2. Never sends before `notice_shown == true`.
/// 3. Never spams on cold-boot ephemeral sandboxes.
/// 4. Uses exclusive `telemetry.lock` so concurrent agent runs emit at most 1 ping per 24h.
/// 5. Builds the payload inside the detached background child (zero foreground RAM/latency overhead).
pub fn maybe_fire_and_forget_ping(ctx: &PingContext<'_>) {
    if disabled_by_env_reason().is_some() {
        return;
    }
    let pre_cfg = GlobalConfig::load();
    // Never touch ~/.config/swapdrive/telemetry.lock or telemetry-state.json before disclosure or when disabled/malformed.
    if !pre_cfg.telemetry || !pre_cfg.notice_shown || pre_cfg.parse_error {
        return;
    }
    let _ = fs::create_dir_all(GlobalConfig::dir());
    let Ok(Some(_lock)) = FileLock::try_exclusive(&GlobalConfig::lock_path()) else {
        // Another concurrent command holds telemetry.lock; skip without blocking foreground CLI.
        return;
    };

    // Re-load GlobalConfig INSIDE telemetry.lock so a concurrent `telemetry disable` is always honored.
    let gcfg = GlobalConfig::load();
    if !gcfg.telemetry || !gcfg.notice_shown || gcfg.parse_error {
        return;
    }
    let endpoint = gcfg.effective_endpoint();
    if validate_https_endpoint(&endpoint).is_err() {
        return;
    }

    let now = now_epoch_secs();
    let dt = Utc::now();
    let today = dt.format("%Y-%m-%d").to_string();
    let ym = today.get(..7).unwrap_or("2026-01").to_string();
    let iso_w = dt.iso_week();
    let week_key = format!("{:04}-W{:02}", iso_w.year(), iso_w.week());
    let invoker = detect_invoker(ctx.want_json, ctx.command);

    let mut state = TelemetryState::load();
    state.record_day(&today);
    *state
        .runs_by_invoker_24h
        .entry(invoker.to_string())
        .or_insert(0) += 1;
    if ctx.error_kind != "none" {
        *state
            .errors_by_kind_24h
            .entry(ctx.error_kind.to_string())
            .or_insert(0) += 1;
    }

    // Strict consent & anti-spam gates (verified in TelemetryConsent.tla):
    let host_check = detect_host_profile(ctx.root);
    let ephemeral_cold_boot = host_check.ephemeral && state.last_ping_epoch == 0;
    let can_ping = gcfg.notice_shown
        && !ephemeral_cold_boot
        && (state.last_ping_epoch == 0
            || now.saturating_sub(state.last_ping_epoch) >= PING_INTERVAL_SECS);

    if !can_ping {
        let _ = state.save();
        return;
    }

    let install_id = state.ensure_install_id();
    let cohort = cohort_flags_from_state(&state);
    let runs_snapshot = std::mem::take(&mut state.runs_by_invoker_24h);
    let errors_snapshot = std::mem::take(&mut state.errors_by_kind_24h);

    // Atomically claim the 24h slot and release telemetry.lock BEFORE spawning the detached child
    // so the child can record `last_sent_payload` without contending with the parent's lock.
    state.last_ping_epoch = now;
    state.first_ever_sent = true;
    state.last_week_sent = week_key;
    state.last_month_sent = ym;
    if state.save().is_err() {
        return;
    }
    drop(_lock);

    let job = EmitJob {
        endpoint,
        install_id,
        command: ctx.command.to_string(),
        invoker: invoker.to_string(),
        error_kind: ctx.error_kind.to_string(),
        root: ctx.root.map(|p| p.display().to_string()),
        cfg_path: ctx.cfg_path.map(|p| p.display().to_string()),
        runs_24h: runs_snapshot,
        errors_24h: errors_snapshot,
        cohort,
        rng_seed: daily_deterministic_seed(&today),
    };
    let Ok(body) = serde_json::to_vec(&job) else {
        return;
    };
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = Command::new(exe);
    cmd.args(["telemetry", "_emit"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let Ok(mut child) = cmd.spawn() else {
        return;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&body);
    }
    // Parent exits immediately without waiting; detached child computes payload and finishes its POST within HARD_TIMEOUT_MS.
}

/// Hidden internal worker invoked by `maybe_fire_and_forget_ping`:
/// re-checks opt-out gates, builds the exact Schema v2 payload off the foreground critical path,
/// performs a bounded POST (with at most one fast retry on transient 5xx/network hiccups within
/// `HARD_TIMEOUT_MS`), and persists `last_sent_payload` ONLY on HTTP 2xx.
pub async fn run_internal_emit() {
    if disabled_by_env_reason().is_some() {
        return;
    }
    let gcfg = GlobalConfig::load();
    if !gcfg.telemetry || !gcfg.notice_shown || gcfg.parse_error {
        return;
    }
    let mut buf = Vec::new();
    if io::stdin().take(32 * 1024).read_to_end(&mut buf).is_err() {
        return;
    }
    let Ok(job) = serde_json::from_slice::<EmitJob>(&buf) else {
        return;
    };
    let loaded_cfg = job
        .cfg_path
        .as_deref()
        .and_then(|p| SwapConfig::load_with_overrides(Path::new(p), &[]).ok())
        .map(|(c, _)| c);
    let root_pb = job.root.as_deref().map(PathBuf::from);
    let payload = build_wire_payload(
        job.install_id,
        &job.command,
        &job.invoker,
        &job.error_kind,
        root_pb.as_deref(),
        loaded_cfg.as_ref(),
        &job.runs_24h,
        &job.errors_24h,
        job.cohort,
        job.rng_seed,
    );

    // Re-check opt-out one final time right before opening a network socket.
    let gcfg_final = GlobalConfig::load();
    if disabled_by_env_reason().is_some() || !gcfg_final.telemetry || gcfg_final.parse_error {
        return;
    }
    let delivered = post_json_with_timeout(
        &job.endpoint,
        &payload,
        Duration::from_millis(HARD_TIMEOUT_MS),
    )
    .await
    .unwrap_or(false);

    if delivered {
        if let Some(_lock) = acquire_telemetry_lock_brief() {
            let mut st = TelemetryState::load();
            st.last_sent_payload = serde_json::to_value(&payload).ok();
            let _ = st.save();
        }
    }
}

pub async fn post_json_with_timeout<T: Serialize>(
    endpoint: &str,
    payload: &T,
    timeout: Duration,
) -> Result<bool> {
    validate_https_endpoint(endpoint)?;
    let raw = serde_json::to_vec(payload)?;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&raw)?;
    let body = enc.finish()?;
    let client = reqwest::Client::builder()
        .connect_timeout(timeout.min(Duration::from_millis(1_200)))
        .timeout(timeout)
        .user_agent(format!("swapdrive/{}", env!("CARGO_PKG_VERSION")))
        .build()?;
    let deadline = tokio::time::Instant::now() + timeout;
    for attempt in 0..2 {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let fut = client
            .post(endpoint)
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "gzip")
            .body(body.clone())
            .send();
        match tokio::time::timeout(remaining, fut).await {
            Ok(Ok(resp)) if resp.status().is_success() => return Ok(true),
            Ok(Ok(resp)) if resp.status().is_client_error() => return Ok(false),
            _ if attempt == 0 => {
                let backoff = Duration::from_millis(150);
                if deadline
                    .checked_duration_since(tokio::time::Instant::now())
                    .map(|rem| rem > backoff + Duration::from_millis(250))
                    .unwrap_or(false)
                {
                    tokio::time::sleep(backoff).await;
                    continue;
                }
                return Ok(false);
            }
            _ => return Ok(false),
        }
    }
    Ok(false)
}

/// Voluntary user/agent feedback bundle (`swapdrive feedback`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FeedbackPayload {
    pub schema: u32,
    pub version: String,
    pub submitted_at: String,
    pub category: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub host: HostProfile,
    pub provider: String,
}

fn sanitize_feedback_text(raw: &str, max_chars: usize) -> String {
    static EMAIL_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static ABS_PATH_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static WIN_PATH_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static HEX32_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();

    let mut s = crate::error::redact_sensitive(raw.trim());
    if let Ok(home) = std::env::var("HOME") {
        let h = home.trim_end_matches('/');
        if h.len() > 2 {
            s = s.replace(h, "<HOME>");
        }
    }
    let email = EMAIL_RE.get_or_init(|| {
        regex::Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b").unwrap()
    });
    let abs_path = ABS_PATH_RE.get_or_init(|| {
        regex::Regex::new(r#"(?:~|\$HOME|/Users|/home|/private|/var|/tmp|/etc)/[^\s"',;)]+"#).unwrap()
    });
    let win_path = WIN_PATH_RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)(?:\b[A-Z]:\\[^\s"',;)]+|\\\\[^\s\\"',;)]+\\[^\s"',;)]+)"#)
            .unwrap()
    });
    let hex32 = HEX32_RE.get_or_init(|| regex::Regex::new(r"(?i)\b[0-9a-f]{32}\b").unwrap());
    s = email.replace_all(&s, "<email>").into_owned();
    s = abs_path.replace_all(&s, "<path>").into_owned();
    s = win_path.replace_all(&s, "<path>").into_owned();
    s = hex32.replace_all(&s, "<r2-account>").into_owned();
    s.chars().take(max_chars).collect()
}

pub fn build_feedback_payload(
    category: &str,
    message: &str,
    model: Option<String>,
    harness: Option<String>,
    root: Option<&Path>,
    cfg: Option<&SwapConfig>,
) -> FeedbackPayload {
    let norm_category = match category.trim().to_ascii_lowercase().as_str() {
        "bug" => "bug",
        "feature" => "feature",
        "idea" => "idea",
        "perf" => "perf",
        "ux" => "ux",
        "format" => "format",
        _ => "other",
    };
    let detected_harness = harness.or_else(|| {
        if std::env::var_os("T3_ACP_MCP_NODE").is_some() {
            Some("t3-code".to_string())
        } else if std::env::var_os("ANTIGRAVITY_AGENT").is_some() {
            Some("antigravity".to_string())
        } else if std::env::var_os("CLAUDE_CODE_ENTRYPOINT").is_some() {
            Some("claude-code".to_string())
        } else if std::env::var_os("CODEX_CI").is_some() {
            Some("codex".to_string())
        } else if std::env::var_os("CURSOR_AGENT").is_some() {
            Some("cursor".to_string())
        } else {
            None
        }
    });
    FeedbackPayload {
        schema: 1,
        version: env!("CARGO_PKG_VERSION").to_string(),
        submitted_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        category: norm_category.to_string(),
        message: sanitize_feedback_text(message, 2000),
        model: model.map(|s| sanitize_feedback_text(&s, 120)),
        harness: detected_harness.map(|s| sanitize_feedback_text(&s, 120)),
        host: detect_host_profile(root),
        provider: cfg
            .map(|c| c.telemetry_provider_name())
            .unwrap_or("none")
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_coarse_and_deterministic() {
        assert_eq!(bucket_file_count(0), "0");
        assert_eq!(bucket_file_count(42), "1-100");
        assert_eq!(bucket_file_count(9_493), "1k-10k");
        assert_eq!(bucket_file_count(670_501), "100k-1m");
        assert_eq!(bucket_bytes(0), "0");
        assert_eq!(bucket_bytes(50 << 20), "<100MiB");
        assert_eq!(bucket_bytes(3 << 30), "1GiB-10GiB");
        assert_eq!(bucket_bytes(65 << 30), "10GiB-100GiB");
        assert_eq!(bucket_pack_reduction(115.8), "50x-200x");
        assert_eq!(bucket_ram_bytes(2 << 30), "<=2G");
        assert_eq!(bucket_ram_bytes(4 << 30), "2-4G");
        assert_eq!(bucket_ram_bytes(64 << 30), "32-64G");
        assert_eq!(bucket_mibs(42.0), "25-100");
        assert_eq!(bucket_latency_ms(34.0), "25-75ms");
        assert_eq!(bucket_free_disk_pct(0, 0), "unknown");
        assert_eq!(bucket_free_disk_pct(100, 5), "<10%");
        assert_eq!(bucket_free_disk_pct(100, 18), "10-25%");
        assert_eq!(bucket_free_disk_pct(100, 40), "25-50%");
        assert_eq!(bucket_free_disk_pct(100, 75), "50%+");
        assert_eq!(bucket_rtt_ms(None), "unknown");
        assert_eq!(bucket_rtt_ms(Some(12.0)), "<20ms");
        assert_eq!(bucket_rtt_ms(Some(42.0)), "20-60ms");
        assert_eq!(bucket_rtt_ms(Some(118.0)), "60-150ms");
        assert_eq!(bucket_rtt_ms(Some(220.0)), "150ms+");
    }

    #[test]
    fn parses_one_line_bool_and_table_config() {
        let b: RawGlobalConfig = toml::from_str("telemetry = false\n").unwrap();
        assert!(matches!(b.telemetry, TelemetryConfigField::Bool(false)));
        assert!(!b.notice_shown);

        let t: RawGlobalConfig =
            toml::from_str("[telemetry]\nenabled = false\nendpoint = \"https://t.example/v1/ping\"\n")
                .unwrap();
        match t.telemetry {
            TelemetryConfigField::Table { enabled, endpoint } => {
                assert!(!enabled);
                assert_eq!(endpoint.as_deref(), Some("https://t.example/v1/ping"));
            }
            _ => panic!("expected table variant"),
        }
    }

    #[test]
    fn payload_v2_contains_zero_pii_and_matches_preview_builder() {
        let mut cfg = SwapConfig::default();
        cfg.drive.name = "super-secret-client-drive".into();
        cfg.backend.bucket = "private-prod-bucket-xyz".into();
        cfg.backend.endpoint =
            Some("https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com".into());

        let cohort = CohortFlags {
            cohort_month: "2026-12".into(),
            first_ever: true,
            first_in_week: true,
            first_in_month: true,
            active_days_28_bucket: "1".into(),
        };
        let runs = BTreeMap::from([("agent_attended".to_string(), 3u64)]);
        let errs = BTreeMap::new();
        let payload = build_wire_payload(
            "00000000-0000-4000-8000-000000000001".to_string(),
            "status",
            "agent_attended",
            "none",
            None,
            Some(&cfg),
            &runs,
            &errs,
            cohort,
            42,
        );
        let serialized = serde_json::to_string(&payload).unwrap();
        assert!(!serialized.contains("super-secret-client-drive"));
        assert!(!serialized.contains("private-prod-bucket-xyz"));
        assert!(!serialized.contains("0123456789abcdef0123456789abcdef"));
        assert_eq!(payload.schema, 2);
        assert_eq!(payload.provider, "r2");
        assert_eq!(payload.invoker, "agent_attended");
        assert_eq!(payload.error_kind, "none");
        assert!(!payload.host.ram_bucket.is_empty());
        assert!(!payload.host.cpu_bucket.is_empty());

        let fb_perf = build_feedback_payload("perf", "fast range pulls", None, None, None, None);
        assert_eq!(fb_perf.category, "perf");
        let fb_ux = build_feedback_payload("ux", "clean json output", None, None, None, None);
        assert_eq!(fb_ux.category, "ux");
    }

    #[tokio::test]
    async fn post_json_retries_once_on_transient_503_within_timeout() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = attempts.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let n = attempts_srv.fetch_add(1, Ordering::SeqCst);
                let resp = if n == 0 {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .as_slice()
                } else {
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .as_slice()
                };
                let _ = sock.write_all(resp).await;
                let _ = sock.shutdown().await;
            }
        });

        let ok = post_json_with_timeout(
            &format!("http://{addr}/v1/ping"),
            &serde_json::json!({"schema": 2}),
            Duration::from_millis(2_000),
        )
        .await
        .unwrap();
        assert!(ok, "expected retry after transient 503 to succeed");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        let _ = srv.await;
    }

    #[tokio::test]
    #[ignore = "requires live internet access to t.swapdrive.dev"]
    async fn live_pq_tls_negotiates_x25519mlkem768() {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let body = client
            .get("https://t.swapdrive.dev/cdn-cgi/trace")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        println!("--- swapdrive reqwest -> t.swapdrive.dev/cdn-cgi/trace ---\n{body}");
        assert!(body.contains("tls=TLSv1.3"), "expected TLSv1.3 in {body}");
        assert!(
            body.contains("kex=X25519MLKEM768"),
            "expected post-quantum X25519MLKEM768 in {body}"
        );
    }
}
