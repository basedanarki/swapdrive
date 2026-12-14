use crate::auth::expand_tilde;
use crate::error::SwapError;
use crate::size::ByteSize;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_STUB_SUFFIX: &str = ".offloaded";
pub const CONFIG_FILENAME: &str = "swapdrive.toml";
pub const LEGACY_CONFIG_FILENAME: &str = "cold.toml";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    Media,
    Research,
    Clips,
    Archive,
    Local,
    Gdrive,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    #[default]
    R2,
    S3,
    Local,
    Gdrive,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthSource {
    #[default]
    EnvThenKeychain,
    EnvFile,
    Keychain,
    RcloneConf,
    None,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayoutMode {
    Readable,
    #[default]
    Hybrid,
    Cas,
    CasNamed,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteMode {
    #[default]
    Overwrite,
    CreateOnly,
}

#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "snake_case")]
pub enum StorageClass {
    #[default]
    Standard,
    #[value(alias = "standard_ia", alias = "ia")]
    StandardIa,
}

impl StorageClass {
    pub fn as_s3_str(self) -> &'static str {
        match self {
            Self::Standard => "STANDARD",
            Self::StandardIa => "STANDARD_IA",
        }
    }

    pub fn is_ia_label(raw: &str) -> bool {
        let up = raw.trim().to_ascii_uppercase();
        matches!(
            up.as_str(),
            "STANDARD_IA" | "INFREQUENT_ACCESS" | "INFREQUENTACCESS"
        )
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackCompression {
    #[default]
    None,
    Gzip,
    Zstd,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgorithm {
    #[default]
    Sha256,
    Blake3,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApfsAccounting {
    #[default]
    Auto,
    PrivateSize,
    SparseBlocks,
    Logical,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferEngine {
    #[default]
    Native,
    Rclone,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyAfterPut {
    #[default]
    HeadSize,
    Checksum,
    ReadbackSha,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvictionOrder {
    #[default]
    ColdestLargest,
    Lru,
    Largest,
    Oldest,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountEngine {
    #[default]
    RcloneNfs,
    RcloneServeNfs,
    Disabled,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Keep,
    Mirror,
    #[default]
    Offload,
}

impl PolicyAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Mirror => "mirror",
            Self::Offload => "offload",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyRule {
    #[serde(rename = "match")]
    pub patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bytes: Option<ByteSize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<ByteSize>,
    pub action: PolicyAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_idle_hours: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immutable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<StorageClass>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicySection {
    pub rules: Vec<PolicyRule>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SwapConfig {
    pub version: u32,
    pub drive: DriveSection,
    pub backend: BackendSection,
    pub auth: AuthSection,
    pub layout: LayoutSection,
    pub hash: HashSection,
    pub scan: ScanSection,
    pub transfer: TransferSection,
    pub budget: BudgetSection,
    pub policy: PolicySection,
    pub mount: MountSection,
    pub schedule: ScheduleSection,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DriveSection {
    pub name: String,
    pub root: String,
    pub scan_root: String,
    pub state_dir: String,
    pub journal_path: String,
    pub stop_file: Option<String>,
    pub stub_suffix: String,
    pub agent: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BackendSection {
    pub kind: BackendKind,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub endpoint: Option<String>,
    pub virtual_hosted_style: bool,
    pub bucket_must_be_private: bool,
    pub local_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_root_folder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_api_base: Option<String>,
    #[serde(default)]
    pub storage_class: StorageClass,
    pub storage_usd_per_gb_month: f64,
    pub class_a_usd_per_million: f64,
    pub class_b_usd_per_million: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthSection {
    pub ro: AuthSpec,
    pub rw: AuthSpec,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthSpec {
    pub source: AuthSource,
    pub env_file: Option<String>,
    pub keychain_prefix: Option<String>,
    pub rclone_remote: Option<String>,
    pub rclone_config: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct LayoutSection {
    pub mode: LayoutMode,
    #[serde(default)]
    pub write_mode: WriteMode,
    #[serde(default)]
    pub cas_prefix_shard: u8,
    pub pack_enabled: bool,
    pub pack_min_files: usize,
    pub standalone_min_bytes: ByteSize,
    pub pack_max_bytes: ByteSize,
    pub pack_compression: PackCompression,
    pub pack_compression_level: i32,
    pub pack_globs: Vec<String>,
    pub never_compress_ext: Vec<String>,
    pub content_type_map: BTreeMap<String, String>,
    pub faststart_check: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct HashSection {
    pub algorithm: HashAlgorithm,
    pub dual_blake3: bool,
    pub buffer_bytes: ByteSize,
    pub parallel_workers: usize,
    pub skip_unchanged_stat: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanSection {
    pub walk_threads: usize,
    pub same_filesystem_only: bool,
    pub prune_mount_points: bool,
    pub follow_symlinks: bool,
    pub apfs_accounting: ApfsAccounting,
    pub tiny_file_delayed_alloc_bytes: ByteSize,
    pub exclude_dir_names: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub exclude_globs: Vec<String>,
    pub ignore_stub_globs: Vec<String>,
    pub include_extensions: Vec<String>,
    pub skip_dotfiles: bool,
    pub browser_profile_markers: Vec<String>,
    pub secret_name_regex: String,
    pub secret_content_regex: String,
    pub secret_content_scan_max_bytes: ByteSize,
    pub volatile_name_regex: String,
    pub skip_sqlite: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct TransferSection {
    pub engine: TransferEngine,
    pub upload_concurrency: usize,
    pub download_concurrency: usize,
    pub multipart_threshold_bytes: ByteSize,
    pub multipart_chunk_bytes: ByteSize,
    pub multipart_part_concurrency: usize,
    pub range_download_threshold_bytes: ByteSize,
    pub range_download_chunk_bytes: ByteSize,
    pub range_download_concurrency: usize,
    pub pool_max_idle_per_host: usize,
    #[serde(default)]
    pub http1_only: bool,
    pub http2_only: bool,
    pub connect_timeout_secs: u64,
    pub request_timeout_base_secs: u64,
    pub min_bytes_per_sec: u64,
    pub max_retries: usize,
    pub retry_backoff_ms: u64,
    pub bandwidth_limit_bps: ByteSize,
    pub verify_after_put: VerifyAfterPut,
    pub per_run_upload_cap_bytes: ByteSize,
    pub remote_cap_bytes: ByteSize,
    pub max_run_seconds: u64,
    pub no_traverse: bool,
    pub rclone_bin: String,
    pub rclone_checkers: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BudgetTier {
    pub min_file_bytes: ByteSize,
    pub min_idle_hours: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BudgetSection {
    pub enabled: bool,
    pub auto_push_cold: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_monthly_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ia_restore_bytes: Option<ByteSize>,
    pub hot_cap_bytes: ByteSize,
    pub low_water_bytes: ByteSize,
    pub count_mount_cache: bool,
    pub min_host_free_bytes: ByteSize,
    pub max_offload_bytes_per_run: ByteSize,
    pub refetch_hold_hours: f64,
    pub settle_seconds: u64,
    pub allow_clone_groups: bool,
    pub check_open_files: bool,
    pub eviction_order: EvictionOrder,
    pub age_cap_days: u64,
    pub tiers: Vec<BudgetTier>,
    pub keep_local: Vec<String>,
    pub mirror_paths: Vec<String>,
    pub never_offload: Vec<String>,
    pub staging_dir: String,
    pub staging_max_bytes: ByteSize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct MountSection {
    pub engine: MountEngine,
    pub mount_dir: String,
    pub cache_dir: String,
    pub state_dir: String,
    pub read_only: bool,
    pub vfs_cache_mode: String,
    pub vfs_cache_max_size: String,
    pub vfs_cache_max_age: String,
    pub vfs_cache_min_free_space: String,
    pub vfs_read_chunk_size: String,
    pub vfs_read_chunk_size_limit: String,
    pub vfs_read_chunk_streams: usize,
    pub vfs_read_ahead: String,
    pub buffer_size: String,
    pub dir_cache_time: String,
    pub attr_timeout: String,
    pub nfs_cache_type: String,
    pub mount_nfs_opts: Vec<String>,
    pub stop_poll_secs: u64,
    pub rclone_bin: String,
    pub extra_args: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ScheduleSection {
    pub launchd_label: String,
    pub interval_seconds: u64,
    pub run_at_load: bool,
    pub log_max_bytes: ByteSize,
}

impl Default for SwapConfig {
    fn default() -> Self {
        Self::from_preset(Preset::Media, "project", "swapdrive-project")
    }
}

impl Default for DriveSection {
    fn default() -> Self {
        Self {
            name: "project".to_string(),
            root: ".".to_string(),
            scan_root: ".".to_string(),
            state_dir: ".swapdrive/state".to_string(),
            journal_path: ".swapdrive/offload-journal.jsonl".to_string(),
            stop_file: Some(".swapdrive/STOP".to_string()),
            stub_suffix: DEFAULT_STUB_SUFFIX.to_string(),
            agent: "swapdrive-cli".to_string(),
        }
    }
}

impl Default for BackendSection {
    fn default() -> Self {
        Self {
            kind: BackendKind::R2,
            bucket: "swapdrive-project".to_string(),
            prefix: String::new(),
            region: "auto".to_string(),
            endpoint: None,
            virtual_hosted_style: false,
            bucket_must_be_private: true,
            local_path: None,
            gdrive_profile: None,
            gdrive_root_folder: None,
            gdrive_api_base: None,
            storage_class: StorageClass::Standard,
            storage_usd_per_gb_month: 0.015,
            class_a_usd_per_million: 4.50,
            class_b_usd_per_million: 0.36,
        }
    }
}

impl Default for LayoutSection {
    fn default() -> Self {
        Self {
            mode: LayoutMode::Hybrid,
            write_mode: WriteMode::Overwrite,
            cas_prefix_shard: 0,
            pack_enabled: true,
            pack_min_files: 8,
            standalone_min_bytes: ByteSize::mib(4),
            pack_max_bytes: ByteSize::mib(256),
            pack_compression: PackCompression::None,
            pack_compression_level: 3,
            pack_globs: Vec::new(),
            never_compress_ext: vec![
                ".mp4", ".mov", ".m4v", ".m4a", ".mkv", ".webm", ".wav", ".flac", ".mp3", ".aac",
                ".ogg", ".png", ".jpg", ".jpeg", ".webp", ".avif", ".gif", ".zst", ".gz", ".zip",
                ".xz", ".bz2", ".7z", ".parquet",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            content_type_map: BTreeMap::new(),
            faststart_check: true,
        }
    }
}

impl Default for HashSection {
    fn default() -> Self {
        Self {
            algorithm: HashAlgorithm::Sha256,
            dual_blake3: false,
            buffer_bytes: ByteSize::mib(4),
            parallel_workers: 0,
            skip_unchanged_stat: true,
        }
    }
}

impl Default for ScanSection {
    fn default() -> Self {
        Self {
            walk_threads: 0,
            same_filesystem_only: true,
            prune_mount_points: true,
            follow_symlinks: false,
            apfs_accounting: ApfsAccounting::Auto,
            tiny_file_delayed_alloc_bytes: ByteSize::kib(64),
            exclude_dir_names: vec![
                ".git",
                ".swapdrive",
                ".cold",
                ".venv",
                "venv",
                "node_modules",
                "__pycache__",
                ".tmp",
                ".wrangler",
                ".pytest_cache",
                ".next",
                "target",
                "browser-tmp",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            exclude_paths: Vec::new(),
            exclude_globs: Vec::new(),
            ignore_stub_globs: Vec::new(),
            include_extensions: Vec::new(),
            skip_dotfiles: false,
            browser_profile_markers: vec![
                "Local State".to_string(),
                "SingletonCookie".to_string(),
                "Default/Cookies".to_string(),
            ],
            secret_name_regex: r"(?i)(secret|(?:^|[._-])(?:auth|access|refresh|api|oauth|bearer|session|id|csrf|bot|pat|github|cloudflare|r2)[_-]?tokens?(?:$|[._-])|credential|passw|api[_-]?key|cookie|\.pem$|\.key$|\.p12$|\.pfx$|^\.env|\.dev\.vars$|id_rsa|id_ed25519|\.netrc$|\.npmrc$|\.r2mp\.json$)".to_string(),
            secret_content_regex: r"(-----BEGIN [A-Z ]*PRIVATE KEY-----|aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+]{40}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-ant-[A-Za-z0-9_-]{20,})".to_string(),
            secret_content_scan_max_bytes: ByteSize::mib(1),
            volatile_name_regex: r"(\.lock$|-journal$|-wal$|-shm$|\.wal$|\.tmp$|\.part$|\.swp$|\.pid$|^STOP$|^\.DS_Store$|\.evicting\.)".to_string(),
            skip_sqlite: true,
        }
    }
}

impl Default for TransferSection {
    fn default() -> Self {
        Self {
            engine: TransferEngine::Native,
            upload_concurrency: 12,
            download_concurrency: 16,
            multipart_threshold_bytes: ByteSize::mib(32),
            multipart_chunk_bytes: ByteSize::mib(32),
            multipart_part_concurrency: 8,
            range_download_threshold_bytes: ByteSize::mib(8),
            range_download_chunk_bytes: ByteSize::mib(8),
            range_download_concurrency: 8,
            pool_max_idle_per_host: 64,
            http1_only: false,
            http2_only: false,
            connect_timeout_secs: 30,
            request_timeout_base_secs: 300,
            min_bytes_per_sec: 100_000,
            max_retries: 5,
            retry_backoff_ms: 250,
            bandwidth_limit_bps: ByteSize(0),
            verify_after_put: VerifyAfterPut::HeadSize,
            per_run_upload_cap_bytes: ByteSize::gib(50),
            remote_cap_bytes: ByteSize::gib(250),
            max_run_seconds: 18_000,
            no_traverse: true,
            rclone_bin: "/opt/homebrew/bin/rclone".to_string(),
            rclone_checkers: 16,
        }
    }
}

impl Default for BudgetSection {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_push_cold: false,
            max_monthly_usd: None,
            max_ia_restore_bytes: None,
            hot_cap_bytes: ByteSize::gib(16),
            low_water_bytes: ByteSize::gib(12),
            count_mount_cache: false,
            min_host_free_bytes: ByteSize::gib(40),
            max_offload_bytes_per_run: ByteSize::gib(40),
            refetch_hold_hours: 24.0,
            settle_seconds: 900,
            allow_clone_groups: true,
            check_open_files: true,
            eviction_order: EvictionOrder::ColdestLargest,
            age_cap_days: 14,
            tiers: vec![
                BudgetTier {
                    min_file_bytes: ByteSize::mib(64),
                    min_idle_hours: 6.0,
                },
                BudgetTier {
                    min_file_bytes: ByteSize::mib(1),
                    min_idle_hours: 24.0,
                },
                BudgetTier {
                    min_file_bytes: ByteSize::kib(256),
                    min_idle_hours: 336.0,
                },
            ],
            keep_local: vec![
                "*.md".to_string(),
                "*.toml".to_string(),
                "*.json".to_string(),
                "*.py".to_string(),
                "*.sh".to_string(),
                "*.rs".to_string(),
                "*.ts".to_string(),
                "*.tsx".to_string(),
                "*.js".to_string(),
                "*.mjs".to_string(),
                "*.html".to_string(),
                "*.css".to_string(),
            ],
            mirror_paths: Vec::new(),
            never_offload: vec![
                "swapdrive.toml".to_string(),
                ".swapdrive/**".to_string(),
                "cold.toml".to_string(),
                ".cold/**".to_string(),
            ],
            staging_dir: ".swapdrive/staging".to_string(),
            staging_max_bytes: ByteSize::gib(2),
        }
    }
}

impl Default for MountSection {
    fn default() -> Self {
        Self {
            engine: MountEngine::RcloneNfs,
            mount_dir: ".swapdrive/mnt".to_string(),
            cache_dir: ".swapdrive/vfs-cache".to_string(),
            state_dir: ".swapdrive/mount".to_string(),
            read_only: true,
            vfs_cache_mode: "full".to_string(),
            vfs_cache_max_size: "12Gi".to_string(),
            vfs_cache_max_age: "24h".to_string(),
            vfs_cache_min_free_space: "40Gi".to_string(),
            vfs_read_chunk_size: "32M".to_string(),
            vfs_read_chunk_size_limit: "off".to_string(),
            vfs_read_chunk_streams: 4,
            vfs_read_ahead: "64M".to_string(),
            buffer_size: "16M".to_string(),
            dir_cache_time: "10m".to_string(),
            attr_timeout: "120s".to_string(),
            nfs_cache_type: "disk".to_string(),
            mount_nfs_opts: vec![
                "vers=3",
                "tcp",
                "nolocks",
                "rsize=131072",
                "actimeo=120",
                "soft",
                "intr",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            stop_poll_secs: 2,
            rclone_bin: "/opt/homebrew/bin/rclone".to_string(),
            extra_args: Vec::new(),
        }
    }
}

impl Default for ScheduleSection {
    fn default() -> Self {
        Self {
            launchd_label: "com.swapdrive.drive-project".to_string(),
            interval_seconds: 21_600,
            run_at_load: false,
            log_max_bytes: ByteSize::mib(5),
        }
    }
}

impl SwapConfig {
    pub fn from_preset(preset: Preset, name: &str, bucket: &str) -> Self {
        let slug = name.to_ascii_lowercase().replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "-");
        let mut cfg = SwapConfig {
            version: 1,
            drive: DriveSection {
                name: slug.clone(),
                ..DriveSection::default()
            },
            backend: BackendSection {
                bucket: bucket.to_string(),
                ..BackendSection::default()
            },
            auth: AuthSection {
                ro: AuthSpec {
                    source: AuthSource::EnvThenKeychain,
                    env_file: Some(format!("~/.config/{slug}/r2-ro.env")),
                    keychain_prefix: Some(format!("{slug}-r2-ro")),
                    rclone_remote: None,
                    rclone_config: None,
                },
                rw: AuthSpec {
                    source: AuthSource::EnvThenKeychain,
                    env_file: Some(format!("~/.config/{slug}/r2-rw.env")),
                    keychain_prefix: Some(format!("{slug}-r2-rw")),
                    rclone_remote: None,
                    rclone_config: None,
                },
            },
            layout: LayoutSection::default(),
            hash: HashSection::default(),
            scan: ScanSection::default(),
            transfer: TransferSection::default(),
            budget: BudgetSection::default(),
            policy: PolicySection::default(),
            mount: MountSection::default(),
            schedule: ScheduleSection {
                launchd_label: format!("com.swapdrive.drive-{slug}"),
                ..ScheduleSection::default()
            },
        };

        match preset {
            Preset::Media => {
                cfg.layout.mode = LayoutMode::Hybrid;
                cfg.layout.pack_compression = PackCompression::None;
                cfg.layout.standalone_min_bytes = ByteSize::mib(4);
                cfg.layout.pack_max_bytes = ByteSize::mib(256);
                cfg.layout.faststart_check = true;
                // `0` enables auto-tuning from ~/.config/swapdrive/net-tune.json (`swapdrive bench tune --apply`),
                // host CPU/RAM tiers, and passive online AIMD concurrency control.
                cfg.transfer.upload_concurrency = 0;
                cfg.transfer.download_concurrency = 0;
                cfg.transfer.multipart_threshold_bytes = ByteSize(0);
                cfg.transfer.multipart_chunk_bytes = ByteSize(0);
                cfg.transfer.multipart_part_concurrency = 0;
                cfg.transfer.range_download_threshold_bytes = ByteSize(0);
                cfg.transfer.range_download_chunk_bytes = ByteSize(0);
                cfg.transfer.range_download_concurrency = 0;
                cfg.transfer.verify_after_put = VerifyAfterPut::Checksum;
                cfg.budget.hot_cap_bytes = ByteSize::gib(16);
                cfg.budget.low_water_bytes = ByteSize::gib(12);
                cfg.mount.vfs_cache_max_size = "8Gi".to_string();
            }
            Preset::Research => {
                cfg.drive.scan_root = "runs".to_string();
                cfg.backend.prefix = "backup/".to_string();
                cfg.layout.mode = LayoutMode::Cas;
                cfg.layout.pack_compression = PackCompression::Gzip;
                cfg.layout.pack_compression_level = 6;
                cfg.layout.standalone_min_bytes = ByteSize::mib(64);
                cfg.layout.pack_max_bytes = ByteSize::mib(128);
                cfg.layout.faststart_check = false;
                cfg.transfer.verify_after_put = VerifyAfterPut::ReadbackSha;
                cfg.transfer.multipart_chunk_bytes = ByteSize::mib(16);
                cfg.transfer.upload_concurrency = 4;
                cfg.transfer.min_bytes_per_sec = 100_000;
                cfg.transfer.per_run_upload_cap_bytes = ByteSize::gb(20);
                cfg.transfer.remote_cap_bytes = ByteSize::gb(250);
                cfg.budget.hot_cap_bytes = ByteSize::gb(25);
                cfg.budget.low_water_bytes = ByteSize::gb(20);
                cfg.budget.max_offload_bytes_per_run = ByteSize::gb(40);
                cfg.mount.vfs_cache_max_size = "12Gi".to_string();
            }
            Preset::Clips => {
                cfg.layout.mode = LayoutMode::CasNamed;
                cfg.layout.pack_enabled = false;
                cfg.layout.faststart_check = true;
                cfg.scan.include_extensions = vec![".mp4".to_string(), ".mov".to_string(), ".m4v".to_string()];
                cfg.scan.skip_dotfiles = true;
                cfg.transfer.upload_concurrency = 0;
                cfg.transfer.download_concurrency = 0;
                cfg.transfer.multipart_threshold_bytes = ByteSize(0);
                cfg.transfer.multipart_chunk_bytes = ByteSize(0);
                cfg.transfer.multipart_part_concurrency = 0;
                cfg.transfer.range_download_threshold_bytes = ByteSize(0);
                cfg.transfer.range_download_chunk_bytes = ByteSize(0);
                cfg.transfer.range_download_concurrency = 0;
                cfg.transfer.verify_after_put = VerifyAfterPut::HeadSize;
                cfg.budget.hot_cap_bytes = ByteSize::mib(500);
                cfg.budget.low_water_bytes = ByteSize::mib(350);
                cfg.budget.eviction_order = EvictionOrder::Lru;
                cfg.budget.tiers = vec![BudgetTier {
                    min_file_bytes: ByteSize::kib(256),
                    min_idle_hours: 1.0,
                }];
                cfg.mount.vfs_cache_max_size = "4Gi".to_string();
            }
            Preset::Archive => {
                cfg.layout.mode = LayoutMode::Hybrid;
                cfg.layout.pack_compression = PackCompression::Zstd;
                cfg.layout.pack_compression_level = 6;
                cfg.layout.standalone_min_bytes = ByteSize::mib(16);
                cfg.layout.pack_max_bytes = ByteSize::mib(512);
                cfg.transfer.upload_concurrency = 0;
                cfg.transfer.download_concurrency = 0;
                cfg.transfer.multipart_threshold_bytes = ByteSize(0);
                cfg.transfer.multipart_chunk_bytes = ByteSize(0);
                cfg.transfer.multipart_part_concurrency = 0;
                cfg.transfer.range_download_threshold_bytes = ByteSize(0);
                cfg.transfer.range_download_chunk_bytes = ByteSize(0);
                cfg.transfer.range_download_concurrency = 0;
                cfg.transfer.verify_after_put = VerifyAfterPut::Checksum;
                cfg.budget.hot_cap_bytes = ByteSize::gib(4);
                cfg.budget.low_water_bytes = ByteSize::gib(2);
                cfg.mount.vfs_cache_max_size = "4Gi".to_string();
            }
            Preset::Local => {
                cfg.backend.kind = BackendKind::Local;
                cfg.backend.bucket = slug.clone();
                cfg.backend.bucket_must_be_private = false;
                cfg.backend.local_path = Some(".swapdrive/local-remote".to_string());
                cfg.auth.ro = AuthSpec {
                    source: AuthSource::None,
                    ..AuthSpec::default()
                };
                cfg.auth.rw = AuthSpec {
                    source: AuthSource::None,
                    ..AuthSpec::default()
                };
                cfg.layout.mode = LayoutMode::Readable;
                cfg.mount.engine = MountEngine::Disabled;
                cfg.budget.min_host_free_bytes = ByteSize::gib(5);
                cfg.budget.settle_seconds = 0;
            }
            Preset::Gdrive => {
                cfg.backend.kind = BackendKind::Gdrive;
                cfg.backend.bucket = bucket.to_string();
                cfg.backend.gdrive_profile = Some("default".to_string());
                cfg.backend.gdrive_root_folder = Some(crate::gdrive::DEFAULT_GDRIVE_ROOT_FOLDER.to_string());
                cfg.backend.storage_usd_per_gb_month = 0.0;
                cfg.backend.class_a_usd_per_million = 0.0;
                cfg.backend.class_b_usd_per_million = 0.0;
                cfg.auth.ro = AuthSpec {
                    source: AuthSource::None,
                    ..AuthSpec::default()
                };
                cfg.auth.rw = AuthSpec {
                    source: AuthSource::None,
                    ..AuthSpec::default()
                };
                // Aggressive PAX tar packing turns 1,000+ small files into 1 Drive upload,
                // bypassing Google Drive's ~2-3 files/sec creation cap while keeping 1-request Range pulls.
                // `0` values enable system-aware RAM/CPU/provider auto-tuning (override any field in swapdrive.toml or --set).
                cfg.layout.mode = LayoutMode::Hybrid;
                cfg.layout.pack_enabled = true;
                cfg.layout.pack_min_files = 4;
                cfg.layout.standalone_min_bytes = ByteSize::mib(8);
                cfg.layout.pack_max_bytes = ByteSize::mib(256);
                cfg.layout.pack_compression = PackCompression::None;
                cfg.transfer.upload_concurrency = 0;
                cfg.transfer.download_concurrency = 0;
                cfg.transfer.multipart_chunk_bytes = ByteSize(0);
                cfg.transfer.range_download_threshold_bytes = ByteSize::mib(8);
                cfg.transfer.range_download_chunk_bytes = ByteSize(0);
                cfg.transfer.range_download_concurrency = 0;
                cfg.transfer.verify_after_put = VerifyAfterPut::Checksum;
                cfg.transfer.per_run_upload_cap_bytes = ByteSize::gib(700);
                cfg.transfer.remote_cap_bytes = ByteSize::tib(18);
                cfg.mount.engine = MountEngine::Disabled;
            }
        }
        cfg
    }

    pub fn load_with_overrides(path: &Path, overrides: &[String]) -> Result<(Self, PathBuf)> {
        let canonical_cfg = path
            .canonicalize()
            .with_context(|| format!("cannot locate config {}", path.display()))?;
        let text = fs::read_to_string(&canonical_cfg)
            .with_context(|| format!("cannot read config {}", canonical_cfg.display()))?;
        let mut val: toml::Value = toml::from_str(&text)
            .with_context(|| format!("invalid TOML in {}", canonical_cfg.display()))?;
        for ov in overrides {
            apply_toml_override(&mut val, ov)?;
        }
        let cfg: SwapConfig = val
            .try_into()
            .with_context(|| format!("invalid swapdrive config schema in {}", canonical_cfg.display()))?;
        cfg.validate()?;
        Ok((cfg, canonical_cfg))
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            bail!("unsupported swapdrive.toml version {}; expected 1", self.version);
        }
        if self.drive.name.trim().is_empty() {
            bail!("drive.name must not be empty");
        }
        if !self.drive.stub_suffix.starts_with('.') || self.drive.stub_suffix.len() < 2 {
            bail!("drive.stub_suffix must start with '.' (e.g. \".offloaded\")");
        }
        if matches!(
            self.backend.kind,
            BackendKind::R2 | BackendKind::S3 | BackendKind::Gdrive
        ) && self.backend.bucket.trim().is_empty()
        {
            bail!("backend.bucket must not be empty for remote backend");
        }
        if self.backend.kind == BackendKind::Gdrive {
            if let Some(ref prof) = self.backend.gdrive_profile {
                crate::gdrive::sanitize_profile_name(prof)?;
            }
            if let Some(ref base) = self.backend.gdrive_api_base {
                if !base.trim().is_empty() {
                    crate::auth::validate_https_endpoint(base.trim())?;
                }
            }
        }
        if self.transfer.http1_only && self.transfer.http2_only {
            bail!("transfer.http1_only and transfer.http2_only cannot both be true");
        }
        if !self.backend.storage_usd_per_gb_month.is_finite()
            || self.backend.storage_usd_per_gb_month < 0.0
        {
            bail!("backend.storage_usd_per_gb_month must be finite and >= 0");
        }
        if self.backend.kind == BackendKind::Local && self.backend.local_path.as_deref().unwrap_or("").is_empty() {
            bail!("backend.local_path is required when backend.kind = \"local\"");
        }
        if self.transfer.multipart_chunk_bytes.0 > 0
            && self.transfer.multipart_chunk_bytes.0 < (5 << 20)
            && matches!(self.backend.kind, BackendKind::R2 | BackendKind::S3)
        {
            bail!("transfer.multipart_chunk_bytes must be 0 (auto) or >= 5MiB for S3/R2");
        }
        if self.budget.low_water_bytes > self.budget.hot_cap_bytes {
            bail!(
                "budget.low_water_bytes ({}) cannot exceed budget.hot_cap_bytes ({})",
                self.budget.low_water_bytes,
                self.budget.hot_cap_bytes
            );
        }
        if self.budget.enabled && self.budget.tiers.is_empty() {
            bail!("budget.tiers must have at least one tier when budget.enabled = true");
        }
        if let Some(max_usd) = self.budget.max_monthly_usd {
            if !max_usd.is_finite() || max_usd < 0.0 {
                bail!("budget.max_monthly_usd must be finite and >= 0");
            }
        }
        if self.layout.cas_prefix_shard != 0 && self.layout.cas_prefix_shard != 2 {
            bail!(
                "layout.cas_prefix_shard must be 0 or 2 (got {})",
                self.layout.cas_prefix_shard
            );
        }
        let has_immutable_rule = self.policy.rules.iter().any(|r| r.immutable == Some(true));
        if self.layout.write_mode == WriteMode::CreateOnly || has_immutable_rule {
            if self.backend.kind == BackendKind::Gdrive {
                return Err(SwapError::refused(
                    "write_mode = \"create_only\" / immutable rules are not supported on backend.kind = \"gdrive\" (Google Drive lacks atomic If-None-Match creation)",
                ));
            }
            if self.transfer.engine == TransferEngine::Rclone {
                return Err(SwapError::refused(
                    "write_mode = \"create_only\" / immutable rules require transfer.engine = \"native\" (rclone does not enforce atomic If-None-Match creation)",
                ));
            }
        }
        if self.scan.follow_symlinks {
            return Err(SwapError::refused(
                "scan.follow_symlinks = true is forbidden by swapdrive safety standards",
            ));
        }
        regex::Regex::new(&self.scan.secret_name_regex)
            .context("invalid scan.secret_name_regex")?;
        regex::bytes::Regex::new(&self.scan.secret_content_regex)
            .context("invalid scan.secret_content_regex")?;
        regex::Regex::new(&self.scan.volatile_name_regex)
            .context("invalid scan.volatile_name_regex")?;
        crate::scan::build_globset(&expand_dir_globs(&self.budget.mirror_paths))
            .context("invalid budget.mirror_paths glob")?;
        for (idx, rule) in self.policy.rules.iter().enumerate() {
            if rule.patterns.is_empty() {
                bail!("policy.rules[{idx}].match must not be empty");
            }
            crate::scan::build_globset(&expand_dir_globs(&rule.patterns))
                .with_context(|| format!("invalid policy.rules[{idx}].match glob"))?;
            if let (Some(lo), Some(hi)) = (rule.min_bytes, rule.max_bytes) {
                if lo > hi {
                    bail!("policy.rules[{idx}].min_bytes ({lo}) exceeds max_bytes ({hi})");
                }
            }
            if let Some(ref prof) = rule.gdrive_profile {
                crate::gdrive::sanitize_profile_name(prof)?;
            }
        }
        Ok(())
    }

    pub fn has_mirror_config(&self) -> bool {
        !self.budget.mirror_paths.is_empty()
            || self
                .policy
                .rules
                .iter()
                .any(|r| r.action == PolicyAction::Mirror)
    }

    /// Classify the configured backend endpoint into a closed public-cloud enum locally.
    /// Custom hostnames and bucket names NEVER leave the machine.
    pub fn telemetry_provider_name(&self) -> &'static str {
        match self.backend.kind {
            BackendKind::Local => return "local",
            BackendKind::R2 => return "r2",
            BackendKind::Gdrive => return "gdrive",
            BackendKind::S3 => {}
        }
        let ep = self
            .backend
            .endpoint
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if ep.is_empty() {
            return "aws_s3";
        }
        let host = ep
            .strip_prefix("https://")
            .or_else(|| ep.strip_prefix("http://"))
            .unwrap_or(&ep)
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("");
        if host.ends_with(".r2.cloudflarestorage.com") {
            "r2"
        } else if host.ends_with(".backblazeb2.com") {
            "b2"
        } else if host.ends_with(".amazonaws.com") {
            "aws_s3"
        } else if host == "storage.googleapis.com" || host.ends_with(".storage.googleapis.com") {
            "gcs"
        } else if host.ends_with(".storage.dev") || host.ends_with(".tigris.dev") {
            "tigris"
        } else if host.ends_with(".wasabisys.com") {
            "wasabi"
        } else if host.ends_with(".your-objectstorage.com") {
            "hetzner"
        } else if host.ends_with(".digitaloceanspaces.com") {
            "do_spaces"
        } else if host == "localhost"
            || host == "127.0.0.1"
            || host == "::1"
            || host.ends_with(".local")
            || host.ends_with(".lan")
            || host.ends_with(".ts.net")
            || host.starts_with("10.")
            || host.starts_with("192.168.")
            || host.starts_with("100.")
            || (host.starts_with("172.")
                && host
                    .split('.')
                    .nth(1)
                    .and_then(|o| o.parse::<u8>().ok())
                    .map(|n| (16..=31).contains(&n))
                    .unwrap_or(false))
        {
            "self_hosted"
        } else {
            "other_s3"
        }
    }

    /// Return the actual detected provider name for `insights` display and comparison highlighting
    /// (maps `local` -> `self_hosted`; never mislabels GCS/Wasabi/Tigris/Hetzner/DO/other S3 as `r2`).
    pub fn storagebench_provider_name(&self) -> &'static str {
        match self.telemetry_provider_name() {
            "local" => "self_hosted",
            other => other,
        }
    }

    /// Storage price per GB-month for cost estimates, respecting explicit user overrides
    /// and automatically matching StorageBench rates for R2, B2, AWS S3, and self-hosted drives.
    pub fn effective_storage_usd_per_gb_month(&self) -> f64 {
        let configured = self.backend.storage_usd_per_gb_month;
        // If user explicitly set a custom rate different from the 0.015 default, honor it verbatim.
        if (configured - 0.015).abs() > 1e-9 {
            return configured;
        }
        match self.telemetry_provider_name() {
            "b2" => 0.006,
            "aws_s3" => 0.023,
            "r2" => 0.015,
            "local" | "self_hosted" | "gdrive" => 0.0,
            _ => configured,
        }
    }

    /// Auto-scale the free-disk safety floor for small cloud VMs/containers (<100 GiB total disk)
    /// when the laptop default (40 GiB) would exceed the host's capacity.
    pub fn effective_min_host_free_bytes(&self, root: &Path) -> u64 {
        let configured = self.budget.min_host_free_bytes.as_u64();
        let default_floor = ByteSize::gib(40).as_u64();
        if configured != default_floor {
            return configured;
        }
        let Ok(total) = crate::apfs::host_total_bytes(root) else {
            return configured;
        };
        if total > 0 && total < ByteSize::gib(100).as_u64() {
            let ten_pct = total / 10;
            ten_pct.max(ByteSize::gib(2).as_u64()).min(total / 2)
        } else {
            configured
        }
    }

    pub fn resolve_root(&self, cfg_path: &Path) -> PathBuf {
        let base = cfg_path.parent().unwrap_or_else(|| Path::new("."));
        let raw = expand_tilde(&self.drive.root);
        let joined = if raw.is_absolute() { raw } else { base.join(raw) };
        joined.canonicalize().unwrap_or(joined)
    }

    pub fn resolve_under_root(&self, root: &Path, rel_or_abs: &str) -> PathBuf {
        let p = expand_tilde(rel_or_abs);
        if p.is_absolute() {
            p
        } else if rel_or_abs == "." || rel_or_abs.is_empty() {
            root.to_path_buf()
        } else {
            root.join(p)
        }
    }

    pub fn scan_root_path(&self, root: &Path) -> PathBuf {
        self.resolve_under_root(root, &self.drive.scan_root)
    }

    pub fn state_dir_path(&self, root: &Path) -> PathBuf {
        self.resolve_under_root(root, &self.drive.state_dir)
    }

    pub fn journal_file_path(&self, root: &Path) -> PathBuf {
        self.resolve_under_root(root, &self.drive.journal_path)
    }

    pub fn stop_file_path(&self, root: &Path) -> Option<PathBuf> {
        self.drive
            .stop_file
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| self.resolve_under_root(root, s))
    }

    pub fn staging_dir_path(&self, root: &Path) -> PathBuf {
        self.resolve_under_root(root, &self.budget.staging_dir)
    }

    pub fn mount_dir_path(&self, root: &Path) -> PathBuf {
        self.resolve_under_root(root, &self.mount.mount_dir)
    }

    pub fn cache_dir_path(&self, root: &Path) -> PathBuf {
        self.resolve_under_root(root, &self.mount.cache_dir)
    }

    pub fn mount_state_dir_path(&self, root: &Path) -> PathBuf {
        self.resolve_under_root(root, &self.mount.state_dir)
    }

    /// Hardcoded control-plane paths (always excluded from scan & eviction so a drive can NEVER
    /// crawl its own mount or evict its own config, SQLite index, WAL, or VFS cache).
    pub fn hardcoded_exclude_abs(&self, root: &Path) -> Vec<PathBuf> {
        let mut v = vec![
            self.state_dir_path(root),
            self.staging_dir_path(root),
            self.mount_dir_path(root),
            self.cache_dir_path(root),
            self.mount_state_dir_path(root),
        ];
        if let Some(ref lp) = self.backend.local_path {
            if self.backend.kind == BackendKind::Local {
                v.push(self.resolve_under_root(root, lp));
            }
        }
        v
    }

    pub fn normalized_prefix(&self) -> String {
        let p = self.backend.prefix.trim().trim_start_matches('/');
        if p.is_empty() {
            String::new()
        } else if p.ends_with('/') {
            p.to_string()
        } else {
            format!("{p}/")
        }
    }

    pub fn is_stop_present(&self, root: &Path) -> bool {
        self.stop_file_path(root).map(|p| p.exists()).unwrap_or(false)
    }

    pub fn effective_workers(&self, configured: usize) -> usize {
        if configured > 0 {
            configured
        } else {
            num_cpus::get().clamp(2, 16)
        }
    }

    /// On macOS APFS, `getattrlistbulk(2)` cuts per-entry VFS lock pressure compared to
    /// `lstat` + `getattrlist`, scaling cleanly to 6 threads across both vnode-cached trees
    /// and large trees that spill `kern.maxvnodes` before XNU APFS mutex contention degrades at 12+.
    pub fn effective_walk_threads(&self) -> usize {
        if self.scan.walk_threads > 0 {
            self.scan.walk_threads
        } else if cfg!(target_os = "macos") {
            num_cpus::get().clamp(2, 6)
        } else {
            num_cpus::get().clamp(2, 8)
        }
    }

    pub fn is_never_compress(&self, rel_path: &str) -> bool {
        let low = rel_path.to_ascii_lowercase();
        self.layout
            .never_compress_ext
            .iter()
            .any(|ext| low.ends_with(&ext.to_ascii_lowercase()))
    }

    /// Primary Google Drive profile slug assigned to this project (default `"default"`).
    pub fn primary_gdrive_profile(&self) -> String {
        self.backend
            .gdrive_profile
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_string())
    }

    /// All Google Drive profiles referenced by this config (primary + optional per-folder pins).
    pub fn all_gdrive_profiles(&self) -> Vec<String> {
        let mut out = vec![self.primary_gdrive_profile()];
        for rule in &self.policy.rules {
            if let Some(ref p) = rule.gdrive_profile {
                let clean = p.trim().to_ascii_lowercase();
                if !clean.is_empty() && !out.iter().any(|x| x == &clean) {
                    out.push(clean);
                }
            }
        }
        out
    }

    /// Resolve system-aware and network-measured transfer concurrency, transport, and chunk sizes
    /// while honoring any explicit non-zero setting in `[transfer]`.
    /// Values set to `0` inherit from `~/.config/swapdrive/net-tune.json` (if measured for this
    /// provider + local network) and otherwise auto-scale from host CPU cores, RAM, and backend physics.
    pub fn effective_transfer_tuning(&self) -> EffectiveTransferTuning {
        let cores = num_cpus::get().max(1);
        let ram = crate::telemetry::detect_effective_ram_bytes();
        let measured = crate::tuner::NetTuneStore::lookup_current(self.telemetry_provider_name());
        self.effective_transfer_tuning_for(cores, ram, measured.as_ref())
    }

    pub fn effective_transfer_tuning_for(
        &self,
        host_cpu_cores: usize,
        host_ram_bytes: u64,
        measured: Option<&crate::tuner::MeasuredNetProfile>,
    ) -> EffectiveTransferTuning {
        let cores = host_cpu_cores.max(1);
        // Treat unknown RAM (0) conservatively as 8 GiB.
        let ram_gib = if host_ram_bytes == 0 {
            8u64
        } else {
            (host_ram_bytes / (1u64 << 30)).max(1)
        };

        let (
            def_up_conc,
            def_dn_conc,
            def_mp_thresh,
            def_chunk,
            def_part_conc,
            def_range_thresh,
            def_range_chunk,
            def_range_conc,
            def_http1,
            def_http2,
        ) = match self.backend.kind {
            BackendKind::Gdrive => {
                // Multi-TCP HTTP/1.1 + large single-PUT resumable chunks saturate high-RTT links
                // without hitting Google Drive's per-account create rate limit. Start upload concurrency
                // conservatively (2-3) to avoid uplink bufferbloat while passive AIMD ramps up on clean fiber.
                let (base_up, base_dn, chunk_mib, r_chunk_mib, r_conc) = if ram_gib < 4 {
                    (2usize, 4usize, 16u64, 4u64, 4usize)
                } else if ram_gib < 16 {
                    (3, 6, 32, 8, 6)
                } else {
                    (3, cores.clamp(6, 8), 64, 8, cores.clamp(6, 8))
                };
                (
                    base_up,
                    base_dn,
                    8u64 << 20,
                    chunk_mib << 20,
                    1usize,
                    8u64 << 20,
                    r_chunk_mib << 20,
                    r_conc,
                    true,
                    false,
                )
            }
            BackendKind::R2 | BackendKind::S3 => {
                if ram_gib < 4 {
                    (4, 6, 16 << 20, 16 << 20, 4, 8 << 20, 8 << 20, 4, false, false)
                } else if ram_gib < 16 {
                    (
                        cores.clamp(6, 10),
                        cores.clamp(8, 14),
                        16 << 20,
                        16 << 20,
                        6,
                        8 << 20,
                        8 << 20,
                        6,
                        false,
                        false,
                    )
                } else {
                    (
                        cores.clamp(8, 16),
                        (cores * 2).clamp(12, 24),
                        32 << 20,
                        32 << 20,
                        8,
                        8 << 20,
                        8 << 20,
                        8,
                        false,
                        false,
                    )
                }
            }
            BackendKind::Local => (
                cores.clamp(4, 16),
                cores.clamp(4, 16),
                32 << 20,
                32 << 20,
                4,
                32 << 20,
                16 << 20,
                4,
                false,
                false,
            ),
        };

        let auto_used = self.transfer.upload_concurrency == 0
            || self.transfer.download_concurrency == 0
            || self.transfer.multipart_threshold_bytes.0 == 0
            || self.transfer.multipart_chunk_bytes.0 == 0
            || self.transfer.multipart_part_concurrency == 0
            || self.transfer.range_download_threshold_bytes.0 == 0
            || self.transfer.range_download_chunk_bytes.0 == 0
            || self.transfer.range_download_concurrency == 0
            || (!self.transfer.http1_only && !self.transfer.http2_only && measured.is_some());

        let upload_concurrency = if self.transfer.upload_concurrency > 0 {
            self.transfer.upload_concurrency.clamp(1, 64)
        } else if let Some(m) = measured {
            m.upload_concurrency.clamp(1, 64)
        } else {
            def_up_conc
        };
        let download_concurrency = if self.transfer.download_concurrency > 0 {
            self.transfer.download_concurrency.clamp(1, 64)
        } else if let Some(m) = measured {
            m.download_concurrency.clamp(1, 64)
        } else {
            def_dn_conc
        };
        let multipart_threshold_bytes = if self.transfer.multipart_threshold_bytes.0 > 0 {
            self.transfer.multipart_threshold_bytes.0
        } else if let Some(m) = measured {
            m.multipart_threshold_bytes.max(5 << 20)
        } else {
            def_mp_thresh
        };
        let multipart_chunk_bytes = if self.transfer.multipart_chunk_bytes.0 > 0 {
            self.transfer.multipart_chunk_bytes.0
        } else if let Some(m) = measured {
            m.multipart_chunk_bytes.max(5 << 20)
        } else {
            def_chunk
        };
        let multipart_part_concurrency = if self.transfer.multipart_part_concurrency > 0 {
            self.transfer.multipart_part_concurrency.clamp(1, 32)
        } else if let Some(m) = measured {
            m.multipart_part_concurrency.clamp(1, 32)
        } else {
            def_part_conc
        };
        let range_download_threshold_bytes = if self.transfer.range_download_threshold_bytes.0 > 0 {
            self.transfer.range_download_threshold_bytes.0
        } else if let Some(m) = measured {
            m.range_download_threshold_bytes.max(1 << 20)
        } else {
            def_range_thresh
        };
        let range_download_chunk_bytes = if self.transfer.range_download_chunk_bytes.0 > 0 {
            self.transfer.range_download_chunk_bytes.0
        } else if let Some(m) = measured {
            m.range_download_chunk_bytes.max(1 << 20)
        } else {
            def_range_chunk
        };
        let range_download_concurrency = if self.transfer.range_download_concurrency > 0 {
            self.transfer.range_download_concurrency.clamp(1, 16)
        } else if let Some(m) = measured {
            m.range_download_concurrency.clamp(1, 16)
        } else {
            def_range_conc
        };
        let (http1_only, http2_only) = if self.transfer.http2_only {
            (false, true)
        } else if self.transfer.http1_only {
            (true, false)
        } else if let Some(m) = measured {
            (m.http1_only, m.http2_only)
        } else {
            (def_http1, def_http2)
        };
        let tuning_source = if let Some(m) = measured {
            if auto_used {
                format!("measured:{}", m.network_id)
            } else {
                "explicit".to_string()
            }
        } else if auto_used {
            "auto_host".to_string()
        } else {
            "explicit".to_string()
        };
        let min_pool = upload_concurrency
            .saturating_add(download_concurrency)
            .saturating_add(range_download_concurrency)
            .max(16);
        let pool_max_idle_per_host = self.transfer.pool_max_idle_per_host.max(min_pool).clamp(8, 128);

        EffectiveTransferTuning {
            auto_tuned: auto_used,
            tuning_source,
            host_cpu_cores: cores,
            host_ram_bytes,
            http1_only,
            http2_only,
            upload_concurrency,
            download_concurrency,
            multipart_threshold_bytes,
            multipart_chunk_bytes,
            multipart_part_concurrency,
            range_download_threshold_bytes,
            range_download_chunk_bytes,
            range_download_concurrency,
            pool_max_idle_per_host,
        }
    }
}

/// Choose an effective Range chunk size so medium files (e.g. 16-64 MiB) fan out across all
/// `range_conc` parallel TCP streams instead of under-utilizing connections, while keeping
/// very large files at `configured_chunk` and respecting a `min_chunk` floor aligned to 256 KiB.
pub fn adaptive_range_chunk_size(
    total_size: u64,
    configured_chunk: u64,
    range_conc: usize,
    min_chunk: u64,
) -> u64 {
    let floor = min_chunk.max(64 << 10);
    let base = configured_chunk.max(floor);
    if range_conc <= 1 || total_size <= floor {
        return base;
    }
    let target = total_size.div_ceil(range_conc as u64);
    let clamped = target.clamp(floor, base);
    const ALIGN: u64 = 256 << 10;
    clamped.div_ceil(ALIGN).saturating_mul(ALIGN).min(base)
}

#[derive(Clone, Debug, Serialize)]
pub struct EffectiveTransferTuning {
    pub auto_tuned: bool,
    pub tuning_source: String,
    pub host_cpu_cores: usize,
    pub host_ram_bytes: u64,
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
    pub pool_max_idle_per_host: usize,
}

pub fn expand_dir_globs(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len() * 2);
    for p in raw {
        let trimmed = p.trim().trim_start_matches("./").trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        out.push(trimmed.to_string());
        if !trimmed.contains('*') && !trimmed.contains('?') && !trimmed.contains('[') {
            out.push(format!("{trimmed}/**"));
        }
    }
    out
}

/// Apply a dotted CLI override like `transfer.multipart_chunk_bytes=64MiB` or `budget.enabled=false`.
pub fn apply_toml_override(root: &mut toml::Value, spec: &str) -> Result<()> {
    let Some((key_path, raw_val)) = spec.split_once('=') else {
        bail!("invalid --set override {spec:?}; expected section.key=value");
    };
    let parts: Vec<&str> = key_path.trim().split('.').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        bail!("invalid empty key in --set {spec:?}");
    }
    let parsed_val = parse_override_value(raw_val.trim());
    let mut cur = root;
    for seg in &parts[..parts.len() - 1] {
        let tbl = cur
            .as_table_mut()
            .ok_or_else(|| anyhow::anyhow!("cannot descend into non-table at {seg:?}"))?;
        cur = tbl
            .entry((*seg).to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    }
    let tbl = cur
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("parent of {:?} is not a table", parts.last()))?;
    tbl.insert(parts[parts.len() - 1].to_string(), parsed_val);
    Ok(())
}

fn parse_override_value(raw: &str) -> toml::Value {
    if raw == "true" {
        return toml::Value::Boolean(true);
    }
    if raw == "false" {
        return toml::Value::Boolean(false);
    }
    if let Ok(i) = raw.parse::<i64>() {
        return toml::Value::Integer(i);
    }
    if raw.contains('.') {
        if let Ok(f) = raw.parse::<f64>() {
            if f.is_finite() {
                return toml::Value::Float(f);
            }
        }
    }
    if (raw.starts_with('[') && raw.ends_with(']')) || (raw.starts_with('"') && raw.ends_with('"')) {
        if let Ok(v) = toml::from_str::<toml::Value>(&format!("v = {raw}")) {
            if let Some(inner) = v.get("v") {
                return inner.clone();
            }
        }
    }
    toml::Value::String(raw.to_string())
}

// ---------- Global drive registry (~/.config/cold/drives.toml) ----------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DriveRegistry {
    #[serde(default)]
    pub drives: BTreeMap<String, String>,
}

impl DriveRegistry {
    pub fn path() -> PathBuf {
        expand_tilde("~/.config/swapdrive/drives.toml")
    }

    pub fn legacy_path() -> PathBuf {
        expand_tilde("~/.config/cold/drives.toml")
    }

    pub fn load() -> Result<Self> {
        let mut merged = Self::default();
        let legacy = Self::legacy_path();
        if legacy.exists() {
            if let Ok(txt) = fs::read_to_string(&legacy) {
                if let Ok(reg) = toml::from_str::<Self>(&txt) {
                    merged.drives.extend(reg.drives);
                }
            }
        }
        let p = Self::path();
        if p.exists() {
            let txt = fs::read_to_string(&p)
                .with_context(|| format!("failed reading drive registry {}", p.display()))?;
            let cur: Self = toml::from_str(&txt)?;
            merged.drives.extend(cur.drives);
        }
        Ok(merged)
    }

    pub fn save(&self) -> Result<()> {
        let p = Self::path();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self)?;
        let tmp = p.with_extension("toml.tmp");
        fs::write(&tmp, body)?;
        fs::rename(&tmp, &p)?;
        Ok(())
    }
}

/// Resolve config path from explicit `--config`, `--drive <name>`, or walking upward from cwd.
pub fn discover_config(explicit: Option<&Path>, drive: Option<&str>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(expand_tilde(&p.to_string_lossy()));
    }
    if let Some(name) = drive {
        let reg = DriveRegistry::load()?;
        let Some(p) = reg.drives.get(name) else {
            return Err(SwapError::refused(format!(
                "drive {name:?} is not registered in {}",
                DriveRegistry::path().display()
            )));
        };
        return Ok(expand_tilde(p));
    }
    let mut cur = std::env::current_dir()?;
    loop {
        let cand = cur.join(CONFIG_FILENAME);
        if cand.is_file() {
            return Ok(cand);
        }
        let legacy = cur.join(LEGACY_CONFIG_FILENAME);
        if legacy.is_file() {
            return Ok(legacy);
        }
        if !cur.pop() {
            break;
        }
    }
    Err(SwapError::refused(
        "no swapdrive.toml (or cold.toml) found in current or parent directories; pass --config, --drive, or run `swapdrive init`",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_presets_serialize_and_validate() {
        for p in [
            Preset::Media,
            Preset::Research,
            Preset::Clips,
            Preset::Archive,
            Preset::Local,
            Preset::Gdrive,
        ] {
            let cfg = SwapConfig::from_preset(p, "demo", "demo-bucket");
            cfg.validate().unwrap();
            let s = toml::to_string_pretty(&cfg).unwrap();
            let back: SwapConfig = toml::from_str(&s).unwrap();
            back.validate().unwrap();
        }
    }

    #[test]
    fn dotted_overrides_apply_cleanly() {
        let cfg = SwapConfig::from_preset(Preset::Media, "demo", "demo-bucket");
        let mut val = toml::Value::try_from(&cfg).unwrap();
        apply_toml_override(&mut val, "transfer.multipart_chunk_bytes=64MiB").unwrap();
        apply_toml_override(&mut val, "transfer.upload_concurrency=24").unwrap();
        apply_toml_override(&mut val, "budget.enabled=false").unwrap();
        let out: SwapConfig = val.try_into().unwrap();
        assert_eq!(out.transfer.multipart_chunk_bytes.0, 64 << 20);
        assert_eq!(out.transfer.upload_concurrency, 24);
        assert!(!out.budget.enabled);
    }

    #[test]
    fn system_aware_transfer_tuning_scales_with_ram_measured_and_honors_overrides() {
        let mut gd = SwapConfig::from_preset(Preset::Gdrive, "studio", "studio-bkt");
        // Small 2 GiB cloud container stays conservative.
        let small = gd.effective_transfer_tuning_for(2, 2 << 30, None);
        assert!(small.auto_tuned);
        assert_eq!(small.tuning_source, "auto_host");
        assert!(small.http1_only);
        assert_eq!(small.upload_concurrency, 2);
        assert_eq!(small.multipart_chunk_bytes, 16 << 20);
        assert_eq!(small.range_download_concurrency, 4);

        // 48 GiB 16-core workstation starts lean on Drive uploads (3, letting AIMD ramp on clean fiber)
        // with full 64 MiB chunks and 8 parallel Range streams.
        let big = gd.effective_transfer_tuning_for(16, 48 << 30, None);
        assert_eq!(big.upload_concurrency, 3);
        assert_eq!(big.multipart_chunk_bytes, 64 << 20);
        assert_eq!(big.range_download_threshold_bytes, 8 << 20);
        assert_eq!(big.range_download_concurrency, 8);

        // Measured net-tune profile overrides auto fields cleanly.
        let measured = crate::tuner::MeasuredNetProfile {
            provider: "gdrive".into(),
            network_id: "vpn-1234567890".into(),
            net_class: "vpn".into(),
            measured_at_epoch: 1_700_000_000,
            base_rtt_ms: 118.0,
            http1_only: true,
            http2_only: false,
            upload_concurrency: 2,
            download_concurrency: 8,
            multipart_threshold_bytes: 8 << 20,
            multipart_chunk_bytes: 32 << 20,
            multipart_part_concurrency: 1,
            range_download_threshold_bytes: 8 << 20,
            range_download_chunk_bytes: 8 << 20,
            range_download_concurrency: 12,
            best_upload_mib_s: 5.5,
            best_download_mib_s: 16.0,
        };
        let tuned = gd.effective_transfer_tuning_for(16, 48 << 30, Some(&measured));
        assert_eq!(tuned.tuning_source, "measured:vpn-1234567890");
        assert_eq!(tuned.upload_concurrency, 2);
        assert_eq!(tuned.range_download_concurrency, 12);
        assert_eq!(tuned.multipart_chunk_bytes, 32 << 20);

        // Explicit user overrides always take precedence over both auto and measured tuning.
        gd.transfer.upload_concurrency = 5;
        gd.transfer.multipart_chunk_bytes = ByteSize::mib(16);
        gd.transfer.range_download_concurrency = 2;
        let custom = gd.effective_transfer_tuning_for(16, 48 << 30, Some(&measured));
        assert_eq!(custom.upload_concurrency, 5);
        assert_eq!(custom.multipart_chunk_bytes, 16 << 20);
        assert_eq!(custom.range_download_concurrency, 2);

        // Adaptive Range chunk sizing fans out a 30.6 MiB file across 8 streams (~4 MiB each)
        // while keeping a 256 MiB file at full 8 MiB chunks.
        let medium_chunk = adaptive_range_chunk_size(30_600_000, 8 << 20, 8, 2 << 20);
        assert!(((3 << 20)..=(4 << 20)).contains(&medium_chunk));
        assert_eq!(adaptive_range_chunk_size(256 << 20, 8 << 20, 8, 2 << 20), 8 << 20);
    }
}
