mod apfs;
mod archive;
mod auth;
mod bench;
mod catalog;
mod compare;
mod config;
mod db;
mod engine;
mod error;
mod gdrive;
mod hash;
mod insights;
mod mount;
mod onboard;
mod ops;
mod pack;
mod remote;
mod s3mock;
mod scan;
mod size;
mod stub;
mod telemetry;
mod tuner;

use anyhow::{Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use clap::{Parser, Subcommand};
use config::{discover_config, SwapConfig, DriveRegistry, Preset};
use size::ByteSize;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Parser)]
#[command(
    name = "swapdrive",
    version,
    about = "Fast native Rust hot/cold object storage, folder mirror backup, and agent-first swap CLI for R2 / S3 / APFS"
)]
struct Cli {
    /// Explicit path to a drive's swapdrive.toml (or legacy cold.toml)
    #[arg(short = 'c', long = "config", global = true)]
    config: Option<PathBuf>,

    /// Named drive from ~/.config/swapdrive/drives.toml
    #[arg(short = 'd', long = "drive", global = true)]
    drive: Option<String>,

    /// Override any config setting inline (repeatable), e.g. --set transfer.multipart_chunk_bytes=64MiB
    #[arg(long = "set", global = true, value_name = "KEY=VALUE")]
    overrides: Vec<String>,

    /// Emit machine-readable JSON output
    #[arg(long = "json", global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a tunable swapdrive.toml for a drive from a built-in preset
    Init {
        #[arg(long, value_enum, default_value_t = Preset::Media)]
        preset: Preset,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        bucket: Option<String>,
        /// Google Drive profile slug or email for `--preset gdrive` (auto-selected when 1 account is logged in)
        #[arg(long)]
        gdrive_profile: Option<String>,
        #[arg(long, default_value = "swapdrive.toml")]
        output: PathBuf,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        register: bool,
    },
    /// Inspect or validate effective per-drive configuration (after --set overrides)
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Manage the global named drive registry (~/.config/swapdrive/drives.toml)
    Drives {
        #[command(subcommand)]
        action: DrivesAction,
    },
    /// Show passive local APFS usage vs hot cap, stubs, pins, free disk floor, mount state (and optional --remote)
    Status {
        #[arg(long, default_value_t = 12)]
        top: usize,
        #[arg(long)]
        remote: bool,
    },
    /// Dry-run budget eviction planner (largest/coldest verified files, atomic clone groups, keep reasons)
    Plan {
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Hash, upload, verify (and optionally --evict to .offloaded stubs) files or folders
    Push {
        paths: Vec<String>,
        /// Actually upload (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Also replace verified local files with .offloaded stubs via WAL transaction
        #[arg(long)]
        evict: bool,
        /// Force bundling selected files into PAX tar archive(s)
        #[arg(long)]
        pack: bool,
        /// Allow --evict on files matched by keep_local (never bypasses hardcoded control files, pins, SQLite, or open files)
        #[arg(long)]
        force_keep_local: bool,
        /// Skip files matched by keep_local / pins / open files before hashing and uploading
        #[arg(long)]
        skip_keep: bool,
        /// Enforce atomic conditional-create (`If-None-Match: *`) on every uploaded object
        #[arg(long, alias = "immutable")]
        create_only: bool,
    },
    /// Enforce budget.hot_cap_bytes down to low_water_bytes (dry-run unless --execute)
    Enforce {
        #[arg(long)]
        execute: bool,
        #[arg(long)]
        max_bytes: Option<String>,
    },
    /// Concurrently restore offloaded files from .offloaded stubs or a verified manifest and verify SHA-256
    Pull {
        /// Target file/folder paths (optional when --manifest is passed)
        paths: Vec<String>,
        #[arg(short = 'j', long)]
        concurrency: Option<usize>,
        /// Preview stub/entry count, unique deduped bytes, IA retrieval count, and disk-floor check without downloading
        #[arg(long)]
        dry_run: bool,
        /// Restore directly from a verified local manifest file (or remote object key with --from-remote)
        #[arg(long)]
        manifest: Option<String>,
        /// Fetch --manifest from the configured remote bucket using read-only auth.ro
        #[arg(long)]
        from_remote: bool,
        /// Pin expected canonical manifest_sha256 before trusting any entry
        #[arg(long)]
        manifest_sha256: Option<String>,
        /// Optional destination directory for manifest-based restores
        #[arg(long)]
        dest: Option<PathBuf>,
        /// Write a canonical SHA-256 verified restore receipt JSON file atomically
        #[arg(long)]
        receipt: Option<PathBuf>,
        /// Fail closed if any selected object is tagged STANDARD_IA (equivalent to --max-ia-bytes 0)
        #[arg(long)]
        deny_ia: bool,
        /// Hard byte ceiling on STANDARD_IA retrieval for this pull (overrides budget.max_ia_restore_bytes, e.g. 512MiB)
        #[arg(long)]
        max_ia_bytes: Option<String>,
    },
    /// Backup mirrored folders to remote without evicting local files (alias: mirror)
    #[command(visible_alias = "mirror")]
    Sync {
        /// Optional folders/files to mirror (default: budget.mirror_paths and mirror policy rules)
        paths: Vec<String>,
        /// Actually upload/restore (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Restore previously mirrored files that are missing locally
        #[arg(long)]
        restore_missing: bool,
        #[arg(short = 'j', long)]
        concurrency: Option<usize>,
        /// Enforce atomic conditional-create (`If-None-Match: *`) on uploaded objects
        #[arg(long, alias = "immutable")]
        create_only: bool,
    },
    /// One-shot idempotent maintenance: reconcile WAL, sync mirror folders, optional --push-cold, enforce hot cap, and run local GC
    Auto {
        /// Apply changes (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Hash, upload, verify, and WAL-evict cold eligible files when above hot_cap_bytes (or enable budget.auto_push_cold = true)
        #[arg(long)]
        push_cold: bool,
        #[arg(long)]
        max_bytes: Option<String>,
        /// Age threshold in seconds for stale staging/fetch-work cleanup (default 3600)
        #[arg(long, default_value_t = 3600)]
        stale_secs: u64,
    },
    /// Local housekeeping: expire TTL pins, remove stale temp staging/fetch dirs, prune orphan hash rows, checkpoint WAL
    Gc {
        /// Apply cleanup (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Age threshold in seconds for stale temp artifacts (default 3600)
        #[arg(long, default_value_t = 3600)]
        stale_secs: u64,
    },
    /// List tracked hot, mirrored, and .offloaded files with policy and Range status
    Ls {
        paths: Vec<String>,
        #[arg(long)]
        stubs_only: bool,
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// Inspect one file or .offloaded stub (state, policy, sha256, remote key, pack Range offset)
    Info {
        path: String,
    },
    /// Safely move/rename a .offloaded stub (atomically updating stub.path) or tracked hot file
    Mv {
        src: String,
        dst: String,
    },
    /// Safely remove local file(s) and/or .offloaded stub(s) without deleting remote R2 objects
    Rm {
        #[arg(required = true)]
        paths: Vec<String>,
        /// Actually remove (default is dry-run)
        #[arg(long)]
        execute: bool,
    },
    /// Analyze a repository and recommend keep/mirror/offload folders, hot cap, and human questions (or --write swapdrive.toml)
    Onboard {
        /// Target repository directory (default: current working directory)
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        bucket: Option<String>,
        #[arg(long, value_enum)]
        preset: Option<Preset>,
        /// Write recommended swapdrive.toml
        #[arg(long)]
        write: bool,
        #[arg(long)]
        force: bool,
        /// Also register the drive in ~/.config/swapdrive/drives.toml
        #[arg(long)]
        register: bool,
        /// Extra folders to mark as mirror_paths (repeatable)
        #[arg(long = "mirror")]
        mirrors: Vec<String>,
        /// Override suggested hot_cap_bytes (e.g. 16GiB)
        #[arg(long)]
        hot_cap: Option<String>,
        /// Google Drive profile slug or email when using `--preset gdrive` (auto-selected when 1 account is logged in)
        #[arg(long)]
        gdrive_profile: Option<String>,
    },
    /// 10-point readiness check: config, registry, .gitignore, harness docs, auth, disk floor, WAL, stubs, schedule
    Doctor {
        /// Also verify stubs against remote R2/S3 bucket
        #[arg(long)]
        remote: bool,
    },
    /// Configure AI agent harnesses (AGENTS.md, CLAUDE.md, Cursor, skills, .gitignore) and emit onboarding prompts
    Agent {
        #[command(subcommand)]
        action: AgentAction,
    },
    /// Verify .offloaded stubs (schema, optional --remote / --deep readback) and MP4 --check-faststart
    Verify {
        paths: Vec<String>,
        #[arg(long)]
        remote: bool,
        #[arg(long)]
        deep: bool,
        #[arg(long)]
        check_faststart: bool,
        /// Ignore stubs matching this glob (repeatable; merges with scan.ignore_stub_globs)
        #[arg(long = "ignore-stub-glob", value_name = "GLOB")]
        ignore_stub_globs: Vec<String>,
        /// Warn on relocated/copied stubs (stub.path != rel_path) without failing exit code
        #[arg(long)]
        warn_relocated: bool,
    },
    /// Manage TTL hot pins so active episodes/datasets stay local
    Pin {
        #[command(subcommand)]
        action: PinAction,
    },
    /// Replay any unfinished offload-prepare WAL transactions after a crash
    Reconcile {
        #[arg(long)]
        execute: bool,
    },
    /// STOP-aware rootless macOS read-only R2 NFS mount (zero macFUSE / zero sudo)
    Mount {
        #[command(subcommand)]
        action: MountAction,
    },
    /// Passive local benchmarks or zero-dependency head-to-head S3 comparison (`swapdrive bench compare`)
    Bench {
        #[command(subcommand)]
        action: Option<BenchAction>,
        #[arg(long, value_enum, default_value_t = bench::BenchSuite::All)]
        suite: bench::BenchSuite,
        #[arg(long, default_value = "64MiB")]
        size: String,
        #[arg(long, default_value_t = 16)]
        files: usize,
        #[arg(long)]
        compare_python: bool,
    },
    /// Check or store macOS Keychain credentials (never prints secret values)
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Manage background auto maintenance schedule (macOS launchd / Linux systemd --user)
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// Export, view, verify, or diff zero-LIST canonical JSON manifests
    Manifest {
        #[command(subcommand)]
        action: ManifestAction,
    },
    /// 1-RTT single-object immutable archive publishing and consistent live SQLite snapshots
    Archive {
        #[command(subcommand)]
        action: ArchiveAction,
    },
    /// Inspect remote bucket contents read-only without mutating remote objects
    Remote {
        #[command(subcommand)]
        action: RemoteAction,
    },
    /// Inspect, compact (split-layer Merkle v2), offload (<4 KiB stub), or hydrate the local SQLite catalog
    Catalog {
        #[command(subcommand)]
        action: CatalogAction,
    },
    /// Local-only coarse workload insights (12 categories, 140+ extensions, size/age splits, traffic, 4-provider costs, optional --all and --html)
    Insights {
        /// Compute 100% locally with zero network calls (always local; accepted for compatibility)
        #[arg(long, default_value_t = true)]
        local: bool,
        /// Aggregate all registered drives in ~/.config/swapdrive/drives.toml (overall + per-project)
        #[arg(long)]
        all: bool,
        /// Write a self-contained SwapDrive-branded HTML dashboard (defaults to swapdrive-insights.html)
        #[arg(long, num_args = 0..=1, default_missing_value = "swapdrive-insights.html")]
        html: Option<PathBuf>,
    },
    /// Manage anonymous opt-out telemetry (disable, enable, status, preview exact payload, reset-id)
    Telemetry {
        #[command(subcommand)]
        action: TelemetryAction,
    },
    /// Send voluntary product feedback with optional model and agent harness tags (zero paths/secrets)
    Feedback {
        /// Feedback message (bug, idea, perf note, or workflow friction)
        message: String,
        /// Optional model name (e.g. claude-sonnet-4, gpt-4.1, gemini-2.5-pro)
        #[arg(long)]
        model: Option<String>,
        /// Optional agent harness/ADE (auto-detected if omitted, e.g. t3-code, claude-code, codex)
        #[arg(long)]
        harness: Option<String>,
        /// Feedback category: idea, bug, perf, ux
        #[arg(long, default_value = "idea")]
        category: String,
        /// Actually POST feedback to the endpoint (without --send, prints the exact zero-PII preview)
        #[arg(long)]
        send: bool,
    },
    /// Generate a short-lived read-only SigV4 presigned GET URL (for browser Range scrubbing)
    Url {
        /// Object key, local relative path, or .offloaded stub path
        target: String,
        /// Expiry duration in seconds (default 900 = 15m, max 604800 = 7d)
        #[arg(long, default_value_t = 900)]
        ttl: u64,
    },
}

#[derive(Subcommand)]
enum BenchAction {
    /// Run zero-dependency head-to-head S3 loopback benchmark using built-in Rust S3 server
    Compare {
        #[arg(long, default_value_t = 3)]
        rounds: usize,
        #[arg(long, default_value_t = 500)]
        small_count: usize,
        #[arg(long, default_value_t = 32)]
        small_kib: usize,
        #[arg(long, default_value_t = 64)]
        big_mib: usize,
        /// Comma-separated tools or "auto" (swapdrive,swapdrive-mirror + any installed rclone,s5cmd,restic,rustic)
        #[arg(long, default_value = "auto")]
        tools: String,
        /// Optional extra directory containing competitor binaries
        #[arg(long)]
        bins_dir: Option<PathBuf>,
        /// Optional path to write a self-contained dark-theme interactive HTML chart
        #[arg(long)]
        html: Option<PathBuf>,
    },
    /// Probe real upload/download transport, chunk sizes, and concurrency against this drive's remote bucket
    Tune {
        /// Temporary probe payload size (default 32MiB; cleaned up automatically after probing)
        #[arg(long, default_value = "32MiB")]
        size: String,
        /// Save winning transport and concurrency settings per (provider, local network) to ~/.config/swapdrive/net-tune.json
        #[arg(long)]
        apply: bool,
        /// Also write the winning [transfer] settings directly into swapdrive.toml
        #[arg(long)]
        write_config: bool,
    },
}

#[derive(Subcommand)]
enum AgentAction {
    /// Wire AGENTS.md, CLAUDE.md, Cursor rules, SKILL.md, Copilot instructions, and .gitignore (alias: init)
    #[command(visible_alias = "init")]
    Setup {
        /// Harnesses to target (comma-separated: auto,agents,claude,cursor,copilot,skill,gitignore)
        #[arg(long, default_value = "auto")]
        harnesses: String,
        #[arg(long)]
        write: bool,
        #[arg(long)]
        force: bool,
    },
    /// Print a copy-pasteable prompt to send to another AI agent thread to onboard or migrate a repo
    Prompt {
        #[arg(long, value_enum, default_value_t = onboard::PromptMode::Onboard)]
        mode: onboard::PromptMode,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    Show,
    Validate,
    Presets,
    /// Show resolved system-aware concurrency, chunk sizes, and host CPU/RAM tuning
    Tuning,
}

#[derive(Subcommand)]
enum DrivesAction {
    List,
    Add { name: String, config_path: PathBuf },
    Rm { name: String },
}

#[derive(Subcommand)]
enum PinAction {
    Add {
        id: String,
        path: String,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value_t = 72.0)]
        ttl_hours: f64,
        #[arg(long)]
        holder: Option<String>,
    },
    List {
        #[arg(long)]
        all: bool,
    },
    Rm {
        id: String,
    },
    Gc,
}

#[derive(Subcommand)]
enum MountAction {
    Start,
    Stop,
    Status,
    CheckStop,
    #[command(hide = true)]
    WatchStop,
}

#[derive(Subcommand)]
enum AuthAction {
    /// Check auth availability and (for Google Drive) connected profile quotas
    Status {
        /// Query live Google Drive storageQuota from `/drive/v3/about`
        #[arg(long)]
        refresh: bool,
    },
    /// Store access key, secret key, and endpoint in macOS Keychain reading 3 lines from stdin
    SetKeychain {
        #[arg(long, default_value = "ro")]
        role: String,
    },
    /// Interactive OAuth2 PKCE login for a remote storage provider (alias: add)
    #[command(visible_alias = "add")]
    Login {
        #[command(subcommand)]
        provider: LoginProvider,
    },
    /// Remove saved OAuth credentials for a provider profile
    Logout {
        #[command(subcommand)]
        provider: LogoutProvider,
    },
    /// List logged-in Google Drive OAuth profiles, free storage, and 24h upload headroom (alias: profiles)
    #[command(visible_alias = "profiles")]
    GdriveProfiles {
        /// Query live `storageQuota` for every logged-in Google account from Google Drive API
        #[arg(long)]
        refresh: bool,
    },
}

#[derive(Subcommand)]
enum LoginProvider {
    /// Connect a Google Drive account using sandboxed `drive.file` OAuth2 PKCE (isolated from macOS Drive app)
    Gdrive {
        /// Optional custom profile alias (omit to auto-name from your Google account email)
        #[arg(long)]
        profile: Option<String>,
        /// Path to Google Cloud Desktop OAuth client JSON (`client_secret_*.json`)
        #[arg(long)]
        credentials_json: Option<PathBuf>,
        /// OAuth client ID (alternative to --credentials-json or SWAPDRIVE_GDRIVE_CLIENT_ID)
        #[arg(long)]
        client_id: Option<String>,
        /// Optional OAuth client secret (alternative to --credentials-json or SWAPDRIVE_GDRIVE_CLIENT_SECRET)
        #[arg(long)]
        client_secret: Option<String>,
        /// Print the authorization URL instead of launching a local browser automatically
        #[arg(long)]
        no_browser: bool,
        /// Optional Drive API base URL override (HTTPS or loopback only; for testing)
        #[arg(long, hide = true)]
        api_base: Option<String>,
    },
}

#[derive(Subcommand)]
enum LogoutProvider {
    /// Remove a saved Google Drive OAuth profile token file (by profile slug or email)
    Gdrive {
        #[arg(long, default_value = "default")]
        profile: String,
    },
}

#[derive(Subcommand)]
enum ScheduleAction {
    /// Print launchd plist (macOS) or systemd user service/timer (Linux)
    Print {
        /// Format: auto, launchd, or systemd
        #[arg(long, default_value = "auto")]
        format: String,
    },
    /// Install and activate periodic `swapdrive auto --execute` background timer
    Install,
    /// Unload and remove periodic background timer
    Uninstall,
    /// Check whether the background maintenance timer is installed and active
    Status,
}

#[derive(Subcommand)]
enum ManifestAction {
    /// Export a zero-LIST canonical JSON manifest with deterministic manifest_sha256
    Export {
        #[arg(long, value_enum, default_value_t = engine::ManifestFormat::Standard)]
        format: engine::ManifestFormat,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Filter returned entries to paths under this prefix (anchored to global manifest_sha256)
        #[arg(long)]
        prefix: Option<String>,
        /// Filter returned entries verified at or after this ISO-8601 timestamp
        #[arg(long)]
        since: Option<String>,
        /// Cursor pagination: return only entries with path strictly greater than this value
        #[arg(long)]
        after: Option<String>,
        /// Maximum number of entries to return in this view
        #[arg(long)]
        limit: Option<usize>,
        /// Read SQLite remote_index only (zero filesystem walk; scales to 100+ concurrent readers)
        #[arg(long)]
        index_only: bool,
        /// Compress output manifest with zstd (also auto-enabled when --output ends with .zst)
        #[arg(long)]
        zstd: bool,
    },
    /// Strictly read-only filtered view over a local manifest file or pinned remote manifest object
    View {
        /// Local manifest file path or (with --from-remote) remote object key
        source: String,
        /// Fetch the manifest from the remote bucket using read-only auth.ro
        #[arg(long)]
        from_remote: bool,
        /// Require canonical manifest_sha256 to match this 64-hex digest before returning entries
        #[arg(long)]
        expected_sha256: Option<String>,
        /// Filter returned entries to paths under this prefix
        #[arg(long)]
        prefix: Option<String>,
        /// Filter returned entries verified at or after this ISO-8601 timestamp
        #[arg(long)]
        since: Option<String>,
        /// Cursor pagination: return only entries with path strictly greater than this value
        #[arg(long)]
        after: Option<String>,
        /// Maximum number of entries to return in this view
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Verify manifest schema, canonical manifest_sha256, CAS key invariants, and optional RO remote state
    Verify {
        /// Local manifest file path or (with --from-remote) remote object key
        source: String,
        /// Fetch the manifest from the remote bucket using read-only auth.ro
        #[arg(long)]
        from_remote: bool,
        /// Require canonical manifest_sha256 to match this 64-hex digest
        #[arg(long)]
        expected_sha256: Option<String>,
        /// Also check remote object existence, size, and live storage class via read-only auth.ro
        #[arg(long)]
        remote: bool,
    },
    /// Strictly read-only bounded delta between two verified manifests (local or remote)
    Diff {
        /// Baseline manifest path or (with --from-remote / --old-from-remote) remote object key
        old: String,
        /// Target manifest path or (with --from-remote / --new-from-remote) remote object key
        new: String,
        /// Fetch both old and new manifests from the remote bucket using read-only auth.ro
        #[arg(long)]
        from_remote: bool,
        /// Fetch only the old manifest from the remote bucket using read-only auth.ro
        #[arg(long)]
        old_from_remote: bool,
        /// Fetch only the new manifest from the remote bucket using read-only auth.ro
        #[arg(long)]
        new_from_remote: bool,
        /// Pin expected canonical manifest_sha256 for the old manifest
        #[arg(long)]
        old_sha256: Option<String>,
        /// Pin expected canonical manifest_sha256 for the new manifest
        #[arg(long)]
        new_sha256: Option<String>,
        /// Filter changes to paths under this component-bounded prefix
        #[arg(long)]
        prefix: Option<String>,
        /// Cursor pagination: return only changes with path strictly greater than this value
        #[arg(long)]
        after: Option<String>,
        /// Maximum number of change entries to return
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Subcommand)]
enum ArchiveAction {
    /// 1-RTT single-file immutable publish (no repo walk, enforces STOP, secrets, SQLite, and conditional-create)
    Put {
        /// Local regular file to publish
        file: PathBuf,
        /// Explicit remote object key override (defaults to configured CAS/path layout)
        #[arg(long)]
        key: Option<String>,
        /// Logical relative path recorded in manifest/index (defaults to path relative to drive root)
        #[arg(long)]
        logical_path: Option<String>,
        /// Storage class override (`standard` or `standard-ia`)
        #[arg(long, value_enum)]
        storage_class: Option<config::StorageClass>,
        /// Enforce atomic conditional-create (`If-None-Match: *`)
        #[arg(long, alias = "immutable")]
        create_only: bool,
        /// Actually upload (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Publish directly to remote without acquiring local write.lock or updating SQLite index
        #[arg(long)]
        no_index: bool,
    },
    /// Create a consistent point-in-time SQLite snapshot via read-only VACUUM INTO + PRAGMA quick_check
    SnapshotSqlite {
        /// Path to the live SQLite database file
        db: PathBuf,
        /// Write the verified snapshot artifact to this local path atomically
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
        /// Store uncompressed .sqlite instead of zstd-compressed .sqlite.zst
        #[arg(long)]
        no_compress: bool,
        /// Publish the verified snapshot to the configured remote bucket
        #[arg(long)]
        publish: bool,
        /// Explicit remote object key override when --publish is set
        #[arg(long)]
        key: Option<String>,
        /// Logical relative path in manifest/index when --publish is set
        #[arg(long)]
        logical_path: Option<String>,
        /// Storage class override when --publish is set (`standard` or `standard-ia`)
        #[arg(long, value_enum)]
        storage_class: Option<config::StorageClass>,
        /// Enforce atomic conditional-create (`If-None-Match: *`) when --publish is set
        #[arg(long, alias = "immutable")]
        create_only: bool,
        /// Actually snapshot/write/upload (default is dry-run)
        #[arg(long)]
        execute: bool,
        /// Skip local write.lock and SQLite index update when --publish is set
        #[arg(long)]
        no_index: bool,
    },
}

#[derive(Subcommand)]
enum RemoteAction {
    /// Emit a complete read-only object inventory with keys, sizes, etags, timestamps, and digest
    Inventory,
}

#[derive(Subcommand)]
enum CatalogAction {
    /// Show local SQLite catalog schema version, disk size, WAL/journal size, and cold offload state
    Status,
    /// Compact the local catalog into split-layer Merkle v2 format (lossless, atomic; dry-run unless --execute)
    Compact {
        /// Actually rewrite and atomically swap swapdrive.sqlite (default is dry-run)
        #[arg(long)]
        execute: bool,
    },
    /// Compact, zstd-compress, upload, and replace local SQLite catalog with a <4 KiB pointer stub
    Offload {
        /// Actually upload and remove local swapdrive.sqlite (default is dry-run)
        #[arg(long)]
        execute: bool,
    },
    /// Restore a cold-offloaded catalog from remote using read-only auth.ro with SHA-256 verification
    Hydrate {
        /// Actually download, verify, and restore local swapdrive.sqlite (default is dry-run)
        #[arg(long)]
        execute: bool,
    },
}

#[derive(Subcommand)]
enum TelemetryAction {
    /// Disable anonymous telemetry (writes telemetry = false to ~/.config/swapdrive/config.toml)
    Disable,
    /// Re-enable anonymous telemetry
    Enable,
    /// Show current telemetry status, env overrides, install_id, endpoint, and last ping time
    Status,
    /// Print the exact zero-PII JSON payload that would be sent (makes zero network requests)
    Preview,
    /// Rotate the local random anonymous install_id to a brand-new UUIDv4
    ResetId,
    #[command(name = "_emit", hide = true)]
    InternalEmit,
}

#[derive(Default)]
struct TelemetryHook {
    cfg: Option<SwapConfig>,
    cfg_path: Option<PathBuf>,
    root: Option<PathBuf>,
    skip_ping_this_run: bool,
}

fn cmd_label(cmd: &Cmd) -> &'static str {
    match cmd {
        Cmd::Init { .. } => "init",
        Cmd::Config { .. } => "config",
        Cmd::Drives { .. } => "drives",
        Cmd::Status { .. } => "status",
        Cmd::Plan { .. } => "plan",
        Cmd::Push { .. } => "push",
        Cmd::Enforce { .. } => "enforce",
        Cmd::Pull { .. } => "pull",
        Cmd::Sync { .. } => "sync",
        Cmd::Auto { .. } => "auto",
        Cmd::Gc { .. } => "gc",
        Cmd::Ls { .. } => "ls",
        Cmd::Info { .. } => "info",
        Cmd::Mv { .. } => "mv",
        Cmd::Rm { .. } => "rm",
        Cmd::Onboard { .. } => "onboard",
        Cmd::Doctor { .. } => "doctor",
        Cmd::Agent { .. } => "agent",
        Cmd::Verify { .. } => "verify",
        Cmd::Pin { .. } => "pin",
        Cmd::Reconcile { .. } => "reconcile",
        Cmd::Mount { .. } => "mount",
        Cmd::Bench { .. } => "bench",
        Cmd::Auth { .. } => "auth",
        Cmd::Schedule { .. } => "schedule",
        Cmd::Manifest { .. } => "manifest",
        Cmd::Archive { .. } => "archive",
        Cmd::Remote { action } => match action {
            RemoteAction::Inventory => "remote_inventory",
        },
        Cmd::Catalog { action } => match action {
            CatalogAction::Status => "catalog_status",
            CatalogAction::Compact { .. } => "catalog_compact",
            CatalogAction::Offload { .. } => "catalog_offload",
            CatalogAction::Hydrate { .. } => "catalog_hydrate",
        },
        Cmd::Insights { .. } => "insights",
        Cmd::Telemetry { .. } => "telemetry",
        Cmd::Feedback { .. } => "feedback",
        Cmd::Url { .. } => "url",
    }
}

fn load_cfg_hook(cli: &Cli, hook: &mut TelemetryHook) -> Result<(SwapConfig, PathBuf, PathBuf)> {
    let (cfg, can, root) = load_cfg(cli)?;
    hook.cfg = Some(cfg.clone());
    hook.cfg_path = Some(can.clone());
    hook.root = Some(root.clone());
    Ok((cfg, can, root))
}

fn load_cfg(cli: &Cli) -> Result<(SwapConfig, PathBuf, PathBuf)> {
    let p = discover_config(cli.config.as_deref(), cli.drive.as_deref())?;
    let (cfg, can) = SwapConfig::load_with_overrides(&p, &cli.overrides)?;
    let root = cfg.resolve_root(&can);
    Ok((cfg, can, root))
}

fn main() {
    let cli = Cli::parse();
    let want_json = cli.json;
    let is_internal_emit = matches!(
        cli.cmd,
        Cmd::Telemetry {
            action: TelemetryAction::InternalEmit
        }
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    if is_internal_emit {
        rt.block_on(telemetry::run_internal_emit());
        std::process::exit(0);
    }

    let is_telemetry_cmd = matches!(cli.cmd, Cmd::Telemetry { .. });
    let is_local_only_or_feedback = matches!(
        cli.cmd,
        Cmd::Insights { .. } | Cmd::Feedback { .. } | Cmd::Onboard { .. }
    );
    let cmd_name = cmd_label(&cli.cmd);
    let noticed_this_run =
        telemetry::maybe_show_one_time_notice(want_json, is_telemetry_cmd);

    let mut hook = TelemetryHook::default();
    let res = rt.block_on(run(&cli, &mut hook));

    let error_kind = match &res {
        Ok(_) => "none",
        Err(e) => error::error_kind_for(e),
    };
    // Never ping in the same invocation that just disclosed telemetry, nor during `telemetry`,
    // local-only `insights`, dry-run/explicit `feedback`, or read-only `onboard`.
    if !is_telemetry_cmd
        && !is_local_only_or_feedback
        && !noticed_this_run
        && !hook.skip_ping_this_run
    {
        telemetry::maybe_fire_and_forget_ping(&telemetry::PingContext {
            command: cmd_name,
            want_json,
            error_kind,
            root: hook.root.as_deref(),
            cfg_path: hook.cfg_path.as_deref(),
            cfg: hook.cfg.as_ref(),
        });
    }

    let code = match res {
        Ok(c) => c,
        Err(e) => {
            let exit_code = error::exit_code_for(&e);
            let msg = error::redact_sensitive(&format!("{e:#}"));
            if want_json {
                let kind = error::error_kind_for(&e);
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": false,
                        "kind": kind,
                        "exit_code": exit_code,
                        "error": msg,
                    })
                );
            } else {
                eprintln!("swapdrive: {msg}");
            }
            exit_code
        }
    };
    std::process::exit(code);
}

async fn run(cli: &Cli, hook: &mut TelemetryHook) -> Result<i32> {
    match &cli.cmd {
        Cmd::Init {
            preset,
            name,
            bucket,
            gdrive_profile,
            output,
            force,
            register,
        } => {
            if output.exists() && !force {
                return Err(error::SwapError::refused(format!(
                    "{} already exists; pass --force to overwrite",
                    output.display()
                )));
            }
            let cwd_name = std::env::current_dir()?
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("project")
                .to_string();
            let drv_name = name.clone().unwrap_or(cwd_name);
            let bkt = bucket
                .clone()
                .unwrap_or_else(|| format!("swapdrive-{}", drv_name.to_ascii_lowercase()));
            let mut cfg = SwapConfig::from_preset(*preset, &drv_name, &bkt);
            onboard::apply_gdrive_profile_selection(&mut cfg, gdrive_profile.as_deref())?;
            cfg.validate()?;
            let body = format!(
                "# swapdrive.toml - per-drive tunable hot/cold storage and mirror config (preset: {:?})\n# Docs: https://github.com/basedanarki/swapdrive\n\n{}",
                preset,
                toml::to_string_pretty(&cfg)?
            );
            if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            fs::write(output, body)?;
            let can = output.canonicalize().unwrap_or_else(|_| output.clone());
            if *register {
                let mut reg = DriveRegistry::load()?;
                reg.drives
                    .insert(cfg.drive.name.clone(), can.display().to_string());
                reg.save()?;
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "created": can.display().to_string(),
                        "drive": cfg.drive.name,
                        "preset": preset,
                        "bucket": cfg.backend.bucket,
                        "gdrive_profile": if cfg.backend.kind == config::BackendKind::Gdrive {
                            Some(cfg.primary_gdrive_profile())
                        } else {
                            None
                        },
                        "registered": register,
                    }))?
                );
            } else {
                let gdrive_note = if cfg.backend.kind == config::BackendKind::Gdrive {
                    format!(", gdrive_profile={}", cfg.primary_gdrive_profile())
                } else {
                    String::new()
                };
                println!(
                    "initialized {} (drive={}, preset={:?}, bucket={}{})",
                    can.display(),
                    cfg.drive.name,
                    preset,
                    cfg.backend.bucket,
                    gdrive_note
                );
            }
            Ok(0)
        }

        Cmd::Config { action } => match action {
            ConfigAction::Presets => {
                let info = serde_json::json!([
                    {"name": "media", "layout": "hybrid", "pack_compression": "none", "hot_cap": "16GiB", "use": "Video, audio, and 3D render workspaces (readable paths + Range-indexed tar packs)"},
                    {"name": "research", "layout": "cas", "pack_compression": "gzip", "hot_cap": "25GB", "use": "ML/data research repos with deduplicated CAS backup + readback SHA verification"},
                    {"name": "clips", "layout": "cas_named", "pack_compression": "none", "hot_cap": "500MiB", "use": "Faststart MP4 clip libraries with content-addressed filenames and HTTP Range scrubbing"},
                    {"name": "archive", "layout": "hybrid", "pack_compression": "zstd", "hot_cap": "4GiB", "use": "Cold bulk archive with zstd packs for compressible files"},
                    {"name": "local", "layout": "readable", "pack_compression": "none", "hot_cap": "16GiB", "use": "Offline local-directory remote for testing, benchmarks, or external disks"},
                    {"name": "gdrive", "layout": "hybrid", "pack_compression": "none", "hot_cap": "16GiB", "use": "Google Drive / Google AI Ultra (20-30 TiB included storage, PAX tar packs, auto-email accounts, adaptive tuning)"},
                ]);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&info)?);
                } else {
                    for row in info.as_array().unwrap() {
                        println!(
                            "{:<10} layout={:<9} comp={:<4} cap={:<7} {}",
                            row["name"].as_str().unwrap(),
                            row["layout"].as_str().unwrap(),
                            row["pack_compression"].as_str().unwrap(),
                            row["hot_cap"].as_str().unwrap(),
                            row["use"].as_str().unwrap()
                        );
                    }
                }
                Ok(0)
            }
            ConfigAction::Show => {
                let (cfg, can, _) = load_cfg_hook(cli, hook)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&cfg)?);
                } else {
                    let t = cfg.effective_transfer_tuning();
                    println!("# effective config from {}", can.display());
                    println!(
                        "# effective transfer tuning (source={}, host={} cores / {} RAM): up={} dn={} chunk={} range_thresh={} range_chunk={} range_conc={} h1={} h2={} pool={}",
                        t.tuning_source,
                        t.host_cpu_cores,
                        ByteSize::format_binary(t.host_ram_bytes),
                        t.upload_concurrency,
                        t.download_concurrency,
                        ByteSize::format_binary(t.multipart_chunk_bytes),
                        ByteSize::format_binary(t.range_download_threshold_bytes),
                        ByteSize::format_binary(t.range_download_chunk_bytes),
                        t.range_download_concurrency,
                        t.http1_only,
                        t.http2_only,
                        t.pool_max_idle_per_host
                    );
                    print!("{}", toml::to_string_pretty(&cfg)?);
                }
                Ok(0)
            }
            ConfigAction::Tuning => {
                let (cfg, can, _) = load_cfg_hook(cli, hook)?;
                let t = cfg.effective_transfer_tuning();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&t)?);
                } else {
                    println!("config:          {}", can.display());
                    println!("provider:        {}", cfg.telemetry_provider_name());
                    println!(
                        "host:            {} CPU cores, {} RAM",
                        t.host_cpu_cores,
                        ByteSize::format_binary(t.host_ram_bytes)
                    );
                    println!("auto_tuned:      {} (source: {})", t.auto_tuned, t.tuning_source);
                    println!("transport:       http1_only={} http2_only={}", t.http1_only, t.http2_only);
                    println!("upload_conc:     {} (configured: {})", t.upload_concurrency, cfg.transfer.upload_concurrency);
                    println!("download_conc:   {} (configured: {})", t.download_concurrency, cfg.transfer.download_concurrency);
                    println!("mp_thresh:       {} (configured: {})", ByteSize::format_binary(t.multipart_threshold_bytes), cfg.transfer.multipart_threshold_bytes);
                    println!("chunk_bytes:     {} (configured: {})", ByteSize::format_binary(t.multipart_chunk_bytes), cfg.transfer.multipart_chunk_bytes);
                    println!("part_conc:       {} (configured: {})", t.multipart_part_concurrency, cfg.transfer.multipart_part_concurrency);
                    println!("range_thresh:    {}", ByteSize::format_binary(t.range_download_threshold_bytes));
                    println!("range_chunk:     {} (configured: {})", ByteSize::format_binary(t.range_download_chunk_bytes), cfg.transfer.range_download_chunk_bytes);
                    println!("range_conc:      {} (configured: {})", t.range_download_concurrency, cfg.transfer.range_download_concurrency);
                    println!("pool_max_idle:   {}", t.pool_max_idle_per_host);
                    println!("override hint:   run `swapdrive bench tune --apply` to measure this network, or override any [transfer] value (0 = auto)");
                }
                Ok(0)
            }
            ConfigAction::Validate => {
                let (cfg, can, root) = load_cfg_hook(cli, hook)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "config": can.display().to_string(),
                            "drive": cfg.drive.name,
                            "root": root.display().to_string(),
                        }))?
                    );
                } else {
                    println!("ok: {} (drive={}, root={})", can.display(), cfg.drive.name, root.display());
                }
                Ok(0)
            }
        },

        Cmd::Drives { action } => {
            let mut reg = DriveRegistry::load()?;
            match action {
                DrivesAction::List => {
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&reg.drives)?);
                    } else if reg.drives.is_empty() {
                        println!("no registered drives ({})", DriveRegistry::path().display());
                    } else {
                        for (k, v) in &reg.drives {
                            let ok = Path::new(v).is_file();
                            println!("{:<16} {}{}", k, v, if ok { "" } else { "  [MISSING]" });
                        }
                    }
                }
                DrivesAction::Add { name, config_path } => {
                    let can = config_path
                        .canonicalize()
                        .with_context(|| format!("missing {}", config_path.display()))?;
                    reg.drives.insert(name.clone(), can.display().to_string());
                    reg.save()?;
                    println!("registered drive {name} -> {}", can.display());
                }
                DrivesAction::Rm { name } => {
                    let removed = reg.drives.remove(name).is_some();
                    reg.save()?;
                    println!(
                        "{}",
                        if removed {
                            format!("removed drive {name}")
                        } else {
                            format!("drive {name} not found")
                        }
                    );
                }
            }
            Ok(0)
        }

        Cmd::Status { top, remote } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            let rep = engine::run_status(&root, &cfg, *top, *remote).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "drive: {} ({})  backend: {}://{}/{}  layout: {}  engine: {}",
                    rep.drive,
                    rep.scan_root,
                    rep.backend_kind,
                    rep.bucket,
                    rep.prefix,
                    rep.layout_mode,
                    rep.transfer_engine
                );
                println!(
                    "local: {} files  private={}  physical={}  logical={}  (scan {:.1} ms)",
                    rep.local_files,
                    ByteSize::format_binary(rep.local_private_bytes),
                    ByteSize::format_binary(rep.local_physical_bytes),
                    ByteSize::format_binary(rep.local_logical_bytes),
                    rep.scan_elapsed_ms
                );
                if rep.sparse_savings_bytes > 0 || rep.clone_savings_bytes > 0 {
                    println!(
                        "apfs:  sparse_saved={}  clone_saved={} ({} zero-private clone files)",
                        ByteSize::format_binary(rep.sparse_savings_bytes),
                        ByteSize::format_binary(rep.clone_savings_bytes),
                        rep.clone_shared_files
                    );
                }
                println!(
                    "cap:   {} / {} ({:.1}%)  low_water={}  status={}{}",
                    ByteSize::format_binary(rep.effective_used_bytes),
                    ByteSize::format_binary(rep.hot_cap_bytes),
                    rep.hot_utilization_pct,
                    ByteSize::format_binary(rep.low_water_bytes),
                    if rep.over_cap { "OVER CAP" } else { "within cap" },
                    if rep.mount_cache_counted_in_cap { " (incl. vfs-cache)" } else { "" }
                );
                if rep.mount_cache_files > 0 {
                    println!(
                        "cache: {} files  physical={}  logical={}  sparse_saved={}",
                        rep.mount_cache_files,
                        ByteSize::format_binary(rep.mount_cache_physical_bytes),
                        ByteSize::format_binary(rep.mount_cache_logical_bytes),
                        ByteSize::format_binary(
                            rep.mount_cache_logical_bytes
                                .saturating_sub(rep.mount_cache_physical_bytes)
                        ),
                    );
                }
                let stub_extra = if rep.present_stubs > 0 || rep.unreadable_stubs > 0 {
                    format!(
                        " [total={}, present={}, unreadable={}]",
                        rep.total_stubs, rep.present_stubs, rep.unreadable_stubs
                    )
                } else {
                    String::new()
                };
                println!(
                    "cold:  {} active stubs ({}){}  indexed={} objs ({})  est=${:.4}/mo ($0 egress)",
                    rep.offloaded_stubs,
                    ByteSize::format_binary(rep.offloaded_bytes),
                    stub_extra,
                    rep.indexed_remote_objects,
                    ByteSize::format_binary(rep.indexed_remote_bytes),
                    rep.est_monthly_storage_usd
                );
                if let (Some(lo), Some(lb)) = (rep.live_remote_objects, rep.live_remote_bytes) {
                    println!("r2:    live={} objs ({})", lo, ByteSize::format_binary(lb));
                }
                println!(
                    "host:  free={}  floor={} ({})  pins={} ({})  mount={}  STOP={}",
                    ByteSize::format_binary(rep.host_free_bytes),
                    ByteSize::format_binary(rep.min_host_free_bytes),
                    if rep.host_free_healthy { "ok" } else { "LOW" },
                    rep.active_pins,
                    ByteSize::format_binary(rep.active_pin_bytes),
                    if rep.mount.mounted { "mounted" } else { "off" },
                    if rep.stop_present { "SET" } else { "absent" }
                );
                if let Some(ref lease) = rep.active_write_lease {
                    println!(
                        "lease: active writer op={} pid={} scope={} started={}",
                        lease.op, lease.pid, lease.scope, lease.started_at
                    );
                }
                if rep.excluded.mount_boundary > 0 || rep.excluded.secret_name > 0 {
                    println!(
                        "guard: pruned mounts={} symlinks={} secrets={} volatile={} browser_profiles={}",
                        rep.excluded.mount_boundary,
                        rep.excluded.symlink,
                        rep.excluded.secret_name,
                        rep.excluded.volatile_name,
                        rep.excluded.browser_profile_dirs
                    );
                }
                if !rep.top_dirs.is_empty() {
                    println!("top dirs (by APFS private bytes):");
                    for d in &rep.top_dirs {
                        println!(
                            "  {:>10}  ({:>6} files)  {}",
                            ByteSize::format_binary(d.private_bytes),
                            d.files,
                            d.path
                        );
                    }
                }
            }
            Ok(0)
        }

        Cmd::Plan { limit } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let rep = engine::build_plan(&root, &cfg, *limit)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "plan for {}: used={} cap={} low_water={} need_free={}",
                    rep.drive,
                    ByteSize::format_binary(rep.used_private_bytes),
                    ByteSize::format_binary(rep.hot_cap_bytes),
                    ByteSize::format_binary(rep.low_water_bytes),
                    ByteSize::format_binary(rep.need_to_free_bytes)
                );
                println!(
                    "plannable: {} files ({} private, {} atomic clone groups)",
                    rep.plannable_files,
                    ByteSize::format_binary(rep.plannable_private_bytes),
                    rep.plannable_clone_groups
                );
                for c in &rep.candidates {
                    println!(
                        "  {:>10}  {:>6.1}h  {} -> {}{}",
                        ByteSize::format_binary(c.bytes),
                        c.age_secs / 3600.0,
                        c.path,
                        c.key,
                        c.clone_group.as_deref().map(|g| format!(" [{g}]")).unwrap_or_default()
                    );
                }
                if !rep.kept_bytes_by_reason.is_empty() {
                    println!("kept local by reason:");
                    let mut pairs: Vec<_> = rep.kept_bytes_by_reason.iter().collect();
                    pairs.sort_by(|a, b| b.1.cmp(a.1));
                    for (k, v) in pairs {
                        println!("  {:>10}  {k}", ByteSize::format_binary(*v));
                    }
                }
            }
            Ok(0)
        }

        Cmd::Push {
            paths,
            execute,
            evict,
            pack,
            force_keep_local,
            skip_keep,
            create_only,
        } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let rep = engine::run_push(
                &root,
                &cfg,
                paths,
                *execute,
                *evict,
                *pack,
                *force_keep_local,
                *skip_keep,
                *create_only,
            )
            .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "{} push {}: matched={} skipped_keep={} hashed={} reused={} already_remote={} deduped={} {}={} objs ({}) packed={} evicted={} refused={} failed={} ({:.1} ms)",
                    if rep.execute { "[EXECUTE]" } else { "[DRY-RUN]" },
                    rep.drive,
                    rep.matched_files,
                    rep.skipped_keep_local,
                    rep.hashed_files,
                    rep.reused_hashes,
                    rep.already_remote,
                    rep.deduped_in_batch,
                    if rep.execute { "uploaded" } else { "would_upload" },
                    rep.uploaded_objects,
                    ByteSize::format_binary(rep.uploaded_bytes),
                    rep.packed_files,
                    rep.evict_offloaded.len(),
                    rep.evict_refused.len(),
                    rep.failed.len(),
                    rep.elapsed_ms
                );
                for f in rep.failed.iter().take(20) {
                    println!("  FAILED  {}: {}", f.path, f.why);
                }
                for r in rep.evict_refused.iter().take(20) {
                    println!("  KEPT    {}: {}", r.path, r.why);
                }
            }
            Ok(if rep.failed.is_empty() { 0 } else { 1 })
        }

        Cmd::Enforce { execute, max_bytes } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let mb = match max_bytes {
                Some(s) => Some(ByteSize::from_str(s)?.as_u64()),
                None => None,
            };
            let rep = engine::run_enforce(&root, &cfg, *execute, mb).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "{} enforce {}: used {} -> {} (cap={}, low_water={}, freed={})",
                    if rep.execute { "[EXECUTE]" } else { "[DRY-RUN]" },
                    rep.drive,
                    ByteSize::format_binary(rep.used_before),
                    ByteSize::format_binary(rep.used_after),
                    ByteSize::format_binary(rep.budget_bytes),
                    ByteSize::format_binary(rep.low_water_bytes),
                    ByteSize::format_binary(rep.freed_bytes),
                );
                if let Some(ref sk) = rep.skipped {
                    println!("  skipped: {sk}");
                }
                for x in rep.would_offload.iter().take(25) {
                    println!("  would offload {:>10}  {}", ByteSize::format_binary(x.bytes), x.path);
                }
                for x in rep.offloaded.iter().take(25) {
                    println!(
                        "  offloaded     {:>10}  (freed {})  {}",
                        ByteSize::format_binary(x.bytes),
                        ByteSize::format_binary(x.freed_bytes),
                        x.path
                    );
                }
                for r in rep.refused.iter().take(25) {
                    println!("  kept          {}: {}", r.path, r.why);
                }
            }
            Ok(0)
        }

        Cmd::Pull {
            paths,
            concurrency,
            dry_run,
            manifest,
            from_remote,
            manifest_sha256,
            dest,
            receipt,
            deny_ia,
            max_ia_bytes,
        } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            let ia_cap_override = if *deny_ia {
                Some(0u64)
            } else {
                match max_ia_bytes {
                    Some(s) => Some(ByteSize::from_str(s)?.as_u64()),
                    None => None,
                }
            };
            if let Some(ref msrc) = manifest {
                if *dry_run {
                    let rep = archive::run_pull_from_manifest_dry_run(
                        &root,
                        &cfg,
                        msrc,
                        *from_remote,
                        manifest_sha256.as_deref(),
                        paths,
                        dest.as_deref(),
                        ia_cap_override,
                    )
                    .await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                    } else {
                        println!(
                            "pull DRY-RUN {} (manifest {}): entries={} unique_sha={} logical={} unique={} (dedup_saved={})",
                            rep.drive,
                            &rep.manifest_sha256[..12.min(rep.manifest_sha256.len())],
                            rep.entry_count,
                            rep.unique_sha_count,
                            ByteSize::format_binary(rep.total_logical_bytes),
                            ByteSize::format_binary(rep.unique_sha_bytes),
                            ByteSize::format_binary(rep.dedup_saved_bytes),
                        );
                        if rep.standard_ia_entries > 0 {
                            println!(
                                "  warning: {} entries ({}) are tagged STANDARD_IA (R2 retrieval fees apply){}",
                                rep.standard_ia_entries,
                                ByteSize::format_binary(rep.standard_ia_bytes),
                                if rep.within_ia_cap { "" } else { "  [WOULD EXCEED IA CAP]" },
                            );
                        }
                        println!(
                            "  host_free={} -> after={}  floor={}  [{}]",
                            ByteSize::format_binary(rep.host_free_bytes),
                            ByteSize::format_binary(rep.free_after_bytes),
                            ByteSize::format_binary(rep.min_host_free_bytes),
                            if rep.within_floor { "OK" } else { "WOULD BREACH FLOOR" }
                        );
                    }
                    if !rep.within_ia_cap {
                        return Ok(2);
                    }
                    return Ok(if rep.within_floor { 0 } else { 4 });
                }
                let rec = archive::run_pull_from_manifest(
                    &root,
                    &cfg,
                    msrc,
                    *from_remote,
                    manifest_sha256.as_deref(),
                    paths,
                    dest.as_deref(),
                    *concurrency,
                    ia_cap_override,
                )
                .await?;
                if let Some(ref rp) = receipt {
                    archive::write_receipt_atomic(rp, &rec)?;
                }
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rec)?);
                } else {
                    for it in &rec.items {
                        println!(
                            "{:<13} {:>10}  verified={}  {}{}",
                            it.status,
                            ByteSize::format_binary(it.bytes),
                            it.verified,
                            it.path,
                            it.detail.as_deref().map(|d| format!(" ({d})")).unwrap_or_default()
                        );
                    }
                    println!(
                        "pull {} (manifest {}): {} ok, {} failed, {} restored  receipt_sha256={}",
                        rec.drive,
                        rec.manifest_sha256
                            .as_deref()
                            .map(|s| &s[..12.min(s.len())])
                            .unwrap_or("none"),
                        rec.ok,
                        rec.failed,
                        ByteSize::format_binary(rec.restored_bytes),
                        &rec.receipt_sha256[..12.min(rec.receipt_sha256.len())],
                    );
                }
                return Ok(if rec.failed == 0 { 0 } else { 1 });
            }
            if paths.is_empty() {
                return Err(error::SwapError::refused(
                    "pull requires at least one path or --manifest <source>",
                ));
            }
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            if *dry_run {
                let rep = ops::run_pull_dry_run(&root, &cfg, paths, ia_cap_override).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "pull DRY-RUN {}: stubs={} (present={}, invalid={})  logical={}  unique_sha={} (dedup_saved={})  packs={} (range_ready={})",
                        rep.drive,
                        rep.stub_count,
                        rep.already_present,
                        rep.invalid_stubs,
                        ByteSize::format_binary(rep.total_logical_bytes),
                        ByteSize::format_binary(rep.unique_sha_bytes),
                        ByteSize::format_binary(rep.dedup_saved_bytes),
                        rep.unique_packs,
                        rep.range_pull_stubs,
                    );
                    if rep.standard_ia_stubs > 0 {
                        println!(
                            "  warning: {} stubs ({}) are tagged STANDARD_IA (R2 retrieval fees apply){}",
                            rep.standard_ia_stubs,
                            ByteSize::format_binary(rep.standard_ia_bytes),
                            if rep.within_ia_cap { "" } else { "  [WOULD EXCEED IA CAP]" },
                        );
                    }
                    println!(
                        "  host_free={} -> after={}  floor={}  [{}]",
                        ByteSize::format_binary(rep.host_free_bytes),
                        ByteSize::format_binary(rep.free_after_bytes),
                        ByteSize::format_binary(rep.min_host_free_bytes),
                        if rep.within_floor { "OK" } else { "WOULD BREACH FLOOR" }
                    );
                }
                if !rep.within_ia_cap {
                    return Ok(2);
                }
                return Ok(if rep.within_floor { 0 } else { 4 });
            }
            let rep =
                engine::run_pull_with_ia_cap(&root, &cfg, paths, *concurrency, ia_cap_override)
                    .await?;
            let receipt_obj = if receipt.is_some() || manifest_sha256.is_some() {
                let rec = archive::receipt_from_pull_report(
                    &root,
                    &cfg,
                    &rep,
                    manifest_sha256.clone(),
                )?;
                if let Some(ref rp) = receipt {
                    archive::write_receipt_atomic(rp, &rec)?;
                }
                Some(rec)
            } else {
                None
            };
            if cli.json {
                if let Some(ref rec) = receipt_obj {
                    let mut val = serde_json::to_value(&rep)?;
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("receipt".into(), serde_json::to_value(rec)?);
                    }
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                }
            } else {
                for it in &rep.items {
                    println!(
                        "{:<8} {:>10}  {}{}",
                        it.status,
                        ByteSize::format_binary(it.bytes),
                        it.path,
                        it.detail.as_deref().map(|d| format!(" ({d})")).unwrap_or_default()
                    );
                }
                println!(
                    "pull {}: {} ok, {} failed, {} restored in {:.1} ms",
                    rep.drive,
                    rep.ok,
                    rep.failed,
                    ByteSize::format_binary(rep.restored_bytes),
                    rep.elapsed_ms
                );
                if let Some(ref rec) = receipt_obj {
                    println!(
                        "  receipt_sha256={}",
                        &rec.receipt_sha256[..12.min(rec.receipt_sha256.len())]
                    );
                }
            }
            Ok(if rep.failed == 0 { 0 } else { 1 })
        }

        Cmd::Sync {
            paths,
            execute,
            restore_missing,
            concurrency,
            create_only,
        } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let rep = ops::run_sync(
                &root,
                &cfg,
                paths,
                *execute,
                *restore_missing,
                *concurrency,
                *create_only,
            )
            .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let tag = if rep.execute { "EXECUTE" } else { "DRY-RUN" };
                if let Some(ref note) = rep.note {
                    println!("sync {tag} {}: {note}", rep.drive);
                }
                if let Some(ref p) = rep.push {
                    println!(
                        "sync {tag} {}: matched={} uploaded={} ({}) packed={} already_remote={} deduped={} failed={} ({:.1} ms)",
                        rep.drive,
                        p.matched_files,
                        p.uploaded_objects,
                        ByteSize::format_binary(p.uploaded_bytes),
                        p.packed_files,
                        p.already_remote,
                        p.deduped_in_batch,
                        p.failed.len(),
                        rep.elapsed_ms,
                    );
                }
                if let Some(ref r) = rep.restore {
                    println!(
                        "  restore_missing: missing={} restored={} ({}, unique={}) failed={}",
                        r.missing_found,
                        r.restored,
                        ByteSize::format_binary(r.restored_bytes),
                        ByteSize::format_binary(r.unique_sha_bytes),
                        r.failed.len(),
                    );
                }
            }
            let p_fail = rep.push.as_ref().map(|p| p.failed.len()).unwrap_or(0);
            let r_fail = rep.restore.as_ref().map(|r| r.failed.len()).unwrap_or(0);
            Ok(if p_fail + r_fail == 0 { 0 } else { 1 })
        }

        Cmd::Auto {
            execute,
            push_cold,
            max_bytes,
            stale_secs,
        } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let mb = max_bytes
                .as_deref()
                .map(ByteSize::from_str)
                .transpose()?
                .map(|b| b.as_u64());
            let rep = ops::run_auto(&root, &cfg, *execute, *push_cold, mb, *stale_secs).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let tag = if rep.execute { "EXECUTE" } else { "DRY-RUN" };
                let sync_msg = match &rep.sync {
                    Some(s) => match &s.push {
                        Some(p) => format!(
                            "mirror_uploaded={} ({})",
                            p.uploaded_objects,
                            ByteSize::format_binary(p.uploaded_bytes)
                        ),
                        None => "mirror=none".into(),
                    },
                    None => "mirror=off".into(),
                };
                let push_cold_msg = match &rep.push_cold {
                    Some(pc) if pc.circuit_breaker_tripped => format!(
                        "push_cold=CIRCUIT_BREAKER(${:.4}>${:.4})",
                        pc.projected_monthly_usd_after,
                        pc.max_monthly_usd.unwrap_or(0.0)
                    ),
                    Some(pc) => match &pc.push {
                        Some(p) => format!(
                            "push_cold_uploaded={} objs ({})",
                            p.uploaded_objects,
                            ByteSize::format_binary(p.uploaded_bytes)
                        ),
                        None => format!(
                            "push_cold_selected={} ({})",
                            pc.selected_files,
                            ByteSize::format_binary(pc.selected_bytes)
                        ),
                    },
                    None => "push_cold=off".into(),
                };
                println!(
                    "auto {tag} {}: reconciled={}  {}  {}  enforce_freed={}  gc(pins={}, temp={}, orphans={})  ({:.1} ms)",
                    rep.drive,
                    rep.reconciled.len(),
                    sync_msg,
                    push_cold_msg,
                    ByteSize::format_binary(rep.enforce.freed_bytes),
                    rep.gc.expired_pins,
                    rep.gc.stale_temp_entries,
                    rep.gc.orphan_hash_rows,
                    rep.elapsed_ms,
                );
                if let Some(ref pc) = rep.push_cold {
                    if let Some(ref reason) = pc.circuit_breaker_reason {
                        println!("  circuit_breaker: {reason}");
                    }
                }
            }
            let push_cold_failed = rep
                .push_cold
                .as_ref()
                .and_then(|pc| pc.push.as_ref())
                .map(|p| !p.failed.is_empty())
                .unwrap_or(false);
            Ok(if push_cold_failed { 1 } else { 0 })
        }

        Cmd::Gc {
            execute,
            stale_secs,
        } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            let rep = ops::run_gc(&root, &cfg, *execute, *stale_secs)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let tag = if rep.execute { "EXECUTE" } else { "DRY-RUN" };
                println!(
                    "gc {tag} {}: expired_pins={}  stale_temp={} ({})  orphan_hashes={}  wal_checkpointed={}  journal={}->{}  catalog={}->{} (compacted={})  ({:.1} ms)",
                    rep.drive,
                    rep.expired_pins,
                    rep.stale_temp_entries,
                    ByteSize::format_binary(rep.reclaimed_temp_bytes),
                    rep.orphan_hash_rows,
                    rep.wal_checkpointed,
                    ByteSize::format_binary(rep.journal_before_bytes),
                    ByteSize::format_binary(rep.journal_after_bytes),
                    ByteSize::format_binary(rep.catalog_before_bytes),
                    ByteSize::format_binary(rep.catalog_after_bytes),
                    rep.catalog_compacted,
                    rep.elapsed_ms,
                );
            }
            Ok(0)
        }

        Cmd::Ls {
            paths,
            stubs_only,
            limit,
        } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let rep = ops::run_ls(&root, &cfg, paths, *stubs_only, *limit)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                for e in &rep.entries {
                    let rng = if e.range_ready { " [range]" } else { "" };
                    println!(
                        "{:<9} {:<7} {:>10}  {}{}",
                        e.state,
                        e.policy,
                        ByteSize::format_binary(e.bytes),
                        e.path,
                        rng
                    );
                }
                println!(
                    "ls {}: shown {}/{} (hot={}, mirrored={}, offloaded={})",
                    rep.drive,
                    rep.shown_entries,
                    rep.total_entries,
                    rep.hot_count,
                    rep.mirrored_count,
                    rep.offloaded_count,
                );
            }
            Ok(0)
        }

        Cmd::Info { path } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let rep = ops::run_info(&root, &cfg, path)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("path:       {}", rep.path);
                println!("state:      {}", rep.state);
                println!("policy:     {} ({})", rep.policy, rep.policy_reason);
                if let Some(ref w) = rep.why_keep {
                    println!("why_keep:   {w}");
                }
                println!(
                    "size:       {} logical ({} private)",
                    ByteSize::format_binary(rep.logical_bytes),
                    ByteSize::format_binary(rep.private_bytes),
                );
                if let Some(ref s) = rep.sha256 {
                    println!("sha256:     {s}");
                }
                if let Some(ref k) = rep.object_key {
                    println!(
                        "remote:     {} (encoding={}, range_ready={})",
                        k,
                        rep.encoding.as_deref().unwrap_or("?"),
                        rep.range_ready
                    );
                }
                if let (Some(off), Some(len)) = (rep.pack_offset, rep.pack_length) {
                    println!("pack_range: offset={off} length={len}");
                }
                if let Some(ref at) = rep.offloaded_at {
                    println!("offloaded:  {at}");
                }
                if let Some(ref at) = rep.synced_at {
                    println!("synced:     {at}");
                }
            }
            Ok(if rep.state == "missing" { 1 } else { 0 })
        }

        Cmd::Mv { src, dst } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let rep = ops::run_mv(&root, &cfg, src, dst)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "moved {} -> {} (file={}, stub={})",
                    rep.from, rep.to, rep.moved_file, rep.moved_stub
                );
            }
            Ok(0)
        }

        Cmd::Rm { paths, execute } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let rep = ops::run_rm(&root, &cfg, paths, *execute)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                let tag = if rep.execute { "EXECUTE" } else { "DRY-RUN" };
                println!(
                    "rm {tag} {}: files={} stubs={} missing={} (remote objects retained)",
                    rep.drive,
                    rep.removed_files.len(),
                    rep.removed_stubs.len(),
                    rep.missing.len(),
                );
            }
            Ok(if rep.missing.is_empty() { 0 } else { 1 })
        }

        Cmd::Onboard {
            path,
            name,
            bucket,
            preset,
            write,
            force,
            register,
            mirrors,
            hot_cap,
            gdrive_profile,
        } => {
            let hc = hot_cap
                .as_deref()
                .map(ByteSize::from_str)
                .transpose()?;
            let rep = onboard::run_onboard(
                path,
                name.as_deref(),
                bucket.as_deref(),
                *preset,
                *write,
                *force,
                *register,
                mirrors,
                hc,
                gdrive_profile.as_deref(),
            )?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "onboard {} (preset={}, git={}, harnesses={})",
                    rep.drive_name,
                    rep.suggested_preset,
                    rep.is_git_repo,
                    if rep.detected_harnesses.is_empty() {
                        "none".to_string()
                    } else {
                        rep.detected_harnesses.join(",")
                    }
                );
                println!(
                    "  local={} private ({} logical)  est_offload={}  est_mirror={}  est_r2=${:.4}/mo ($0 egress)",
                    ByteSize::format_binary(rep.total_private_bytes),
                    ByteSize::format_binary(rep.total_logical_bytes),
                    ByteSize::format_binary(rep.estimated_offload_bytes),
                    ByteSize::format_binary(rep.estimated_mirror_bytes),
                    rep.estimated_r2_monthly_usd
                );
                println!(
                    "  suggested cap={} / low_water={}",
                    ByteSize::format_binary(rep.suggested_hot_cap_bytes),
                    ByteSize::format_binary(rep.suggested_low_water_bytes)
                );
                for f in rep.folders.iter().take(15) {
                    println!(
                        "  {:<8} {:>10}  {:>6} files  {} ({})",
                        f.suggested_role,
                        ByteSize::format_binary(f.private_bytes),
                        f.files,
                        f.path,
                        f.reason
                    );
                }
                if let Some(ref w) = rep.written_config {
                    println!("wrote config: {w}");
                } else {
                    println!("\nNext: review folders above, then run `swapdrive onboard --write --bucket <bucket> --register && swapdrive agent setup --write`");
                }
                println!("\n{}", rep.telemetry_disclosure);
            }
            hook.skip_ping_this_run = true;
            Ok(0)
        }

        Cmd::Doctor { remote } => {
            let (cfg, can, root) = load_cfg_hook(cli, hook)?;
            let rep = onboard::run_doctor(&root, &cfg, &can, *remote).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "doctor {} ({}): {} ok, {} warn, {} fail",
                    rep.drive, rep.config_path, rep.ok_count, rep.warn_count, rep.fail_count
                );
                for c in &rep.checks {
                    println!("  [{:<4}] {:<16} {}", c.status.to_ascii_uppercase(), c.name, c.detail);
                    if let Some(ref fx) = c.fix {
                        println!("         fix: {fx}");
                    }
                }
            }
            Ok(if rep.healthy { 0 } else { 1 })
        }

        Cmd::Agent { action } => match action {
            AgentAction::Setup {
                harnesses,
                write,
                force,
            } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                let hlist: Vec<String> = harnesses
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let rep = onboard::run_agent_setup(&root, &cfg, &hlist, *write, *force)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else if *write {
                    println!(
                        "agent setup {}: updated [{}]",
                        rep.drive,
                        rep.written_paths.join(", ")
                    );
                } else {
                    println!(
                        "agent setup DRY-RUN {} (detected=[{}], targets=[{}]):\n\n{}\n---\n{}",
                        rep.drive,
                        rep.detected_harnesses.join(", "),
                        rep.targets.join(", "),
                        rep.agents_md_snippet,
                        rep.skill_md
                    );
                }
                Ok(0)
            }
            AgentAction::Prompt { mode } => {
                let prompt = onboard::render_thread_prompt(*mode);
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "mode": format!("{mode:?}").to_ascii_lowercase(),
                            "prompt": prompt,
                        }))?
                    );
                } else {
                    println!("{prompt}");
                }
                Ok(0)
            }
        },

        Cmd::Verify {
            paths,
            remote,
            deep,
            check_faststart,
            ignore_stub_globs,
            warn_relocated,
        } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            let rep = engine::run_verify(
                &root,
                &cfg,
                paths,
                *remote,
                *deep,
                *check_faststart,
                ignore_stub_globs,
                *warn_relocated,
            )
            .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "verify {}: stubs={}/{} ok ({} bad, {} relocated, {} ignored)  mp4_faststart={}/{} ({} moov-at-end)  ({:.1} ms)",
                    rep.drive,
                    rep.stubs_ok,
                    rep.stubs_checked,
                    rep.stubs_bad.len(),
                    rep.stubs_relocated.len(),
                    rep.stubs_ignored,
                    rep.mp4_faststart,
                    rep.mp4_checked,
                    rep.mp4_moov_at_end,
                    rep.elapsed_ms
                );
                for b in rep.stubs_bad.iter().take(20) {
                    println!("  BAD STUB  {}: {}", b.path, b.why);
                }
                for r in rep.stubs_relocated.iter().take(20) {
                    println!("  RELOCATED {}: {}", r.path, r.why);
                }
                for m in &rep.mp4_moov_at_end_sample {
                    println!("  MOOV_END  {:>10}  {}", ByteSize::format_binary(m.bytes), m.path);
                }
            }
            Ok(if rep.stubs_bad.is_empty() { 0 } else { 1 })
        }

        Cmd::Pin { action } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            let db = db::StateDb::open(&cfg.state_dir_path(&root))?;
            match action {
                PinAction::Add {
                    id,
                    path,
                    reason,
                    ttl_hours,
                    holder,
                } => {
                    if *ttl_hours <= 0.0 {
                        return Err(error::SwapError::refused("--ttl-hours must be > 0"));
                    }
                    let Some((norm, abs)) = apfs::safe_rel_path(&root, path) else {
                        return Err(error::SwapError::refused("pin path must be inside drive root with no symlinks"));
                    };
                    if !abs.exists() {
                        return Err(error::SwapError::refused(format!("path does not exist: {norm}")));
                    }
                    let bytes = path_private_size(&abs, cfg.scan.tiny_file_delayed_alloc_bytes.as_u64());
                    let now = Utc::now();
                    let exp = now + ChronoDuration::seconds((*ttl_hours * 3600.0).round() as i64);
                    let pin = db::PinRecord {
                        id: id.clone(),
                        path: norm,
                        holder: holder.clone().unwrap_or_else(|| cfg.drive.agent.clone()),
                        reason: reason.clone(),
                        pinned_at: now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                        expires_at: exp.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                        bytes,
                    };
                    db.pin_add(&pin)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&pin)?);
                    } else {
                        println!(
                            "pinned {} ({}, {}) until {}",
                            pin.id,
                            pin.path,
                            ByteSize::format_binary(pin.bytes),
                            pin.expires_at
                        );
                    }
                }
                PinAction::List { all } => {
                    let pins = db.pins_list(!*all)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&pins)?);
                    } else if pins.is_empty() {
                        println!("no pins");
                    } else {
                        for p in &pins {
                            println!(
                                "{:<20} {:>10}  until {}  {}  ({})",
                                p.id,
                                ByteSize::format_binary(p.bytes),
                                p.expires_at,
                                p.path,
                                p.reason
                            );
                        }
                    }
                }
                PinAction::Rm { id } => {
                    let ok = db.pin_rm(id)?;
                    println!("{}", if ok { format!("unpinned {id}") } else { format!("pin {id} not found") });
                }
                PinAction::Gc => {
                    let n = db.pin_gc(&stub::now_iso())?;
                    println!("removed {n} expired pin(s)");
                }
            }
            Ok(0)
        }

        Cmd::Reconcile { execute } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            let _write_lock = if *execute {
                if cfg.is_stop_present(&root) {
                    return Err(error::SwapError::refused(
                        "STOP is set; reconcile refused",
                    ));
                }
                Some(engine::acquire_write_lease(&root, &cfg, "reconcile", "*")?)
            } else {
                None
            };
            let mut actions = stub::reconcile_journal(
                &root,
                &cfg.journal_file_path(&root),
                &cfg.drive.stub_suffix,
                !*execute,
            )?;
            let up_actions = engine::reconcile_upload_intents(&root, &cfg, !*execute).await?;
            actions.extend(up_actions);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&actions)?);
            } else if actions.is_empty() {
                println!("no unfinished offload or upload transactions");
            } else {
                for a in &actions {
                    println!("{}  {} ({} members)", a.tx_id, a.action, a.members);
                }
            }
            Ok(0)
        }

        Cmd::Mount { action } => {
            let (cfg, can, root) = load_cfg_hook(cli, hook)?;
            match action {
                MountAction::Start => {
                    let st = mount::start_mount(&root, &cfg, &can)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else {
                        println!("started mount at {} (pid={:?}, ro={})", st.mount_dir, st.pid, st.read_only);
                    }
                    Ok(0)
                }
                MountAction::Stop => {
                    let st = mount::stop_mount(&root, &cfg)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else {
                        println!("stopped mount at {}", st.mount_dir);
                    }
                    Ok(0)
                }
                MountAction::Status => {
                    let st = mount::mount_status(&root, &cfg);
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else if st.mounted {
                        println!(
                            "mounted at {} (engine={}, pid={:?}, ro={}, STOP={})",
                            st.mount_dir, st.engine, st.pid, st.read_only, st.stop_present
                        );
                    } else {
                        println!("not mounted at {}", st.mount_dir);
                    }
                    Ok(if st.mounted { 0 } else { 1 })
                }
                MountAction::CheckStop => {
                    let stopped = mount::check_stop(&root, &cfg)?;
                    if stopped {
                        println!("STOP present; mount stopped/refused");
                        Ok(1)
                    } else {
                        println!("STOP absent");
                        Ok(0)
                    }
                }
                MountAction::WatchStop => {
                    mount::watch_stop_loop(&root, &cfg)?;
                    Ok(0)
                }
            }
        }

        Cmd::Bench {
            action,
            suite,
            size,
            files,
            compare_python,
        } => {
            if let Some(BenchAction::Tune {
                size: tune_size,
                apply,
                write_config,
            }) = action
            {
                let (cfg, can, root) = load_cfg_hook(cli, hook)?;
                let sz = ByteSize::from_str(tune_size)?.as_u64();
                let rep =
                    tuner::run_bench_tune(&root, &cfg, &can, sz, *apply, *write_config).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "bench tune {} (provider={}, bucket={}, net={} [{}], base_rtt={:.1} ms, probe={}):",
                        rep.drive,
                        rep.provider,
                        rep.bucket,
                        rep.network.id,
                        rep.network.interface,
                        rep.base_rtt_ms,
                        ByteSize::format_binary(rep.probe_size_bytes),
                    );
                    println!("  upload probes:");
                    for p in &rep.upload_probes {
                        println!(
                            "    {:<18} {:<15} chunk={:<8} parts={:<2} {:>7.1} ms  {:>6.2} MiB/s",
                            p.label,
                            p.transport,
                            ByteSize::format_binary(p.chunk_bytes),
                            p.part_concurrency,
                            p.elapsed_ms,
                            p.mib_per_sec,
                        );
                    }
                    if !rep.upload_conc_probes.is_empty() {
                        println!("  parallel upload probes:");
                        for p in &rep.upload_conc_probes {
                            println!(
                                "    {:<18} conc={:<2}          {:>7.1} ms  {:>6.2} MiB/s",
                                p.label, p.concurrency, p.elapsed_ms, p.mib_per_sec,
                            );
                        }
                    }
                    println!("  download Range probes:");
                    for p in &rep.download_probes {
                        println!(
                            "    {:<18} {:<15} streams={:<2} {:>7.1} ms  {:>6.2} MiB/s",
                            p.label, p.transport, p.concurrency, p.elapsed_ms, p.mib_per_sec,
                        );
                    }
                    let r = &rep.recommended;
                    println!(
                        "  winner: http1_only={} http2_only={} up_conc={} dn_conc={} mp_thresh={} chunk={} parts={} range_conc={} (peak {:.2} MiB/s up, {:.2} MiB/s down)",
                        r.http1_only,
                        r.http2_only,
                        r.upload_concurrency,
                        r.download_concurrency,
                        ByteSize::format_binary(r.multipart_threshold_bytes),
                        ByteSize::format_binary(r.multipart_chunk_bytes),
                        r.multipart_part_concurrency,
                        r.range_download_concurrency,
                        r.best_upload_mib_s,
                        r.best_download_mib_s,
                    );
                    println!(
                        "  cleanup: {} probe object(s) deleted ({} remaining) in {:.1}s",
                        rep.probes_cleaned,
                        rep.probes_remaining,
                        rep.elapsed_ms / 1000.0,
                    );
                    if let Some(ref p) = rep.applied_net_tune_path {
                        println!("  saved network profile: {p}");
                    }
                    if let Some(ref p) = rep.wrote_config_path {
                        println!("  updated config:        {p}");
                    }
                    if let Some(ref warn) = rep.static_config_warning {
                        println!("  note: {warn}");
                    }
                }
                return Ok(if rep.probes_remaining == 0 { 0 } else { 1 });
            }
            if let Some(BenchAction::Compare {
                rounds,
                small_count,
                small_kib,
                big_mib,
                tools,
                bins_dir,
                html,
            }) = action
            {
                let tlist: Vec<String> = tools
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let rep = compare::run_compare(compare::CompareOptions {
                    rounds: *rounds,
                    small_count: *small_count,
                    small_kib: *small_kib,
                    big_mib: *big_mib,
                    tools: tlist,
                    bins_dir: bins_dir.clone(),
                    html_out: html.clone(),
                })
                .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    compare::print_compare_table(&rep);
                }
                let total_errs: usize = rep.tools.values().map(|t| t.errors).sum();
                return Ok(if total_errs == 0 { 0 } else { 1 });
            }
            let sz = ByteSize::from_str(size)?.as_u64();
            let loaded = load_cfg_hook(cli, hook).ok();
            let (cfg_ref, root_ref) = match &loaded {
                Some((c, _, r)) => (Some(c), Some(r.as_path())),
                None => (None, None),
            };
            let rep = bench::run_bench(root_ref, cfg_ref, *suite, sz, *files, *compare_python).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("bench (drive={}, suite={}, read-only passive):", rep.drive, rep.suite);
                if let Some(ref s) = rep.scan {
                    println!(
                        "  scan:     {:.2} ms  ({} files, {:.0} files/s, {} threads, private={}, stubs={}, pruned_mounts={})",
                        s.rust_elapsed_ms,
                        s.files,
                        s.files_per_sec,
                        s.threads,
                        ByteSize::format_binary(s.private_bytes),
                        s.stubs,
                        s.mount_boundaries_pruned
                    );
                    if let (Some(pm), Some(sp)) = (s.python_elapsed_ms, s.speedup_vs_python) {
                        println!("  vs py:    {pm:.2} ms  ({sp:.2}x faster in Rust)");
                    }
                }
                if let Some(ref h) = rep.hash {
                    println!(
                        "  hash:     {}  SHA-256={:.1} MiB/s ({:.1} ms)  BLAKE3-rayon={:.1} MiB/s ({:.1} ms, {:.2}x)",
                        ByteSize::format_binary(h.size_bytes),
                        h.sha256_mib_per_sec,
                        h.sha256_ms,
                        h.blake3_rayon_mib_per_sec,
                        h.blake3_rayon_ms,
                        h.blake3_speedup
                    );
                }
                if let Some(ref io_r) = rep.local_io {
                    println!(
                        "  local-io: {} files ({})  push+evict={:.1} MiB/s ({:.1} ms)  pull+sha={:.1} MiB/s ({:.1} ms)  wal_rb={} wal_cm={} apfs_clone={:?}",
                        io_r.files,
                        ByteSize::format_binary(io_r.total_bytes),
                        io_r.push_evict_mib_per_sec,
                        io_r.push_evict_ms,
                        io_r.pull_verify_mib_per_sec,
                        io_r.pull_verify_ms,
                        io_r.wal_rollback_ok,
                        io_r.wal_commit_ok,
                        io_r.apfs_clone_zero_private_ok
                    );
                }
                if let Some(ref rm) = rep.remote {
                    println!(
                        "  remote:   list={:.1} ms ({} objs, {})  head={:?} ms  range64k={:?} ms",
                        rm.list_ms,
                        rm.objects,
                        ByteSize::format_binary(rm.total_bytes),
                        rm.head_ms,
                        rm.range_64k_ms
                    );
                }
            }
            Ok(0)
        }

        Cmd::Auth { action } => match action {
            AuthAction::Login { provider } => match provider {
                LoginProvider::Gdrive {
                    profile,
                    credentials_json,
                    client_id,
                    client_secret,
                    no_browser,
                    api_base,
                } => {
                    let oauth = gdrive::resolve_oauth_client_config(
                        credentials_json.as_deref(),
                        client_id.as_deref(),
                        client_secret.as_deref(),
                    )?;
                    let base = api_base
                        .as_deref()
                        .unwrap_or(gdrive::DEFAULT_GDRIVE_API_BASE);
                    let summary = gdrive::login_gdrive_oauth(
                        profile.as_deref(),
                        &oauth,
                        base,
                        !*no_browser,
                    )
                    .await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&summary)?);
                    } else {
                        let quota_str = match (summary.quota_limit_bytes, summary.quota_free_bytes)
                        {
                            (Some(lim), Some(free)) => format!(
                                " ({} total, {} free)",
                                ByteSize::format_binary(lim),
                                ByteSize::format_binary(free)
                            ),
                            _ => String::new(),
                        };
                        println!(
                            "connected Google Drive profile {:?} ({}){} -> {}",
                            summary.profile,
                            summary.account_email.as_deref().unwrap_or("account"),
                            quota_str,
                            summary.path
                        );
                        println!(
                            "  scope: {} (isolated: SwapDrive can only see its own SwapDrive/ folder)",
                            summary.scope
                        );
                    }
                    Ok(0)
                }
            },
            AuthAction::Logout { provider } => match provider {
                LogoutProvider::Gdrive { profile } => {
                    let resolved = gdrive::resolve_profile_name(profile).unwrap_or_else(|_| profile.clone());
                    let removed = gdrive::remove_gdrive_profile(&resolved)?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "provider": "gdrive",
                                "profile": resolved,
                                "removed": removed,
                            }))?
                        );
                    } else if removed {
                        println!("removed Google Drive profile {resolved:?}");
                    } else {
                        println!("Google Drive profile {resolved:?} was not logged in");
                    }
                    Ok(0)
                }
            },
            AuthAction::GdriveProfiles { refresh } => {
                let mut profiles = gdrive::list_gdrive_profiles();
                if *refresh && !profiles.is_empty() {
                    let mut refreshed = Vec::with_capacity(profiles.len());
                    for p in profiles {
                        match gdrive::refresh_gdrive_profile_quota(&p.profile, None).await {
                            Ok(fresh) => refreshed.push(fresh),
                            Err(e) => {
                                eprintln!("warning: could not refresh {}: {e}", p.profile);
                                refreshed.push(p);
                            }
                        }
                    }
                    profiles = refreshed;
                }
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&profiles)?);
                } else if profiles.is_empty() {
                    println!("no Google Drive profiles logged in. Run `swapdrive auth add gdrive`");
                } else {
                    let mut total_free = 0u64;
                    let mut total_limit = 0u64;
                    let mut total_daily_headroom = 0u64;
                    for p in &profiles {
                        if let Some(f) = p.quota_free_bytes {
                            total_free = total_free.saturating_add(f);
                        }
                        if let Some(l) = p.quota_limit_bytes {
                            total_limit = total_limit.saturating_add(l);
                        }
                        total_daily_headroom =
                            total_daily_headroom.saturating_add(p.daily_upload_headroom_bytes);
                        let q = match (p.quota_limit_bytes, p.quota_free_bytes) {
                            (Some(lim), Some(free)) => format!(
                                "  {}/{} free",
                                ByteSize::format_binary(free),
                                ByteSize::format_binary(lim)
                            ),
                            _ => String::new(),
                        };
                        let trash = match p.quota_usage_in_trash_bytes {
                            Some(tr) if tr > (1 << 20) => {
                                format!(" (trash: {})", ByteSize::format_binary(tr))
                            }
                            _ => String::new(),
                        };
                        println!(
                            "{:<16} {:<30}{}{}  24h_headroom={}",
                            p.profile,
                            p.account_email.as_deref().unwrap_or("unknown"),
                            q,
                            trash,
                            ByteSize::format_binary(p.daily_upload_headroom_bytes),
                        );
                    }
                    if total_limit > 0 {
                        let r2_equiv_mo = (total_free as f64 / 1_000_000_000.0) * 0.015;
                        println!(
                            "total across {} account(s): {} / {} free  (24h upload headroom: {}, ~${:.0}/mo equivalent on R2)",
                            profiles.len(),
                            ByteSize::format_binary(total_free),
                            ByteSize::format_binary(total_limit),
                            ByteSize::format_binary(total_daily_headroom),
                            r2_equiv_mo,
                        );
                    }
                }
                Ok(0)
            }
            AuthAction::Status { refresh } => {
                let (cfg, _, _) = load_cfg_hook(cli, hook)?;
                if cfg.backend.kind == config::BackendKind::Gdrive {
                    let configured = cfg.all_gdrive_profiles();
                    let mut rows = Vec::with_capacity(configured.len());
                    let mut all_ok = true;
                    let mut total_free = 0u64;
                    let mut total_limit = 0u64;
                    for prof in &configured {
                        let res = if *refresh {
                            gdrive::refresh_gdrive_profile_quota(
                                prof,
                                cfg.backend.gdrive_api_base.as_deref(),
                            )
                            .await
                        } else {
                            gdrive::load_gdrive_token(prof).and_then(|t| {
                                let path = gdrive::gdrive_profile_path(prof)?;
                                Ok(gdrive::summary_from_token(&t, &path))
                            })
                        };
                        match res {
                            Ok(s) => {
                                if let Some(f) = s.quota_free_bytes {
                                    total_free = total_free.saturating_add(f);
                                }
                                if let Some(l) = s.quota_limit_bytes {
                                    total_limit = total_limit.saturating_add(l);
                                }
                                rows.push(serde_json::json!({
                                    "available": true,
                                    "profile": s.profile,
                                    "account_email": s.account_email,
                                    "scope": s.scope,
                                    "quota_limit_bytes": s.quota_limit_bytes,
                                    "quota_usage_bytes": s.quota_usage_bytes,
                                    "quota_usage_in_drive_bytes": s.quota_usage_in_drive_bytes,
                                    "quota_usage_in_trash_bytes": s.quota_usage_in_trash_bytes,
                                    "quota_free_bytes": s.quota_free_bytes,
                                    "uploaded_24h_bytes": s.uploaded_24h_bytes,
                                    "daily_upload_headroom_bytes": s.daily_upload_headroom_bytes,
                                }));
                            }
                            Err(e) => {
                                all_ok = false;
                                rows.push(serde_json::json!({
                                    "available": false,
                                    "profile": prof,
                                    "note": e.to_string(),
                                }));
                            }
                        }
                    }
                    if cli.json {
                        let primary = rows.first().cloned().unwrap_or_else(|| serde_json::json!({}));
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "provider": "gdrive",
                                "available": all_ok,
                                "profile": primary.get("profile"),
                                "account_email": primary.get("account_email"),
                                "scope": primary.get("scope"),
                                "quota_limit_bytes": primary.get("quota_limit_bytes"),
                                "quota_usage_bytes": primary.get("quota_usage_bytes"),
                                "quota_free_bytes": primary.get("quota_free_bytes"),
                                "total_free_bytes": total_free,
                                "total_limit_bytes": total_limit,
                                "profiles": rows,
                            }))?
                        );
                    } else {
                        for row in &rows {
                            let prof = row["profile"].as_str().unwrap_or("?");
                            if row["available"].as_bool().unwrap_or(false) {
                                let q = match (
                                    row["quota_free_bytes"].as_u64(),
                                    row["quota_limit_bytes"].as_u64(),
                                ) {
                                    (Some(f), Some(l)) => format!(
                                        " free={}/{}",
                                        ByteSize::format_binary(f),
                                        ByteSize::format_binary(l)
                                    ),
                                    _ => String::new(),
                                };
                                println!(
                                    "gdrive available=true profile={} account={}{} 24h_headroom={} scope={}",
                                    prof,
                                    row["account_email"].as_str().unwrap_or("unknown"),
                                    q,
                                    ByteSize::format_binary(
                                        row["daily_upload_headroom_bytes"].as_u64().unwrap_or(0)
                                    ),
                                    row["scope"].as_str().unwrap_or("")
                                );
                            } else {
                                println!(
                                    "gdrive available=false profile={} ({})",
                                    prof,
                                    row["note"].as_str().unwrap_or("unavailable")
                                );
                            }
                        }
                    }
                    return Ok(if all_ok { 0 } else { 2 });
                }
                let ro = auth::check_auth("ro", &cfg.auth.ro, cfg.backend.endpoint.as_deref());
                let rw = auth::check_auth("rw", &cfg.auth.rw, cfg.backend.endpoint.as_deref());
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({"ro": ro, "rw": rw}))?
                    );
                } else {
                    for c in [&ro, &rw] {
                        println!(
                            "{:<3} available={:<5} source={} resolved={}{}",
                            c.role,
                            c.available,
                            c.configured_source,
                            c.resolved_from.as_deref().unwrap_or("-"),
                            c.note
                                .as_deref()
                                .map(|n| format!(" ({n})"))
                                .unwrap_or_default()
                        );
                    }
                }
                Ok(if ro.available { 0 } else { 2 })
            }
            AuthAction::SetKeychain { role } => {
                let (cfg, _, _) = load_cfg_hook(cli, hook)?;
                let spec = match role.as_str() {
                    "ro" => &cfg.auth.ro,
                    "rw" => &cfg.auth.rw,
                    _ => return Err(error::SwapError::refused("--role must be \"ro\" or \"rw\"")),
                };
                let pfx = spec
                    .keychain_prefix
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        error::SwapError::refused("keychain_prefix is not set for that role")
                    })?;
                eprintln!(
                    "Enter 3 lines on stdin: ACCESS_KEY_ID, SECRET_ACCESS_KEY, ENDPOINT (https://...)"
                );
                let mut lines = io::stdin().lock().lines();
                let ak = lines
                    .next()
                    .transpose()?
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let sk = lines
                    .next()
                    .transpose()?
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let ep = lines
                    .next()
                    .transpose()?
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                auth::validate_https_endpoint(&ep)?;
                if ak.is_empty() || sk.is_empty() {
                    return Err(error::SwapError::auth("empty access key or secret key"));
                }
                auth::keychain_set(&format!("{pfx}-access-key-id"), &ak)?;
                auth::keychain_set(&format!("{pfx}-secret-access-key"), &sk)?;
                auth::keychain_set(&format!("{pfx}-endpoint"), &ep)?;
                println!("stored 3 items in macOS Keychain under {pfx}-*");
                Ok(0)
            }
        },

        Cmd::Schedule { action } => match action {
            ScheduleAction::Print { format } => {
                let (cfg, can, _) = load_cfg_hook(cli, hook)?;
                let bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("swapdrive"));
                let fmt = format.to_ascii_lowercase();
                if fmt == "systemd" || (fmt == "auto" && cfg!(target_os = "linux")) {
                    let (svc, tmr) = onboard::render_systemd_units(&cfg, &can, &bin);
                    println!("# {}.service\n{}\n# {}.timer\n{}", cfg.schedule.launchd_label, svc, cfg.schedule.launchd_label, tmr);
                } else {
                    print!("{}", engine::render_launchd_plist(&cfg, &can, &bin));
                }
                Ok(0)
            }
            ScheduleAction::Install => {
                let (cfg, can, _) = load_cfg_hook(cli, hook)?;
                let bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("swapdrive"));
                let st = onboard::schedule_install(&cfg, &can, &bin)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!(
                        "schedule installed {} ({}): {} [loaded={}]",
                        st.drive, st.platform, st.unit_path, st.loaded
                    );
                }
                Ok(if st.loaded { 0 } else { 1 })
            }
            ScheduleAction::Uninstall => {
                let (cfg, _, _) = load_cfg_hook(cli, hook)?;
                let st = onboard::schedule_uninstall(&cfg)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("schedule uninstalled {} ({})", st.drive, st.platform);
                }
                Ok(0)
            }
            ScheduleAction::Status => {
                let (cfg, _, _) = load_cfg_hook(cli, hook)?;
                let st = onboard::schedule_status(&cfg);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!(
                        "schedule {} ({}): installed={} loaded={} ({})",
                        st.drive, st.platform, st.installed, st.loaded, st.detail
                    );
                }
                Ok(0)
            }
        },

        Cmd::Manifest { action } => match action {
            ManifestAction::Export {
                format,
                output,
                prefix,
                since,
                after,
                limit,
                index_only,
                zstd: zstd_flag,
            } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                catalog::ensure_catalog_hydrated(&root, &cfg).await?;
                let opts = archive::ManifestOptions {
                    prefix: prefix.clone(),
                    since: since.clone(),
                    after: after.clone(),
                    limit: *limit,
                    index_only: *index_only,
                };
                let want_zstd = *zstd_flag
                    || output
                        .as_deref()
                        .and_then(|p| p.extension())
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("zst"))
                        .unwrap_or(false);
                if *format == engine::ManifestFormat::Standard {
                    let doc = archive::export_manifest_standard_doc(&root, &cfg, &opts)?;
                    let mut bytes = serde_json::to_vec_pretty(&doc)?;
                    bytes.push(b'\n');
                    let out_bytes = if want_zstd {
                        zstd::bulk::compress(&bytes, 6)
                            .context("failed zstd-compressing manifest")?
                    } else {
                        bytes
                    };
                    if let Some(out_p) = output {
                        apfs::write_file_atomic_nofollow(out_p, &out_bytes)?;
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "written": out_p.display().to_string(),
                                    "format": "standard",
                                    "compressed": want_zstd,
                                    "bytes": out_bytes.len(),
                                    "manifest_sha256": doc.manifest_sha256,
                                    "view_sha256": doc.view_sha256,
                                    "count": doc.count,
                                }))?
                            );
                        } else {
                            println!(
                                "wrote manifest to {} ({}, compressed={}, manifest_sha256={})",
                                out_p.display(),
                                ByteSize::format_binary(out_bytes.len() as u64),
                                want_zstd,
                                &doc.manifest_sha256[..12.min(doc.manifest_sha256.len())]
                            );
                        }
                    } else {
                        use std::io::Write;
                        let mut stdout = io::stdout().lock();
                        stdout.write_all(&out_bytes)?;
                    }
                    return Ok(0);
                }
                let val = archive::export_manifest_with_opts(&root, &cfg, *format, &opts)?;
                let mut bytes = serde_json::to_vec_pretty(&val)?;
                bytes.push(b'\n');
                let out_bytes = if want_zstd {
                    zstd::bulk::compress(&bytes, 6)
                        .context("failed zstd-compressing manifest")?
                } else {
                    bytes
                };
                if let Some(out_p) = output {
                    apfs::write_file_atomic_nofollow(out_p, &out_bytes)?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "written": out_p.display().to_string(),
                                "format": format!("{format:?}").to_ascii_lowercase(),
                                "compressed": want_zstd,
                                "bytes": out_bytes.len(),
                                "manifest_sha256": val.get("manifest_sha256"),
                                "count": val.get("count"),
                            }))?
                        );
                    } else {
                        println!(
                            "wrote manifest to {} ({}, compressed={}, manifest_sha256={})",
                            out_p.display(),
                            ByteSize::format_binary(out_bytes.len() as u64),
                            want_zstd,
                            val.get("manifest_sha256")
                                .and_then(|v| v.as_str())
                                .map(|s| &s[..12.min(s.len())])
                                .unwrap_or("n/a")
                        );
                    }
                } else {
                    use std::io::Write;
                    let mut stdout = io::stdout().lock();
                    stdout.write_all(&out_bytes)?;
                }
                Ok(0)
            }
            ManifestAction::View {
                source,
                from_remote,
                expected_sha256,
                prefix,
                since,
                after,
                limit,
            } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                let opts = archive::ManifestOptions {
                    prefix: prefix.clone(),
                    since: since.clone(),
                    after: after.clone(),
                    limit: *limit,
                    index_only: true,
                };
                let doc = archive::view_manifest(
                    &root,
                    &cfg,
                    source,
                    *from_remote,
                    expected_sha256.as_deref(),
                    &opts,
                )
                .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&doc)?);
                } else {
                    println!(
                        "manifest view {}: {}/{} entries  manifest_sha256={}{}",
                        doc.drive,
                        doc.count,
                        doc.total_count,
                        &doc.manifest_sha256[..12.min(doc.manifest_sha256.len())],
                        doc.next_cursor
                            .as_deref()
                            .map(|c| format!("  next_cursor={c}"))
                            .unwrap_or_default(),
                    );
                    for e in &doc.entries {
                        let sc = e
                            .storage_class
                            .as_deref()
                            .map(|s| format!("  class={s}"))
                            .unwrap_or_default();
                        println!(
                            "{:>10}  {}  sha={}  key={}{}",
                            ByteSize::format_binary(e.bytes),
                            e.path,
                            &e.sha256[..12.min(e.sha256.len())],
                            e.key,
                            sc
                        );
                    }
                }
                Ok(0)
            }
            ManifestAction::Verify {
                source,
                from_remote,
                expected_sha256,
                remote,
            } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                let rep = archive::verify_manifest(
                    &root,
                    &cfg,
                    source,
                    *from_remote,
                    expected_sha256.as_deref(),
                    *remote,
                )
                .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "manifest verify {}: valid={} entries={} manifest_sha256={} remote_checked={} remote_ok={} issues={}",
                        rep.source,
                        rep.valid,
                        rep.entry_count,
                        &rep.manifest_sha256[..12.min(rep.manifest_sha256.len())],
                        rep.remote_checked,
                        rep.remote_ok,
                        rep.issues.len(),
                    );
                    for issue in &rep.issues {
                        println!("  ISSUE: {issue}");
                    }
                }
                Ok(if rep.valid { 0 } else { 1 })
            }
            ManifestAction::Diff {
                old,
                new,
                from_remote,
                old_from_remote,
                new_from_remote,
                old_sha256,
                new_sha256,
                prefix,
                after,
                limit,
            } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                let opts = archive::ManifestDiffOptions {
                    old_from_remote: *from_remote || *old_from_remote,
                    new_from_remote: *from_remote || *new_from_remote,
                    old_expected_sha256: old_sha256.clone(),
                    new_expected_sha256: new_sha256.clone(),
                    prefix: prefix.clone(),
                    after: after.clone(),
                    limit: *limit,
                };
                let rep = archive::diff_manifests(&root, &cfg, old, new, &opts).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "manifest diff {}..{}: identical={} +{} ~{} -{} (showing {}/{})  diff_sha256={}{}",
                        &rep.old_manifest_sha256[..12.min(rep.old_manifest_sha256.len())],
                        &rep.new_manifest_sha256[..12.min(rep.new_manifest_sha256.len())],
                        rep.identical,
                        rep.added_count,
                        rep.changed_count,
                        rep.removed_count,
                        rep.count,
                        rep.total_changes,
                        &rep.diff_sha256[..12.min(rep.diff_sha256.len())],
                        rep.next_cursor
                            .as_deref()
                            .map(|c| format!("  next_cursor={c}"))
                            .unwrap_or_default(),
                    );
                    for c in &rep.changes {
                        let tag = match c.kind.as_str() {
                            "added" => "+",
                            "removed" => "-",
                            _ => "~",
                        };
                        let bytes = c.new_bytes.or(c.old_bytes).unwrap_or(0);
                        let sha = c
                            .new_sha256
                            .as_deref()
                            .or(c.old_sha256.as_deref())
                            .unwrap_or("-");
                        println!(
                            "  {tag} {:>10}  {}  sha={}",
                            ByteSize::format_binary(bytes),
                            c.path,
                            &sha[..12.min(sha.len())]
                        );
                    }
                }
                Ok(0)
            }
        },

        Cmd::Archive { action } => match action {
            ArchiveAction::Put {
                file,
                key,
                logical_path,
                storage_class,
                create_only,
                execute,
                no_index,
            } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                let opts = archive::ArchivePutOptions {
                    key_override: key.clone(),
                    logical_path: logical_path.clone(),
                    storage_class: *storage_class,
                    create_only: *create_only,
                    execute: *execute,
                    no_index: *no_index,
                };
                let rec = archive::archive_put_single(&root, &cfg, file, &opts).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rec)?);
                } else {
                    println!(
                        "{} archive put {}: {} ({}) -> {}  class={}  policy={}  existed={}  indexed={}  sha={}  ({:.1} ms)",
                        if rec.execute { "[EXECUTE]" } else { "[DRY-RUN]" },
                        rec.drive,
                        rec.logical_path,
                        ByteSize::format_binary(rec.bytes),
                        rec.key,
                        rec.storage_class,
                        rec.conflict_policy,
                        rec.already_existed,
                        rec.indexed,
                        &rec.sha256[..12.min(rec.sha256.len())],
                        rec.elapsed_ms,
                    );
                }
                Ok(0)
            }
            ArchiveAction::SnapshotSqlite {
                db,
                out,
                no_compress,
                publish,
                key,
                logical_path,
                storage_class,
                create_only,
                execute,
                no_index,
            } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                let opts = archive::SqliteSnapshotOptions {
                    out_path: out.clone(),
                    compress: !*no_compress,
                    publish: *publish,
                    key_override: key.clone(),
                    logical_path: logical_path.clone(),
                    storage_class: *storage_class,
                    create_only: *create_only,
                    execute: *execute,
                    no_index: *no_index,
                };
                let rec = archive::archive_snapshot_sqlite(&root, &cfg, db, &opts).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rec)?);
                } else {
                    println!(
                        "{} archive snapshot-sqlite {}: raw={} stored={} compressed={} quick_check={} published={}{}{}",
                        if rec.execute { "[EXECUTE]" } else { "[DRY-RUN]" },
                        rec.drive,
                        ByteSize::format_binary(rec.raw_bytes),
                        ByteSize::format_binary(rec.stored_bytes),
                        rec.compressed,
                        rec.quick_check_ok,
                        rec.published,
                        rec.output_path
                            .as_deref()
                            .map(|p| format!("  out={p}"))
                            .unwrap_or_default(),
                        rec.key
                            .as_deref()
                            .map(|k| format!("  key={k}"))
                            .unwrap_or_default(),
                    );
                }
                Ok(0)
            }
        },

        Cmd::Remote { action } => match action {
            RemoteAction::Inventory => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                let rep = engine::run_remote_inventory(&root, &cfg).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "remote inventory {}: {} objects ({}, est=${:.4}/mo) under {}/{}  sha256={}  captured={}",
                        rep.drive,
                        rep.object_count,
                        ByteSize::format_binary(rep.total_bytes),
                        rep.est_monthly_storage_usd,
                        rep.bucket,
                        rep.prefix,
                        &rep.inventory_sha256[..12.min(rep.inventory_sha256.len())],
                        rep.captured_at
                    );
                    for object in &rep.objects {
                        let lm = object
                            .last_modified
                            .as_deref()
                            .map(|t| format!("  {t}"))
                            .unwrap_or_default();
                        let et = object
                            .e_tag
                            .as_deref()
                            .map(|etag| format!("  etag={etag}"))
                            .unwrap_or_default();
                        let ver = object
                            .version_id
                            .as_deref()
                            .map(|v| format!("  ver={v}"))
                            .unwrap_or_default();
                        let sc = object
                            .storage_class
                            .as_deref()
                            .map(|c| format!("  class={c}"))
                            .unwrap_or_default();
                        println!(
                            "{:>10}  {}{}{}{}{}",
                            ByteSize::format_binary(object.size),
                            object.key,
                            lm,
                            et,
                            ver,
                            sc
                        );
                    }
                }
                Ok(0)
            }
        },

        Cmd::Catalog { action } => match action {
            CatalogAction::Status => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                let rep = catalog::catalog_status(&root, &cfg)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "catalog {}: state={}  schema=v{}  sqlite={}  wal={}  journal={}",
                        rep.drive,
                        rep.state,
                        rep.schema_version,
                        ByteSize::format_binary(rep.local_sqlite_bytes),
                        ByteSize::format_binary(rep.local_wal_bytes),
                        ByteSize::format_binary(rep.local_journal_bytes),
                    );
                    println!(
                        "  rows: objects={}  blobs={} (hot={})  mirrors={} (hot={})",
                        rep.objects, rep.blobs, rep.blobs_hot, rep.mirrors, rep.mirror_hot
                    );
                    if let Some(ref st) = rep.offloaded_stub {
                        println!(
                            "  offloaded: key={}  compressed={}  raw={}  at={}",
                            st.key,
                            ByteSize::format_binary(st.compressed_bytes),
                            ByteSize::format_binary(st.raw_bytes),
                            st.offloaded_at
                        );
                    }
                }
                Ok(0)
            }
            CatalogAction::Compact { execute } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                if *execute && cfg.is_stop_present(&root) {
                    return Err(error::SwapError::refused(
                        "STOP file is present; refusing catalog compact",
                    ));
                }
                let _lock = if *execute {
                    Some(engine::acquire_write_lease(
                        &root,
                        &cfg,
                        "catalog-compact",
                        "state",
                    )?)
                } else {
                    None
                };
                let state_dir = cfg.state_dir_path(&root);
                let rep = catalog::compact_state_db_in_dir(&state_dir, *execute)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    let tag = if rep.execute { "EXECUTE" } else { "DRY-RUN" };
                    println!(
                        "catalog compact {tag} {}: v{}->v{}  {} -> {} (saved {})  objects={}  blobs={} ({} pages)  mirrors={} ({} ct / {} mt trees)  ({:.1} ms)",
                        cfg.drive.name,
                        rep.from_schema,
                        rep.to_schema,
                        ByteSize::format_binary(rep.before_bytes),
                        ByteSize::format_binary(rep.after_bytes),
                        ByteSize::format_binary(rep.saved_bytes),
                        rep.objects,
                        rep.blobs,
                        rep.blob_pages,
                        rep.mirrors,
                        rep.unique_content_trees,
                        rep.unique_meta_trees,
                        rep.elapsed_ms,
                    );
                }
                Ok(0)
            }
            CatalogAction::Offload { execute } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                let rep = catalog::catalog_offload(&root, &cfg, *execute).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    let tag = if rep.execute { "EXECUTE" } else { "DRY-RUN" };
                    println!(
                        "catalog offload {tag} {}: raw={}  zstd={}  stub={}  key={}  ({:.1} ms)",
                        rep.drive,
                        ByteSize::format_binary(rep.raw_sqlite_bytes),
                        ByteSize::format_binary(rep.compressed_bytes),
                        ByteSize::format_binary(rep.local_stub_bytes),
                        rep.remote_key,
                        rep.elapsed_ms,
                    );
                }
                Ok(0)
            }
            CatalogAction::Hydrate { execute } => {
                let (cfg, _, root) = load_cfg_hook(cli, hook)?;
                let rep = catalog::catalog_hydrate(&root, &cfg, *execute).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    let tag = if rep.execute { "EXECUTE" } else { "DRY-RUN" };
                    println!(
                        "catalog hydrate {tag} {}: already_local={}  restored={}  key={}  ({:.1} ms)",
                        rep.drive,
                        rep.already_local,
                        ByteSize::format_binary(rep.restored_bytes),
                        rep.remote_key.as_deref().unwrap_or("-"),
                        rep.elapsed_ms,
                    );
                }
                Ok(0)
            }
        },

        Cmd::Insights {
            local: _,
            all,
            html,
        } => {
            if *all {
                let t0 = std::time::Instant::now();
                let reg = DriveRegistry::load()?;
                let mut reports = Vec::new();
                let mut skipped = Vec::new();
                for (name, raw_path) in &reg.drives {
                    let expanded = auth::expand_tilde(raw_path);
                    match SwapConfig::load_with_overrides(&expanded, &cli.overrides) {
                        Ok((cfg, can)) => {
                            let root = cfg.resolve_root(&can);
                            match insights::run_insights(&root, &cfg) {
                                Ok(rep) => reports.push(rep),
                                Err(e) => skipped.push(insights::SkippedDrive {
                                    drive: name.clone(),
                                    config_path: expanded.display().to_string(),
                                    reason: error::redact_sensitive(&format!("{e:#}")),
                                }),
                            }
                        }
                        Err(e) => skipped.push(insights::SkippedDrive {
                            drive: name.clone(),
                            config_path: expanded.display().to_string(),
                            reason: error::redact_sensitive(&format!("{e:#}")),
                        }),
                    }
                }
                let agg = insights::aggregate_insights(
                    reports,
                    skipped,
                    t0.elapsed().as_secs_f64() * 1000.0,
                );
                let mut written_html: Option<String> = None;
                if let Some(html_path) = html {
                    let html_body = insights::render_all_insights_html(&agg);
                    if let Some(parent) = html_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(html_path, html_body)?;
                    written_html = Some(html_path.display().to_string());
                }
                if cli.json {
                    let mut val = serde_json::to_value(&agg)?;
                    if let Some(ref hp) = written_html {
                        val["html_path"] = serde_json::Value::String(hp.clone());
                    }
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    let ov = &agg.overall;
                    let saved = ov.offloaded_bytes.saturating_add(ov.clone_savings_bytes);
                    println!(
                        "insights --all ({} drives, local-only, {:.1} ms):",
                        agg.drives.len(),
                        agg.elapsed_ms
                    );
                    println!(
                        "  overall SSD saved: {}  (hot_private={}  clone_savings={} ({:.2}x)  offloaded={})",
                        ByteSize::format_binary(saved),
                        ByteSize::format_binary(ov.local_private_bytes),
                        ByteSize::format_binary(ov.clone_savings_bytes),
                        ov.clone_savings_ratio,
                        ByteSize::format_binary(ov.offloaded_bytes),
                    );
                    println!(
                        "  traffic 30d: out={}  in={}  (7d: out={}  in={})  est_${:.4}/mo",
                        ByteSize::format_binary(ov.traffic.uploaded_bytes_30d),
                        ByteSize::format_binary(ov.traffic.downloaded_bytes_30d),
                        ByteSize::format_binary(ov.traffic.uploaded_bytes_7d),
                        ByteSize::format_binary(ov.traffic.downloaded_bytes_7d),
                        ov.est_monthly_storage_usd,
                    );
                    if !agg.drives.is_empty() {
                        println!("  per-project breakdown:");
                        for d in &agg.drives {
                            let d_saved = d.offloaded_bytes.saturating_add(d.clone_savings_bytes);
                            println!(
                                "    {:<18} {:<10} saved={:<10} hot={:<10} offloaded={:<10} files={}",
                                d.drive,
                                d.provider,
                                ByteSize::format_binary(d_saved),
                                ByteSize::format_binary(d.local_private_bytes),
                                ByteSize::format_binary(d.offloaded_bytes),
                                d.total_tracked_files,
                            );
                        }
                    }
                    if !agg.skipped_drives.is_empty() {
                        println!("  skipped drives:");
                        for s in &agg.skipped_drives {
                            println!("    {} ({}): {}", s.drive, s.config_path, s.reason);
                        }
                    }
                    if let Some(ref hp) = written_html {
                        println!("  html report written: {hp}");
                    }
                }
                return Ok(0);
            }

            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            let rep = insights::run_insights(&root, &cfg)?;
            let mut written_html: Option<String> = None;
            if let Some(html_path) = html {
                let html_body = insights::render_insights_html(&rep);
                if let Some(parent) = html_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                fs::write(html_path, html_body)?;
                written_html = Some(html_path.display().to_string());
            }
            if cli.json {
                let mut val = serde_json::to_value(&rep)?;
                if let Some(ref hp) = written_html {
                    val["html_path"] = serde_json::Value::String(hp.clone());
                }
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!(
                    "insights {} (provider={}, local-only, {:.1} ms):",
                    rep.drive, rep.provider, rep.elapsed_ms
                );
                println!(
                    "  local SSD: {} files  private={}  logical={}  clone_savings={} ({:.2}x)",
                    rep.local_files,
                    ByteSize::format_binary(rep.local_private_bytes),
                    ByteSize::format_binary(rep.local_logical_bytes),
                    ByteSize::format_binary(rep.clone_savings_bytes),
                    rep.clone_savings_ratio
                );
                println!(
                    "  offloaded: {} files  bytes={}  packs={} ({} entries, {:.2}x pack reduction)  est_${:.4}/mo ({})",
                    rep.offloaded_files,
                    ByteSize::format_binary(rep.offloaded_bytes),
                    rep.unique_pack_objects,
                    rep.packed_entries,
                    rep.pack_object_reduction,
                    rep.est_monthly_storage_usd,
                    rep.provider
                );
                println!(
                    "  traffic 30d: out={}  in={}  (7d: out={}  in={})",
                    ByteSize::format_binary(rep.traffic.uploaded_bytes_30d),
                    ByteSize::format_binary(rep.traffic.downloaded_bytes_30d),
                    ByteSize::format_binary(rep.traffic.uploaded_bytes_7d),
                    ByteSize::format_binary(rep.traffic.downloaded_bytes_7d),
                );
                println!("  StorageBench 4-provider monthly estimates:");
                for p in &rep.provider_comparison {
                    let marker = if p.provider == rep.provider { "*" } else { " " };
                    println!(
                        "   {} {:<22} ${:.4}/mo  (${:.2}/36mo)  {}",
                        marker, p.label, p.est_monthly_usd, p.est_36mo_usd, p.egress_note
                    );
                }
                if !rep.categories.is_empty() {
                    println!("  categories (sorted by logical bytes):");
                    for c in &rep.categories {
                        println!(
                            "    {:<20} {:>6.1}% (~{:>3}%)  {:>10} total  (local={} / offloaded={}, {} files)",
                            c.category.as_str(),
                            c.byte_share_pct,
                            c.byte_share_pct_5,
                            ByteSize::format_binary(c.total_logical_bytes),
                            ByteSize::format_binary(c.local_logical_bytes),
                            ByteSize::format_binary(c.offloaded_bytes),
                            c.total_files
                        );
                    }
                }
                if !rep.size_buckets.is_empty() {
                    println!("  size distribution (files vs bytes):");
                    for s in &rep.size_buckets {
                        if s.files > 0 {
                            println!(
                                "    {:<12} {:>6.1}% files  {:>6.1}% bytes  {:>10}  ({} files)",
                                s.bucket.as_str(),
                                s.file_share_pct,
                                s.byte_share_pct,
                                ByteSize::format_binary(s.bytes),
                                s.files
                            );
                        }
                    }
                }
                if !rep.age_buckets.is_empty() {
                    println!("  age distribution:");
                    for a in &rep.age_buckets {
                        if a.files > 0 {
                            println!(
                                "    {:<8} {:>6.1}%  {:>10}  ({} files)",
                                a.bucket.as_str(),
                                a.byte_share_pct,
                                ByteSize::format_binary(a.bytes),
                                a.files
                            );
                        }
                    }
                }
                if let Some(ref hp) = written_html {
                    println!("  html report written: {hp}");
                }
            }
            Ok(0)
        }

        Cmd::Telemetry { action } => match action {
            TelemetryAction::Disable => {
                let st = telemetry::set_telemetry_enabled(false)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!(
                        "telemetry disabled (wrote telemetry = false to {})",
                        st.config_path
                    );
                }
                Ok(0)
            }
            TelemetryAction::Enable => {
                let st = telemetry::set_telemetry_enabled(true)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    let note = st
                        .disabled_by_env
                        .as_deref()
                        .map(|e| format!(" (currently overridden by {e})"))
                        .unwrap_or_default();
                    println!("telemetry enabled in {}{}", st.config_path, note);
                }
                Ok(0)
            }
            TelemetryAction::ResetId => {
                let st = telemetry::reset_install_id()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!(
                        "rotated anonymous install_id -> {}",
                        st.install_id.as_deref().unwrap_or("none")
                    );
                }
                Ok(0)
            }
            TelemetryAction::Status => {
                let st = telemetry::telemetry_status();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!(
                        "telemetry: {} (config={}, env_override={}, notice_shown={})",
                        if st.enabled { "enabled" } else { "disabled" },
                        st.config_enabled,
                        st.disabled_by_env.as_deref().unwrap_or("none"),
                        st.notice_shown
                    );
                    println!(
                        "  install_id: {}",
                        st.install_id.as_deref().unwrap_or("not generated yet")
                    );
                    println!(
                        "  endpoint:   {} (max 1 ping/{}h, {} ms timeout)",
                        st.endpoint, st.ping_interval_hours, st.timeout_ms
                    );
                    println!("  config:     {}", st.config_path);
                    if let Some(ref lp) = st.last_ping_at {
                        println!("  last:       {lp}");
                    }
                    println!("  toggle:     swapdrive telemetry disable | enable | preview | reset-id");
                }
                Ok(0)
            }
            TelemetryAction::Preview => {
                let loaded = load_cfg(cli).ok();
                let (cfg_ref, cfg_path_ref, root_ref) = match &loaded {
                    Some((c, cp, r)) => (Some(c), Some(cp.as_path()), Some(r.as_path())),
                    None => (None, None, None),
                };
                let st = telemetry::telemetry_status();
                let payload = telemetry::build_preview_payload(&telemetry::PingContext {
                    command: "preview",
                    want_json: cli.json,
                    error_kind: "none",
                    root: root_ref,
                    cfg_path: cfg_path_ref,
                    cfg: cfg_ref,
                });
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "enabled": st.enabled,
                            "endpoint": st.endpoint,
                            "payload": payload,
                            "last_sent_payload": st.last_sent_payload,
                        }))?
                    );
                } else {
                    println!(
                        "telemetry preview ({}, endpoint={}):",
                        if st.enabled { "enabled" } else { "disabled" },
                        st.endpoint
                    );
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                    if let Some(ref last) = st.last_sent_payload {
                        println!("\nlast sent payload (exact wire JSON):");
                        println!("{}", serde_json::to_string_pretty(last)?);
                    }
                    println!("(zero network requests made; disable anytime with `swapdrive telemetry disable`)");
                }
                Ok(0)
            }
            TelemetryAction::InternalEmit => {
                telemetry::run_internal_emit().await;
                Ok(0)
            }
        },

        Cmd::Feedback {
            message,
            model,
            harness,
            category,
            send,
        } => {
            let loaded = load_cfg(cli).ok();
            let (cfg_ref, root_ref) = match &loaded {
                Some((c, _, r)) => (Some(c), Some(r.as_path())),
                None => (None, None),
            };
            let fb = telemetry::build_feedback_payload(
                category,
                message,
                model.clone(),
                harness.clone(),
                root_ref,
                cfg_ref,
            );
            let ep = std::env::var("SWAPDRIVE_FEEDBACK_ENDPOINT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| telemetry::DEFAULT_FEEDBACK_ENDPOINT.to_string());
            let mut sent = false;
            if *send {
                auth::validate_https_endpoint(&ep)?;
                sent = telemetry::post_json_with_timeout(
                    &ep,
                    &fb,
                    std::time::Duration::from_secs(3),
                )
                .await
                .unwrap_or(false);
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "sent": sent,
                        "endpoint": ep,
                        "feedback": fb,
                    }))?
                );
            } else if *send {
                println!(
                    "feedback {} ({}): {}",
                    if sent {
                        "sent"
                    } else {
                        "offline/unreachable (not queued)"
                    },
                    ep,
                    fb.message
                );
            } else {
                println!("feedback dry-run preview (pass --send to submit to {ep}):");
                println!("{}", serde_json::to_string_pretty(&fb)?);
            }
            Ok(if *send && !sent { 1 } else { 0 })
        }

        Cmd::Url { target, ttl } => {
            let (cfg, _, root) = load_cfg_hook(cli, hook)?;
            catalog::ensure_catalog_hydrated(&root, &cfg).await?;
            let (key, prof) = engine::resolve_remote_key_and_profile(&root, &cfg, target)?;
            let url =
                remote::RemoteClient::presign_get_on_profile(&cfg, &key, *ttl, prof.as_deref())
                    .await?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "key": key,
                        "gdrive_profile": prof,
                        "ttl_seconds": ttl,
                        "url": url,
                    }))?
                );
            } else {
                println!("{url}");
            }
            Ok(0)
        }
    }
}

fn path_private_size(path: &Path, tiny_fallback: u64) -> u64 {
    let Ok(md) = fs::symlink_metadata(path) else {
        return 0;
    };
    if md.file_type().is_symlink() {
        return 0;
    }
    if md.is_file() {
        return apfs::private_bytes(path, &md, tiny_fallback);
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if let Ok(m) = fs::symlink_metadata(&p) {
                    if m.file_type().is_symlink() {
                        continue;
                    }
                    if m.is_dir() {
                        stack.push(p);
                    } else if m.is_file() {
                        total = total.saturating_add(apfs::private_bytes(&p, &m, tiny_fallback));
                    }
                }
            }
        }
    }
    total
}
